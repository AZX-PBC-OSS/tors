//! The `tors.documents` payload bindings: the pyo3 surface for the
//! document-format extraction cores in `tors-core` (`pdf_impl`,
//! `documents_impl`, `gfm_strip_impl`), enabled by that crate's `documents`
//! feature. Shipped as the `tors-documents` PyPI wheel, re-exported by the
//! base wheel's `tors.documents` shim: this is the only place these
//! functions exist, so the base `tors` build carries none of the engine
//! weight.
//!
//! The surface, one call per question a document pipeline asks:
//!
//! - [`to_markdown`]/[`to_text`]: any working format to GFM markdown /
//!   plain text (path in, `(format, output)` out, engine routed per the
//!   measured table in `tors-core`'s `documents_impl`, `pages=` for PDF
//!   subsets)
//! - [`sniff`]: the standalone content-marker format detector over bytes
//! - [`html_title`]/[`html_extract`]: the HTML lane's own `<title>` scan,
//!   and its fused one-read pass returning that title and the
//!   boilerplate-stripped GFM markdown together
//! - [`html_links`]: the zero-DOM streaming clickable-link extractor over
//!   the same HTML lane, with base URL resolution and bounded output
//! - [`pdf_extract`]: the per-page text probe + whole-document markdown in
//!   one pass over one open PDF
//! - [`pdf_page_count`]: the page tree and nothing else
//! - [`pdf_page_markdown`]: one GFM markdown string per page, from one open
//!   (the per-page sibling of the conversion pair, joined by `to_markdown`'s
//!   own separator)
//! - [`pdf_page_text`]: one plain-text string per page, from one open (the
//!   per-page text `pdf_extract` returns as its first element, without the
//!   whole-document markdown)
//! - [`pdf_page_labels`]: the page label a reader displays, per page
//!   (the ISO 32000 §12.4.2 numbering tree; `None` = the page declares
//!   no label — never a fabricated ordinal)
//! - [`pdf_security`]: the typed encryption/permissions probe — the
//!   four security fields reported (never a raise on a locked state),
//!   the fail-closed door's carve-out
//! - [`pdf_outlines`]: the document's bookmarks in flat preorder
//! - [`pdf_form_fields`]: the AcroForm terminal fields and their visual
//!   widgets
//! - [`pdf_classify`]: the text-vs-image preflight (five-kind per-page
//!   verdicts, OCR routing list, and lazy per-page inspection signals;
//!   decodes embedded images to measure image coverage)
//! - [`page_geometry`]: every unit's declared render box — PDF pages, the
//!   office families' sections/slides/worksheets, the single-flow
//!   formats' one `[None]` — the cheap geometry probe the payload shares
//!   with [`page_layout`]'s per-page boxes (the native
//!   [`PageGeometry`] pyclass is that surface's entry type too)
//! - [`page_layout`]: the combined per-unit probe — geometry plus, for
//!   PDF pages, text spans/lines (words nested) and image boxes, all in
//!   the page's declared render space, one transform owned here, one
//!   open per call (`pages=` subsets like the conversion pair)
//! - [`page_tables`]: the per-cell table-box probe — geometry plus, for
//!   PDF pages, the spatial detector's tables with per-cell text and
//!   boxes in the same render space (`pages=` subsets; office rows serve
//!   geometry only — tables are PDF-only in v1), with the frame-coherence
//!   gate's refused marker (`tables_refused`) on every entry
//! - [`document_structure`]: the multi-format structure probe — one
//!   report whose resolved `format` discriminates and whose payload is
//!   exactly one of the nine per-format structures (the docx
//!   heading/list/table/link surface, the xlsx sheets/cells/types
//!   surface, the pptx slides/shapes/paragraphs/tables surface, the
//!   odt/ods/odp raw-element surface from this crate's own streaming
//!   reader, the html
//!   node surface, the msg MAPI metadata surface, the vtt/srt transcript
//!   surface; the refused rows answer the format-level table's own ValueError)
//! - `document_images`: bounded, relationship-driven per-placement
//!   embedded-image extraction from XML OOXML packages and inline HTML
//!   `data:image/*` elements, returning a frozen `Arc`-backed
//!   `DocumentImagesResult` of `DocumentImage` leaves
//! - `detect_page_furniture`: the cross-page running-header and footer
//!   detector over per-page strings you already hold, returning a frozen
//!   `Arc`-backed `PageFurniture` report with per-page line lookup and exact
//!   fail-closed `strip`
//!
//! GIL model (the crate-wide discipline, applied per function): the
//! argument borrow of the path string plus argument validation happen
//! under the GIL, the whole native pass (file read, format sniff, engine
//! conversion, and for `to_text` the markdown strip) runs under
//! `py.detach` — the capability-probing surfaces split it into two, the
//! pre-read probe and the authoritative read, never holding the GIL for
//! either (`document_images` keeps both in one detached pass), and the
//! exception mapping and return marshalling happen
//! after the GIL is reacquired. Nothing raises from inside the detached
//! region. The residue classes are `pdf_extract`'s (documented on it) for
//! string-returning calls (the O(output) string marshalling, plus
//! `to_markdown`/`to_text`'s two-string tuple), while `Arc`-backed native
//! reports such as `document_structure` and `detect_page_furniture` wrap
//! their shared payload in O(1) under the GIL and `PageFurniture.strip`
//! allocates new Python strings only for modified pages while returning
//! untouched page `str` objects by identity.

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{
    PyBool, PyByteArray, PyBytes, PyFloat, PyInt, PyList, PySequence, PySlice, PyString, PyTuple,
};
use tors::documents_impl::{self, Backend, Converted, DocumentError, render_size};

mod furniture;
mod images;
mod shared_views;

pub use images::{DocumentImage, DocumentImagesResult, document_images};

use furniture::{FurnitureLine, FurniturePattern, PageFurniture};
use shared_views::{
    SharedCell, SharedDocxBlock, SharedDocxStructure, SharedDocxTable, SharedFormField,
    SharedFormFieldValue, SharedHtmlGrid, SharedHtmlNode, SharedHtmlStructure, SharedImageEntry,
    SharedLayoutLine, SharedLayoutSpan, SharedLayoutWord, SharedMsgStructure, SharedOdfBlock,
    SharedOdfTable, SharedOdpSlide, SharedOdpStructure, SharedOdsStructure, SharedOdtStructure,
    SharedPageCharsData, SharedPageImages, SharedPageLayout, SharedPageTables, SharedPptxCell,
    SharedPptxParagraph, SharedPptxShape, SharedPptxSlide, SharedPptxStructure, SharedPptxTable,
    SharedRow, SharedStructurePayload, SharedTable, SharedVttCue, SharedVttStructure,
    SharedXlsxSheet, SharedXlsxStructure, SharedXlsxTab,
};

pyo3::create_exception!(
    _tors_documents,
    NeedsOcrError,
    PyValueError,
    "A PDF's scanned/image-only pages, which no local engine can read: route the document to an OCR stage. Carries .pages (the 0-based page indices — the same convention as pages= and pages_needing_ocr) and .page_count, set on every instance the engine raises (a plain user construction of the class carries neither)."
);

/// `tors.documents.pdf_classify(path, data=None, password=None,
/// backend="auto", max_bytes=None, treat_invisible_text_as_scanned=False,
/// pages=None) -> PdfClassification`: or `pdf_classify(data=...)`: the text-vs-image
/// preflight over a PDF:
/// no content conversion, no OCR, no page rasterization (note that
/// `pdf_oxide`'s `gather_page_signals` decodes embedded images to measure
/// image coverage and codec signals). The answer to "does this PDF have a
/// text layer, or does it need OCR", with per-page inspection signals:
///
/// - `.page_count`: the document's total physical page count, independent of
///   any `pages=` selection.
/// - `.page_kinds`: every inspected page's verdict, page order: `"text"` (native
///   text layer), `"scanned"` (image-dominated: OCR the page),
///   `"image_text"` (hybrid: native text plus image regions), `"mixed"`,
///   or `"empty"` (blank/near-empty: neither extract nor OCR, not an error,
///   and distinct from a scan).
/// - `.pages_needing_ocr`: the 0-based physical indices of inspected pages
///   needing OCR (`"scanned"`, `"image_text"`, and `"mixed"` pages; `"empty"` blank
///   pages are deliberately not listed: a blank page is not an image to
///   recover).
/// - `.has_text`: at least one inspected page carries a text layer (`"text"`,
///   `"image_text"`, or `"mixed"`); under the default policy extraction will
///   yield something, whereas with `treat_invisible_text_as_scanned=True` a
///   page whose only text is an invisible OCR sidecar over a scan is
///   reclassified as `"scanned"` so `has_text` can be `False` even though
///   extraction would still return that sidecar text.
/// - `.image_only`: every inspected page is `"scanned"` and there is at least
///   one inspected page; under the default policy nothing local can read this document and
///   it should be routed to an OCR stage, whereas with
///   `treat_invisible_text_as_scanned=True` an all-sidecar document
///   reclassified as `"scanned"` also yields `image_only=True` even though
///   extraction still returns that sidecar text.
/// - `.pages`: inspected [`PageClassification`] entries in 0-based physical
///   page order (materialized lazily as a fresh list on each access), exposing
///   `page_index`, `kind`, `reason`, `text_char_count` (Unicode scalar count
///   of non-artifact native text), `text_area_ratio`, `image_area_ratio`,
///   `invisible_text_ratio` (the `3 Tr` OCR-sidecar signal), `garbled_ratio`,
///   `vector_path_count`, the word-shape evidence
///   (`fragmented_word_ratio`, `consecutive_repeat_ratio`,
///   `mean_word_length`, `run_together_ratio`), and `columns` (the page's
///   [`ColumnLayout`] structural column evidence, or `None`). Signal values
///   reflect `pdf_oxide`'s best-effort `gather_page_signals` pass.
///
/// `backend` names the engine lane, the same vocabulary the conversion
/// pair takes: `"auto"` (the default; the native layer takes `None` as
/// the same choice) and `"oxide"` both run pdf_oxide:
/// the mapping `engine_for` makes for PDF ("oxide" is the oxide-family
/// engine for this format), byte-identical output either way.
/// `"anydoc"` is refused before any work runs, a named `ValueError`
/// raised under the GIL ahead of the detach and the encrypted door
/// check: a capability refusal, not the format-level UnsupportedBackend
/// (PDF+anydoc is a usable conversion pair): anydoc's PDF surface is
/// whole-document markdown only (~anydoc-0.2.5/src/formats/pdf.rs), and
/// this call needs per-page classification, of which that engine's only
/// per-page knowledge is the binary needs-OCR refusal. Whole-document
/// conversion is the conversion pair's call: `to_markdown`/`to_text`
/// with `backend="anydoc"` (`NeedsOcrError` is that lane's scanned-page
/// signal).
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`).
/// An explicit budget binds this family pre-read exactly as it binds the
/// conversion pair, the shared source-spine gate: the `path=`'s size at
/// the stat and again on the open handle, the `data=` length before the
/// copy; never a byte over budget is read or copied, and it overrides the
/// default in either direction. `None` (the default) still runs no
/// lane-specific policy on the pdf lane, the unchanged doctrine: the
/// 32 MiB default ceiling is the core's post-read check on the
/// amplified lanes (anydoc/office_oxide/html/msg), lanes these PDF-only calls never run
/// (pdf_oxide's own resource limits govern here); the pdf lane instead
/// reads under [`MAX_INPUT_READ`], the finite 512 MiB backstop, a
/// memory-safety floor rather than a lane policy.
///
/// Short, clean, image-free text pages of one to seven words that the engine
/// reports as `Scanned` with reason `glyph_mapping_missing` and whose words
/// pass the engine's own quality gate are promoted to `TextLayer` with reason
/// `native_text_high_confidence` before `treat_invisible_text_as_scanned` and
/// document rollups run, leaving the measured signals unchanged.
///
/// `treat_invisible_text_as_scanned` (a `bool`, default `False`) rewrites
/// the verdict of a forged scan: an upstream `TextLayer` page whose image
/// covers at least half the page (`image_area_ratio >= 0.50`, with the page's
/// drawn image boxes as the fallback when that measurement falls short) and whose
/// text is at least half invisible `3 Tr` drawing
/// (`invisible_text_ratio >= 0.50`) is reported as `Scanned` with reason
/// `text_layer_below_threshold`, so the OCR-sidecar text OCR itself wrote
/// over a scan does not pass for a native text layer. The overlay runs
/// BEFORE `page_kinds`, `pages_needing_ocr`, `has_text`, and `image_only`
/// are derived, so every routing answer stays coherent; the per-page
/// measured signals (`text_area_ratio`, `image_area_ratio`,
/// `invisible_text_ratio`, `text_char_count`, and the word-shape evidence)
/// are never re-measured. Image-free invisible text and invisible text
/// under a small image keep their verdict: there is no scan to re-OCR.
/// Any non-`bool` value is a `TypeError` naming the argument, raised under
/// the GIL before any work runs.
///
/// Encrypted documents fail closed (`ValueError`, pdf_oxide's security
/// rule: a security state is never masked as "all pages empty"):
/// `password=` unlocks one (a wrong password is its own clean
/// `ValueError`, and the unlock applies to every PDF entry, not just
/// this one; a contract failure precedes the work, so an encrypted
/// document under `backend="anydoc"` surfaces the capability refusal,
/// never the door-check error). Errors returned by `classify_page` (such as
/// a missing `/MediaBox`, a corrupt/null page object, or a truncated `/Kids`
/// tree) also fail closed with a `ValueError` (or `OSError` on I/O errors)
/// naming the 0-based page index
/// (unlike `classify_document`'s blanket downgrade to `"empty"`). `pdf_oxide
/// 0.3.78`'s best-effort `gather_page_signals` (`extract_images(page)
/// .unwrap_or_default()` / `extract_images_filtered`) swallows image decode
/// failures instead of returning an error, so an undecodable image contributes
/// no measured area and `image_area_ratio` is `0.0` when none of the page's
/// rasters can be decoded. A textless page the engine therefore calls `"empty"`
/// whose MediaBox-clipped drawn raster box areas, summed over paints
/// (including overlaps) and counting only images at least two pixels wide and
/// tall, cover at least a hundredth of the page is reported as the scan it is
/// (`"scanned"` with reason `"no_text_layer_present"`) and enters
/// `pages_needing_ocr`, its measured signals unchanged. Genuine blank pages,
/// unused image resources, sub-threshold or off-page boxes, zero-area matrices,
/// and images with a pixel dimension below two stay `"empty"`. Drawn-raster
/// recovery applies only to textless `"empty"` pages, so an undecodable JBIG2
/// or JPX scan stamped with clean native text (such as a page number or header)
/// still classifies as `"text"` under the engine's decode-blind short-text
/// heuristic. Each selected page is checked against the call-scoped Form
/// XObject expansion guard before `classify_page` runs: on unencrypted PDFs,
/// pages or multi-page calls exceeding the per-page or per-call nested Form
/// XObject expansion or image-handle ceilings fail closed with `ValueError`
/// naming the 0-based page index before image extraction runs (on encrypted
/// PDFs, the guard bounds only page-level Form `Do` and direct inline or
/// XObject image counts without decrypting Form streams; nested encrypted
/// Form-to-Form fan-out remains an upstream `pdf_oxide` residual). Errors
/// returned by the handle or MediaBox reads also fail closed with
/// page context; the handle API's existing best-effort degradation for skipped
/// `/Contents` array members, content-operator syntax damage, and non-budget
/// skipped Form XObjects still yields no boxes. A `path=` naming a FIFO,
/// device, or socket is a `ValueError` naming `path` and the kind (the
/// shared source spine reads regular files only: open(2) on a no-writer
/// FIFO blocks forever with the GIL released, and `/dev/zero` reads
/// unboundedly); an input over an explicit `max_bytes` is the ceiling
/// `ValueError`, both sizes named, refused before the read or copy.
///
/// `pages=` (an `int`, a list, or a half-open `(start, stop)` tuple, the
/// `pdf_page_markdown` vocabulary) classifies only the selected 0-based
/// pages: the selection is normalized into document order and unselected
/// pages, damaged or over-budget ones included, are never inspected (retrying
/// healthy pages with `pages=[i]` isolates them, whereas retrying an
/// over-budget page alone refuses identically and skipping it avoids its
/// refusal). `page_count` stays the
/// document's total physical page count while `pages`, `page_kinds`,
/// `pages_needing_ocr`, `has_text`, and `image_only` describe only the
/// selected pages.
///
/// `max_pages=` is the family's pre-inspection ceiling, charged against that
/// normalized selection's length (the page count when `pages=None`): an
/// over-limit call raises the plain `ValueError` (`PDF extraction count {n}
/// exceeds the max_pages ceiling of {limit}`) with `.kind =
/// "page_limit_exceeded"` before any selected page is classified, so it is
/// refused even when the first selected page is damaged. An absent `.kind`
/// means the refusal was something else.
/// It is parsed last among the options and before the read, so a `bool` or
/// non-`int` is a `TypeError`, a value below one a `ValueError`, and an
/// unrepresentable int `ValueError("max_pages ... is too large")`; values above
/// the document's own 50,000-page cap are accepted.
///
/// GIL model: the source marshalling under the GIL (`parse_source`: the
/// path type-checked and Unicode-validated, a `data=` call borrowing
/// the immutable buffer: the one bytes copy runs inside the detach,
/// see [`Source`]), the read+classify under
/// `py.detach`, then the return object construction (one pyclass holding
/// Rust vectors; `.pages` materializes `PageClassification` objects lazily
/// on access, avoiding eager per-page dict/object marshalling under the
/// GIL).
#[pyfunction(signature = (
    path = None,
    data = None,
    password = None,
    backend = None,
    max_bytes = None,
    treat_invisible_text_as_scanned = None,
    pages = None,
    max_pages = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn pdf_classify(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    #[pyo3(from_py_with = preserve_explicit_none)] treat_invisible_text_as_scanned: Option<
        &Bound<'_, PyAny>,
    >,
    pages: Option<&Bound<'_, PyAny>>,
    max_pages: Option<&Bound<'_, PyAny>>,
) -> PyResult<PdfClassification> {
    let source = parse_source(path, data, "pdf_classify")?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    if backend == Backend::Anydoc {
        return Err(refuse_anydoc(
            "per-page classification (its only per-page knowledge is the binary \
             needs-OCR refusal)",
        ));
    }
    let max_bytes = parse_max_bytes(max_bytes)?;
    let invisible_text_policy =
        if parse_treat_invisible_text_as_scanned(treat_invisible_text_as_scanned)? {
            tors::pdf_impl::InvisibleTextPolicy::Reocr
        } else {
            tors::pdf_impl::InvisibleTextPolicy::UseExisting
        };
    let pages = parse_pages(pages)?;
    let max_pages = parse_max_pages(max_pages)?;
    let classification = finish_pdf_lane(
        py,
        py.detach(move || {
            let bytes = source.into_bytes(max_bytes)?;
            Ok(tors::pdf_impl::classify_pages_with_max_pages(
                bytes,
                pages.as_deref(),
                password.as_deref(),
                tors::pdf_impl::ClassifyOptions::new(invisible_text_policy),
                max_pages,
            )?)
        }),
    )?;
    Ok(PdfClassification {
        page_count: classification.page_count,
        pages_needing_ocr: classification.pages_needing_ocr,
        pages: classification.pages,
    })
}

/// One page's structural column evidence: the text flows the page's geometry
/// shows, as reported on both `PageClassification.columns` and
/// `PageLayout.columns`. Those attributes are `None`, never an instance, on
/// any page whose column structure the detector cannot determine
/// (a page rotation that is not a quarter turn, a non-cardinal, mirrored, or
/// vertically written body run, overlapping orientation frames or more than
/// one substantial orientation frame, a sideways two-column flow, sub-floor or
/// ambiguous gutters, a dense multi-column prose grid, a table wider than
/// sixteen columns, a multi-column block that no table rule verifies, an
/// ambiguous wrapped alignment, non-finite or degenerate geometry, or a page
/// below the evidence floor) and on every non-PDF row. A page declared
/// `/Rotate 90|180|270` and a run at a cardinal content angle read in their
/// own upright frame, so `gutter` is always render-space x: a half-turned
/// reading frame's gutter is mirrored into render x and its two column counts
/// swap sides, text whose reading frame is a quarter turn (`90`/`270`) from
/// the display reads as one flow (`column_count == 1`, `gutter = None`), and
/// a `/Rotate 90|270` page whose content is turned to match reads upright in
/// display space and supports two columns with a render-x gutter.
///
/// Frozen read-only pyclass; `==` is structural across all six fields.
#[pyclass(frozen, module = "_tors_documents")]
pub struct ColumnLayout {
    inner: tors::pdf_impl::ColumnLayout,
}

#[pymethods]
impl ColumnLayout {
    /// The number of text flows: `1` or `2` in this version.
    #[getter]
    fn column_count(&self) -> usize {
        self.inner.column_count
    }

    /// The gutter corridor `(x0, x1)` in render-space points: a tuple exactly
    /// when `column_count == 2`, and `None` for a single column.
    #[getter]
    fn gutter(&self) -> Option<(f32, f32)> {
        self.inner.gutter
    }

    /// The emitted visual lines of a single-column page (including any
    /// full-width heading or banner lines, rebuilt table record lines, and the
    /// lines of any minor orientation frame), or the render-left lines of a
    /// two-column page.
    #[getter]
    fn left_line_count(&self) -> usize {
        self.inner.left_line_count
    }

    /// `0` on a single-column page, or the render-right rows of a two-column
    /// page. On a half-turned page the reading-left column is the render-right
    /// one, so the two counts are swapped while the reading order still emits
    /// the reading-left column first.
    #[getter]
    fn right_line_count(&self) -> usize {
        self.inner.right_line_count
    }

    /// How far the two columns' vertical extents overlap, clamped to
    /// `[0.0, 1.0]`: `None` exactly when `column_count == 1`.
    #[getter]
    fn vertical_overlap_ratio(&self) -> Option<f32> {
        self.inner.vertical_overlap_ratio
    }

    /// The share of the page's alphabetic scalars outside the two body flows,
    /// including crossing rows, table bands, and minor orientation frames,
    /// `[0.0, 1.0]`: `None` exactly when `column_count == 1`.
    #[getter]
    fn crossing_ratio(&self) -> Option<f32> {
        self.inner.crossing_ratio
    }

    /// Structural equality (all six fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        column_layout_repr(&self.inner)
    }
}

/// The `ColumnLayout` repr, the Python shape (never Rust Debug).
fn column_layout_repr(columns: &tors::pdf_impl::ColumnLayout) -> String {
    let gutter = match columns.gutter {
        Some((x0, x1)) => format!("({x0:?}, {x1:?})"),
        None => "None".to_string(),
    };
    format!(
        "ColumnLayout(column_count={}, gutter={}, left_line_count={}, \
         right_line_count={}, vertical_overlap_ratio={}, crossing_ratio={})",
        columns.column_count,
        gutter,
        columns.left_line_count,
        columns.right_line_count,
        option_float_repr(columns.vertical_overlap_ratio),
        option_float_repr(columns.crossing_ratio),
    )
}

/// One page's `pdf_classify` verdict and supporting inspection signals: the
/// native pyclass returned by `PdfClassification.pages`. Exposed directly
/// (lazy materialization on `.pages` access, zero eager dict marshalling
/// under the GIL); `==` is structural across all fourteen fields.
///
/// Signal fields reflect `pdf_oxide`'s best-effort `gather_page_signals`
/// pass (`text_char_count` is Unicode scalar count `s.text.chars().count()`,
/// and `gather_page_signals` inspects/decodes embedded images to measure
/// image coverage). `image_area_ratio` is the decode-based measurement: an
/// image whose codec or payload cannot be decoded contributes no area, so the
/// field is `0.0` when none of the page's rasters can be decoded, even though
/// the page paints them. The verdict and `reason`
/// therefore also read the page's drawn image boxes: a textless page the
/// engine called `"empty"` whose MediaBox-clipped drawn raster box areas,
/// summed over paints (including overlaps) and counting only images at least
/// two pixels wide and tall, cover at least a hundredth of the page is reported
/// as `"scanned"` / `"no_text_layer_present"` while `image_area_ratio` keeps
/// reporting what the engine measured.
#[pyclass(module = "_tors_documents")]
pub struct PageClassification {
    inner: tors::pdf_impl::PageClassification,
}

#[pymethods]
impl PageClassification {
    /// 0-based page index.
    #[getter]
    fn page_index(&self) -> usize {
        self.inner.page_index
    }

    /// Per-page verdict string (`"text"`, `"scanned"`, `"image_text"`,
    /// `"mixed"`, or `"empty"`), comparing equal to `PageKind` enum members.
    #[getter]
    fn kind(&self) -> &'static str {
        self.inner.kind.name()
    }

    /// Machine-readable diagnostic reason for the verdict (frozen
    /// `snake_case` token, e.g. `"native_text_high_confidence"`).
    #[getter]
    fn reason(&self) -> &'static str {
        self.inner.reason.name()
    }

    /// Non-artifact Unicode scalar count from the native text layer.
    #[getter]
    fn text_char_count(&self) -> usize {
        self.inner.text_char_count
    }

    /// Clamped `[0.0, 1.0]` ratio of native text-box area intersected with
    /// the page box to total page area.
    #[getter]
    fn text_area_ratio(&self) -> f32 {
        self.inner.text_area_ratio
    }

    /// Clamped `[0.0, 1.0]` ratio of summed CTM-transformed image-box area
    /// intersected with the page box to total page area.
    #[getter]
    fn image_area_ratio(&self) -> f32 {
        self.inner.image_area_ratio
    }

    /// Ratio `[0.0, 1.0]` of text-showing bytes drawn under PDF text
    /// rendering mode `3 Tr` (invisible OCR-sidecar text) to all text-showing
    /// bytes.
    #[getter]
    fn invisible_text_ratio(&self) -> f32 {
        self.inner.invisible_text_ratio
    }

    /// Ratio `[0.0, 1.0]` of replacement (`U+FFFD`), control, and private-use
    /// characters to total extracted text characters.
    #[getter]
    fn garbled_ratio(&self) -> f32 {
        self.inner.garbled_ratio
    }

    /// Count of painted vector paths on the page.
    #[getter]
    fn vector_path_count(&self) -> usize {
        self.inner.vector_path_count
    }

    /// Ratio `[0.0, 1.0]` of words of two scalars or fewer to the page's word
    /// count: the broken-CMap signature, where every glyph arrives as its own
    /// "word". `None` below 8 words, and on any page where fewer than 90% of
    /// the alphabetic scalars belong to a script with space-delimited words
    /// (Latin, Cyrillic, Greek, Arabic, Hebrew, Devanagari) — CJK, Thai, Lao,
    /// Khmer, Myanmar, Tibetan, unknown scripts — where the ratio measures
    /// tokenisation rather than extraction quality.
    #[getter]
    fn fragmented_word_ratio(&self) -> Option<f32> {
        self.inner.fragmented_word_ratio
    }

    /// Ratio `[0.0, 1.0]` of adjacent equal word pairs to the page's word
    /// count: the 2-column born-digital scramble signature. `None` below 8
    /// words. Script-agnostic: repeated tokens are evidence whatever the
    /// script.
    #[getter]
    fn consecutive_repeat_ratio(&self) -> Option<f32> {
        self.inner.consecutive_repeat_ratio
    }

    /// Mean length in alphabetic scalars of the page's plain words (edge
    /// punctuation trimmed; digit-bearing, identifier, path, URL, email, and
    /// hex-digest tokens excluded; combining diacritics carry no length, so
    /// NFC and NFD measure alike). `None` below 24 alphabetic scalars, and
    /// under the same supported-script share as `fragmented_word_ratio`.
    #[getter]
    fn mean_word_length(&self) -> Option<f32> {
        self.inner.mean_word_length
    }

    /// Ratio `[0.0, 1.0]` of the page's alphabetic scalars that sit in plain
    /// words of 20 scalars or more: a length heuristic for run-together
    /// (missing-word-space) text. Character-weighted, so one long token among
    /// short words reads far higher than its token share; legitimate long
    /// compound words in compounding languages (such as German, Dutch, or
    /// Finnish) can also trigger this heuristic. `None` under the same
    /// conditions as `mean_word_length`.
    #[getter]
    fn run_together_ratio(&self) -> Option<f32> {
        self.inner.run_together_ratio
    }

    /// The page's structural column evidence (`ColumnLayout`), or `None` when
    /// the detector cannot determine it. Additive evidence only: a page whose
    /// column structure is unknown is never a classification failure.
    #[getter]
    fn columns(&self) -> Option<ColumnLayout> {
        self.inner.columns.map(|inner| ColumnLayout { inner })
    }

    /// Structural equality across all fourteen fields.
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        page_classification_repr(&self.inner)
    }
}

/// The `PageClassification` repr, the Python shape (never Rust Debug).
fn page_classification_repr(page: &tors::pdf_impl::PageClassification) -> String {
    let columns = match page.columns {
        Some(columns) => column_layout_repr(&columns),
        None => "None".to_string(),
    };
    format!(
        "PageClassification(page_index={}, kind={:?}, reason={:?}, \
         text_char_count={}, text_area_ratio={:?}, image_area_ratio={:?}, \
         invisible_text_ratio={:?}, garbled_ratio={:?}, vector_path_count={}, \
         fragmented_word_ratio={}, consecutive_repeat_ratio={}, \
         mean_word_length={}, run_together_ratio={}, columns={})",
        page.page_index,
        page.kind.name(),
        page.reason.name(),
        page.text_char_count,
        page.text_area_ratio,
        page.image_area_ratio,
        page.invisible_text_ratio,
        page.garbled_ratio,
        page.vector_path_count,
        option_float_repr(page.fragmented_word_ratio),
        option_float_repr(page.consecutive_repeat_ratio),
        option_float_repr(page.mean_word_length),
        option_float_repr(page.run_together_ratio),
        columns,
    )
}

/// The `pdf_classify` result: the text-vs-image preflight's answer, with
/// the routing rules derived for the caller and per-page evidence accessible
/// lazily through `.pages`. Constructed only by `pdf_classify`; the attribute
/// reads are plain `#[getter]`s. The kinds ride as the core's `PageKind`
/// inside each `PageClassification`: the rules-once doctrine across the
/// seam (`has_text` and `image_only` call the core's own rule, never a
/// re-derived string match here).
#[pyclass(module = "_tors_documents")]
pub struct PdfClassification {
    page_count: usize,
    pages_needing_ocr: Vec<usize>,
    pages: Vec<tors::pdf_impl::PageClassification>,
}

#[pymethods]
impl PdfClassification {
    /// The document's total physical page count, independent of `pages=`.
    #[getter]
    fn page_count(&self) -> usize {
        self.page_count
    }

    /// Every inspected page's verdict, page order: `"text"`, `"scanned"`,
    /// `"image_text"`, `"mixed"`, or `"empty"`.
    #[getter]
    fn page_kinds(&self) -> Vec<&'static str> {
        self.pages.iter().map(|page| page.kind.name()).collect()
    }

    /// The 0-based physical indices of inspected pages needing OCR (`"scanned"`,
    /// `"image_text"`, and `"mixed"`): empty for a born-digital selection, every
    /// inspected page for a scan, the difference for a mixed one. Blank pages are not listed
    /// (they are `"empty"`, not `"scanned"`, `"image_text"`, or `"mixed"`).
    #[getter]
    fn pages_needing_ocr(&self) -> Vec<usize> {
        self.pages_needing_ocr.clone()
    }

    /// At least one inspected page carries a usable text layer (under the
    /// default policy, extraction will yield something; with
    /// `treat_invisible_text_as_scanned=True`, an invisible OCR sidecar
    /// reclassified as `"scanned"` yields `False` even though extraction still
    /// returns that sidecar text). `False` for a zero-page document, for an
    /// empty inspection set, an all-blank document, or a fully-scanned
    /// document.
    #[getter]
    fn has_text(&self) -> bool {
        self.pages.iter().any(|page| page.kind.has_text())
    }

    /// Every inspected page is `"scanned"` and there is at least one inspected
    /// page (under the default policy, nothing local can read these pages and
    /// they should be routed to an OCR stage; with
    /// `treat_invisible_text_as_scanned=True`, an all-sidecar document
    /// reclassified as `"scanned"` yields `True` even though extraction still
    /// returns that sidecar text). Scoped to the inspected pages: a `pages=`
    /// subset that is all scans is image-only even when the rest of the
    /// document has text. `False` for a zero-page document, for an empty
    /// inspection set, and for documents with `"image_text"`, `"mixed"`,
    /// `"text"`, or `"empty"` inspected pages.
    #[getter]
    fn image_only(&self) -> bool {
        !self.pages.is_empty()
            && self
                .pages
                .iter()
                .all(|page| page.kind == tors::pdf_impl::PageKind::Scanned)
    }

    /// Inspected-page classification verdicts and supporting inspection signals
    /// in 0-based physical page order (materialized lazily as a fresh list on each access;
    /// bind `pages = cls.pages` once before indexed access in a loop to avoid
    /// repeated O(N) materialization).
    #[getter]
    fn pages(&self) -> Vec<PageClassification> {
        self.pages
            .iter()
            .copied()
            .map(|inner| PageClassification { inner })
            .collect()
    }

    /// The bounded material for the Python view's `__repr__`:
    /// `(previewed verdict tokens, verdicts past the preview, previewed OCR
    /// indices, OCR indices past the preview)`. Deliberately NOT the
    /// `page_kinds`/`pages_needing_ocr` getters: a 50k-page document's repr must
    /// not materialize either full list under the GIL. The Python view formats
    /// the member spelling, since its `PageKind` owns that vocabulary.
    #[pyo3(name = "_repr_preview")]
    fn repr_preview(&self) -> (Vec<&'static str>, usize, Vec<usize>, usize) {
        let kinds: Vec<&'static str> = self
            .pages
            .iter()
            .take(REPR_PREVIEW_ENTRIES)
            .map(|page| page.kind.name())
            .collect();
        let ocr: Vec<usize> = self
            .pages_needing_ocr
            .iter()
            .take(REPR_PREVIEW_ENTRIES)
            .copied()
            .collect();
        (
            kinds,
            self.pages.len().saturating_sub(REPR_PREVIEW_ENTRIES),
            ocr,
            self.pages_needing_ocr
                .len()
                .saturating_sub(REPR_PREVIEW_ENTRIES),
        )
    }
}

/// `tors.documents.pdf_extract(path, data=None, password=None,
/// backend="auto", max_bytes=None, layout="raw", max_pages=None)
/// -> (pages, markdown)`: or
/// `pdf_extract(data=...)`: read a PDF
/// (from `path`, or from the caller's `data=` bytes) and return
/// `(per_page_plain_text, whole_document_markdown)`: one native pass over
/// one open document (the parse is paid once for both outputs).
///
/// `pages` is a `list[str]`, one entry per page in page order, from
/// pdf_oxide's per-page plain-text surface (`extract_text`) under the
/// default `layout="raw"`: the text-layer-probe view. An image-only/scanned
/// page is an empty string, not an error, and a zero-page or textless
/// document yields empty output: routing decisions ("this PDF needs OCR")
/// are the caller's, made on these values, never silently made here.
/// `markdown` is whole-document markdown
/// assembled from pdf_oxide's per-page `to_markdown` joined with
/// `PAGE_SEPARATOR` (byte-identical to `to_markdown_all`) under default
/// conversion options: heading detection on, images off (no base64 bloat),
/// Tagged-PDF structure-tree reading order falling back to XY-Cut on
/// untagged documents, and `/Link` annotations rendered as `[text](uri)`.
///
/// `layout` chooses how each page's plain text is ordered, and never
/// touches `markdown` (byte-identical across modes). `"raw"` (the default)
/// is pdf_oxide's own assembly, byte-identical to every pre-existing call.
/// `"visual"` reads the page's detected text flows one at a time: column,
/// crossing-band, table-record, and paragraph-gap boundaries become block
/// breaks, so verified two-column gutters (down to the 9 pt corridor floor)
/// and titles split across runs read cleanly without interleaving. A page
/// declared `/Rotate 90|180|270` and a run at a cardinal content angle read
/// in their own upright frame (a half-turned reading frame's gutter is
/// mirrored into render x and its two column counts swap sides; text whose
/// reading frame is a quarter turn (`90`/`270`) from the display reads as one
/// flow with `column_count == 1` and `gutter = None`, while a `/Rotate 90|270`
/// page whose content is turned to match reads upright in display space and
/// supports two columns with a render-x gutter), stacked blocks are read band
/// by band, a wrapped table cell is rebuilt into the record it belongs to with
/// its soft wraps carried into the line, and a disjoint rotated frame (an
/// upright folio, a sideways margin stamp) reads as its own block: one
/// strictly above the body reads before it, a margin stamp or a folio below
/// after it. `"paragraphs"` is that reading order plus canonical paragraph
/// restoration: heading blocks, list items and their continuations, indented
/// first lines, and short lines that wrapped early become blank-line-separated
/// blocks, while lines of a rebuilt table record keep the record breaks visual
/// mode chose and take no prose rules. Both ordered modes decline to `"raw"`
/// byte for byte on a page whose layout cannot be determined (a
/// non-quarter-turn page rotation, a non-cardinal, mirrored, or vertically
/// written body run, overlapping orientation frames or more than one
/// substantial orientation frame, a sideways two-column flow, sub-floor or
/// ambiguous gutters, a dense multi-column prose grid, a table wider than
/// sixteen columns, a multi-column block that no table rule verifies, an
/// ambiguous wrapped alignment, non-finite or degenerate geometry, or a page
/// below the evidence floor), and no `/Link` action or URI is ever read into
/// the text. A
/// non-`str` value is a `TypeError` and a string outside the vocabulary a
/// `ValueError`, both naming `layout`, raised under the GIL before any file
/// is read or decrypted.
///
/// `backend` names the engine lane, the same vocabulary the conversion
/// pair takes: `"auto"` (the default; the native layer takes `None` as
/// the same choice) and `"oxide"` both run pdf_oxide:
/// the mapping `engine_for` makes for PDF ("oxide" is the oxide-family
/// engine for this format), byte-identical output either way. This is
/// the probe-rich call, and `"anydoc"` is refused before any work runs,
/// a named `ValueError` raised under the GIL ahead of the detach and the
/// encrypted door check: a capability refusal, not the format-level
/// UnsupportedBackend (PDF+anydoc is a usable conversion pair):
/// anydoc's PDF surface is whole-document markdown only
/// (~anydoc-0.2.5/src/formats/pdf.rs), and this call needs the per-page
/// text probe, which is the OCR-routing signal and has no anydoc
/// counterpart. Whole-document conversion is the conversion pair's
/// call: `to_markdown`/`to_text` with `backend="anydoc"`
/// (`NeedsOcrError` is that lane's scanned-page signal).
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`).
/// An explicit budget binds this family pre-read exactly as it binds the
/// conversion pair, the shared source-spine gate: the `path=`'s size at
/// the stat and again on the open handle, the `data=` length before the
/// copy; never a byte over budget is read or copied, and it overrides the
/// default in either direction. `None` (the default) still runs no
/// lane-specific policy on the pdf lane, the unchanged doctrine: the
/// 32 MiB default ceiling is the core's post-read check on the
/// amplified lanes (anydoc/office_oxide/html/msg), lanes these PDF-only calls never run
/// (pdf_oxide's own resource limits govern here); the pdf lane instead
/// reads under [`MAX_INPUT_READ`], the finite 512 MiB backstop, a
/// memory-safety floor rather than a lane policy.
///
/// `max_pages` is the caller's page budget (a positive `int`): the
/// document's page count is compared against it after the page tree is
/// counted and strictly before any page content is read, so an over-limit
/// call raises a plain `ValueError` naming both counts, carrying `.kind =
/// "page_limit_exceeded"`, rather than extracting a partial document.
/// `None` (the default) leaves the document's own 50,000-page cap as the
/// only limit (that cap stays untagged: it is an open-time safety guard,
/// not a caller policy refusal).
///
/// Errors: a missing/unreadable file raises `OSError`; anything that fails
/// to parse as a PDF raises `ValueError` with pdf_oxide's reason; a `path=`
/// naming a FIFO, device, or socket is a `ValueError` naming `path` and
/// the kind (the shared source spine reads regular files only);
/// `backend="anydoc"` is the capability `ValueError` above (a contract
/// failure precedes the work, so an encrypted document under it surfaces
/// the backend refusal, never the door-check error); an input over an
/// explicit `max_bytes` is the ceiling `ValueError`, both sizes named,
/// refused before the read or copy. The input-side refusals are
/// constructed after the GIL is reacquired; the backend one is raised
/// under the GIL, before any work runs.
///
/// GIL model: the whole pass (file read, PDF parse, per-page text
/// extraction, markdown conversion) runs under one `py.detach`. The
/// GIL-held residue is the path str marshalling (`parse_path`, a handful
/// of bytes), plus the return marshalling: one `str` per page and the
/// markdown string, O(output). The official pdf_oxide pyo3 wheel measures
/// as GIL-held per call instead (worst heartbeat gap 23.6ms on a 9-page
/// document under a 10ms ping): the hazard this binding exists
/// to remove; the band is pinned by the shared documents suite.
#[pyfunction(signature = (
    path = None,
    data = None,
    password = None,
    backend = None,
    max_bytes = None,
    layout = None,
    max_pages = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn pdf_extract(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    #[pyo3(from_py_with = preserve_explicit_none)] layout: Option<&Bound<'_, PyAny>>,
    max_pages: Option<&Bound<'_, PyAny>>,
) -> PyResult<(Vec<String>, String)> {
    let source = parse_source(path, data, "pdf_extract")?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    if backend == Backend::Anydoc {
        return Err(refuse_anydoc(
            "the per-page text probe (the OCR-routing signal)",
        ));
    }
    let max_bytes = parse_max_bytes(max_bytes)?;
    let options = tors::pdf_impl::PdfTextOptions::new(parse_text_layout(layout)?);
    let max_pages = parse_max_pages(max_pages)?;
    let extracted = finish_pdf_lane(
        py,
        py.detach(move || {
            let bytes = source.into_bytes(max_bytes)?;
            Ok(tors::pdf_impl::extract_with_options_and_max_pages(
                bytes,
                password.as_deref(),
                options,
                max_pages,
            )?)
        }),
    )?;
    Ok((extracted.pages, extracted.markdown))
}

/// `tors.documents.pdf_page_count(path, data=None, password=None,
/// backend="auto", max_bytes=None) -> int` (or `pdf_page_count(data=...)`):
/// read a PDF and return its page count:
/// the page tree and nothing else, no content extraction. For gating
/// expensive downstream work (an OCR/conversion pass that scales with page
/// count) without paying for any of it.
///
/// `backend` names the engine lane, the same vocabulary the conversion
/// pair takes: `"auto"` (the default; the native layer takes `None` as
/// the same choice) and `"oxide"` both run pdf_oxide:
/// the mapping `engine_for` makes for PDF ("oxide" is the oxide-family
/// engine for this format), byte-identical output either way.
/// `"anydoc"` is refused before any work runs, a named `ValueError`
/// raised under the GIL ahead of the detach and the encrypted door
/// check: a capability refusal, not the format-level UnsupportedBackend
/// (PDF+anydoc is a usable conversion pair): anydoc's PDF surface is
/// whole-document markdown only (~anydoc-0.2.5/src/formats/pdf.rs), and
/// this call needs the page tree (a count its reader never returns on
/// success). Whole-document conversion is the
/// conversion pair's call: `to_markdown`/`to_text` with
/// `backend="anydoc"` (`NeedsOcrError` is that lane's scanned-page
/// signal).
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`).
/// An explicit budget binds this family pre-read exactly as it binds the
/// conversion pair, the shared source-spine gate: the `path=`'s size at
/// the stat and again on the open handle, the `data=` length before the
/// copy; never a byte over budget is read or copied, and it overrides the
/// default in either direction. `None` (the default) still runs no
/// lane-specific policy on the pdf lane, the unchanged doctrine: the
/// 32 MiB default ceiling is the core's post-read check on the
/// amplified lanes (anydoc/office_oxide/html/msg), lanes these PDF-only calls never run
/// (pdf_oxide's own resource limits govern here); the pdf lane instead
/// reads under [`MAX_INPUT_READ`], the finite 512 MiB backstop, a
/// memory-safety floor rather than a lane policy.
///
/// Errors: `OSError` for a missing/unreadable file, `ValueError` for bytes
/// that do not parse as a PDF, `ValueError` naming `path` for a
/// FIFO/device/socket path (regular files only, the shared source spine),
/// the capability `ValueError` for `backend="anydoc"` (under the GIL,
/// before any work runs, so an encrypted document under it surfaces the
/// backend refusal, never the door-check error), and the ceiling
/// `ValueError` for an input over an explicit `max_bytes` (both sizes
/// named, refused before the read or copy): the input-side refusals
/// constructed after the GIL is reacquired.
///
/// GIL model: `pdf_extract`'s shape with the smallest possible return:
/// the path str marshalling (`parse_path`), the open+page-tree walk under
/// `py.detach`, and a single `int` back, no marshalling class at all.
#[pyfunction(signature = (
    path = None,
    data = None,
    password = None,
    backend = None,
    max_bytes = None,
))]
pub fn pdf_page_count(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
) -> PyResult<usize> {
    let source = parse_source(path, data, "pdf_page_count")?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    if backend == Backend::Anydoc {
        return Err(refuse_anydoc(
            "the page tree (a count its reader never returns on success)",
        ));
    }
    let max_bytes = parse_max_bytes(max_bytes)?;
    finish_pdf_lane(
        py,
        py.detach(move || {
            let bytes = source.into_bytes(max_bytes)?;
            tors::pdf_impl::page_count(bytes, password.as_deref()).map_err(PdfLaneError::Pdf)
        }),
    )
}

/// `tors.documents.pdf_page_labels(path, data=None, password=None,
/// backend="auto", max_bytes=None) -> list[str | None]` (or
/// `pdf_page_labels(data=...)`): read a PDF and return the page label a
/// reader displays for every page ("i", "A-1", "12") — the ISO 32000
/// §12.4.2 numbering tree and nothing else, no content extraction.
/// Citations and UIs name pages the way the document does, not by
/// 0-based ordinal.
///
/// `None` means the page DECLARES no label — no `/PageLabels` tree at
/// all, or the page sits before the tree's first range (gaps exist only
/// there; the list is always the page count long, page order) — and is
/// the caller's fabricate-an-ordinal signal: no label is ever
/// fabricated here. A declared label is always `Some`,
/// including the empty string: a styleless range (`/S` absent) with no
/// prefix declares the empty label, and a styleless range WITH a prefix
/// yields that same string for every page it covers (constant labels, a
/// per-page counter only the numbered styles carry). A prefix that
/// fails to decode (unmapped PDFDocEncoding bytes dropped; invalid
/// UTF-16) is silently lost, so such a page can also answer `Some("")`
/// (styleless) or the bare number (a style present).
///
/// The covering rule is the engine's minus its ordinal fallback: the
/// last range in the stable-sorted tree with `start_page ≤ i` covers
/// page `i`; two ranges sharing a start page resolve to the last in
/// traversal order (root `/Nums` before `/Kids`, kids in array order).
/// Labels render on u64 arithmetic under the bounded-label law: a label
/// the render builds past 4 KiB (`pdf_impl::MAX_LABEL_CHARS`) bounds OUT
/// to `None` for that page, never a truncated numeral — the subtractive
/// Roman render is one char per thousand of the value, so a legal
/// `/St 4294967294` renders 4,294,967 chars per page (measured 858,994,700
/// total chars, 1.67 GiB RSS at 200 pages before the bound), a value
/// display-prohibitive by construction. Decimal and alpha renders are
/// O(log n) and can never reach the bound. The same 4 KiB bound covers the
/// range's `/P` prefix, measured in Unicode scalar values: a prefix past the
/// bound bounds every page it covers out to `None` before the number renders;
/// one that fits alone but not together with the number's render also bounds
/// out, before the combined label is allocated (so a 4 KiB prefix in a ~5 MB,
/// 50,000-page document cannot become 200 MB of labels). Above it sits a
/// document-wide 16 MiB ceiling on the labels' total UTF-8 output
/// (`pdf_impl::MAX_TOTAL_LABEL_BYTES`): the label that would cross it fails
/// the whole call closed, never a partial list. Before any label is
/// rendered, the extraction seam also charges a conservative upper bound on
/// every `/Nums` reference's decoded `/P` against a 16 MiB extraction ceiling
/// (`pdf_impl::MAX_PAGE_LABEL_PREFIX_BYTES`) and raises `ValueError` when that
/// bound crosses it (repeated references to one shared dictionary are charged
/// once per reference). The arithmetic itself never panics or wraps (never the
/// engine formatter's `u32 + u32`; an over-u32 `/St` carries the engine's own parse-time truncation, e.g.
/// 5000000000 reads back as 705032704). Rotation and crop are irrelevant
/// (tree data). A corrupt tree (a non-dict `/PageLabels`, tree node,
/// `/Kids` member, or label entry) is presented as "no labels" — every
/// page `None`, the content-read-failure law, the same list a tree-less
/// document answers; that is a deliberate masking, stated here the way
/// `tables_refused: false` is.
///
/// `backend` names the engine lane, the same vocabulary the conversion
/// pair takes: `"auto"` (the default; the native layer takes `None` as
/// the same choice) and `"oxide"` both run pdf_oxide:
/// the mapping `engine_for` makes for PDF ("oxide" is the oxide-family
/// engine for this format), byte-identical output either way.
/// `"anydoc"` is refused before any work runs, a named `ValueError`
/// raised under the GIL ahead of the detach and the encrypted door
/// check: a capability refusal, not the format-level UnsupportedBackend
/// (PDF+anydoc is a usable conversion pair): anydoc's PDF surface is
/// whole-document markdown only (~anydoc-0.2.5/src/formats/pdf.rs), and
/// this call needs the /PageLabels numbering tree (labels its reader
/// never renders). Whole-document conversion is the
/// conversion pair's call: `to_markdown`/`to_text` with
/// `backend="anydoc"` (`NeedsOcrError` is that lane's scanned-page
/// signal).
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`).
/// An explicit budget binds this family pre-read exactly as it binds the
/// conversion pair, the shared source-spine gate: the `path=`'s size at
/// the stat and again on the open handle, the `data=` length before the
/// copy; never a byte over budget is read or copied, and it overrides the
/// default in either direction. `None` (the default) still runs no
/// lane-specific policy on the pdf lane, the unchanged doctrine: the
/// 32 MiB default ceiling is the core's post-read check on the
/// amplified lanes (anydoc/office_oxide/html/msg), lanes these PDF-only calls never run
/// (pdf_oxide's own resource limits govern here); the pdf lane instead
/// reads under the finite 512 MiB backstop, a
/// memory-safety floor rather than a lane policy.
///
/// `password` unlocks an encrypted PDF. The door governs unchanged (the
/// single encryption authority): a locked document raises the family's
/// `ValueError` — never ciphertext labels (the labels are read from
/// encrypted string objects, and the engine's extractor would return
/// ciphertext prefixes on a locked file; `open()` is the only gate) —
/// and owner-password-only files authenticate with the empty password
/// and read their decrypted labels.
///
/// Errors: `OSError` for a missing/unreadable file, `ValueError` for bytes
/// that do not parse as a PDF, `ValueError` naming `path` for a
/// FIFO/device/socket path (regular files only, the shared source spine),
/// the capability `ValueError` for `backend="anydoc"` (under the GIL,
/// before any work runs, so an encrypted document under it surfaces the
/// backend refusal, never the door-check error), the encrypted door
/// `ValueError` (with `password=`: its "did not unlock" error), the label
/// `ValueError` where a document's rendered labels pass the 16 MiB total
/// output ceiling or its `/PageLabels` prefix upper bound passes the 16 MiB
/// extraction ceiling, and the ceiling `ValueError` for an input over an
/// explicit `max_bytes` (both sizes named, refused before the read or
/// copy): the input-side refusals constructed after the GIL is reacquired.
///
/// GIL model: `pdf_page_count`'s shape — the path str marshalling
/// (`parse_path`), the open+tree walk under `py.detach`, and one
/// `list[str | None]` back (O(pages) of Python strings, no
/// marshalling class).
#[pyfunction(signature = (
    path = None,
    data = None,
    password = None,
    backend = None,
    max_bytes = None,
))]
pub fn pdf_page_labels(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<Option<String>>> {
    let source = parse_source(path, data, "pdf_page_labels")?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    if backend == Backend::Anydoc {
        return Err(refuse_anydoc(
            "the /PageLabels numbering tree (labels its reader never renders)",
        ));
    }
    let max_bytes = parse_max_bytes(max_bytes)?;
    finish_pdf_lane(
        py,
        py.detach(move || {
            let bytes = source.into_bytes(max_bytes)?;
            tors::pdf_impl::page_labels(bytes, password.as_deref()).map_err(PdfLaneError::Pdf)
        }),
    )
}

/// `tors.documents.pdf_page_markdown(path, data=None, password=None,
/// backend="auto", pages=None, max_bytes=None, max_pages=None) -> list[str]` (or
/// `pdf_page_markdown(data=...)`): read a PDF and return one GFM markdown
/// string per selected page: the per-page surface whose list, joined with
/// the whole-document separator, is `to_markdown`'s output, from ONE open
/// and ONE parse instead of a reopen per page.
///
/// `pages=None` (the default) returns one entry per physical page in
/// document order, parallel to `pdf_page_count`/`pdf_page_labels`/
/// `page_layout`; a zero-page PDF returns `[]`. A blank, empty, or
/// image-only (scanned) page stays `""` at its own index: never omitted,
/// never an error. `pages=` selects 0-based page indices exactly as
/// `to_markdown` does (an `int`, a list, or a `(start, stop)` half-open
/// tuple; sorted, deduped into document order), and the result is parallel
/// to that normalized selection (`sorted(set(pages))` for an explicit list),
/// not the caller's input order. Selecting a scanned page returns its own
/// `""`; skipping it omits that entry, so carry the normalized physical
/// indices when mapping a subset back to the full document.
///
/// The join oracle: `"\n---\n\n".join(pdf_page_markdown(..., pages=p)) ==
/// to_markdown(..., pages=p)[1]` byte-for-byte for every PDF and selection,
/// because both are the same per-page conversion joined the same way. A
/// page whose own markdown contains a literal `---` line is content, not a
/// boundary: the page boundary is the list position.
///
/// `backend` names the engine lane, the same vocabulary the conversion
/// pair takes: `"auto"` (the default; the native layer takes `None` as the
/// same choice) and `"oxide"` both run pdf_oxide, byte-identical output
/// either way. `"anydoc"` is refused before any work runs, a named
/// `ValueError` raised under the GIL ahead of the detach and the encrypted
/// door check: a capability refusal, not the format-level UnsupportedBackend
/// (PDF+anydoc is a usable conversion pair): anydoc's PDF surface is
/// whole-document conversion only, and that is the conversion pair's call.
///
/// `password` unlocks an encrypted PDF (the door governs unchanged: a locked
/// document raises the family's `ValueError`, never empty page strings).
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`).
/// An explicit budget binds this family pre-read exactly as it binds the
/// conversion pair, the shared source-spine gate: the `path=`'s size at
/// the stat and again on the open handle, the `data=` length before the
/// copy; never a byte over budget is read or copied, and it overrides the
/// default in either direction. `None` (the default) still runs no
/// lane-specific policy on the pdf lane, the unchanged doctrine: the pdf
/// lane reads under [`MAX_INPUT_READ`], the finite 512 MiB backstop, a
/// memory-safety floor rather than a lane policy.
///
/// `max_pages` is the caller's page budget (a positive `int`): the
/// normalized selection's length is compared against it after the selection
/// resolves and strictly before the first selected page is converted, so an
/// over-limit call raises a plain `ValueError` naming both counts, carrying
/// `.kind = "page_limit_exceeded"`, rather than extracting a partial
/// document. `None` (the default) leaves the document's own 50,000-page cap
/// as the only limit.
///
/// Errors: `OSError` for a missing/unreadable file, `ValueError` for bytes
/// that do not parse as a PDF, `ValueError` naming `path` for a
/// FIFO/device/socket path (regular files only, the shared source spine),
/// the capability `ValueError` for `backend="anydoc"` (under the GIL,
/// before any work runs), the encrypted door `ValueError` (with
/// `password=`: its "did not unlock" error), the `pages=` refusals (the
/// same byte-pinned messages as `to_markdown`'s: empty selection,
/// out-of-range index), and the ceiling `ValueError` for an input over an
/// explicit `max_bytes` (both sizes named, refused before the read or
/// copy): the input-side refusals constructed after the GIL is reacquired.
///
/// GIL model: `pdf_page_labels`'s shape: the path str marshalling
/// (`parse_path`), the open+parse+convert pass for every selected page
/// under one `py.detach`, then one Python `str` per page back (O(output),
/// no marshalling class).
#[pyfunction(signature = (
    path = None,
    data = None,
    password = None,
    backend = None,
    pages = None,
    max_bytes = None,
    max_pages = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn pdf_page_markdown(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    pages: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_pages: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<String>> {
    let source = parse_source(path, data, "pdf_page_markdown")?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    if backend == Backend::Anydoc {
        return Err(refuse_anydoc("per-page GFM markdown"));
    }
    let pages = parse_pages(pages)?;
    let max_bytes = parse_max_bytes(max_bytes)?;
    let max_pages = parse_max_pages(max_pages)?;
    let pages_markdown = py.detach(move || -> Result<Vec<String>, PdfLaneError> {
        let bytes = source.into_bytes(max_bytes)?;
        Ok(tors::pdf_impl::page_markdown_with_max_pages(
            bytes,
            pages.as_deref(),
            password.as_deref(),
            max_pages,
        )?)
    });
    finish_pdf_lane(py, pages_markdown)
}

/// `tors.documents.pdf_page_text(path, data=None, password=None,
/// backend="auto", pages=None, max_bytes=None, layout="raw", max_pages=None)
/// -> list[str]`
/// (or `pdf_page_text(data=...)`): read a PDF and return one plain-text
/// string per selected page: pdf_oxide's per-page text layer, from ONE open
/// and ONE parse instead of a reopen per page. The standalone form of the
/// per-page text `pdf_extract` returns as its first element, for a caller
/// that wants the text and nothing else.
///
/// `pages=None` (the default) returns one entry per physical page in document
/// order, parallel to `pdf_page_count`/`pdf_page_labels`/`pdf_page_markdown`;
/// a zero-page PDF returns `[]`. A blank, empty, or image-only (scanned) page
/// stays `""` at its own index: never omitted, never an error (empty text is
/// the OCR-routing signal). `pages=` selects 0-based page indices exactly as
/// `pdf_page_markdown` does (an `int`, a list, or a `(start, stop)` half-open
/// tuple; sorted, deduped into document order), and the result is parallel to
/// that normalized selection (`sorted(set(pages))` for an explicit list), not
/// the caller's input order. Selecting a scanned page returns its own `""`;
/// skipping it omits that entry, so carry the normalized physical indices when
/// mapping a subset back to the full document.
///
/// The cross-surface oracle: for the same selection and `layout=`, the list is
/// byte-identical to `pdf_extract(..., layout=...)[0]` (whole document) or its
/// entries at the normalized indices (a subset): both use the same per-page
/// text rule under the same option.
///
/// `backend` names the engine lane, the same vocabulary the conversion pair
/// takes: `"auto"` (the default; the native layer takes `None` as the same
/// choice) and `"oxide"` both run pdf_oxide, byte-identical output either way.
/// `"anydoc"` is refused before any work runs, a named `ValueError` raised
/// under the GIL ahead of the detach and the encrypted door check: a
/// capability refusal, not the format-level UnsupportedBackend: anydoc's PDF
/// surface is whole-document conversion only, and that is the conversion
/// pair's call.
///
/// `password` unlocks an encrypted PDF (the door governs unchanged: a locked
/// document raises the family's `ValueError`, never empty page strings).
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`). An
/// explicit budget binds this family pre-read exactly as it binds the
/// conversion pair's: the `path=`'s size at the stat and again on the open
/// handle, the `data=` length before the copy; never a byte over budget is
/// read or copied. `None` (the default) still runs no lane-specific policy on
/// the pdf lane: the pdf lane reads under [`MAX_INPUT_READ`], the finite
/// 512 MiB backstop, a memory-safety floor rather than a lane policy.
///
/// `layout` chooses how each page's text is ordered: `"raw"` (the default,
/// pdf_oxide's own assembly), `"visual"` (the page's detected text flows read
/// one at a time), or `"paragraphs"` (that order plus canonical paragraph
/// restoration), each falling back to `"raw"` byte for byte where the layout
/// cannot be determined. It is `pdf_extract`'s option with the same
/// contract, so a per-page selection under the same layout is byte-identical
/// to `pdf_extract(..., layout=<same>)[0]` at the normalized indices. A
/// non-`str` value is a `TypeError` and a string outside the vocabulary a
/// `ValueError`, both naming `layout`, raised under the GIL before any file
/// is read or decrypted.
///
/// `max_pages` is the caller's page budget (a positive `int`): the
/// normalized selection's length is compared against it after the selection
/// resolves and strictly before the first selected page is converted, so an
/// over-limit call raises a plain `ValueError` naming both counts, carrying
/// `.kind = "page_limit_exceeded"`, rather than extracting a partial
/// document. `None` (the default) leaves the document's own 50,000-page cap
/// as the only limit.
///
/// Errors: `OSError` for a missing/unreadable file, `ValueError` for bytes
/// that do not parse as a PDF, `ValueError` naming `path` for a
/// FIFO/device/socket path (regular files only, the shared source spine), the
/// capability `ValueError` for `backend="anydoc"` (under the GIL, before any
/// work runs), the encrypted door `ValueError` (with `password=`: its "did not
/// unlock" error), the `pages=` refusals (the same byte-pinned messages as
/// `pdf_page_markdown`'s: empty selection, out-of-range index), and the
/// ceiling `ValueError` for an input over an explicit `max_bytes` (both sizes
/// named, refused before the read or copy).
///
/// GIL model: `pdf_page_markdown`'s shape: the path str marshalling
/// (`parse_path`), the open+extract pass for every selected page under one
/// `py.detach`, then one Python `str` per page back (O(output), no
/// marshalling class).
#[pyfunction(signature = (
    path = None,
    data = None,
    password = None,
    backend = None,
    pages = None,
    max_bytes = None,
    layout = None,
    max_pages = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn pdf_page_text(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    pages: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    #[pyo3(from_py_with = preserve_explicit_none)] layout: Option<&Bound<'_, PyAny>>,
    max_pages: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<String>> {
    let source = parse_source(path, data, "pdf_page_text")?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    if backend == Backend::Anydoc {
        return Err(refuse_anydoc("per-page plain text"));
    }
    let pages = parse_pages(pages)?;
    let max_bytes = parse_max_bytes(max_bytes)?;
    let options = tors::pdf_impl::PdfTextOptions::new(parse_text_layout(layout)?);
    let max_pages = parse_max_pages(max_pages)?;
    let pages_text = py.detach(move || -> Result<Vec<String>, PdfLaneError> {
        let bytes = source.into_bytes(max_bytes)?;
        Ok(tors::pdf_impl::page_text_with_options_and_max_pages(
            bytes,
            pages.as_deref(),
            password.as_deref(),
            options,
            max_pages,
        )?)
    });
    finish_pdf_lane(py, pages_text)
}

/// `tors.documents.pdf_security(path, data=None, password=None,
/// backend="auto", max_bytes=None) -> PdfSecurity` (or
/// `pdf_security(data=...)`): the typed encryption/permissions probe —
/// report the document's security state; never unlock beyond the
/// supplied password, never raise for a state the caller asked about.
/// Right now "can I read this document and what does it allow" is
/// answered by poking (open, `authenticate("")`, `permissions()`, then
/// see which call refuses); this answers it in one call, and the
/// fail-closed door stays every content surface's single encryption
/// authority — this surface REPORTS state instead of raising on it.
///
/// The four fields (the reading rule first — they are not one boolean):
/// `readable = !encrypted || unlocked_with_supplied_password ||
/// owner_password_only`. The DOOR is deliberately stricter: a wrong
/// supplied password raises on every content surface even when
/// `owner_password_only` is true (owner-only + wrong password reports
/// `{encrypted: true, unlocked: false, permissions: Some, owner_only:
/// true}` while `pdf_page_count(…, "wrong")` raises) — never read
/// `unlocked == false` as "locked"; read the rule.
///
/// - `encrypted`: the document carries an `/Encrypt` entry (handler
///   present, or the trailer names one), before and regardless of any
///   authentication.
/// - `unlocked_with_supplied_password`: the content was readable under
///   the credentials THIS call held — the supplied password's result
///   when one was given, else the empty-password open law (`password=
///   None` MEANS the implicit empty attempt, never "no attempt"):
///   owner-only + no password → true (the reads-fine case), user-locked
///   + no password → false, wrong password → false. A supplied password
///   on an unencrypted document is a no-op (nothing to authenticate),
///   never an error.
/// - `permissions`: the declared `/P` permission flags (a
///   [`PdfPermissions`], below) — `None` when unencrypted AND when the
///   `/Encrypt` dict fails to initialize; `Some` otherwise, INCLUDING
///   pre-authentication (the raw `/P` off the parsed dict). `/P` is
///   ADVISORY (§7.6.3.2): this probe reports, callers enforce.
/// - `owner_password_only`: the empty password authenticated — the
///   owner-password-only shape, whose content surfaces read fine with
///   no password. An inference from the open's own single implicit
///   empty attempt, never a credential-kind probe (the engine never
///   exposes user-vs-owner): an empty OWNER password with a non-empty
///   USER password also reports true. Honest meaning: "the empty string
///   opens this document".
///
/// Three distinct states collapse into `encrypted == true &&
/// permissions is None` and are NOT distinguishable in v1: a malformed
/// `/Encrypt` dict; an unsupported `/V`/`/R`; and a crypto-policy
/// denial (`fips_strict`'s R≤4/MD5 refusal). A caller cannot tell
/// "needs a password" from "this build/policy refuses the cipher" —
/// deliberate (no typed flag), and the report is IDENTICAL with or
/// without a supplied password (a state report must not depend on the
/// caller's password choice).
///
/// `Some(permissions)` vs `None` reads "the /P dict parsed and its
/// flags are these" vs "no password answer exists in this build" — the
/// `needs-a-password`/`no-answer` split the conflation above names.
///
/// One password is tried per call (the supplied one) plus the open's
/// own single implicit empty attempt: no amplification, no dictionary
/// walk, no /Encrypt version or cipher enumeration.
///
/// `backend` names the engine lane, the same vocabulary the conversion
/// pair takes: `"auto"` (the default; the native layer takes `None` as
/// the same choice) and `"oxide"` both run pdf_oxide:
/// the mapping `engine_for` makes for PDF ("oxide" is the oxide-family
/// engine for this format), byte-identical output either way.
/// `"anydoc"` is refused before any work runs, a named `ValueError`
/// raised under the GIL ahead of the detach: a capability refusal, not
/// the format-level UnsupportedBackend (PDF+anydoc is a usable
/// conversion pair): anydoc's PDF surface is whole-document markdown
/// only (~anydoc-0.2.5/src/formats/pdf.rs), and
/// this call needs the /Encrypt security state (an encryption report
/// its reader never makes). Whole-document conversion is the
/// conversion pair's call: `to_markdown`/`to_text` with
/// `backend="anydoc"` (`NeedsOcrError` is that lane's scanned-page
/// signal).
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`).
/// An explicit budget binds this family pre-read exactly as it binds the
/// conversion pair, the shared source-spine gate: the `path=`'s size at
/// the stat and again on the open handle, the `data=` length before the
/// copy; never a byte over budget is read or copied, and it overrides the
/// default in either direction. `None` (the default) still runs no
/// lane-specific policy on the pdf lane, the unchanged doctrine: the
/// 32 MiB default ceiling is the core's post-read check on the
/// amplified lanes (anydoc/office_oxide/html/msg), lanes these PDF-only calls never run
/// (pdf_oxide's own resource limits govern here); the pdf lane instead
/// reads under the finite 512 MiB backstop, a
/// memory-safety floor rather than a lane policy.
///
/// Errors: `OSError` for a missing/unreadable file, `ValueError` for bytes
/// that do not parse as a PDF, `ValueError` naming `path` for a
/// FIFO/device/socket path (regular files only, the shared source spine),
/// the capability `ValueError` for `backend="anydoc"` (under the GIL,
/// before any work runs), and the ceiling
/// `ValueError` for an input over an explicit `max_bytes` (both sizes
/// named, refused before the read or copy). NOT raised: the encrypted
/// door itself — this surface reports the locked state instead (the
/// carve-out the fail-closed doctrine documents); an encrypted document
/// under `backend="anydoc"` still surfaces the backend refusal (under
/// the GIL, before any work runs).
///
/// GIL model: `pdf_page_count`'s shape — the path str marshalling
/// (`parse_path`), the open+state read under `py.detach`, then one
/// pyclass back (O(1); the `permissions` getter materializes its own
/// pyclass on access, post-detach).
#[pyfunction(signature = (
    path = None,
    data = None,
    password = None,
    backend = None,
    max_bytes = None,
))]
pub fn pdf_security(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
) -> PyResult<PdfSecurity> {
    let source = parse_source(path, data, "pdf_security")?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    if backend == Backend::Anydoc {
        return Err(refuse_anydoc(
            "the /Encrypt security state (an encryption report its reader never makes)",
        ));
    }
    let max_bytes = parse_max_bytes(max_bytes)?;
    let security = finish_pdf_lane(
        py,
        py.detach(move || {
            let bytes = source.into_bytes(max_bytes)?;
            tors::pdf_impl::security(bytes, password.as_deref()).map_err(PdfLaneError::Pdf)
        }),
    )?;
    Ok(pdf_security_inner(security))
}

/// The core's `PdfSecurity` into the binding's pyclass (the
/// `PageTables` entry precedent: one constructor, post-detach).
fn pdf_security_inner(security: tors::pdf_impl::PdfSecurity) -> PdfSecurity {
    PdfSecurity { inner: security }
}

/// The `pdf_security` answer as the native pyclass: the four fields the
/// reading rule composes (`readable = !encrypted ||
/// unlocked_with_supplied_password || owner_password_only` — the trap
/// cell is owner-only + a WRONG supplied password: `unlocked` false
/// there while the document reads fine with NO password, and the door
/// raises on the wrong one; never read `unlocked == false` as
/// "locked").
///
/// Exposed DIRECTLY (no Python wrapper view) — the `PageGeometry`
/// deviation note applies: the fields are bools and an optional
/// [`PdfPermissions`], exactly as returned, nothing to re-type; `==` is
/// structural (the four fields).
#[pyclass(module = "_tors_documents")]
pub struct PdfSecurity {
    inner: tors::pdf_impl::PdfSecurity,
}

#[pymethods]
impl PdfSecurity {
    /// The document carries an `/Encrypt` entry (handler present, or the
    /// trailer names one) — before and regardless of any authentication.
    #[getter]
    fn encrypted(&self) -> bool {
        self.inner.encrypted
    }

    /// The content was readable under the credentials THIS call held:
    /// the supplied password's result when one was given, else the
    /// empty-password open law (`password=None` MEANS the implicit
    /// empty attempt, never "no attempt").
    #[getter]
    fn unlocked_with_supplied_password(&self) -> bool {
        self.inner.unlocked_with_supplied_password
    }

    /// The declared `/P` permission flags (a `PdfPermissions`, or None):
    /// None when unencrypted AND when the /Encrypt dict fails to
    /// initialize; Some otherwise, INCLUDING pre-authentication. /P is
    /// advisory (§7.6.3.2): the probe reports, callers enforce.
    #[getter]
    fn permissions(&self) -> Option<PdfPermissions> {
        self.inner.permissions.map(|p| PdfPermissions { inner: p })
    }

    /// The empty password authenticated (the owner-password-only
    /// shape): an inference from the open's own single implicit empty
    /// attempt, never a credential-kind probe — an empty OWNER password
    /// with a non-empty USER password also reports true. Honest
    /// meaning: "the empty string opens this document".
    #[getter]
    fn owner_password_only(&self) -> bool {
        self.inner.owner_password_only
    }

    /// Structural equality (all four fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        security_repr(&self.inner)
    }
}

/// The `PdfSecurity` repr, the Python shape (the repr law: never the
/// Rust Debug).
fn security_repr(security: &tors::pdf_impl::PdfSecurity) -> String {
    let py_bool = |value: bool| if value { "True" } else { "False" };
    let permissions = match &security.permissions {
        Some(_) => "PdfPermissions(...)".to_string(),
        None => "None".to_string(),
    };
    format!(
        "PdfSecurity(encrypted={}, unlocked_with_supplied_password={}, permissions={}, owner_password_only={})",
        py_bool(security.encrypted),
        py_bool(security.unlocked_with_supplied_password),
        permissions,
        py_bool(security.owner_password_only),
    )
}

/// One decoded `/P` permission flag set (`pdf_security`'s
/// `permissions`): the eight named bits of the §7.6.3.2 Table 22 decode,
/// plus `raw_p`, the raw `/P` integer. The named bits are what callers
/// enforcing a policy should read; `raw_p` is provenance.
///
/// Exposed DIRECTLY (no Python wrapper view) — the `PageGeometry`
/// deviation note applies; `==` is structural (the nine fields).
#[pyclass(module = "_tors_documents")]
pub struct PdfPermissions {
    inner: tors::pdf_impl::PdfPermissions,
}

#[pymethods]
impl PdfPermissions {
    /// Bit 3: print (low resolution).
    #[getter]
    fn print_low_res(&self) -> bool {
        self.inner.print_low_res
    }

    /// Bit 4: modify (other than annotation / form fill).
    #[getter]
    fn modify(&self) -> bool {
        self.inner.modify
    }

    /// Bit 5: copy text and graphics.
    #[getter]
    fn copy(&self) -> bool {
        self.inner.copy
    }

    /// Bit 6: annotate and form-fill.
    #[getter]
    fn annotate(&self) -> bool {
        self.inner.annotate
    }

    /// Bit 9 (rev ≥ 3): fill interactive form fields.
    #[getter]
    fn fill_forms(&self) -> bool {
        self.inner.fill_forms
    }

    /// Bit 10 (rev ≥ 3): extract for accessibility.
    #[getter]
    fn accessibility(&self) -> bool {
        self.inner.accessibility
    }

    /// Bit 11 (rev ≥ 3): assemble (insert/rotate/delete pages).
    #[getter]
    fn assemble(&self) -> bool {
        self.inner.assemble
    }

    /// Bit 12 (rev ≥ 3): print high resolution.
    #[getter]
    fn print_high_res(&self) -> bool {
        self.inner.print_high_res
    }

    /// The raw `/P` integer, the engine's `*i as i32` view: a `/P`
    /// outside i32 (e.g. 4294967292) reports truncated (−4) — lossless
    /// ONLY within i32, the two's-complement form the spec itself
    /// writes. Prefer the named bits; keep this for provenance.
    #[getter]
    fn raw_p(&self) -> i32 {
        self.inner.raw_p
    }

    /// Structural equality (all nine fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        permissions_repr(&self.inner)
    }
}

/// The `PdfPermissions` repr, the Python shape.
fn permissions_repr(permissions: &tors::pdf_impl::PdfPermissions) -> String {
    let py_bool = |value: bool| if value { "True" } else { "False" };
    format!(
        "PdfPermissions(print_low_res={}, modify={}, copy={}, annotate={}, \
         fill_forms={}, accessibility={}, assemble={}, print_high_res={}, raw_p={})",
        py_bool(permissions.print_low_res),
        py_bool(permissions.modify),
        py_bool(permissions.copy),
        py_bool(permissions.annotate),
        py_bool(permissions.fill_forms),
        py_bool(permissions.accessibility),
        py_bool(permissions.assemble),
        py_bool(permissions.print_high_res),
        permissions.raw_p,
    )
}

/// `tors.documents.page_geometry(path, data=None, format=None,
/// password=None, backend=None, max_bytes=None)
/// -> list[PageGeometry | None]` (or `page_geometry(data=...)`): the
/// declared-box geometry probe — one entry per unit of the resolved
/// format, `None` where that unit declares no geometry.
///
/// The entry, per unit, in points: `width_pt`/`height_pt` (the render
/// extent — for a PDF page the visible box's extent with the axes
/// swapped for a 90/270 rotation, the turn already applied), `rotation`
/// (the PDF engine-normalized `/Rotate` ∈ {0, 90, 180, 270}, a
/// non-right-angle declaration reporting 0; office units always 0), and
/// `crop` (a PDF page's declared CropBox REDUCED TO THE MEDIABOX — the
/// effective crop, the intersection the engine's visible box stands on —
/// normalized corners, the unrotated source frame; provenance only,
/// never re-applied; `None` unless a CropBox is declared AND it actually
/// crops). Office entries always carry `rotation = 0`, `crop = None`.
///
/// The unit and length are a documented function of the resolved format:
/// pdf → one entry per page (the page count); docx → one per section
/// (the converter's section count, sizes read from the RAW document
/// layer — a section declaring only margins is `None`, never a
/// fabricated Letter); pptx → one per slide (the raw deck-wide slide
/// size, EMU ÷ 12700.0 in float, `None` everywhere when undeclared);
/// xlsx → one per WORKSHEET, all `None` (a worksheet is an unbounded
/// grid, not a page; a chartsheet or dialog tab is NOT a unit — the raw
/// layer's kind filter, the structure surface's sheet list's own rule:
/// the surfaces agree on the same workbook, pre-fix they counted apart);
/// legacy doc/xls/ppt → all `None` at the converter's
/// section count; html/csv/rtf/epub/odt/ods/odp/msg/vtt/srt → exactly one entry,
/// `None` (unit = whole document, single-flow — never `[]`). `[]` is
/// reachable exactly when the resolved unit count is zero (a zero-page
/// PDF, a zero-slide deck). A per-unit box read that fails on an index
/// the length rule reported is a `None` entry, its siblings intact.
///
/// `backend` names the engine lane: `"auto"` (the default) and `"oxide"`
/// are IDENTICAL on this surface for every format — the geometry lane is
/// a property of the format, not a choice (a documented divergence from
/// `Backend.AUTO`'s conversion contract). `"anydoc"` is refused on the
/// formats whose geometry anydoc structurally lacks (pdf and the office
/// families) — a format-aware capability `ValueError` raised ahead of
/// every other refusal; the no-geometry row runs no engine at all, so no
/// backend is capability-refused and, with otherwise valid arguments, every
/// backend gets the same `[None]` (another documented divergence from
/// conversion routing's unsupported-pair errors; the `password=` and
/// `max_pages=` applicability refusals still run).
///
/// `format` names the format explicitly (extension spelling, no dot,
/// case-insensitive; `None` sniffs it from the content markers, with the
/// path's extension as the last resort) — the explicit name wins over
/// the sniff wins over the extension, `convert()`'s precedence, so a
/// `data=` call can name its format with no file to consult.
///
/// `password` unlocks an encrypted PDF (the PDF kinds only: a password
/// on any other format is a `ValueError`, never a silently-ignored
/// argument). Without one, an encrypted PDF fails closed (`ValueError`);
/// owner-password-only files authenticate with the empty password and
/// read normally. An encrypted OOXML package is a typed `ValueError`
/// from the office parse — never `None`/`[]`, never a password prompt.
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`):
/// an explicit budget binds pre-read (the `path=`'s stat, the `data=`
/// length) exactly as on every other entry point, and `None` keeps the
/// 32 MiB default ceiling on the OFFICE leg (whose parse amplifies its
/// container) and content-resolved MSG (whose OLE sniff must be bounded).
/// The pdf row and other no-geometry rows carry no default ceiling here,
/// reading under the finite 512 MiB backstop. Zero is refused as invalid,
/// but checked core-side — sequenced after the capability and
/// password-kind refusals rather than pre-empting them at argument-parse
/// time.
///
/// With an explicit `format=` naming a no-geometry format
/// (html/csv/rtf/epub/odt/ods/odp/msg/vtt/srt), the answer is format-determined —
/// `[None]` — and the file is never read: the regular-file gates still
/// run (a missing path is the same `OSError`, a FIFO the same refusal),
/// but the bytes are consulted by nobody.
///
/// Errors: `OSError` for a missing/unreadable file; `ValueError` for
/// bytes that resolve to no format, an unknown `format=` name, a bad
/// backend name, a password on a non-PDF, a `max_pages=` on a non-PDF, an
/// over-budget input, a malformed/encrypted document, or an office container
/// that will not parse. An input over an explicit nonzero `max_bytes=` budget
/// is refused at the source gate before the core sequence; zero is threaded
/// into that sequence. Within the core, refusals run
/// in a fixed order: the format resolves first (the capability refusal names
/// it, so it cannot precede resolution), then the capability refusal (name-only
/// under the GIL, or resolved off-GIL by the content probe, ahead of the option
/// parses), then the password-kind refusal, then the `max_pages=` PDF-only
/// refusal, then the zero-`max_bytes` refusal, then the engine's own encrypted
/// doors. On a PDF, the caller page ceiling follows the open and page-tree
/// count.
///
/// `max_pages=` is the family's pre-inspection ceiling. This surface has no
/// `pages=` selection (a page index cannot name a section, slide, or
/// worksheet), so the ceiling is charged against the document's TOTAL page
/// count, and it is strictly PDF-only: any other row raises `ValueError`
/// (`max_pages= applies to PDF documents only, not "docx"`) before its engine
/// runs, including the no-geometry zero-read formats; that applicability
/// refusal stays untagged. An over-limit PDF raises the plain `ValueError`
/// (`PDF extraction count {n} exceeds the max_pages ceiling of {limit}`) with
/// `.kind = "page_limit_exceeded"` before the first page's box is read.
///
/// GIL model: the argument marshalling under the GIL, plus — on
/// `backend="anydoc"` only — the name-only capability phase (an explicit
/// non-Excel `format=` decides with zero filesystem access) and the
/// content phase in its own `py.detach` (the bounded 64 KiB prefix that
/// resolves the format — plus, when that prefix is a ZIP container whose own
/// directory lies past it, one bounded tail-window read and the package
/// metadata from the same handle — and the path lane's stat/open/fstat). The
/// opened handle and prefix are reused by the authoritative read (one open,
/// one document read), and the read+resolve+geometry pass runs under a second
/// `py.detach`; then the entry-list marshalling (O(units): one small
/// native object per `Some` entry).
#[pyfunction(signature = (
    path = None,
    data = None,
    format = None,
    password = None,
    backend = None,
    max_bytes = None,
    max_pages = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn page_geometry(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    format: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_pages: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<Option<PageGeometry>>> {
    let source = parse_source(path, data, "page_geometry")?;
    let format = parse_format(format)?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    // The capability refusal fires HERE, exactly where the PDF-only
    // siblings fire theirs. They can name their format without
    // resolving (PDF-only by construction); this surface's refusal is
    // format-aware, so the probe resolves it first. An explicit non-Excel
    // `format=` decides from the name alone under the GIL (zero
    // filesystem access); everything else resolves off-GIL in its own
    // `py.detach`, and the path lane's opened handle and sniff prefix are
    // kept for the read below (one open, one document read). When a late
    // outer ZIP directory cannot resolve, after one bounded tail-window read,
    // the refusal defers to
    // the core's authoritative resolve — §6's resolve-first clause: a
    // capability refusal cannot name a format it has not resolved.
    let Probe {
        capability,
        file: probed,
    } = probe_geometry(py, &source, format, backend);
    if let Err(refusal) = capability {
        return Err(document_error(py, refusal)?);
    }
    // The zero value threads through (see `parse_max_bytes_on`): the
    // core's sequenced check is this surface's zero refusal.
    let max_bytes = parse_max_bytes_on(max_bytes, ZeroRefusal::CoreSide)?;
    let max_pages = parse_max_pages(max_pages)?;
    let entries = match py.detach(move || {
        let (bytes, hint, resolved) = source
            .into_geometry_input(max_bytes, format, backend, probed)
            .map_err(input_document_error)?;
        let format = core_format_for_zero_budget(max_bytes, resolved, format);
        documents_impl::page_geometry_with_max_pages_cow(
            bytes,
            hint.as_deref(),
            format,
            backend,
            &documents_impl::ConvertOptions {
                password: password.as_deref(),
                max_bytes,
                exclude_tags: None,
            },
            max_pages,
        )
    }) {
        Ok(entries) => entries,
        Err(err) => return Err(document_error(py, err)?),
    };
    // O(units) of native-object construction, post-detach (the
    // PdfClassification precedent's residue class, one pyclass per entry).
    Ok(entries
        .into_iter()
        .map(|entry| entry.map(|geometry| PageGeometry { inner: geometry }))
        .collect())
}

/// One `pdf_outlines` entry: a bookmark in the document's flat preorder.
///
/// Frozen read-only pyclass; `==` is structural across all five fields and
/// `__repr__` bounds both `title` and `uri` through `text_preview_repr`.
#[pyclass(frozen, module = "_tors_documents")]
pub struct PdfOutlineItem {
    inner: tors::pdf_impl::PdfOutlineItem,
}

#[pymethods]
impl PdfOutlineItem {
    /// Decoded `/Title` (`""` when absent or not a PDF text string).
    #[getter]
    fn title(&self) -> &str {
        &self.inner.title
    }

    /// 0-based nesting depth (`0` for top-level bookmarks).
    #[getter]
    fn level(&self) -> usize {
        self.inner.level
    }

    /// 0-based preorder parent index; `None` exactly when `level == 0`.
    #[getter]
    fn parent(&self) -> Option<usize> {
        self.inner.parent
    }

    /// 0-based physical page index, or `None` for absent/dangling/non-local
    /// destinations.
    #[getter]
    fn page_index(&self) -> Option<usize> {
        self.inner.page_index
    }

    /// `/A << /S /URI /URI (...) >>` target only; `None` otherwise.
    #[getter]
    fn uri(&self) -> Option<&str> {
        self.inner.uri.as_deref()
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        outline_item_repr(&self.inner)
    }
}

/// Option integer in Python's own spelling (`None`, not Rust's `Some`).
fn option_usize_repr(value: Option<usize>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "None".to_string(),
    }
}

fn outline_item_repr(item: &tors::pdf_impl::PdfOutlineItem) -> String {
    format!(
        "PdfOutlineItem(title={}, level={}, parent={}, page_index={}, uri={})",
        text_preview_repr(&item.title),
        item.level,
        option_usize_repr(item.parent),
        option_usize_repr(item.page_index),
        option_text_preview_repr(item.uri.as_deref()),
    )
}

fn form_field_type_name(field_type: &tors::pdf_impl::FormFieldType) -> &'static str {
    use tors::pdf_impl::FormFieldType;
    match field_type {
        FormFieldType::Text => "text",
        FormFieldType::Checkbox => "checkbox",
        FormFieldType::Radio => "radio",
        FormFieldType::PushButton => "push_button",
        FormFieldType::ComboBox => "combo_box",
        FormFieldType::ListBox => "list_box",
        FormFieldType::Signature => "signature",
        FormFieldType::Unknown => "unknown",
        _ => "unknown",
    }
}

/// One `pdf_form_fields` visual widget: its resolved page placement, its
/// render-space `bbox`, and its raw/derived appearance state.
///
/// Frozen read-only pyclass; `==` is structural across all four fields and
/// `__repr__` bounds the two state strings through `text_preview_repr`.
#[pyclass(frozen, module = "_tors_documents")]
pub struct PdfFormWidget {
    inner: Arc<tors::pdf_impl::PdfFormWidget>,
}

#[pymethods]
impl PdfFormWidget {
    /// Resolved 0-based physical page index, or `None` when unplaced.
    #[getter]
    fn page_index(&self) -> Option<usize> {
        self.inner.page_index
    }

    /// Render-space `(x, y, w, h)` in points, or `None` when unplaced or
    /// when `/Rect` or the page frame is invalid.
    #[getter]
    fn bbox(&self) -> Option<(f32, f32, f32, f32)> {
        self.inner.bbox
    }

    /// Raw `/AS` appearance state name.
    #[getter]
    fn appearance_state(&self) -> Option<&str> {
        self.inner.appearance_state.as_deref()
    }

    /// Deterministic non-`Off` appearance key from `/AP /N`.
    #[getter]
    fn on_state(&self) -> Option<&str> {
        self.inner.on_state.as_deref()
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        form_widget_repr(&self.inner)
    }
}

fn form_widget_repr(widget: &tors::pdf_impl::PdfFormWidget) -> String {
    let bbox = match widget.bbox {
        Some((x, y, width, height)) => format!("({x:?}, {y:?}, {width:?}, {height:?})"),
        None => "None".to_string(),
    };
    format!(
        "PdfFormWidget(page_index={}, bbox={}, appearance_state={}, on_state={})",
        option_usize_repr(widget.page_index),
        bbox,
        option_text_preview_repr(widget.appearance_state.as_deref()),
        option_text_preview_repr(widget.on_state.as_deref()),
    )
}

/// One `pdf_form_fields` terminal field: its name, type, value, tooltip,
/// options, flags, and visual widgets.
///
/// Frozen read-only pyclass holding an Arc-backed [`SharedFormField`]; `==`
/// is structural across all fields. `__repr__` never prints `value` or
/// `tooltip` (form values can carry passwords or PII): only a bounded name
/// preview, the field type, whether a value is set, and option/widget counts.
#[pyclass(frozen, module = "_tors_documents")]
pub struct PdfFormField {
    inner: Arc<SharedFormField>,
}

#[pymethods]
impl PdfFormField {
    /// Dot-qualified `/T` chain, or `None` when anonymous.
    #[getter]
    fn name(&self) -> Option<&str> {
        self.inner.name.as_deref()
    }

    /// The field type vocabulary name (`"text"`, `"checkbox"`, `"radio"`,
    /// `"push_button"`, `"combo_box"`, `"list_box"`, `"signature"`, or
    /// `"unknown"`).
    #[getter]
    fn field_type(&self) -> &'static str {
        form_field_type_name(&self.inner.field_type)
    }

    /// The typed field value: `str | bool | list[str] | None`.
    #[getter]
    fn value(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match &self.inner.value {
            SharedFormFieldValue::None => Ok(py.None().into_any()),
            SharedFormFieldValue::Text(text) => {
                let text: &str = text.as_ref();
                let Ok(obj) = text.into_pyobject(py);
                Ok(obj.into_any().unbind())
            }
            SharedFormFieldValue::Bool(flag) => {
                let Ok(obj) = flag.into_pyobject(py);
                Ok(obj.to_owned().into_any().unbind())
            }
            SharedFormFieldValue::List(values) => {
                let items = values.iter().map(|value| value.as_ref() as &str);
                let list = PyList::new(py, items)?;
                Ok(list.into_any().unbind())
            }
        }
    }

    /// Local `/TU` tooltip, or `None`.
    #[getter]
    fn tooltip(&self) -> Option<&str> {
        self.inner.tooltip.as_deref()
    }

    /// Local choice `/Opt` entries as `(export_value, display_label)` pairs.
    #[getter]
    fn options(&self) -> Vec<(&str, &str)> {
        self.inner
            .options
            .iter()
            .map(|(export, display)| (export.as_ref(), display.as_ref()))
            .collect()
    }

    /// Effective unsigned 32-bit `/Ff` flags (`0` when absent or present-`null`).
    #[getter]
    fn flags(&self) -> u32 {
        self.inner.flags
    }

    /// Whether `/Ff` bit 1 (read-only) is set.
    #[getter]
    fn read_only(&self) -> bool {
        self.inner.read_only()
    }

    /// Whether `/Ff` bit 2 (required) is set.
    #[getter]
    fn required(&self) -> bool {
        self.inner.required()
    }

    /// The first widget's page index, or `None` when headless or unplaced.
    #[getter]
    fn page_index(&self) -> Option<usize> {
        self.inner.page_index()
    }

    /// The first widget's render-space box, or `None` when headless, unplaced,
    /// or without a valid box.
    #[getter]
    fn bbox(&self) -> Option<(f32, f32, f32, f32)> {
        self.inner.bbox()
    }

    /// Visual widgets in `/Kids` order; each entry shares the field's widget
    /// handles so retaining one releases the parent and its siblings.
    #[getter]
    fn widgets(&self) -> Vec<PdfFormWidget> {
        self.inner
            .widgets
            .iter()
            .map(|widget| PdfFormWidget {
                inner: Arc::clone(widget),
            })
            .collect()
    }

    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        form_field_repr(&self.inner)
    }
}

fn form_field_repr(field: &SharedFormField) -> String {
    let py_bool = |value: bool| if value { "True" } else { "False" };
    let value_set = !matches!(field.value, SharedFormFieldValue::None);
    format!(
        "PdfFormField(name={}, field_type={:?}, value_set={}, options={}, widgets={})",
        option_text_preview_repr(field.name.as_deref()),
        form_field_type_name(&field.field_type),
        py_bool(value_set),
        field.options.len(),
        field.widgets.len(),
    )
}

/// One `page_geometry` entry: a unit's declared render box, in points —
/// the native pyclass the probe returns per page/section/slide/worksheet.
///
/// Exposed directly without a Python wrapper view: its fields are plain
/// floats, an int, and a tuple-or-None, exactly as returned. Equality is
/// implemented natively in Rust with structural comparison (`==` on two
/// entries compares all four fields, and lists of entries compare
/// elementwise), so `page_geometry(path) == page_geometry(path,
/// backend="oxide")` works as a plain list equality.
#[pyclass(module = "_tors_documents")]
pub struct PageGeometry {
    inner: documents_impl::PageGeometry,
}

/// The layout classes' shared repr shapes: each class's own Python shape,
/// never the Rust Debug of the inner structs (`LayoutSpan { … }` is not a
/// Python shape; a repr is surface). `PageLayout`'s repr nests these, so
/// the shapes live once and every class prints the way its own `__repr__`
/// prints standalone.
fn page_geometry_repr(geometry: &documents_impl::PageGeometry) -> String {
    let crop = match geometry.crop {
        Some((x0, y0, x1, y1)) => format!("({x0:?}, {y0:?}, {x1:?}, {y1:?})"),
        None => "None".to_string(),
    };
    format!(
        "PageGeometry(width_pt={:?}, height_pt={:?}, rotation={}, crop={})",
        geometry.width_pt, geometry.height_pt, geometry.rotation, crop
    )
}

fn text_span_repr(span: &SharedLayoutSpan) -> String {
    // the bools spell Python's `True`/`False`, not Rust's `false`
    let py_bool = |value: bool| if value { "True" } else { "False" };
    format!(
        "TextSpan(text={}, bbox={:?}, font_size={:?}, font_name={}, \
         is_bold={}, is_italic={}, rotation_degrees={:?}, is_artifact={})",
        text_preview_repr(&span.text),
        span.bbox,
        span.font_size,
        text_preview_repr(&span.font_name),
        py_bool(span.is_bold),
        py_bool(span.is_italic),
        span.rotation_degrees,
        py_bool(span.is_artifact)
    )
}

fn text_line_repr(line: &SharedLayoutLine) -> String {
    // the words as (text, bbox) pairs — the Word getter's own element shape
    format!(
        "TextLine(text={}, bbox={:?}, words={})",
        text_preview_repr(&line.text),
        line.bbox,
        structure_list_repr(&line.words, |w| format!(
            "({}, {:?})",
            text_preview_repr(&w.text),
            w.bbox
        )),
    )
}

fn image_box_repr(image: &tors::pdf_impl::LayoutImage) -> String {
    format!(
        "ImageBox(bbox={:?}, width_px={}, height_px={}, rotation_degrees={:?}, paint_order={})",
        image.bbox, image.width_px, image.height_px, image.rotation_degrees, image.paint_order
    )
}

#[pymethods]
impl PageGeometry {
    /// The unit's render width in points (positive, finite; the axes
    /// swapped for a 90/270 PDF rotation).
    #[getter]
    fn width_pt(&self) -> f32 {
        self.inner.width_pt
    }

    /// The unit's render height in points (the same law).
    #[getter]
    fn height_pt(&self) -> f32 {
        self.inner.height_pt
    }

    /// The declared rotation, engine-normalized: {0, 90, 180, 270} on the
    /// PDF lane (a non-right-angle `/Rotate` reports 0), always 0 on the
    /// office lanes.
    #[getter]
    fn rotation(&self) -> i32 {
        self.inner.rotation
    }

    /// The PDF page's declared CropBox reduced to the MediaBox (the
    /// effective crop: the intersection the engine's visible box stands
    /// on), normalized corners, the unrotated source frame, points —
    /// `Some` only when a CropBox is declared AND it actually crops;
    /// provenance for the extent, never re-applied. `None` on every
    /// office lane.
    #[getter]
    fn crop(&self) -> Option<(f32, f32, f32, f32)> {
        self.inner.crop
    }

    /// Structural equality: two entries are equal exactly when their four
    /// fields are (an entry against any other type is `NotImplemented`,
    /// Python's own protocol).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        page_geometry_repr(&self.inner)
    }
}

/// `tors.documents.page_layout(path, data=None, format=None,
/// password=None, backend=None, pages=None, max_bytes=None)
/// -> list[PageLayout]` (or `page_layout(data=...)`): the layout probe —
/// per unit of the resolved format's geometry lane, the unit's geometry
/// plus, for PDF pages, the page's text spans, text lines, and image
/// boxes, all in the page's declared render space, from ONE open; PDF
/// pages whose column structure the detector can determine also carry
/// the page's `columns` (the structural column evidence, the same verdict
/// `PageClassification.columns` reports) and `visual_order` (a full
/// permutation of `0..len(spans)` in visual reading order, `None` exactly
/// when `columns` is). `spans` and `lines` stay in the engine's own order,
/// untouched, so `TextChar.span_index` keeps indexing `spans` exactly as
/// `page_text_chars` reports it; read a page in visual order by iterating
/// `visual_order` (the order `pdf_page_text(layout="visual")` renders).
///
/// The coordinate space (every box-bearing class here states it):
/// "points, bottom-left origin of the page's render space; y is the
/// box's bottom edge; for text the bottom edge is the glyph baseline and
/// the box extends one font-size upward (em-box; descenders may extend
/// below). Boxes are unclipped; the page box is the consumer's clip."
/// The page's render space is the visible box's (the CropBox ∩ MediaBox
/// region a reader displays) with the page's /Rotate applied — the same
/// frame `page_geometry`'s width/height declare. One transform owns the
/// mapping (the engine's raw y-up boxes translated off the visible-box
/// origin, then rotated 0=identity/90/180/270; the engine's own
/// pre-mapped spans are mapped back to raw first and carried through the
/// same rule; image boxes are always raw and take the rule directly), so
/// no consumer ever re-implements it.
///
/// The entries: `page_index` (0-based, mandatory — the `pages=`
/// normalization reorders and this is what maps an entry back to its
/// page), `format` (the resolved format's vocabulary name — the
/// `to_markdown` spelling: the provenance marker that tells you why the
/// layout lists may be empty, the office row vs a blank/scanned PDF
/// page), `geometry` (the `page_geometry` entry for that unit — `None`
/// on a PDF page whose resolved extent is non-positive/non-finite such as
/// `/MediaBox [0 0 0 0]`, or on a no-geometry/undeclared office unit,
/// in which case the layout lists are empty too: no frame, no boxes),
/// `spans` (runs: text, bbox, font_size, font_name, is_bold, is_italic,
/// rotation_degrees, is_artifact: the engine's artifact stamp, see the
/// caveat below), `lines` (text, bbox, words; each word
/// text + bbox; the per-line join law holds: the line's text is its
/// words' texts joined with single spaces, and every word's box is
/// inside the line's box), `images` (bbox, width_px, height_px,
/// rotation_degrees, paint_order — from the engine's image HANDLES: no
/// decode, no silent small-image filter, never a swallowed error; the
/// image never carries a pixel decode here).
///
/// Approximation caveat: a non-zero `rotation_degrees` means the box is
/// the engine's FLATTENED approximation and MUST NOT be used as a
/// highlight box — transposed or mis-anchored at every non-zero content
/// rotation, on ANY page (180° same-size/wrong-anchor with zero ink
/// overlap; ±90° transposed; on a /Rotate 90/270 page additionally mapped,
/// its line box degraded to a square). Carried honestly by
/// rotation_degrees, documented, not re-derived. Verified edge (T9,
/// probed): the flag does NOT cover vertical writing — a WMode-1 run
/// (tategaki; a Type0 font whose /Encoding CMap name ends in `-V`, e.g.
/// /Identity-V, or whose embedded CMap declares /WMode 1) carries
/// `rotation_degrees == 0.0` while its box is the flattened fiction at
/// its worst: measured (pdf_oxide 0.3.78, 24pt `<00410042>` under
/// /Identity-V): span bbox (300, 700, -48, 24) — the vertical advance
/// (-24 pt/glyph) flattened onto x as a NEGATIVE width, the glyphs' true
/// ink a column at (300, 652, 24, 72), zero overlap — and the line
/// surface re-lays the glyphs over the normalized box and reports the
/// REVERSED text ("BA"). The engine's span carries wmode == 1 but wmode
/// is cut from this surface, so a consumer cannot see it here; on a
/// /Rotate 90/270 page the run is not engine-premapped and the fiction
/// rides the forward map. A highlight box for text that may be vertical
/// writing cannot be validated by rotation_degrees alone.
///
/// Image-box caveat: image boxes are NEVER visibility-filtered (the
/// engine's 2 pt drop law is the TEXT walk's): an image wholly outside
/// the visible box is still returned, with out-of-range coordinates —
/// the consumer clips to the page box, and never reads "image present"
/// as "image visible".
///
/// The is_artifact law: the engine records two provenances in one field.
/// True for marked content the PDF declares with a typed
/// `/Artifact <<…>> BDC` whose `/Type` or `/Subtype` the engine
/// recognizes (Pagination/Header/Footer/Watermark/PageNumber, Layout,
/// Page, Background), and for spans the engine's running-artifact
/// heuristics mark as pagination chrome (`Pagination(Other)`, which is also
/// where an unsubtyped `/Artifact << /Type /Pagination >>` lands) or as
/// standalone page numbers (`Pagination(PageNumber)`). A bare `/Artifact BMC`
/// and unrecognized types contribute no declared stamp, but their spans can
/// still carry a heuristic stamp. `is_artifact == false` is NOT evidence of
/// body text, and `is_artifact == true` is not
/// proof of furniture: this surface reports the engine's raw value, while
/// `pdf_page_text`'s `visual`/`paragraphs` layouts and the column verdict
/// treat `Pagination(Other)` as body (keeping it in geometric order) and
/// exclude every other stamp (reading them last).
///
/// The unit and length are a documented function of the resolved format —
/// the GEOMETRY capability table applies to this surface IDENTICALLY:
/// pdf → one entry per page (or the normalized pages= selection's), docx
/// → one per section, pptx → one per slide, xlsx → one per WORKSHEET
/// (a chartsheet is not a unit — the structure surface's own filter),
/// legacy doc/xls/ppt → one per converter section — every office row
/// carrying its declared geometry with EMPTY spans/lines/images (no
/// office engine exposes text/image boxes: PDF-only for layout), and
/// html/csv/rtf/epub/odt/ods/odp/msg/vtt/srt → exactly one entry, geometry None
/// (unit = whole document, single-flow). `pages=` is PDF-ONLY (a page
/// index cannot name a section): a non-None selection on any non-PDF row
/// is the conversion lane's own typed refusal, never a silent
/// whole-document answer; on the PDF lane it normalizes exactly as the
/// conversion pair's (sort + dedup into document order; an empty
/// selection and an out-of-range index raise the byte-pinned errors);
/// the output is parallel to the NORMALIZED selection.
///
/// `backend` names the engine lane: `"auto"` (the default) and `"oxide"`
/// are IDENTICAL on this surface for every format (a documented divergence
/// from `Backend.AUTO`'s conversion contract). `"anydoc"` is refused on
/// the formats whose geometry anydoc structurally lacks (pdf and the
/// office families) — the capability table's own refusal, byte-identical
/// to `page_geometry`'s, raised ahead of every other refusal; the
/// no-geometry row runs no engine at all, so no backend is capability-refused
/// and, with otherwise valid arguments, every backend gets the same single entry.
///
/// `format` names the format explicitly (extension spelling, no dot,
/// case-insensitive; `None` sniffs it from the content markers, with the
/// path's extension as the last resort) — the explicit name wins over
/// the sniff wins over the extension, `convert()`'s precedence.
///
/// `password` unlocks an encrypted PDF (the PDF kinds only: a password
/// on any other format is a `ValueError`, never a silently-ignored
/// argument). Without one, an encrypted PDF fails closed (`ValueError`);
/// owner-password-only files authenticate with the empty password and
/// read normally. An encrypted OOXML package is a typed `ValueError`
/// from the office parse — never `None`/`[]`, never a password prompt.
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`):
/// an explicit budget binds pre-read exactly as on every other entry
/// point, and `None` keeps the 32 MiB default ceiling as the OFFICE
/// leg's post-read check — the pdf row and the no-geometry row carry no
/// default ceiling on this surface (the read bounded only by the finite
/// 512 MiB backstop). Zero is refused as the nonsense it is — but
/// CORE-side, sequenced after the capability and password-kind refusals,
/// never pre-empting them. With an explicit `format=` naming a
/// no-geometry format, the answer is format-determined and the file is
/// never read (the regular-file gates still run).
///
/// Errors: `OSError` for a missing/unreadable file; `ValueError` for
/// bytes that resolve to no format, an unknown `format=` name, a bad
/// backend name, a `pages=` selection on a non-PDF (PDF-only, above), a
/// password on a non-PDF, an over-budget input, a
/// malformed/encrypted document, any frame, text, or image-handle error
/// that `pdf_oxide` surfaces on any selected PDF page, or any unencrypted
/// selected PDF page or multi-page call exceeding the call-scoped nested Form
/// XObject expansion or image-handle ceilings (on encrypted PDFs, the guard
/// bounds only page-level Form `Do` and direct inline or XObject image counts
/// without decrypting Form streams; nested encrypted Form-to-Form fan-out
/// remains an upstream `pdf_oxide` residual) (for example, truncated/null page objects,
/// `/Count > /Kids`, missing or dangling `/MediaBox` targets, unreadable
/// indirect `/XObject` dictionary targets, surfaced single-stream `/Contents`
/// errors such as broken `/FlateDecode` or non-stream targets, or over-budget
/// Form XObject expansion, propagating with 0-based page-index and read-stage
/// context as `ValueError`, or `OSError` on I/O errors, instead of discarding
/// them into blank entries; stage labels such as `(media box)` or `(images)`
/// name the failing read call, so a broken `/Contents` stream or over-budget
/// Form XObject expansion surfaces under `images`; failure is all-or-nothing
/// across the selection while unselected pages outside `pages=` are not
/// inspected: retrying healthy pages with `pages=[i]` isolates them, whereas
/// retrying an over-budget or damaged page alone refuses identically and
/// skipping that page avoids its refusal), an office
/// container that will not parse, a `max_pages=` on a non-PDF, or a `pages=`
/// selection that names no page or an out-of-range index. An input over an
/// explicit nonzero `max_bytes=` budget is refused at the source gate before
/// the core sequence; zero is threaded into that sequence. Within the core,
/// refusals run in a fixed order: the format
/// resolves first, then the capability refusal (from the name-only or detached
/// content probe, ahead of option parsing), then the `pages=` PDF-only refusal,
/// then the password-kind refusal, then the `max_pages=` PDF-only refusal,
/// then the zero-`max_bytes` refusal, then the engine's own encrypted doors,
/// then the `pages=` range errors against the real page count (the range check
/// needs `page_count`, which needs the open, so `pages=[999]` on a locked PDF
/// answers the door error).
/// Every malformed `pages=`/`max_pages=`/`max_bytes` refusal reports AFTER the
/// capability refusal, never before it.
///
/// `max_pages=` is the family's pre-inspection ceiling, charged against the
/// NORMALIZED `pages=` selection's length (the page count when `pages=None`):
/// an over-limit call raises the plain `ValueError` (`PDF extraction count {n}
/// exceeds the max_pages ceiling of {limit}`) with `.kind =
/// "page_limit_exceeded"` before any selected page is read, so it is refused
/// even when the first selected page is damaged. It is strictly PDF-only,
/// refused on every other row before the engine dispatch exactly as `pages=`
/// is (that applicability refusal stays untagged).
///
/// Valid degenerate extents
/// (`/MediaBox [0 0 0 0]`) short-circuit to `geometry=None` with empty lists
/// before content reads run, so content corruption on a degenerate-extent
/// page is not reported. Beyond tors's own Form XObject expansion guard,
/// `page_layout` propagates only errors that `pdf_oxide` returns: failures
/// that `pdf_oxide` silently tolerates internally (for example, individual
/// broken `/Contents` array members, element-level `/MediaBox` coercion,
/// unreadable `/CropBox` fallback to `/MediaBox`, dangling or non-dictionary
/// `/Resources`/`/Font` entries falling back to defaults or empty spans, or
/// non-budget individual `Operator::Do` XObject misses) are not surfaced by
/// the engine and still return partial or default results. Valid blank pages,
/// scanned pages, undefined `/Contents` indirect refs (resolved to `null` by
/// `pdf_oxide` per ISO 32000-1 §7.3.9), and decoded content streams carrying
/// unparseable tokens succeed with geometry intact and empty lists.
///
/// Deliberate deviation from the `PdfClassification` wrapper precedent,
/// the same one `page_geometry` states: these six classes are exposed
/// DIRECTLY (no Python wrapper view) — the fields are floats, ints,
/// bools, strs, and tuples, exactly as returned, nothing to re-type —
/// and comparison is structural (`==` compares all fields; lists of
/// them compare elementwise), so `page_layout(path) ==
/// page_layout(path, backend="oxide")` is a plain list equality.
///
/// GIL model: the argument marshalling (including `pages=`' parse and
/// normalization) under the GIL; on `backend="anydoc"` only, the
/// name-only capability phase under the GIL and the content phase in its
/// own `py.detach` (the bounded 64 KiB prefix that resolves the format,
/// plus the path lane's stat/open/fstat), whose opened handle and prefix
/// the authoritative read reuses; the read+resolve+layout pass under a
/// second `py.detach`; then the O(pages × boxes) post-detach native-object
/// materialization (every span, line, word, and image the consumer reads
/// materializes its native Python object after the detach, on access).
#[pyfunction(signature = (
    path = None,
    data = None,
    format = None,
    password = None,
    backend = None,
    pages = None,
    max_bytes = None,
    max_pages = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn page_layout(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    format: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    pages: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_pages: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<PageLayout>> {
    let source = parse_source(path, data, "page_layout")?;
    let format = parse_format(format)?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    // The capability refusal fires HERE — the geometry capability table's
    // own refusal, byte-identical to page_geometry's (one table, one
    // message). The name-only phase runs under the GIL; the content phase
    // runs in its own `py.detach` and keeps the path lane's opened handle
    // and sniff prefix for the read below.
    let Probe {
        capability,
        file: probed,
    } = probe_geometry(py, &source, format, backend);
    if let Err(refusal) = capability {
        return Err(document_error(py, refusal)?);
    }
    // The zero value threads through (see `parse_max_bytes_on`): the
    // core's sequenced check is this surface's zero refusal.
    let max_bytes = parse_max_bytes_on(max_bytes, ZeroRefusal::CoreSide)?;
    // The pages= shape refusals (empty selection, negative, non-index
    // types) are the binding's, parsed under the GIL here before the
    // detach and therefore before the encrypted door (two-tier refusal
    // order: pages=[] on a locked document answers the shape refusal,
    // not the encryption refusal). The core's range validation (an index
    // past the page count) runs post-open, after the door. The pdf_impl
    // docstring states the PDF leg alone.
    let pages = parse_pages(pages)?;
    let max_pages = parse_max_pages(max_pages)?;
    let entries = match py.detach(move || {
        let (bytes, hint, resolved) = source
            .into_geometry_input(max_bytes, format, backend, probed)
            .map_err(input_document_error)?;
        let format = core_format_for_zero_budget(max_bytes, resolved, format);
        documents_impl::page_layout_with_analysis_and_max_pages_cow(
            bytes,
            hint.as_deref(),
            format,
            backend,
            pages,
            &documents_impl::ConvertOptions {
                password: password.as_deref(),
                max_bytes,
                exclude_tags: None,
            },
            max_pages,
        )
        .map(|entries| {
            entries
                .into_iter()
                .map(|inner| Arc::new(SharedPageLayout::from(inner)))
                .collect::<Vec<_>>()
        })
    }) {
        Ok(entries) => entries,
        Err(err) => return Err(document_error(py, err)?),
    };
    // O(pages) of pyclass construction here; the shared views (and the
    // O(pages × boxes) sharing inside them) were built in the detached pass
    // above.
    Ok(entries
        .into_iter()
        .map(|inner| PageLayout { inner })
        .collect())
}

/// The pyclass for one unit's text run ([`PageLayout.spans`]): the
/// engine's span evidence, in the page's render space.
///
/// Exposed DIRECTLY (no Python wrapper view) — the deliberate deviation
/// from the `PdfClassification` wrapper precedent, `PageGeometry`'s
/// stated rationale: the fields are exactly as returned, nothing to
/// re-type; `==` is structural.
#[pyclass(module = "_tors_documents")]
pub struct TextSpan {
    inner: Arc<SharedLayoutSpan>,
}

#[pymethods]
impl TextSpan {
    /// The run's text.
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The run's box, `(x, y, w, h)`: points, bottom-left origin of the
    /// page's render space; y is the box's bottom edge; for text the
    /// bottom edge is the glyph baseline and the box extends one
    /// font-size upward (em-box; descenders may extend below). Boxes are
    /// unclipped; the page box is the consumer's clip.
    #[getter]
    fn bbox(&self) -> (f32, f32, f32, f32) {
        self.inner.bbox
    }

    /// The run's font size in points (the em-box's height).
    #[getter]
    fn font_size(&self) -> f32 {
        self.inner.font_size
    }

    /// The run's font name.
    #[getter]
    fn font_name(&self) -> &str {
        &self.inner.font_name
    }

    /// Bold evidence.
    #[getter]
    fn is_bold(&self) -> bool {
        self.inner.is_bold
    }

    /// Italic evidence.
    #[getter]
    fn is_italic(&self) -> bool {
        self.inner.is_italic
    }

    /// The run's own content rotation in degrees — non-zero means the
    /// box is the engine's flattened approximation and MUST NOT be used
    /// as a highlight box (transposed or mis-anchored at every non-zero
    /// content rotation, on any page). Note that this does not cover
    /// vertical writing: a WMode-1 run (tategaki) carries
    /// `rotation_degrees == 0` — the angle is the text matrix's, the
    /// writing mode plays no part in it — while its box is the flattened
    /// fiction at its worst (the vertical advance flattened onto x as a
    /// NEGATIVE width; measured: (300, 700, -48, 24) for a 24pt 2-glyph
    /// /Identity-V run whose ink is a column at (300, 652, 24, 72)). A
    /// highlight box for text that may be vertical writing cannot be
    /// validated by this flag alone.
    #[getter]
    fn rotation_degrees(&self) -> f32 {
        self.inner.rotation_degrees
    }

    /// The engine's artifact stamp: true for marked content the PDF
    /// declares with a typed `/Artifact <<…>> BDC` whose /Type or /Subtype
    /// the engine recognizes, and for spans its running-artifact heuristics
    /// mark as pagination chrome (`Pagination(Other)`) or standalone page
    /// numbers (`Pagination(PageNumber)`). A bare `/Artifact BMC` and
    /// unrecognized types contribute no declared stamp, but their spans can
    /// still carry a heuristic stamp. So `is_artifact == false` is NOT evidence of
    /// body text, and `is_artifact == true` is not proof of furniture: the
    /// `visual`/`paragraphs` text layouts keep `Pagination(Other)` in
    /// geometric order and read every other stamped run last.
    #[getter]
    fn is_artifact(&self) -> bool {
        self.inner.is_artifact
    }

    /// Structural equality (all eight fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        text_span_repr(&self.inner)
    }
}

/// One word inside a [`TextLine`] (`PageLayout.lines[].words`): the
/// text and its box — the engine's own gap-clustered word box, never
/// re-derived downstream.
#[pyclass(module = "_tors_documents")]
pub struct Word {
    inner: Arc<SharedLayoutWord>,
}

#[pymethods]
impl Word {
    /// The word's text.
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The word's box, `(x, y, w, h)`: points, bottom-left origin of the
    /// page's render space; y is the box's bottom edge; for text the
    /// bottom edge is the glyph baseline and the box extends one
    /// font-size upward (em-box; descenders may extend below). Boxes are
    /// unclipped; the page box is the consumer's clip.
    #[getter]
    fn bbox(&self) -> (f32, f32, f32, f32) {
        self.inner.bbox
    }

    /// Structural equality (both fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        format!(
            "Word(text={}, bbox={:?})",
            text_preview_repr(&self.inner.text),
            self.inner.bbox
        )
    }
}

/// One unit's text line ([`PageLayout.lines`]): the engine's own line —
/// its word clustering is the engine's (gap thresholds are never
/// re-implemented downstream). The join law: this line's text is its
/// words' texts joined with single spaces, and every word's box is
/// inside this line's box (both pinned in the tests).
#[pyclass(module = "_tors_documents")]
pub struct TextLine {
    inner: Arc<SharedLayoutLine>,
}

#[pymethods]
impl TextLine {
    /// The line's text (the engine's join of its words).
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The line's box, `(x, y, w, h)`: points, bottom-left origin of the
    /// page's render space; y is the box's bottom edge; for text the
    /// bottom edge is the glyph baseline and the box extends one
    /// font-size upward (em-box; descenders may extend below). Boxes are
    /// unclipped; the page box is the consumer's clip.
    #[getter]
    fn bbox(&self) -> (f32, f32, f32, f32) {
        self.inner.bbox
    }

    /// The line's words, in reading order. Each access materializes a fresh
    /// list of fresh native objects holding shared handles to the words the
    /// call already built.
    #[getter]
    fn words(&self) -> Vec<Word> {
        self.inner
            .words
            .iter()
            .map(|w| Word {
                inner: Arc::clone(w),
            })
            .collect()
    }

    /// Structural equality (all three fields — the words included).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        text_line_repr(&self.inner)
    }
}

/// One unit's image box ([`PageLayout.images`]): an image draw's
/// placement — from the engine's image HANDLES (no decode, no silent
/// small-image filter, no swallowed errors; `extract_images` is
/// disqualified for an evidence surface).
#[pyclass(module = "_tors_documents")]
pub struct ImageBox {
    inner: tors::pdf_impl::LayoutImage,
}

#[pymethods]
impl ImageBox {
    /// The image's axis-aligned box, `(x, y, w, h)`: points, bottom-left
    /// origin of the page's render space; y is the box's bottom edge;
    /// for text the bottom edge is the glyph baseline and the box
    /// extends one font-size upward (em-box; descenders may extend
    /// below). Boxes are unclipped; the page box is the consumer's clip.
    /// Image boxes are never visibility-filtered (the engine's 2 pt drop
    /// law is the TEXT walk's): an image wholly outside the visible box
    /// is still returned, with out-of-range coordinates — the consumer
    /// clips to the page box, and never reads "image present" as "image
    /// visible".
    #[getter]
    fn bbox(&self) -> (f32, f32, f32, f32) {
        self.inner.bbox
    }

    /// The image's pixel width.
    #[getter]
    fn width_px(&self) -> u32 {
        self.inner.width_px
    }

    /// The image's pixel height.
    #[getter]
    fn height_px(&self) -> u32 {
        self.inner.height_px
    }

    /// The CTM's rotation angle in degrees, `atan2`-normalized to
    /// [0, 360) — not restricted to right angles (a sheared or
    /// arbitrarily-rotated CTM reports e.g. 45.0; a mirrored CTM 180.0):
    /// the bbox is always the axis-aligned bound of the transformed unit
    /// square.
    #[getter]
    fn rotation_degrees(&self) -> f32 {
        self.inner.rotation_degrees
    }

    /// Page-local identity/z-order: the image's index among the page's
    /// painted images, in content-stream order.
    #[getter]
    fn paint_order(&self) -> u32 {
        self.inner.paint_order
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        image_box_repr(&self.inner)
    }
}

/// One `page_layout` entry: the unit's geometry plus its text spans,
/// lines, and image boxes in the page's render space, with — on PDF pages
/// whose column structure the detector can determine — the page's column
/// evidence and visual reading order.
///
/// Provenance rides ON the entry: `format` is the resolved format's
/// vocabulary name (the `to_markdown` spelling — `resolved_name`'s, the
/// Excel kind's container-aware `xls`/`xlsx` case included), and it —
/// not the entry's shape — tells you why `spans`/`lines`/`images` may
/// be empty: an office row carries declared geometry with no text
/// surfaces (no office engine exposes text/image boxes), while a blank or
/// scanned PDF page looks identical in shape on the pdf lane. Every entry
/// of one call carries the same name (the format resolves once, before any
/// entry exists). `columns`/`visual_order` are text-layout evidence, so
/// every non-PDF row answers `None` for both.
///
/// Exposed DIRECTLY (no Python wrapper view) — the same deliberate
/// deviation from the `PdfClassification` wrapper precedent `PageGeometry`
/// states; `==` is structural.
#[pyclass(module = "_tors_documents")]
pub struct PageLayout {
    inner: Arc<SharedPageLayout>,
}

#[pymethods]
impl PageLayout {
    /// The 0-based page (or section/slide/worksheet index) this entry
    /// describes — mandatory on every entry, because the `pages=`
    /// normalization reorders.
    #[getter]
    fn page_index(&self) -> usize {
        self.inner.page_index
    }

    /// The resolved format's vocabulary name (``to_markdown``'s
    /// spelling): the entry's provenance marker. It — not the entry's
    /// shape — tells you why ``spans``/``lines``/``images`` may be
    /// empty: an office row carries declared geometry with no text
    /// surfaces; a blank or scanned PDF page looks identical.
    #[getter]
    fn format(&self) -> &str {
        &self.inner.format
    }

    /// The unit's declared render box (the `page_geometry` entry):
    /// `None` on a PDF page whose resolved extent is non-positive/non-finite
    /// (such as `/MediaBox [0 0 0 0]`) or on a no-geometry/undeclared
    /// office unit — then the layout lists are empty too (no frame,
    /// no boxes). PDF page-frame errors surfaced by `pdf_oxide` fail closed
    /// with `ValueError`.
    #[getter]
    fn geometry(&self) -> Option<PageGeometry> {
        self.inner.geometry.map(|box_| PageGeometry {
            inner: documents_impl::PageGeometry::from_page_box(box_),
        })
    }

    /// The unit's text spans, reading order (PDF pages only; office
    /// units carry empty lists — no office engine exposes text boxes;
    /// the entry's `format` field is the provenance that tells the
    /// office case from a blank/scanned PDF page). The engine's own order,
    /// untouched: `TextChar.span_index` indexes into this list exactly as
    /// `page_text_chars` reports it. `visual_order` is the permutation that
    /// gives these spans the page's visual reading order.
    #[getter]
    fn spans(&self) -> Vec<TextSpan> {
        self.inner
            .spans
            .iter()
            .map(|s| TextSpan {
                inner: Arc::clone(s),
            })
            .collect()
    }

    /// The unit's text lines, reading order, words nested (PDF pages
    /// only; office units carry empty lists — the entry's `format`
    /// field is the provenance the class docstring points at). The
    /// engine's own order, untouched, like `spans`.
    #[getter]
    fn lines(&self) -> Vec<TextLine> {
        self.inner
            .lines
            .iter()
            .map(|l| TextLine {
                inner: Arc::clone(l),
            })
            .collect()
    }

    /// The unit's image boxes, paint order (PDF pages only). Never
    /// visibility-filtered: an image wholly outside the visible box is
    /// still returned with out-of-range coordinates — the consumer clips
    /// to the page box, and never reads "image present" as "image
    /// visible".
    #[getter]
    fn images(&self) -> Vec<ImageBox> {
        self.inner
            .images
            .iter()
            .map(|i| ImageBox { inner: i.clone() })
            .collect()
    }

    /// The page's structural column evidence (`ColumnLayout`), or `None`
    /// when the detector cannot determine it — the same verdict
    /// `PageClassification.columns` reports for the same page.
    #[getter]
    fn columns(&self) -> Option<ColumnLayout> {
        self.inner.columns.map(|inner| ColumnLayout { inner })
    }

    /// A full permutation of `0..len(spans)` in visual reading order,
    /// `None` exactly when `columns` is `None`: `pdf_page_text(layout="visual")`
    /// reads `spans[i]` in this order. Every index appears exactly once, so
    /// a consumer can iterate it without a membership check.
    #[getter]
    fn visual_order(&self) -> Option<Vec<usize>> {
        self.inner.visual_order.as_deref().map(<[usize]>::to_vec)
    }

    /// Structural equality (all eight fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        // each list formatted via its class's own Python shape — never the
        // Rust Debug of the inner structs (`LayoutSpan { … }` is not a
        // shape a Python consumer recognizes) — through the ONE capped
        // list renderer (an uncapped repr printed every element;
        // a 4,288-char page's repr was 511,468 chars — the repr
        // of a container is a shape preview, not a serialization).
        let columns = match self.inner.columns {
            Some(columns) => column_layout_repr(&columns),
            None => "None".to_string(),
        };
        let visual_order = match &self.inner.visual_order {
            Some(order) => structure_list_repr(order, |index| index.to_string()),
            None => "None".to_string(),
        };
        format!(
            "PageLayout(page_index={}, format={:?}, geometry={}, spans={}, lines={}, \
             images={}, columns={}, visual_order={})",
            self.inner.page_index,
            self.inner.format,
            match &self.inner.geometry {
                Some(box_) =>
                    page_geometry_repr(&documents_impl::PageGeometry::from_page_box(*box_,)),
                None => "None".to_string(),
            },
            structure_list_repr(&self.inner.spans, |span| text_span_repr(span)),
            structure_list_repr(&self.inner.lines, |line| text_line_repr(line)),
            structure_list_repr(&self.inner.images, image_box_repr),
            columns,
            visual_order,
        )
    }
}

/// `tors.documents.page_tables(path, data=None, format=None, password=None,
/// backend=None, pages=None, max_bytes=None) -> list[PageTables]` (or
/// `page_tables(data=...)`): the per-cell table-box probe — one entry per
/// selected page, the page's detected tables with per-cell text and boxes,
/// all in the page's declared render space. Builds on `page_layout`:
/// the same render space, the same transform, the same spine.
///
/// The boxes: every `Some` bbox rides the one forward rule
/// (`map_box_forward` — translate to the visible box, rotate, swap), the
/// same frame `page_geometry` declares and `page_layout` maps into:
/// points, the bottom-left origin of the page's declared render space,
/// y-up. Engine-premapped boxes (the span-union branches on a mapped
/// page) are inverse-mapped first, exactly as `page_layout` treats its
/// spans. Boxes are unclipped — cell boxes may lie outside the page box
/// (ruling lines are not crop-filtered; the TEXT side is, so a grid can
/// also lose enough cells to vanish) — the page box is the consumer's
/// clip. `Table.bbox` is the engine's own union (Some on every returned
/// table; not the table's ink extent — it includes empty grid cells); a
/// cell's box is the engine's box for that cell and its regime is
/// per-branch (intersection: ruling rectangles, always Some, empty cells
/// included; cluster/band/text: span unions, None when empty; a vertical
/// merge pads merged rows with None cells) — and it is GEOMETRY, not
/// ownership: an empty cell's box is declared grid geometry, not a claim
/// on the text inside it.
///
/// `tables_refused`: true iff the surface deliberately declined to
/// serve a page whose inputs indicate possible table content: the
/// frame-incoherent `/Rotate` classes, the table-primitive edge cap, or an
/// unreadable path walk. Rotation 0 excludes frame incoherence. The edge cap
/// (a page with more table primitives than the markdown lane's own 1500-edge
/// bail-out; detection skipped) and an unreadable path walk can occur at any
/// rotation; with a non-zero rotation, `true` means the edge cap, frame
/// incoherence (`/Rotate` and the drawn content disagree, notably /Rotate 180
/// with ruled tables, where the detector compares text in one frame against
/// rulings in another), or an unreadable path walk. False for no-tables pages,
/// for table-extraction failures after a readable path walk (unknowable:
/// `tables: []` stays indistinguishable from a no-tables page by design), and on office
/// rows (there `tables: []` is the per-format capability statement because
/// tables are PDF-only in v1, and the entry's `format` field is the marker,
/// with `tables_refused` false rather than a per-page content judgment).
///
/// The frame-coherence gate: the detector's inputs live in two
/// frames (text spans inherit the engine's page-rotation mapping, ruling
/// paths never do) and three page classes are coherent (served exactly):
/// rotation 0; 90/270 with no engine-mapped span (upright text); a
/// pathless page whose every span is engine-mapped (unmap -> forward).
/// Every other combination (/Rotate 180 with rulings, where a ruled table
/// vanishes upstream and a 180-symmetric one comes back 180-degree swapped;
/// 90/270 with sideways text under rulings; mixed mapped/raw spans)
/// refuses: `tables: []`, `tables_refused: true`, geometry intact
/// (fail-closed: the unlisted combinations refuse too).
///
/// Two documented divergences a consumer must read before joining
/// surfaces: the table set is the public spatial detector's answer
/// (spatial-only, unconsolidated), whereas `to_markdown` renders a different,
/// private pipeline (structure-tree-first for tagged PDFs, fragment
/// consolidation, the RTL guard, the edge cap, the relaxed wide-table
/// retry), so the sets can differ on any PDF; and content inside a
/// detected table's area may appear in both this surface and
/// `page_layout` (the latter serves `extract_spans`, which returns table
/// members), so neither de-dups the other, there is no identity join, and
/// cell bboxes must not be used to subtract from `page_layout`'s output.
///
/// The spine, capability table, refusal order, `backend=`/`format=`/
/// `password=`/`max_bytes=` contracts, the unit table, and the `pages=`
/// semantics match `page_layout` exactly: same capability refusal
/// (byte-identical), `pages=` PDF-only and normalized with the same
/// byte-pinned error strings, output parallel to the normalized selection
/// with `page_index` on every entry, the office leg's 32 MiB ceiling
/// binding even though `tables` is always `[]` there, and the encrypted
/// door preceding the `pages=` range validation on the PDF lane (an
/// encrypted document with an out-of-range selection answers the encryption
/// refusal). That validation order is two-tier: the binding parses the
/// `pages=` shape under the GIL before detach (an empty, negative, or
/// non-index selection refuses before the door), while the door precedes
/// the core's range validation. That door-first order also means `max_bytes`
/// is inert on the PDF lane except the zero-value refusal (pdf_oxide's own
/// limits govern there).
///
/// GIL model: page_layout's shape — argument marshalling under the GIL,
/// the name-only capability phase under the GIL and (on
/// `backend="anydoc"`) the content phase in its own `py.detach`, whose
/// opened handle and prefix the read reuses, then the
/// read+resolve+tables pass under a second `py.detach`, then the O(pages)
/// entry construction (the nested tables are the getters', on access,
/// post-detach).
#[pyfunction(signature = (
    path = None,
    data = None,
    format = None,
    password = None,
    backend = None,
    pages = None,
    max_bytes = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn page_tables(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    format: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    pages: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<PageTables>> {
    let source = parse_source(path, data, "page_tables")?;
    let format = parse_format(format)?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    // The capability refusal fires HERE — the geometry capability table's
    // own refusal, byte-identical to page_geometry's/page_layout's (one
    // table, one message). The name-only phase runs under the GIL; the
    // content phase runs in its own `py.detach` and keeps the path lane's
    // opened handle and sniff prefix for the read below.
    let Probe {
        capability,
        file: probed,
    } = probe_geometry(py, &source, format, backend);
    if let Err(refusal) = capability {
        return Err(document_error(py, refusal)?);
    }
    // The zero value threads through (see `parse_max_bytes_on`): the
    // core's sequenced check is this surface's zero refusal.
    let max_bytes = parse_max_bytes_on(max_bytes, ZeroRefusal::CoreSide)?;
    // The pages= shape refusals (empty selection, negative, non-index
    // types) are the binding's, parsed under the GIL here before the
    // detach and therefore before the encrypted door (two-tier refusal
    // order: pages=[] on a locked document answers the shape refusal,
    // not the encryption refusal). The core's range validation (an index
    // past the page count) runs post-open, after the door. The pdf_impl
    // docstring states the PDF leg alone.
    let pages = parse_pages(pages)?;
    let entries = match py.detach(move || {
        let (bytes, hint, resolved) = source
            .into_geometry_input(max_bytes, format, backend, probed)
            .map_err(input_document_error)?;
        let format = core_format_for_zero_budget(max_bytes, resolved, format);
        documents_impl::page_tables_cow(
            bytes,
            hint.as_deref(),
            format,
            backend,
            pages,
            &documents_impl::ConvertOptions {
                password: password.as_deref(),
                max_bytes,
                exclude_tags: None,
            },
        )
        .map(|entries| {
            entries
                .into_iter()
                .map(|inner| Arc::new(SharedPageTables::from(inner)))
                .collect::<Vec<_>>()
        })
    }) {
        Ok(entries) => entries,
        Err(err) => return Err(document_error(py, err)?),
    };
    // O(pages) of pyclass construction here; the shared views (and the
    // O(pages × tables × cells) sharing inside them) were built in the
    // detached pass above.
    Ok(entries
        .into_iter()
        .map(|inner| PageTables { inner })
        .collect())
}

/// The tables classes' shared repr shapes: each class's own Python shape,
/// never the Rust Debug of the inner structs (page_layout's repr law).
fn tables_box_repr(bbox: Option<(f32, f32, f32, f32)>) -> String {
    match bbox {
        Some(box_) => format!("{box_:?}"),
        None => "None".to_string(),
    }
}

fn tables_cell_repr(cell: &SharedCell) -> String {
    format!(
        "Cell(text={}, bbox={}, colspan={}, rowspan={})",
        text_preview_repr(&cell.text),
        tables_box_repr(cell.bbox),
        cell.colspan,
        cell.rowspan
    )
}

fn tables_row_repr(row: &SharedRow) -> String {
    // the cells as their own class's repr — the Row getter's element shape
    format!(
        "Row(cells={}, is_header={})",
        structure_list_repr(&row.cells, |cell| tables_cell_repr(cell)),
        if row.is_header { "True" } else { "False" }
    )
}

fn tables_table_repr(table: &SharedTable) -> String {
    format!(
        "Table(rows={}, has_header={}, col_count={}, bbox={})",
        structure_list_repr(&table.rows, |row| tables_row_repr(row)),
        if table.has_header { "True" } else { "False" },
        table.col_count,
        tables_box_repr(table.bbox)
    )
}

/// One cell in a [`Table`]
/// (`PageTables.tables[].rows[].cells[]`): the cell's text, its box, and
/// the merge spans.
///
/// Exposed DIRECTLY (no Python wrapper view) — the `PageGeometry`
/// deviation note applies to all four tables classes; `==` is structural.
#[pyclass(module = "_tors_documents")]
pub struct Cell {
    inner: Arc<SharedCell>,
}

#[pymethods]
impl Cell {
    /// The cell's text (verbatim; an empty cell is `""`).
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The cell's box, `(x, y, w, h)`: points, bottom-left origin of the
    /// page's render space, y-up. Its regime is the engine's, per branch
    /// (never re-normalized here): intersection-branch cells are RULING
    /// rectangles (always Some, empty cells included); cluster/band/text
    /// cells are span unions (None when empty); a vertical merge pads
    /// merged rows with None cells inside an otherwise ruling-rect table.
    /// GEOMETRY, not ownership: an empty cell's box is declared grid
    /// geometry, not a claim on the text inside it — do not subtract cell
    /// boxes from other surfaces' text. Boxes are unclipped — a cell box
    /// may lie outside the page box (ruling lines are not crop-filtered;
    /// the TEXT side is, so a grid can lose enough cells to vanish) —
    /// the page box is the consumer's clip, and "cell box present" is
    /// never "cell is visible". Coordinates are single-precision f32;
    /// expect ~1e-4 pt quantization.
    #[getter]
    fn bbox(&self) -> Option<(f32, f32, f32, f32)> {
        self.inner.bbox
    }

    /// The column span (the engine's; 1 unless a merge covers this cell).
    #[getter]
    fn colspan(&self) -> u32 {
        self.inner.colspan
    }

    /// The row span (the engine's; 1 unless a merge covers this cell).
    #[getter]
    fn rowspan(&self) -> u32 {
        self.inner.rowspan
    }

    /// Structural equality (all four fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        tables_cell_repr(&self.inner)
    }
}

/// One row in a [`Table`]: the row's cells and the engine's own header
/// verdict.
#[pyclass(module = "_tors_documents")]
pub struct Row {
    inner: Arc<SharedRow>,
}

#[pymethods]
impl Row {
    /// The row's cells, grid order. `len` may be LESS than the table's
    /// `col_count` when a colspan/rowspan merge covers cells (the
    /// cluster-branch merge): lay cells out by walking `colspan`, never
    /// by `cells[i]`-as-column-i.
    #[getter]
    fn cells(&self) -> Vec<Cell> {
        self.inner
            .cells
            .iter()
            .map(|c| Cell {
                inner: Arc::clone(c),
            })
            .collect()
    }

    /// Whether the engine judged this row a header row (boldness/
    /// font-size heuristics; ALWAYS false on the intersection branch —
    /// the pinned engine limitation).
    #[getter]
    fn is_header(&self) -> bool {
        self.inner.is_header
    }

    /// Structural equality (both fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        tables_row_repr(&self.inner)
    }
}

/// One detected table in a [`PageTables`] entry: the engine's grid.
#[pyclass(module = "_tors_documents")]
pub struct Table {
    inner: Arc<SharedTable>,
}

#[pymethods]
impl Table {
    /// The grid's rows, the engine's order (branch-deterministic, never
    /// re-sorted here: a vertical merge emits its merged groups
    /// bottom-group-first, the cluster path top-first).
    #[getter]
    fn rows(&self) -> Vec<Row> {
        self.inner
            .rows
            .iter()
            .map(|r| Row {
                inner: Arc::clone(r),
            })
            .collect()
    }

    /// Whether the engine found a header section (boldness/font-size
    /// heuristics; ALWAYS false on the intersection branch — the pinned
    /// engine limitation).
    #[getter]
    fn has_header(&self) -> bool {
        self.inner.has_header
    }

    /// The engine's grid column count. Rows may be shorter under merges
    /// (see `Row.cells`): a consumer lays cells out by walking
    /// `colspan`, never by `cells[i]`-as-column-i.
    #[getter]
    fn col_count(&self) -> usize {
        self.inner.col_count
    }

    /// The table's box, `(x, y, w, h)`: points, bottom-left origin of the
    /// page's render space, y-up — the ENGINE's own union (cell boxes on
    /// the intersection branch, member spans on the other branches, the
    /// cluster grid's line-extent × row-extent, the two prior boxes after
    /// a vertical merge), never re-derived from the cells here. Some on
    /// every table the engine returns; NOT the table's ink extent — it
    /// includes empty grid cells. The box is unclipped: it can lie
    /// outside the page box, and the page box is the consumer's clip.
    /// Coordinates are single-precision f32; expect ~1e-4 pt quantization.
    #[getter]
    fn bbox(&self) -> Option<(f32, f32, f32, f32)> {
        self.inner.bbox
    }

    /// Structural equality (all four fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        tables_table_repr(&self.inner)
    }
}

/// One `page_tables` entry: the page's geometry plus its detected tables,
/// per-cell boxes in the page's render space.
///
/// Provenance rides ON the entry (page_layout's law): `format` is the
/// resolved format's vocabulary name, and it — not the entry's shape —
/// tells you why `tables` may be empty. On an OFFICE row `tables: []` is
/// the per-format capability statement (tables are PDF-only in v1: the
/// office engines' tables carry no coordinates), so `format` marks
/// "unsupported here", not "no tables", and `tables_refused` is FALSE
/// there (not a per-page content judgment). On the pdf lane
/// `tables: []` with `tables_refused: false` means "no tables / table
/// extraction failed after a readable path walk" (deliberately
/// indistinguishable); `tables_refused: true`
/// means THIS SURFACE declined the page — see the getter.
///
/// Exposed DIRECTLY (the `PageGeometry` deviation note applies); `==` is
/// structural (the five fields).
#[pyclass(module = "_tors_documents")]
pub struct PageTables {
    inner: Arc<SharedPageTables>,
}

#[pymethods]
impl PageTables {
    /// The 0-based page this entry describes — mandatory on every entry,
    /// because the `pages=` normalization reorders.
    #[getter]
    fn page_index(&self) -> usize {
        self.inner.page_index
    }

    /// The resolved format's vocabulary name (`to_markdown`'s spelling):
    /// the entry's provenance marker — on an office row it is what marks
    /// `tables: []` as "unsupported here" rather than "no tables".
    #[getter]
    fn format(&self) -> &str {
        &self.inner.format
    }

    /// The page's declared render box (the `page_geometry` entry): `None`
    /// where the page's box cannot be read or declares no positive extent
    /// — then `tables` is empty too (no frame to map into). THE READING
    /// RULE for refusals: rotation 0 excludes frame incoherence (`/Rotate` vs
    /// the drawn content); the edge cap and an unreadable path walk can occur
    /// at any rotation.
    #[getter]
    fn geometry(&self) -> Option<PageGeometry> {
        self.inner.geometry.map(|box_| PageGeometry {
            inner: documents_impl::PageGeometry::from_page_box(box_),
        })
    }

    /// The page's detected tables (PDF pages only; office units carry
    /// empty lists — tables are PDF-only in v1, the entry's `format`
    /// field is the marker; a no-tables page or a table-extraction failure
    /// after a readable path walk is the same empty shape with
    /// `tables_refused` false).
    #[getter]
    fn tables(&self) -> Vec<Table> {
        self.inner
            .tables
            .iter()
            .map(|t| Table {
                inner: Arc::clone(t),
            })
            .collect()
    }

    /// TRUE iff this surface deliberately declined to serve a page whose
    /// inputs indicate possible table content: the frame-incoherent
    /// `/Rotate` classes (the detector's text and ruling inputs disagree
    /// about the frame there — notably /Rotate 180 with ruled tables), the
    /// table-primitive edge cap (a page with more than the markdown lane's
    /// own 1500-primitive bail-out), or an unreadable path walk. FALSE for
    /// no-tables pages, for table-extraction failures after a readable path
    /// walk (unknowable — `tables: []` stays indistinguishable from a no-tables
    /// page by design), and on office
    /// rows (their marker is `format`). Reading rule: rotation 0 excludes
    /// frame incoherence; the edge cap and an unreadable path walk can occur
    /// at any rotation.
    #[getter]
    fn tables_refused(&self) -> bool {
        self.inner.tables_refused
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        // each list formatted via its class's own Python shape — never
        // the Rust Debug of the inner structs — through the ONE capped
        // list renderer (a grid page's table/row/cell lists are unbounded)
        format!(
            "PageTables(page_index={}, format={:?}, geometry={}, tables={}, tables_refused={})",
            self.inner.page_index,
            self.inner.format,
            match &self.inner.geometry {
                Some(box_) =>
                    page_geometry_repr(&documents_impl::PageGeometry::from_page_box(*box_,)),
                None => "None".to_string(),
            },
            structure_list_repr(&self.inner.tables, |table| tables_table_repr(table)),
            if self.inner.tables_refused {
                "True"
            } else {
                "False"
            }
        )
    }
}

/// `tors.documents.page_images(path=None, data=None, format=None,
/// password=None, backend=None, pages=None, max_bytes=None, decode=None,
/// max_image_bytes=None) -> list[PageImagesData]`: per unit of the
/// resolved format's geometry lane, the unit's geometry plus — PDF pages
/// only — the page's image handles (unfiltered walk: no 8×8 gate, no
/// max-pixels filter, paint order; never `extract_images`, which silently
/// drops sub-8×8 images and swallows per-image decode errors) with each
/// image's evidence, and — only under `decode` — the bytes behind the
/// handles.
///
/// The entry (per image): `bbox` (the mapped box, the same
/// `map_box_forward` call `page_layout` gives its image boxes — image
/// handles are always raw user space; `None` when the page's box cannot
/// be read so image bytes are never dropped for a frame error),
/// `width_px`/`height_px` (the dictionary's), `rotation_degrees` (the
/// CTM angle, evidence not an instruction), `paint_order` (the
/// page-local identity — the same order as `page_layout`'s `images` list),
/// `color_space` + `color_space_declared` + `indexed_base`,
/// `bits_per_component` (the dictionary's), `byte_size_compressed`,
/// `filters` (spelled, outermost first, unlisted filters keeping their raw
/// PDF name), `is_inline`, and `data` — the always-present four-arm sum:
/// `kind == "not_requested"` (no decode asked, or a containers-only
/// selection left this image out — `filters` say which)
/// | `"container"` (`bytes` + `container`: `"jpeg" | "jp2" |
/// "j2k_codestream"`) | `"raw"` (decoded samples that describe
/// themselves: `pixels`, the payload's own `width_px`/`height_px`/
/// `components`/`bpc`, the display tag `pixel_format`,
/// `samples_are_raw`, `decode_folded_in`, `icc`, `ccitt`) | `"error"`
/// (`error_kind`: `"decode" | "unsupported" | "size_cap"`, `message`,
/// and `scope`/`limit_bytes`/`needed_bytes` for a size cap). Every arm
/// getter is `None` unless `kind` names it — "no bytes" is never two
/// different things.
///
/// `decode`: `None` = metadata only, decodes nothing;
/// `"container"` = decode, containers only — a DCT filter anywhere in
/// the chain serves its container bytes via the engine's `decode()`
/// passthrough (decryption included: raw stream bytes are ciphertext on an
/// unlocked encrypted PDF, and `raw_compressed_bytes()` never feeds this
/// surface), a bare `/JPXDecode` stream serves its container sniffed from
/// the stream's own bytes (the 12-byte JP2 signature box → `"jp2"`, the
/// SOC marker → `"j2k_codestream"`; the default build cannot decode JPX at
/// all so the container is the only JPX content it serves) — served only
/// when the image is inline or the document is unencrypted, else the typed
/// `"unsupported"` error naming the cause; anything else stays
/// `not_requested`. `"pixels"` = decode every image to the engine's own
/// classification: Raw — or the typed errors; on the default build a
/// JBIG2/JPX decode surfaces the engine's `Unsupported` verbatim, while a
/// `rendering`/`jpeg2000` build decodes them. Anything else raises
/// `ValueError`.
///
/// Caps: 256 MiB per image (the chain-aware pre-decode estimate —
/// the container's own size for a DCT chain, the packed bits for CCITT,
/// the unpacked one-byte-per-component arithmetic otherwise, the base's
/// components for Indexed), 512 MiB per call cumulative (estimates
/// checked before each decode, actuals accumulated after), the over-cap
/// image a typed `size_cap` entry (`scope: "image" | "call"`,
/// `limit_bytes`, `needed_bytes`) — refused, never truncated.
/// The caps bind the served bytes, not the decode's transient peak:
/// the pinned pdf_oxide serves a decode only by borrow (no owned
/// accessor), so serving a decoded image copies its buffer into the
/// payload and transiently peaks at twice the decoded size — with the
/// default per-image cap, up to ~768 MiB (256 MiB already served plus the
/// last image's 256 MiB decoded buffer and its 256 MiB copy).
/// `max_image_bytes=` overrides the per-image ceiling, and raising it can
/// increase that peak; raising it past the engine's env-read
/// `PDF_OXIDE_MAX_DECOMPRESS_MB` (the flate/unpack/Indexed
/// ceilings it governs) cannot make the engine decode more — the
/// over-ceiling refusal moves into the engine's own error.
///
/// Engine limitations: an image XObject with a missing or non-positive
/// /Width·/Height yields no handle at all; a non-budget Form-XObject
/// subtree's error is dropped by the engine; a missing or unparseable
/// /ColorSpace reports `DeviceRGB` with `color_space_declared: false`. A
/// caller who needs certainty about the paint count must compare
/// `len(images)` with the render's. A decode failure is a visible typed entry
/// (`data.kind == "error"`), siblings intact; an ordinary content-stream
/// parse or read failure degrades to `images: []` with geometry intact,
/// whereas an unencrypted page or multi-page call exceeding the call-scoped
/// nested Form XObject expansion or image-handle ceilings (or an encrypted PDF
/// whose page-level Form `Do` or direct inline or XObject image counts exceed
/// those ceilings without decrypting Form streams; nested encrypted
/// Form-to-Form fan-out remains an upstream `pdf_oxide` residual) fails closed
/// with `ValueError` naming
/// the 0-based page index and aborts the call (unselected pages outside
/// `pages=` are never inspected: retrying healthy pages with `pages=[i]`
/// isolates them, whereas retrying an over-budget page alone refuses
/// identically and skipping that page avoids its refusal); a DOCX's images
/// are not served (`images: []` with `format` provenance; embedded-image
/// placements for XML OOXML come from `document_images`); no-geometry
/// formats return one `geometry=None` entry.
///
/// The identity key `(page_index, paint_order)` pairs with `page_layout`'s
/// `images` list — the two surfaces are separate opens over the bytes
/// (nothing cached across them): a changed file between calls breaks the
/// pairing. Bytes decode every selected image of every selected page —
/// there is no per-image selection.
///
/// `format`/`password`/`backend`/`max_bytes`/`pages=` and the refusal
/// order are `page_layout`'s exactly (the capability refusal first, then
/// the password-kind and max_bytes refusals, then the engine doors, then the
/// `pages=` range against the real count).
///
/// GIL model: page_tables' shape — argument marshalling under the GIL,
/// the name-only capability phase under the GIL and (on
/// `backend="anydoc"`) the content phase in its own `py.detach`, whose
/// opened handle and prefix the read reuses, then the read+resolve+images
/// pass under a second `py.detach`, then the O(pages) entry construction
/// (the nested images are the getters', on access, post-detach).
#[pyfunction(signature = (
    path = None,
    data = None,
    format = None,
    password = None,
    backend = None,
    pages = None,
    max_bytes = None,
    decode = None,
    max_image_bytes = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn page_images(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    format: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    pages: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    decode: Option<&Bound<'_, PyAny>>,
    max_image_bytes: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<PageImagesData>> {
    let source = parse_source(path, data, "page_images")?;
    let format = parse_format(format)?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    // The capability refusal fires HERE — the geometry capability table's
    // own refusal, byte-identical to page_geometry's/page_layout's (one
    // table, one message). The name-only phase runs under the GIL; the
    // content phase runs in its own `py.detach` and keeps the path lane's
    // opened handle and sniff prefix for the read below.
    let Probe {
        capability,
        file: probed,
    } = probe_geometry(py, &source, format, backend);
    if let Err(refusal) = capability {
        return Err(document_error(py, refusal)?);
    }
    let max_bytes = parse_max_bytes_on(max_bytes, ZeroRefusal::CoreSide)?;
    let decode = parse_image_decode(decode)?;
    let max_image_bytes = parse_max_image_bytes(max_image_bytes)?;
    // The pages= shape refusals (empty selection, negative, non-index
    // types) are the binding's, parsed under the GIL here before the
    // detach and therefore before the encrypted door (two-tier refusal
    // order: pages=[] on a locked document answers the shape refusal,
    // not the encryption refusal). The core's range validation (an index
    // past the page count) runs post-open, after the door. The pdf_impl
    // docstring states the PDF leg alone.
    let pages = parse_pages(pages)?;
    let entries = match py.detach(move || {
        let (bytes, hint, resolved) = source
            .into_geometry_input(max_bytes, format, backend, probed)
            .map_err(input_document_error)?;
        let format = core_format_for_zero_budget(max_bytes, resolved, format);
        documents_impl::page_images_cow(
            bytes,
            hint.as_deref(),
            format,
            backend,
            pages,
            &documents_impl::ConvertOptions {
                password: password.as_deref(),
                max_bytes,
                exclude_tags: None,
            },
            decode,
            max_image_bytes,
        )
        .map(|entries| {
            entries
                .into_iter()
                .map(|entry| Arc::new(SharedPageImages::from(entry)))
                .collect::<Vec<_>>()
        })
    }) {
        Ok(entries) => entries,
        Err(err) => return Err(document_error(py, err)?),
    };
    // O(pages) of pyclass construction here; the shared views (and the O(pages
    // × images) sharing inside them) were built in the detached pass above.
    Ok(entries
        .into_iter()
        .map(|inner| PageImagesData { inner })
        .collect())
}

/// The `decode=` argument's parse: `None` → the handles-only mode;
/// `"container"` / `"pixels"` the two decode modes. A non-str is a
/// `TypeError` and a non-vocabulary str a `ValueError`, both naming the
/// argument and repr'ing the value (parse_backend's convention).
fn parse_image_decode(decode: Option<&Bound<'_, PyAny>>) -> PyResult<tors::pdf_impl::ImageDecode> {
    use tors::pdf_impl::ImageDecode;
    let Some(decode) = decode else {
        return Ok(ImageDecode::None);
    };
    let name = decode
        .cast::<PyString>()
        .map_err(|_| {
            PyTypeError::new_err(format!(
                "decode must be one of ('container', 'pixels'), not {}",
                py_repr(decode)
            ))
        })?
        .to_str()
        .map_err(|_| {
            PyValueError::new_err(format!(
                "decode must be valid Unicode (no lone surrogates), not {}",
                py_repr(decode)
            ))
        })?;
    match name {
        "container" => Ok(ImageDecode::Container),
        "pixels" => Ok(ImageDecode::Pixels),
        other => Err(PyValueError::new_err(format!(
            "decode must be one of ('container', 'pixels'), not {other:?}"
        ))),
    }
}

/// The `max_image_bytes=` argument's parse (the per-image decode cap
/// override): a positive int, `parse_max_bytes_on`'s type-vs-value
/// convention, `ZeroRefusal::Binding` (a zero cap could never serve an
/// image; refused at the parse, naming the argument).
fn parse_max_image_bytes(max_image_bytes: Option<&Bound<'_, PyAny>>) -> PyResult<Option<u64>> {
    // usize -> u64 is lossless on every supported (64-bit-only) wheel: the
    // shared parse speaks `usize` (the core's count type), the decode cap
    // is a byte ceiling the engine compares in `u64`.
    Ok(parse_positive_count(
        max_image_bytes,
        "max_image_bytes",
        "the per-image decode ceiling in bytes",
        ZeroRefusal::Binding,
    )?
    .map(|limit| limit as u64))
}

/// `tors.documents.page_text_chars(path=None, data=None, format=None,
/// password=None, backend=None, pages=None, max_bytes=None) ->
/// list[PageCharsData]`: per unit of the resolved format's geometry lane,
/// the unit's geometry plus — PDF pages only — the page's per-character
/// boxes from the cached span parse only (`extract_spans` →
/// `TextSpan::to_chars()` per span; never `extract_chars`, which is
/// raw-only and includes content the span path drops at the crop; the
/// span parse already runs the char extractor under the stamp, so this is
/// the consistency choice).
///
/// The char (per entry, a flat list in reading order — span order ×
/// in-span order): `char` (one Unicode scalar — Python string indices,
/// code points), `bbox` — `(x, y, w, h)`, points, bottom-left origin of
/// the page's render space, **y is the BASELINE** (the em-box law: the
/// box extends one font-size upward; descenders hang BELOW the box's
/// bottom edge — the same convention as the span surface), `span_index`
/// (into `page_layout`'s `spans` for the same page — the join law:
/// `"".join(c.char for c in chars if c.span_index == s) ==
/// spans[s].text` EXACTLY, pinned across two opens), `index_in_span`
/// (code-point indexing: chars `[i, j)` of span s ground the substring
/// `spans[s].text[i:j]`; the whole-span box is the SPAN's own mapped box,
/// never the char union), `wmode` (0 horizontal, 1 vertical — the
/// WMode-1 honesty field: a vertical run's char boxes are the engine's
/// flattened fiction, displaced one advance LEFT of their origins and
/// stacked along x, measured — a consumer may not pretend they are
/// highlight-able), and `x_measured` (`true` = the engine's measured
/// origins — drift ≈ the 0.5 pt tolerance + sub-point interpolation;
/// `false` = the prefix-sum/uniform arm — the TJ-kerning drift class,
/// bounded only by measurement: the engine folds Tc/Tw/Tz/TJ into the
/// widths, so the analytic bound is `|Σ TJ adjustments before i| ×
/// font_size/1000` pt; a highlight box built from `x_measured: false`
/// chars is approximate). The flags are span-constant; `x_measured`
/// mirrors `to_chars`' own gate, never `!offsets.is_empty()`.
///
/// On a page whose rotation the engine applied to a span, the pass
/// derives the chars from the span's unmapped box and maps each char box
/// forward — the mapped frame's glyph order runs right-to-left while
/// `to_chars` prefix-sums left-to-right, so the unmapped derivation is
/// the only one that lands the boxes where the render draws the ink.
///
/// Failure semantics: a page whose box read fails or declares a degenerate
/// extent is `geometry: None` + `chars: []` (no frame to map into); a
/// content parse failure is `chars: []`, geometry intact; office rows carry
/// `chars: []` with `format` provenance; the
/// `pages=`/`backend=`/`password=`/`max_bytes=` contracts and refusal
/// order match `page_layout`.
///
/// GIL model: page_tables' shape (the O(pages × chars) nested
/// construction is the getters', on access, post-detach).
#[pyfunction(signature = (
    path = None,
    data = None,
    format = None,
    password = None,
    backend = None,
    pages = None,
    max_bytes = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn page_text_chars(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    format: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    pages: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<PageCharsData>> {
    let source = parse_source(path, data, "page_text_chars")?;
    let format = parse_format(format)?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    // The capability refusal fires HERE — byte-identical to the other
    // geometry surfaces' (one table, one message). The name-only phase
    // runs under the GIL; the content phase runs in its own `py.detach`
    // and keeps the path lane's opened handle and sniff prefix for the
    // read below.
    let Probe {
        capability,
        file: probed,
    } = probe_geometry(py, &source, format, backend);
    if let Err(refusal) = capability {
        return Err(document_error(py, refusal)?);
    }
    let max_bytes = parse_max_bytes_on(max_bytes, ZeroRefusal::CoreSide)?;
    // The pages= shape refusals (empty selection, negative, non-index
    // types) are the binding's, parsed under the GIL here before the
    // detach and therefore before the encrypted door (two-tier refusal
    // order: pages=[] on a locked document answers the shape refusal,
    // not the encryption refusal). The core's range validation (an index
    // past the page count) runs post-open, after the door. The pdf_impl
    // docstring states the PDF leg alone.
    let pages = parse_pages(pages)?;
    let entries = match py.detach(move || {
        let (bytes, hint, resolved) = source
            .into_geometry_input(max_bytes, format, backend, probed)
            .map_err(input_document_error)?;
        let format = core_format_for_zero_budget(max_bytes, resolved, format);
        documents_impl::page_text_chars_cow(
            bytes,
            hint.as_deref(),
            format,
            backend,
            pages,
            &documents_impl::ConvertOptions {
                password: password.as_deref(),
                max_bytes,
                exclude_tags: None,
            },
        )
        .map(|entries| {
            entries
                .into_iter()
                .map(|inner| Arc::new(SharedPageCharsData::from(inner)))
                .collect::<Vec<_>>()
        })
    }) {
        Ok(entries) => entries,
        Err(err) => return Err(document_error(py, err)?),
    };
    // The shared views were built in the detached pass above.
    Ok(entries
        .into_iter()
        .map(|inner| PageCharsData { inner })
        .collect())
}

/// One `page_images` entry: the page's image metadata, and — only where
/// `decode` asked and the decode succeeded — the bytes.
///
/// Exposed DIRECTLY (the `PageGeometry` deviation note applies); `==` is
/// structural (the four fields).
#[pyclass(module = "_tors_documents")]
pub struct PageImagesData {
    inner: Arc<SharedPageImages>,
}

#[pymethods]
impl PageImagesData {
    /// The 0-based page this entry describes — mandatory on every entry,
    /// because the `pages=` normalization reorders.
    #[getter]
    fn page_index(&self) -> usize {
        self.inner.page_index
    }

    /// The resolved format's vocabulary name (`to_markdown`'s spelling):
    /// the entry's provenance marker — on an office row it is what marks
    /// `images: []` as "not served here" (embedded-image placements for XML
    /// OOXML come from `document_images`) rather than "no images".
    #[getter]
    fn format(&self) -> &str {
        &self.inner.format
    }

    /// The page's declared render box (the `page_geometry` entry): `None`
    /// where the page's box cannot be read or declares no positive
    /// extent — images are still enumerated so bytes are not dropped for
    /// a frame reason, with their `bbox` set to `None`.
    #[getter]
    fn geometry(&self) -> Option<PageGeometry> {
        self.inner.geometry.map(|box_| PageGeometry {
            inner: documents_impl::PageGeometry::from_page_box(box_),
        })
    }

    /// The page's images, paint order — the same order `page_layout`'s
    /// `images` lists (same enumeration, same transform). Each access
    /// materializes a fresh list of fresh native objects, each holding a
    /// shared handle to the entry the call already built: the entries ride
    /// one extraction, so a caller retaining one image never retains the
    /// page's other images, and the byte getters below still COPY into a
    /// fresh Python `bytes` (never alias).
    #[getter]
    fn images(&self) -> Vec<PageImageEntry> {
        self.inner
            .images
            .iter()
            .map(|entry| PageImageEntry {
                inner: Arc::clone(entry),
            })
            .collect()
    }

    /// Structural equality (all four fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        // the capped list renderer: a page can carry hundreds of images
        format!(
            "PageImagesData(page_index={}, format={:?}, geometry={}, images={})",
            self.inner.page_index,
            self.inner.format,
            match &self.inner.geometry {
                Some(box_) =>
                    page_geometry_repr(&documents_impl::PageGeometry::from_page_box(*box_)),
                None => "None".to_string(),
            },
            structure_list_repr(&self.inner.images, |entry| image_entry_repr(entry)),
        )
    }
}

/// The `PageImagesData.images` element's repr: the entry's own Python
/// shape (the repr law — never the Rust Debug).
fn image_entry_repr(entry: &SharedImageEntry) -> String {
    format!(
        "PageImageEntry(bbox={}, width_px={}, height_px={}, rotation_degrees={}, \
         paint_order={}, color_space={:?}, color_space_declared={}, indexed_base={}, \
         bits_per_component={}, byte_size_compressed={}, filters={}, is_inline={}, data={})",
        match entry.bbox {
            Some(bbox) => format!("{bbox:?}"),
            None => "None".to_string(),
        },
        entry.width_px,
        entry.height_px,
        entry.rotation_degrees,
        entry.paint_order,
        entry.color_space,
        entry.color_space_declared,
        match &entry.indexed_base {
            Some(base) => format!("Some({base:?})"),
            None => "None".to_string(),
        },
        entry.bits_per_component,
        entry.byte_size_compressed,
        // the chain is file-controlled (`/Filter` array, raw names kept), so
        // both the list and its entries are bounded previews
        structure_list_repr(&entry.filters, |name| text_preview_repr(name)),
        entry.is_inline,
        image_bytes_repr(&entry.data),
    )
}

/// The `PageImageEntry.data` repr: the ImageBytes' own Python shape (the
/// four-arm sum, each arm's fields as the getters return them).
fn image_bytes_repr(data: &tors::pdf_impl::ImageBytes) -> String {
    use tors::pdf_impl::{ContainerFormat, ImageBytes as IB};
    match data {
        IB::NotRequested => "ImageBytes(kind='not_requested')".to_string(),
        IB::Container { bytes, container } => format!(
            "ImageBytes(kind='container', bytes=<{} bytes>, container={:?})",
            bytes.len(),
            match container {
                ContainerFormat::Jpeg => "jpeg",
                ContainerFormat::Jp2 => "jp2",
                ContainerFormat::J2kCodestream => "j2k_codestream",
            }
        ),
        IB::Raw {
            pixels,
            width_px,
            height_px,
            components,
            bits_per_component,
            pixel_format,
            samples_are_raw,
            decode_folded_in,
            icc,
            ccitt,
        } => format!(
            "ImageBytes(kind='raw', pixels=<{} bytes>, width_px={}, height_px={}, \
             components={}, bpc={}, pixel_format={:?}, samples_are_raw={}, \
             decode_folded_in={}, icc={}, ccitt={})",
            pixels.len(),
            width_px,
            height_px,
            components,
            bits_per_component,
            match pixel_format {
                tors::pdf_impl::PixelFormat::RGB => "rgb",
                tors::pdf_impl::PixelFormat::Grayscale => "grayscale",
                tors::pdf_impl::PixelFormat::CMYK => "cmyk",
            },
            samples_are_raw,
            decode_folded_in,
            icc,
            match ccitt {
                Some(params) => format!(
                    "(k={}, columns={}, rows={}, black_is_1={}, end_of_line={}, \
                     encoded_byte_align={}, end_of_block={})",
                    params.k,
                    params.columns,
                    params.rows.map_or("None".to_string(), |r| r.to_string()),
                    params.black_is_1,
                    params.end_of_line,
                    params.encoded_byte_align,
                    params.end_of_block
                ),
                None => "None".to_string(),
            }
        ),
        IB::Error(error) => match error {
            tors::pdf_impl::ImageDataError::Decode(message) => {
                format!(
                    "ImageBytes(kind='error', error_kind='decode', message={})",
                    text_preview_repr(message)
                )
            }
            tors::pdf_impl::ImageDataError::Unsupported(message) => {
                format!(
                    "ImageBytes(kind='error', error_kind='unsupported', message={})",
                    text_preview_repr(message)
                )
            }
            tors::pdf_impl::ImageDataError::SizeCap {
                scope,
                limit_bytes,
                needed_bytes,
            } => format!(
                "ImageBytes(kind='error', error_kind='size_cap', scope={:?}, \
                 limit_bytes={}, needed_bytes={})",
                match scope {
                    tors::pdf_impl::CapScope::Image => "image",
                    tors::pdf_impl::CapScope::Call => "call",
                },
                limit_bytes,
                needed_bytes
            ),
        },
    }
}

/// One image ([`PageImagesData.images`]): the handle's evidence always,
/// the bytes only under opt-in decode.
///
/// Exposed DIRECTLY; `==` is structural (all thirteen fields).
#[pyclass(module = "_tors_documents")]
pub struct PageImageEntry {
    inner: Arc<SharedImageEntry>,
}

#[pymethods]
impl PageImageEntry {
    /// The image's axis-aligned box, `(x, y, w, h)`: points, bottom-left
    /// origin of the page's render space — the same mapped box
    /// `page_layout`'s `ImageBox` carries. `None` when the page has no
    /// usable frame to map into — the box cannot be read, or it declares
    /// a degenerate (zero/non-finite) extent (image bytes are still
    /// served either way; only the box is frame-gated).
    #[getter]
    fn bbox(&self) -> Option<(f32, f32, f32, f32)> {
        self.inner.bbox
    }

    /// The image's pixel width (the DICTIONARY's /Width — the decoded
    /// buffer's own dims ride `data`).
    #[getter]
    fn width_px(&self) -> u32 {
        self.inner.width_px
    }

    /// The image's pixel height (the dictionary's).
    #[getter]
    fn height_px(&self) -> u32 {
        self.inner.height_px
    }

    /// The CTM's rotation angle in degrees, `atan2`-normalized to
    /// [0, 360) — evidence, not an instruction.
    #[getter]
    fn rotation_degrees(&self) -> f32 {
        self.inner.rotation_degrees
    }

    /// Page-local identity/z-order: the index among the page's painted
    /// images, in content-stream order — pairs with `page_layout`'s
    /// `images[paint_order]` (separate opens: a changed file between the
    /// calls breaks the pairing).
    #[getter]
    fn paint_order(&self) -> u32 {
        self.inner.paint_order
    }

    /// The resolved color space, spelled: `"DeviceGray" | "DeviceRGB" |
    /// "DeviceCMYK" | "Indexed" | "CalGray" | "CalRGB" | "Lab" |
    /// "ICCBased(n)" | "Separation" | "DeviceN" | "Pattern"`.
    #[getter]
    fn color_space(&self) -> &str {
        &self.inner.color_space
    }

    /// Whether the resolved color space is engine-verified: the
    /// engine falls back to `DeviceRGB` when a dictionary's /ColorSpace
    /// is absent or unparseable (and decode() then fails on that same
    /// dictionary), so a `DeviceRGB` entry whose decode was not attempted
    /// and successful reads `false` (the guess, marked); true for any
    /// space the fallback cannot produce, and for a decode that
    /// succeeded.
    #[getter]
    fn color_space_declared(&self) -> bool {
        self.inner.color_space_declared
    }

    /// For an Indexed image, the de-indexed base space's name; None
    /// otherwise.
    #[getter]
    fn indexed_base(&self) -> Option<&str> {
        self.inner.indexed_base.as_deref()
    }

    /// /BitsPerComponent — the dictionary's value; the decoded
    /// buffer's own depth rides `data` (a consumer computing a stride
    /// from this field's 16 would read an 8-byte buffer).
    #[getter]
    fn bits_per_component(&self) -> u8 {
        self.inner.bits_per_component
    }

    /// /Length — the compressed stream's size in bytes (an inline
    /// image's: the stored bytes between ID/EI).
    #[getter]
    fn byte_size_compressed(&self) -> u64 {
        self.inner.byte_size_compressed
    }

    /// The filter chain, outermost first, spelled (`"FlateDecode"`, …);
    /// an unlisted filter keeps its raw PDF name.
    #[getter]
    fn filters(&self) -> Vec<&str> {
        self.inner.filters.iter().map(AsRef::as_ref).collect()
    }

    /// Inline (BI/ID/EI) vs an XObject Do.
    #[getter]
    fn is_inline(&self) -> bool {
        self.inner.is_inline
    }

    /// The decode result — the always-present four-arm sum:
    /// `kind` is `"not_requested" | "container" | "raw" | "error"` and
    /// every other getter is None unless `kind` names it. A fresh native
    /// object per access over the extraction's own shared handle (a handle
    /// clone, never a payload copy); the byte getters below COPY into a
    /// fresh Python `bytes`, they do not alias.
    #[getter]
    fn data(&self) -> ImageBytes {
        ImageBytes {
            inner: Arc::clone(&self.inner.data),
        }
    }

    /// Structural equality (all thirteen fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        image_entry_repr(&self.inner)
    }
}

/// The opt-in decode result ([`PageImageEntry.data`]): the always-present
/// four-arm sum. `kind` discriminates (`"not_requested" | "container" |
/// "raw" | "error"`); every arm getter is None unless `kind` names it —
/// "no bytes" is never two different things.
///
/// Exposed DIRECTLY; `==` is structural (the whole arm).
#[pyclass(module = "_tors_documents")]
pub struct ImageBytes {
    inner: Arc<tors::pdf_impl::ImageBytes>,
}

#[pymethods]
impl ImageBytes {
    /// The arm: `"not_requested"` (no decode asked, or a containers-only
    /// selection left this image out — the entry's `filters` say which),
    /// `"container"` (the container bytes: the engine's decode()
    /// passthrough — decryption included; `"jp2"`/`"j2k_codestream"` for
    /// a bare JPX stream), `"raw"` (decoded samples that describe
    /// themselves), or `"error"` (a typed refusal: decode, unsupported,
    /// or size cap).
    #[getter]
    fn kind(&self) -> &str {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::NotRequested => "not_requested",
            IB::Container { .. } => "container",
            IB::Raw { .. } => "raw",
            IB::Error(_) => "error",
        }
    }

    /// The container bytes — None unless `kind == "container"`.
    /// Each access COPIES the bytes into a fresh Python object (no
    /// aliasing, no caching: the getters are pure functions of the arm,
    /// and a caller mutating the returned `bytes` can never reach the
    /// entry). `PyBytes::new` is that single copy — no intermediate Rust
    /// buffer is materialized.
    #[getter]
    fn bytes<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Container { bytes, .. } => Some(PyBytes::new(py, bytes)),
            _ => None,
        }
    }

    /// What the container bytes are: `"jpeg" | "jp2" |
    /// "j2k_codestream"` — None unless `kind == "container"`.
    #[getter]
    fn container(&self) -> Option<&'static str> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Container {
                container: tors::pdf_impl::ContainerFormat::Jpeg,
                ..
            } => Some("jpeg"),
            IB::Container {
                container: tors::pdf_impl::ContainerFormat::Jp2,
                ..
            } => Some("jp2"),
            IB::Container {
                container: tors::pdf_impl::ContainerFormat::J2kCodestream,
                ..
            } => Some("j2k_codestream"),
            _ => None,
        }
    }

    /// The sample bytes — None unless `kind == "raw"`. Each access
    /// COPIES the pixels into a fresh Python object (no aliasing, no
    /// caching: the `bytes` getter's copy law), through that same single
    /// `PyBytes::new` copy.
    #[getter]
    fn pixels<'py>(&self, py: Python<'py>) -> Option<Bound<'py, PyBytes>> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Raw { pixels, .. } => Some(PyBytes::new(py, pixels)),
            _ => None,
        }
    }

    /// The decoded buffer's width — None unless `kind == "raw"`.
    #[getter]
    fn width_px(&self) -> Option<u32> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Raw { width_px, .. } => Some(*width_px),
            _ => None,
        }
    }

    /// The decoded buffer's height — None unless `kind == "raw"`.
    #[getter]
    fn height_px(&self) -> Option<u32> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Raw { height_px, .. } => Some(*height_px),
            _ => None,
        }
    }

    /// The decoded buffer's component count (the Indexed case names the
    /// base's — the expansion's stride; the engine's `DeviceN` answer is
    /// its parser's flat 4 even when the real ink count differs — the
    /// buffer LENGTH is the truth there) — None unless `kind == "raw"`.
    #[getter]
    fn components(&self) -> Option<u8> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Raw { components, .. } => Some(*components),
            _ => None,
        }
    }

    /// The decoded buffer's bits per component (8 whenever a transform
    /// rewrote the samples; the dictionary's own value when the buffer
    /// stayed packed — CCITT, Lab, a non-1/3/4-component space) — None
    /// unless `kind == "raw"`.
    #[getter]
    fn bpc(&self) -> Option<u8> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Raw {
                bits_per_component, ..
            } => Some(*bits_per_component),
            _ => None,
        }
    }

    /// The engine's display tag for the buffer: `"rgb" | "grayscale" |
    /// "cmyk"` — a 1/3/4-byte tag that can disagree with the actual stride
    /// (e.g. Lab → `"rgb"` over Lab samples; `ICCBased(2)` → `"rgb"` over
    /// a packed 2-component buffer): `components`/`bpc` are the true
    /// stride. None unless `kind == "raw"`.
    #[getter]
    fn pixel_format(&self) -> Option<&'static str> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Raw {
                pixel_format: tors::pdf_impl::PixelFormat::RGB,
                ..
            } => Some("rgb"),
            IB::Raw {
                pixel_format: tors::pdf_impl::PixelFormat::Grayscale,
                ..
            } => Some("grayscale"),
            IB::Raw {
                pixel_format: tors::pdf_impl::PixelFormat::CMYK,
                ..
            } => Some("cmyk"),
            _ => None,
        }
    }

    /// Whether the samples are still the values the image dictionary's
    /// own entries are expressed in — `True` is the common case (an
    /// 8-bpc image with no non-default /Decode in a 1/3/4-component
    /// space keeps it; it means "nothing transformed this buffer", never
    /// "undecoded"). None unless `kind == "raw"`.
    #[getter]
    fn samples_are_raw(&self) -> Option<bool> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Raw {
                samples_are_raw, ..
            } => Some(*samples_are_raw),
            _ => None,
        }
    }

    /// Whether a non-default `/Decode` array is already mapped into the
    /// samples — strictly narrower than `!samples_are_raw`: a consumer
    /// that applies `/Decode` itself (separation-plate routing) must read
    /// this one. None unless `kind == "raw"`.
    #[getter]
    fn decode_folded_in(&self) -> Option<bool> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Raw {
                decode_folded_in, ..
            } => Some(*decode_folded_in),
            _ => None,
        }
    }

    /// Whether an ICC profile rode the decode — flag-only: the profile's
    /// bytes are deliberately not carried (they can be hundreds of KiB
    /// and are shared per document); the space is named by the entry's
    /// `color_space`/`indexed_base`. None unless `kind == "raw"`.
    #[getter]
    fn icc(&self) -> Option<bool> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Raw { icc, .. } => Some(*icc),
            _ => None,
        }
    }

    /// The CCITT parameters the packed codestream cannot be decoded
    /// without (the packed stream is served verbatim — the consumer has
    /// no PDF to read `/DecodeParms` from): the tuple `(k, columns, rows,
    /// black_is_1, end_of_line, encoded_byte_align, end_of_block)` — all
    /// seven fields the engine carries; `rows` is None when undeclared.
    /// None for every non-CCITT image and unless `kind == "raw"`.
    #[getter]
    #[expect(
        clippy::type_complexity,
        reason = "the seven CCITT decode parameters are returned as one flat Python tuple"
    )]
    fn ccitt(&self) -> Option<(i64, u32, Option<u32>, bool, bool, bool, bool)> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Raw {
                ccitt: Some(params),
                ..
            } => Some((
                params.k,
                params.columns,
                params.rows,
                params.black_is_1,
                params.end_of_line,
                params.encoded_byte_align,
                params.end_of_block,
            )),
            _ => None,
        }
    }

    /// Why the decode failed: `"decode"` (the engine's decode() failed —
    /// the message is its Display), `"unsupported"` (a filter this build
    /// cannot decode — retrying cannot fix it; the message is the
    /// engine's feature-naming string verbatim on the shipped build), or
    /// `"size_cap"` (this seam's ceiling — the chain-aware estimate
    /// refuses before decoding, while an actual-byte ceiling refuses
    /// after decode and before serving/cloning; see `scope`). None
    /// unless `kind == "error"`.
    #[getter]
    fn error_kind(&self) -> Option<&'static str> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Error(tors::pdf_impl::ImageDataError::Decode(_)) => Some("decode"),
            IB::Error(tors::pdf_impl::ImageDataError::Unsupported(_)) => Some("unsupported"),
            IB::Error(tors::pdf_impl::ImageDataError::SizeCap { .. }) => Some("size_cap"),
            _ => None,
        }
    }

    /// The failure's message (the engine's own text, or the composed
    /// refusal for an encrypted image whose container cannot be served) —
    /// None unless `kind == "error"`. The size-cap message names its
    /// scope (image vs. call).
    #[getter]
    fn message(&self) -> Option<&str> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Error(tors::pdf_impl::ImageDataError::Decode(message))
            | IB::Error(tors::pdf_impl::ImageDataError::Unsupported(message)) => {
                Some(message.as_str())
            }
            IB::Error(tors::pdf_impl::ImageDataError::SizeCap {
                scope: tors::pdf_impl::CapScope::Image,
                ..
            }) => Some(
                "the image's decoded size exceeded the per-image ceiling \
                 (the caps bind on actual bytes)",
            ),
            IB::Error(tors::pdf_impl::ImageDataError::SizeCap {
                scope: tors::pdf_impl::CapScope::Call,
                ..
            }) => Some(
                "serving this image would push the call past the cumulative \
                 decode budget (the caps bind on actual bytes)",
            ),
            _ => None,
        }
    }

    /// Which ceiling fired: `"image"` (the image's own estimate or actual
    /// size over the per-image cap) or `"call"` (the cumulative budget the
    /// image would push past) — None unless `kind == "error"` AND
    /// `error_kind == "size_cap"`.
    #[getter]
    fn scope(&self) -> Option<&'static str> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Error(tors::pdf_impl::ImageDataError::SizeCap {
                scope: tors::pdf_impl::CapScope::Image,
                ..
            }) => Some("image"),
            IB::Error(tors::pdf_impl::ImageDataError::SizeCap {
                scope: tors::pdf_impl::CapScope::Call,
                ..
            }) => Some("call"),
            _ => None,
        }
    }

    /// The ceiling that fired, in bytes: the per-image cap (the default
    /// 256 MiB or the `max_image_bytes=` override) for `scope ==
    /// "image"`, the 512 MiB per-call budget for `scope == "call"` —
    /// None unless `error_kind == "size_cap"`.
    #[getter]
    fn limit_bytes(&self) -> Option<u64> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Error(tors::pdf_impl::ImageDataError::SizeCap { limit_bytes, .. }) => {
                Some(*limit_bytes)
            }
            _ => None,
        }
    }

    /// The bytes the work needed: the image's own estimate OR ACTUAL
    /// size (whichever check fired) for `scope == "image"`, the call's
    /// cumulative total had the image been served for `scope == "call"`
    /// — None unless `error_kind == "size_cap"`.
    #[getter]
    fn needed_bytes(&self) -> Option<u64> {
        use tors::pdf_impl::ImageBytes as IB;
        match &*self.inner {
            IB::Error(tors::pdf_impl::ImageDataError::SizeCap { needed_bytes, .. }) => {
                Some(*needed_bytes)
            }
            _ => None,
        }
    }

    /// Structural equality (the whole arm).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        image_bytes_repr(&self.inner)
    }
}

/// One `page_text_chars` entry: the page's chars from the cached span
/// parse, reading order.
///
/// Exposed DIRECTLY; `==` is structural (the four fields).
#[pyclass(module = "_tors_documents")]
pub struct PageCharsData {
    inner: Arc<SharedPageCharsData>,
}

#[pymethods]
impl PageCharsData {
    /// The 0-based page this entry describes — mandatory on every entry,
    /// because the `pages=` normalization reorders.
    #[getter]
    fn page_index(&self) -> usize {
        self.inner.page_index
    }

    /// The resolved format's vocabulary name (`to_markdown`'s spelling):
    /// the entry's provenance marker — on an office row `chars: []` is
    /// the per-format capability statement (chars are PDF-only in v1),
    /// not "no text".
    #[getter]
    fn format(&self) -> &str {
        &self.inner.format
    }

    /// The page's declared render box (the `page_geometry` entry): `None`
    /// where the page's box cannot be read or declares no positive
    /// extent — then `chars` is empty too (no frame to map into).
    #[getter]
    fn geometry(&self) -> Option<PageGeometry> {
        self.inner.geometry.map(|box_| PageGeometry {
            inner: documents_impl::PageGeometry::from_page_box(box_),
        })
    }

    /// The page's chars, reading order (span order × in-span order).
    #[getter]
    fn chars(&self) -> Vec<TextChar> {
        self.inner
            .chars
            .iter()
            .map(|c| TextChar { inner: c.clone() })
            .collect()
    }

    /// Structural equality (all four fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        // the capped list renderer (an uncapped repr printed every char
        // of the page — a 4,288-char page repr'd 511,468 chars)
        format!(
            "PageCharsData(page_index={}, format={:?}, geometry={}, chars={})",
            self.inner.page_index,
            self.inner.format,
            match &self.inner.geometry {
                Some(box_) =>
                    page_geometry_repr(&documents_impl::PageGeometry::from_page_box(*box_,)),
                None => "None".to_string(),
            },
            structure_list_repr(&self.inner.chars, text_char_repr),
        )
    }
}

/// The `PageCharsData.chars` element's repr (the repr law).
fn text_char_repr(ch: &tors::pdf_impl::TextCharBox) -> String {
    format!(
        "TextChar(char={:?}, bbox={:?}, span_index={}, index_in_span={}, wmode={}, x_measured={})",
        ch.ch, ch.bbox, ch.span_index, ch.index_in_span, ch.wmode, ch.x_measured,
    )
}

/// One character ([`PageCharsData.chars`]): the advance box from the
/// baseline, in the page's render space — the per-char extension of the
/// span surface's em-box law.
///
/// Exposed DIRECTLY; `==` is structural (all six fields).
#[pyclass(module = "_tors_documents")]
pub struct TextChar {
    inner: tors::pdf_impl::TextCharBox,
}

#[pymethods]
impl TextChar {
    /// The character (one Unicode scalar — Python string indices are
    /// code points, so `spans[s].text[i:j]` slicing aligns with
    /// `index_in_span`).
    #[getter]
    fn char(&self) -> char {
        self.inner.ch
    }

    /// `(x, y, w, h)`: points, bottom-left origin of the page's render
    /// space; **y is the BASELINE** — the box extends one font-size
    /// upward (the em-box law; descenders hang BELOW the box's bottom
    /// edge), h is the span's font size, w the char's advance. Boxes are
    /// unclipped; the page box is the consumer's clip.
    #[getter]
    fn bbox(&self) -> (f32, f32, f32, f32) {
        self.inner.bbox
    }

    /// The owning span's index in `page_layout`'s `spans` list for this
    /// page — the join law makes `"".join(chars' char)` ==
    /// `spans[span_index].text` EXACTLY.
    #[getter]
    fn span_index(&self) -> usize {
        self.inner.span_index
    }

    /// The char's index WITHIN its span, in code points — chars
    /// `[i, j)` of span s ground the substring `spans[s].text[i:j]`
    /// (their union box). The WHOLE-span box is the span's own mapped
    /// box, never the char union.
    #[getter]
    fn index_in_span(&self) -> usize {
        self.inner.index_in_span
    }

    /// The span's writing mode: 0 horizontal, 1 vertical. The WMode-1
    /// honesty field — a vertical run's char boxes are the engine's
    /// flattened fiction (displaced one advance LEFT of their origins,
    /// stacked along x, measured): a consumer may not pretend
    /// `wmode == 1` chars are highlight-able.
    #[getter]
    fn wmode(&self) -> u8 {
        self.inner.wmode
    }

    /// How the char's x was derived — SPAN-CONSTANT (pinned): `true` =
    /// the engine's measured origins (drift ≈ the 0.5 pt tolerance +
    /// sub-point interpolation); `false` = the prefix-sum/uniform arm
    /// (the TJ-kerning drift class — the engine folds Tc/Tw/Tz/TJ into
    /// the widths, so measured drift on every probe fixture is 0.000;
    /// the analytic bound is `|Σ TJ adjustments before i| ×
    /// font_size/1000` pt). A highlight box built from `x_measured:
    /// false` chars is APPROXIMATE.
    #[getter]
    fn x_measured(&self) -> bool {
        self.inner.x_measured
    }

    /// Structural equality (all six fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        text_char_repr(&self.inner)
    }
}

/// `tors.documents.document_structure(path, data=None, format=None,
/// backend=None, max_bytes=None, max_cell_chars=None) -> DocumentStructure`: or
/// `document_structure(data=...)`: one report whose resolved `format`
/// discriminates and whose `payload` is exactly one of the nine
/// per-format structures:
///
/// - **docx** (`DocxStructure`): the body's blocks in document order from
///   the office_oxide RAW layer — headings (`level` clamped 1..=6 plus
///   the raw 0-based `outline_level`; the ladder is direct
///   `w:outlineLvl` → the stylesheet's basedOn chain → the Heading1..9
///   style-ID convention → the style-NAME convention), list state from
///   the EFFECTIVE properties (style-carried `numPr` included), the
///   block's visible text (hidden runs resolved, breaks/tabs, text-box
///   prose recursed, form fields), tables (grid verbatim, gridSpan- and
///   vMerge-derived spans, `tblCaption`), hyperlinks (href/anchor split),
///   real pictures (rid + extension + declared extents ÷ 12700), the
///   section partition (`section_breaks` + the count law), note counts,
///   and `unreadable_parts`.
/// - **xlsx** (`XlsxStructure`): the worksheets (hidden and macro sheets
///   served, each carrying its own name and state), the workbook's
///   chart/dialog sheet names, the declared workbook tabs in
///   `xl/workbook.xml` order (each a declared name plus `kind`: `worksheet |
///   macro | chart | dialog | unreadable | unknown`), the used range
///   COMPUTED from the parsed cells (styled-empty cells included; the
///   declared `<dimension>` rides beside it for provenance), the cells with
///   values AS THE FILE STATES
///   THEM (`type`-discriminated bool | float | str | None, shared strings
///   dereferenced and bounded at the per-field text cap), numeric temporal
///   number formats decoded to strict ISO-8601 with `raw_serial` and format
///   provenance, formula text + cached value both labeled, merged ranges, sheet
///   hyperlinks (href/anchor split), comments, defined names,
///   `unreadable_sheets`, and `unreadable_parts`.
/// - **pptx** (`PptxStructure`): the deck's slides in presentation order from
///   the office_oxide RAW layer — each slide's index, name, `hidden` flag,
///   and `damage`; its shapes flattened iteratively in preorder (`parent` is
///   always `< index`) with the closed `kind` vocabulary (`shape | picture |
///   group | table | graphic | connector | ole_object`), each with its
///   text-body paragraphs (`kind`, `level`, `text`, the declared bullet as
///   `list_format`/`start_number`/`marker`, and the runs' hyperlinks), alt
///   text, placeholder role and index, click-action link, table (rows/cols,
///   header flags, cells with spans and merge flags), and picture metadata
///   (relationship id, format, and a linked picture's target — never bytes);
///   speaker notes as paragraphs; slide comments with their resolved author;
///   `has_macros`; and `unreadable_parts`.
/// - **odt** (`OdtStructure`), **ods** (`OdsStructure`), **odp**
///   (`OdpStructure`): this crate's own streaming `content.xml` reader —
///   the text body's blocks (headings with their declared outline level and
///   style name, paragraphs, list containers and items with their nesting
///   depth, tables, frames, groups), footnote/endnote/comment bodies,
///   hyperlinks, and metadata-only image references for odt; the sheets with
///   typed values as the file states them, formulas, spans, covered cells,
///   header rows, and a grid extent trailing empty filler repeats never grow
///   for ods; and the pages with their frame blocks, speaker notes, and
///   comments for odp. `has_macros` is deliberately absent on these rows:
///   the standalone fail-closed `has_macros()` check is the single security
///   authority.
/// - **html** (`HtmlStructure`): the conversion lane's own parse run once
///   with the structure collector on (no second parser, no second
///   opinion): the flat node array (parents precede children), the NINE
///   reachable kinds, heading `id` attributes, link annotations with byte
///   ranges and url/title, table grids with row/col/spans/header cells —
///   the conversion output is discarded; the surface returns structure
///   only.
/// - **msg** (`MsgStructure`): the crate's own MS-OXMSG reader — the
///   sender and the To/Cc/Bcc recipients (an SMTP address preferred over
///   an X.500 DN, the directory named by `address_type`), subject,
///   message class, internet message id, in-reply-to, `sent_at` and
///   `received_at` kept apart, and every body part raw (`body_format`
///   names the part the property table selects; `body_html` is untrusted
///   raw email HTML and is `None` for an MS-OXRTFEX `\fromhtml1` message,
///   which V1 does not de-encapsulate).
///   Attachments are metadata only — name, MIME type, content id, the
///   declared payload size, method, inline flag — and a by-value payload
///   is never opened. Independent metadata losses (an unassigned
///   codepage, an unrepresentable timestamp, a missing value or payload
///   stream, a recipient without a usable type, a non-storage root entry
///   carrying a collection prefix, or a declared collection count above
///   the storages found) are reported in `unreadable_parts` (capped at
///   32), while `entries_truncated` records
///   a recipient, attachment, or loss-list truncation; a resource-safety
///   refusal fails the call instead of truncating.
/// - **vtt** (`VttStructure`, for both WebVTT and SRT): the unified
///   transcript payload: timed `cues` (`index`, verbatim `cue_id`,
///   `start_ms`/`end_ms`, distinct `<v>` `speakers`, semantic `text`),
///   an optional WebVTT `header`, WebVTT `NOTE` bodies in `notes`, and
///   bounded `unreadable_parts` diagnostics for skipped malformed blocks,
///   stray non-cue blocks, and cues past the 64-entry nesting limit; the
///   wire format is on `report.format`, never duplicated in the payload.
///   Overlaps, nonmonotonic starts, zero-duration and inverted cues are
///   preserved verbatim without diagnostics; a valid zero-cue WebVTT's
///   report succeeds with `cues = []`, while an empty or cue-less SRT
///   fails closed with `ValueError`.
///
/// Entries carry container anchors, never boxes — no coordinates anywhere
/// (a docx section index, a cell reference, a node id: those are the
/// anchors; a caller wanting office/PDF coordinates is on
/// page_geometry/page_tables/page_layout).
///
/// `backend` names the engine lane: `"auto"` is the default and `"oxide"`
/// is identical on the served office rows (the structure lane is a
/// property of the format). The refused formats refuse on EVERY backend —
/// a format-level `ValueError` ("document_structure cannot serve …")
/// fired before the backend check, so `(pdf, anydoc)` answers the pdf
/// refusal, never an anydoc-template message whose "use backend='auto'"
/// tail would be a lie: pdf (its answer is already geometry + tables),
/// doc/xls/ppt (office_oxide's converter-internal IR is not a raw layer),
/// and
/// rtf/epub/csv (no parse tree anywhere — the format converts
/// fine; "no structure surface", never "unreadable"). The served office
/// rows refuse `backend="anydoc"` as a capability (`ValueError`);
/// odt/ods/odp are served by this crate's own reader on `backend="auto"` only
/// (`backend="oxide"` is conversion's `UnsupportedBackend` refusal because
/// office_oxide cannot read ODF, while `backend="anydoc"` is a capability
/// refusal because anydoc's ODF lane serves whole-document markdown only);
/// html's and msg's forced backends are conversion's own
/// `UnsupportedBackend` pair, byte-identical; vtt/srt are served by the
/// native transcript parser on `backend="auto"` only (`backend="oxide"`
/// and `backend="anydoc"` are conversion's `UnsupportedBackend` pair).
///
/// `format` names the format explicitly (extension spelling, no dot,
/// case-insensitive; the container aliases `docm`/`xlsm` resolve onto
/// their served bases, and `webvtt` is an accepted alias for `vtt`).
/// The explicit name is trusted and NEVER re-sniffed
/// — the conversion lane's own precedence, so `format="html"` on docx
/// bytes is the html lane's own binary-input refusal, and the fix-it is
/// `sniff()`. The one container-dependent name is the Excel kind's OLE
/// case: an OLE container under the Excel kind is a legacy xls workbook
/// OR an encrypted xlsx package (both CFB, indistinguishable without a
/// full legacy parse) and refuses with the union message naming both.
///
/// There is NO `password=` parameter: no served format accepts one (the
/// engines are office_oxide's raw readers, the html collector, and the msg
/// reader; an encrypted OOXML package is a typed engine `ValueError`, and a
/// PDF refuses first). The core's `StructureOptions` has no password field
/// either.
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`):
/// an explicit budget binds pre-read exactly as on every other entry
/// point, and `None` keeps the 32 MiB default ceiling on every served row
/// (the office legs' audit-and-ceiling pairing and the html lane's
/// — the conversion lane's ~23× measured amplification is a LOWER bound
/// for the structure lane, which also holds the node array). Zero is
/// refused core-side, sequenced after the capability refusal. The
/// office/html entry cap is separate and honest: [`MAX_STRUCTURE_ENTRIES`]
/// — 200,000 — bounds their entry lists in document order as ONE RUNNING
/// BUDGET that counts every materialized entry object: docx blocks, nested
/// tables, cells, links, images, section breaks, and reported
/// footnote/endnote/comment counts; xlsx metadata entries
/// (worksheets, chartsheets, tabs, unreadable sheets, unreadable parts,
/// defined names, merged cells, hyperlinks, comments) AND cells; pptx slides,
/// shapes,
/// paragraphs, tables, cells, links, images, comments, notes, and unreadable
/// parts; ODF blocks, tables and their cells, links, images, note/comment
/// bodies, sheets, slides, and unreadable parts; html nodes AND their grid
/// cells, with
/// `entries_truncated` on the affected payload (XLSX marshals metadata in
/// Phase 1 before cells in Phase 2, so normal-sized metadata survives
/// cell-count truncation while hostile metadata counts stay bounded) — a
/// marshalling bound, never a refusal. The msg row's own caps are 2,048
/// recipients, 2,048 attachments, and 32 unreadable parts.
///
/// `max_cell_chars` bounds each emitted file-controlled variable-length
/// xlsx text field (worksheet names, declared dimensions, worksheet
/// damage
/// notices, merged-cell ranges, tab names, chartsheet names,
/// unreadable-sheet names, and unreadable-part names, defined
/// name/value/sheet names, hyperlink
/// cell_ref/href/anchor/tooltips, comment cell_ref/authors/text, cell
/// string/error values, and cell formulas), in Unicode scalar values: `None`
/// applies the 32,768 default (one above
/// Excel's documented 32,767-character in-cell limit), a positive `int`
/// overrides it. The cap is applied on UTF-8 codepoint boundaries with no
/// ellipsis, reported per item in `XlsxCell.value_truncated` /
/// `XlsxCell.formula_truncated` / `XlsxComment.text_truncated` /
/// `XlsxDefinedName.text_truncated` / `XlsxHyperlink.text_truncated`; all
/// file-controlled variable-length text across the payload (including
/// per-cell `number_format` codes) additionally stays inside a 64 MiB
/// cumulative emitted-text budget (metadata first, then cells; a repeated
/// shared string is interned once and capped once, and charged per
/// referencing cell), and either bound sets `XlsxStructure.text_truncated`.
/// On xlsx, decoded ISO-8601 temporal values are bounded by construction and
/// never cut; on ods, `date`/`time` values are declared typed strings
/// (`OdfCell.value` is `str`), so the same cap applies to every typed string
/// value (including `date`/`time`) and formula (`OdfCell.value_truncated` /
/// `formula_truncated`), never to its prose `text`. A `bool`/non-`int` is a
/// `TypeError`, a non-positive value a
/// `ValueError`, and a non-`None` value on a docx, pptx, odt, odp, html,
/// msg, vtt, or srt row a `ValueError` (the knob serves xlsx and ods; it
/// is never silently ignored). Both
/// option refusals are sequenced after the capability refusal, like
/// `max_bytes`; zero is refused core-side.
///
/// Errors: `OSError` for a missing/unreadable file — but NEVER for a
/// call the name already refused: an explicit `format=` naming a
/// non-Excel kind decides the refusal from the name alone and touches
/// no filesystem (a chmod-000/directory/missing path answers the format
/// refusal, its OSError never fires); `ValueError` for
/// bytes that resolve to no format (`sniff()` is the fix-it), an unknown
/// `format=` name, a bad backend name, every refused format row (binding-side,
/// resolved from `format=`/the 64 KiB prefix alone — or from the ZIP
/// container's own bounded tail directory when that lies past the prefix — so
/// no body read is needed; the 64 KiB format probe runs only when the name
/// alone cannot decide; a positive content-resolve to a refused kind stops at
/// the prefix and refuses), the Excel-OLE union, `backend="anydoc"` on a served office
/// row, an over-budget input, `max_bytes=0`, a malformed/encrypted
/// document, an office container that will not parse or pass the
/// decompression audit, and an over-ceiling input.
///
/// GIL model: the argument marshalling plus the name-only capability
/// phase under the GIL (an explicit non-Excel `format=` consults no bytes
/// and touches no filesystem); the content phase — the bounded 64 KiB
/// prefix on the data= lane (NEVER the full buffer) or the path lane's
/// stat/open/fstat/prefix read, plus one bounded tail-window read when that
/// prefix is a ZIP container whose own directory lies past it — in its own
/// `py.detach`, keeping the opened handle and prefix for the authoritative
/// read (one open, one document read); the read+resolve+structure pass, the shared-view construction it
/// feeds, in a second `py.detach`; then O(1) of native-object
/// construction post-detach (the payload pyclasses are thin getters over
/// binding-private shared views — structural `==` throughout). The html lane
/// parses UNTRUSTED markup with the same
/// engine the conversion pair uses; see docs/documents.md, SECURITY.md.
#[pyfunction(signature = (
    path = None,
    data = None,
    format = None,
    backend = None,
    max_bytes = None,
    max_cell_chars = None,
))]
pub fn document_structure(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    format: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_cell_chars: Option<&Bound<'_, PyAny>>,
) -> PyResult<DocumentStructure> {
    let source = parse_source(path, data, "document_structure")?;
    let format = parse_format(format)?;
    let backend = parse_backend(backend)?;
    // The capability refusal fires HERE — for EVERY backend (the
    // format-level family precedes the backend check; the geometry
    // surfaces' probe is anydoc-only because their refusals are, and
    // this surface's are not). The name-only phase runs under the GIL:
    // an explicit `format=` that resolves to a non-Excel kind consults
    // NO bytes and touches NO filesystem (the path lane's open(2) has no
    // business running when the name decides). Everything else resolves
    // from the content markers in the 64 KiB prefix (data= hands the
    // probe the BOUNDED prefix, never the full buffer) or the name
    // hint's extension — the same precedence the core's resolve runs — in
    // the content phase's own `py.detach`, which also keeps the opened
    // handle and prefix for the read below. The probe resolves a ZIP whose
    // directory lies past the prefix from the file's own tail directory; it
    // defers when a late outer container will not resolve, even if an
    // embedded archive's footer happened to resolve in the prefix (the core's
    // authoritative resolve is the truth).
    let Probe {
        capability,
        file: probed,
    } = probe_source(
        py,
        &source,
        format,
        backend,
        documents_impl::probe_structure_capability_with_container,
    );
    let probed_kind = match capability {
        Ok(kind) => kind,
        Err(refusal) => return Err(document_error(py, refusal)?),
    };
    // There is no password= parameter to parse: no served format
    // accepts one, and `StructureOptions` cannot carry one.
    // The zero value threads through (`parse_max_bytes_on`): the core's
    // sequenced check is this surface's zero refusal.
    let max_bytes = parse_max_bytes_on(max_bytes, ZeroRefusal::CoreSide)?;
    let max_cell_chars = parse_max_cell_chars(max_cell_chars)?;
    if let Some(kind) = probed_kind
        && let Err(refusal) = documents_impl::validate_structure_cell_cap(kind, max_cell_chars)
    {
        return Err(document_error(py, refusal)?);
    }
    let mut structure_options = documents_impl::StructureOptions::default();
    if let Some(limit) = max_bytes {
        structure_options = structure_options.with_max_bytes(limit);
    }
    if let Some(limit) = max_cell_chars {
        structure_options = structure_options.with_max_cell_chars(limit);
    }
    let report = match py.detach(move || {
        let (bytes, hint, resolved) = source
            .into_structure_input(max_bytes, format, backend, probed)
            .map_err(input_document_error)?;
        let format = core_format_for_zero_budget(max_bytes, resolved, format);
        documents_impl::document_structure_cow(
            bytes,
            hint.as_deref(),
            format,
            backend,
            &structure_options,
        )
        .map(|report| DocumentStructure {
            format: report.format,
            payload: SharedStructurePayload::from(report.payload),
        })
    }) {
        Ok(report) => report,
        Err(err) => return Err(document_error(py, err)?),
    };
    // O(1) of native construction here — the shared payload was built in the
    // detached pass above, and the payload pyclasses clone handles only.
    Ok(report)
}

/// The `document_structure` report: the resolved format's vocabulary name
/// and exactly one per-format payload. The payload getter is the ONE
/// discriminating accessor (`isinstance(report.payload, DocxStructure)`
/// narrows); `==` is structural (the whole report).
#[pyclass(module = "_tors_documents")]
pub struct DocumentStructure {
    format: &'static str,
    payload: SharedStructurePayload,
}

#[pymethods]
impl DocumentStructure {
    /// The resolved format's vocabulary name (the `to_markdown` spelling,
    /// the container-aware `xls`/`xlsx` case included): provenance, and
    /// the same spelling the refusals use.
    #[getter]
    fn format(&self) -> &str {
        self.format
    }

    /// The per-format structure: exactly one of `DocxStructure`,
    /// `XlsxStructure`, `PptxStructure`, `OdtStructure`, `OdsStructure`,
    /// `OdpStructure`, `HtmlStructure`, `MsgStructure`, or `VttStructure` —
    /// narrow with `isinstance`. A fresh native object per access over the
    /// report's own shared payload (a handle clone, never a payload copy),
    /// structurally equal to its siblings.
    #[getter]
    fn payload(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match &self.payload {
            SharedStructurePayload::Docx(inner) => Ok(Py::new(
                py,
                DocxStructure {
                    inner: Arc::clone(inner),
                },
            )?
            .into_any()),
            SharedStructurePayload::Xlsx(inner) => Ok(Py::new(
                py,
                XlsxStructure {
                    inner: Arc::clone(inner),
                },
            )?
            .into_any()),
            SharedStructurePayload::Pptx(inner) => Ok(Py::new(
                py,
                PptxStructure {
                    inner: Arc::clone(inner),
                },
            )?
            .into_any()),
            SharedStructurePayload::Odt(inner) => Ok(Py::new(
                py,
                OdtStructure {
                    inner: Arc::clone(inner),
                },
            )?
            .into_any()),
            SharedStructurePayload::Ods(inner) => Ok(Py::new(
                py,
                OdsStructure {
                    inner: Arc::clone(inner),
                },
            )?
            .into_any()),
            SharedStructurePayload::Odp(inner) => Ok(Py::new(
                py,
                OdpStructure {
                    inner: Arc::clone(inner),
                },
            )?
            .into_any()),
            SharedStructurePayload::Html(inner) => Ok(Py::new(
                py,
                HtmlStructure {
                    inner: Arc::clone(inner),
                },
            )?
            .into_any()),
            SharedStructurePayload::Msg(inner) => Ok(Py::new(
                py,
                MsgStructure {
                    inner: Arc::clone(inner),
                },
            )?
            .into_any()),
            SharedStructurePayload::Vtt(inner) => Ok(Py::new(
                py,
                VttStructure {
                    inner: Arc::clone(inner),
                },
            )?
            .into_any()),
            SharedStructurePayload::Unsupported => Err(PyValueError::new_err(
                "unsupported document structure payload variant",
            )),
        }
    }

    /// Structural equality: two reports are equal exactly when their
    /// formats and payloads are (the core owns plain `PartialEq`
    /// structs — office_oxide's own types carry no `PartialEq`, so the
    /// seam's types are the comparison's home).
    fn __eq__(&self, other: &Self) -> bool {
        self.format == other.format && self.payload == other.payload
    }

    fn __repr__(&self) -> String {
        format!(
            "DocumentStructure(format={:?}, payload={})",
            self.format,
            structure_payload_repr(&self.payload)
        )
    }
}

/// The payload pyclasses' shared repr shape: each payload's own class
/// name and fields, the way its own `__repr__` prints standalone.
fn structure_payload_repr(payload: &SharedStructurePayload) -> String {
    match payload {
        SharedStructurePayload::Docx(inner) => docx_structure_repr(inner),
        SharedStructurePayload::Xlsx(inner) => xlsx_structure_repr(inner),
        SharedStructurePayload::Pptx(inner) => pptx_structure_repr(inner),
        SharedStructurePayload::Odt(inner) => odt_structure_repr(inner),
        SharedStructurePayload::Ods(inner) => ods_structure_repr(inner),
        SharedStructurePayload::Odp(inner) => odp_structure_repr(inner),
        SharedStructurePayload::Html(inner) => html_structure_repr(inner),
        SharedStructurePayload::Msg(inner) => msg_structure_repr(inner),
        SharedStructurePayload::Vtt(inner) => vtt_structure_repr(inner),
        SharedStructurePayload::Unsupported => "UnknownStructure(...)".to_string(),
    }
}

/// How many entries of a list a repr shows before the `… N more` remainder:
/// the shape every list-bearing pyclass repr shares (`PdfClassification`'s
/// native preview and the html attribute map included).
const REPR_PREVIEW_ENTRIES: usize = 3;

/// The payload lists' repr: the entries as their own classes' Python
/// shapes, capped so a repr of a capped payload stays usable (the
/// truncation marker is part of the shape).
pub(crate) fn structure_list_repr<T>(entries: &[T], repr: impl Fn(&T) -> String) -> String {
    if entries.is_empty() {
        return "[]".to_string();
    }
    let shown = entries.len().min(REPR_PREVIEW_ENTRIES);
    let items = entries[..shown]
        .iter()
        .map(repr)
        .collect::<Vec<_>>()
        .join(", ");
    let rest = if entries.len() > shown {
        format!(", … {} more", entries.len() - shown)
    } else {
        String::new()
    };
    format!("[{items}{rest}]")
}

fn docx_link_repr(link: &documents_impl::DocxLink) -> String {
    format!(
        "DocxLink(text={}, href={}, anchor={})",
        text_preview_repr(&link.text),
        option_text_preview_repr(link.href.as_deref()),
        option_text_preview_repr(link.anchor.as_deref()),
    )
}

fn docx_image_repr(image: &documents_impl::DocxImage) -> String {
    format!(
        "DocxImage(relationship_id={}, file_ext={}, description={}, width_pt={}, height_pt={}, inline={}, decorative={})",
        text_preview_repr(&image.relationship_id),
        option_text_preview_repr(image.file_ext.as_deref()),
        option_text_preview_repr(image.description.as_deref()),
        option_float_repr(image.width_pt),
        option_float_repr(image.height_pt),
        image.inline,
        image.decorative,
    )
}

fn option_float_repr(value: Option<f32>) -> String {
    match value {
        Some(number) => format!("{number:?}"),
        None => "None".to_string(),
    }
}

fn option_float64_repr(value: Option<f64>) -> String {
    match value {
        Some(number) => format!("{number:?}"),
        None => "None".to_string(),
    }
}

/// `text_preview_repr` for an optional field: a number-format code is
/// already capped at 255 scalar values, but the preview keeps `repr` a shape
/// rather than a payload.
pub(crate) fn option_text_preview_repr(value: Option<&str>) -> String {
    match value {
        Some(text) => text_preview_repr(text),
        None => "None".to_string(),
    }
}

fn docx_cell_repr(cell: &documents_impl::DocxCell) -> String {
    format!(
        "DocxCell(row={}, col={}, text={}, row_span={}, col_span={})",
        cell.row,
        cell.col,
        text_preview_repr(&cell.text),
        cell.row_span,
        cell.col_span,
    )
}

fn docx_table_repr(table: &SharedDocxTable) -> String {
    format!(
        "DocxTable(rows={}, cols={}, cells={}, caption={})",
        table.rows,
        table.cols,
        structure_list_repr(&table.cells, |cell| docx_cell_repr(cell)),
        option_text_preview_repr(table.caption.as_deref()),
    )
}

fn docx_block_repr(block: &SharedDocxBlock) -> String {
    format!(
        "DocxBlock(index={}, section={}, kind={:?}, text={}, level={}, outline_level={}, table={}, links={}, images={})",
        block.index,
        block.section,
        block.kind,
        text_preview_repr(&block.text),
        option_match_repr(block.level),
        option_match_repr(block.outline_level),
        block
            .table
            .as_deref()
            .map(docx_table_repr)
            .unwrap_or_else(|| "None".to_string()),
        structure_list_repr(&block.links, |link| docx_link_repr(link)),
        structure_list_repr(&block.images, |image| docx_image_repr(image)),
    )
}

pub(crate) fn option_match_repr(value: Option<impl std::fmt::Display>) -> String {
    match value {
        Some(number) => format!("{number}"),
        None => "None".to_string(),
    }
}

fn docx_structure_repr(docx: &SharedDocxStructure) -> String {
    format!(
        "DocxStructure(blocks={}, sections={}, footnotes={}, endnotes={}, comments={}, unreadable_parts={}, entries_truncated={}, text_truncated={}, has_macros={})",
        structure_list_repr(&docx.blocks, |block| docx_block_repr(block)),
        docx.sections,
        docx.footnotes,
        docx.endnotes,
        docx.comments,
        structure_list_repr(&docx.unreadable_parts, |part| text_preview_repr(part)),
        docx.entries_truncated,
        docx.text_truncated,
        docx.has_macros,
    )
}

fn pptx_comment_repr(comment: &documents_impl::PptxComment) -> String {
    format!(
        "PptxComment(author={}, text={})",
        option_text_preview_repr(comment.author.as_deref()),
        text_preview_repr(&comment.text),
    )
}

fn pptx_link_repr(link: &documents_impl::PptxLink) -> String {
    format!(
        "PptxLink(text={}, href={}, anchor={}, tooltip={})",
        text_preview_repr(&link.text),
        option_text_preview_repr(link.href.as_deref()),
        option_text_preview_repr(link.anchor.as_deref()),
        option_text_preview_repr(link.tooltip.as_deref()),
    )
}

fn pptx_image_repr(image: &documents_impl::PptxImage) -> String {
    format!(
        "PptxImage(relationship_id={}, file_ext={}, link_target={})",
        option_text_preview_repr(image.relationship_id.as_deref()),
        option_text_preview_repr(image.file_ext.as_deref()),
        option_text_preview_repr(image.link_target.as_deref()),
    )
}

fn pptx_paragraph_repr(paragraph: &SharedPptxParagraph) -> String {
    format!(
        "PptxParagraph(kind={:?}, level={}, text={}, list_format={}, start_number={}, marker={}, links={})",
        paragraph.kind,
        paragraph.level,
        text_preview_repr(&paragraph.text),
        option_text_preview_repr(paragraph.list_format),
        option_match_repr(paragraph.start_number),
        option_text_preview_repr(paragraph.marker.as_deref()),
        structure_list_repr(&paragraph.links, |link| pptx_link_repr(link)),
    )
}

fn pptx_cell_repr(cell: &SharedPptxCell) -> String {
    format!(
        "PptxCell(row={}, col={}, text={}, row_span={}, col_span={}, h_merge={}, v_merge={}, links={})",
        cell.row,
        cell.col,
        text_preview_repr(&cell.text),
        cell.row_span,
        cell.col_span,
        cell.h_merge,
        cell.v_merge,
        cell.links.len(),
    )
}

fn pptx_table_repr(table: &SharedPptxTable) -> String {
    format!(
        "PptxTable(rows={}, cols={}, first_row_header={}, last_row_header={}, cells={})",
        table.rows,
        table.cols,
        table.first_row_header,
        table.last_row_header,
        structure_list_repr(&table.cells, |cell| pptx_cell_repr(cell)),
    )
}

fn pptx_shape_repr(shape: &SharedPptxShape) -> String {
    format!(
        "PptxShape(index={}, parent={}, id={}, kind={:?}, name={}, paragraphs={}, alt_text={}, placeholder={}, placeholder_index={}, table={}, image={}, link={})",
        shape.index,
        option_match_repr(shape.parent),
        shape.id,
        shape.kind,
        option_text_preview_repr(shape.name.as_deref()),
        structure_list_repr(&shape.paragraphs, |paragraph| pptx_paragraph_repr(
            paragraph
        )),
        option_text_preview_repr(shape.alt_text.as_deref()),
        option_text_preview_repr(shape.placeholder.as_deref()),
        option_match_repr(shape.placeholder_index),
        shape
            .table
            .as_deref()
            .map(pptx_table_repr)
            .unwrap_or_else(|| "None".to_string()),
        shape
            .image
            .as_deref()
            .map(pptx_image_repr)
            .unwrap_or_else(|| "None".to_string()),
        shape
            .link
            .as_deref()
            .map(pptx_link_repr)
            .unwrap_or_else(|| "None".to_string()),
    )
}

fn pptx_slide_repr(slide: &SharedPptxSlide) -> String {
    format!(
        "PptxSlide(index={}, name={}, hidden={}, shapes={}, notes={}, comments={}, damage={})",
        slide.index,
        option_text_preview_repr(slide.name.as_deref()),
        slide.hidden,
        structure_list_repr(&slide.shapes, |shape| pptx_shape_repr(shape)),
        slide.notes.len(),
        structure_list_repr(&slide.comments, |comment| pptx_comment_repr(comment)),
        option_text_preview_repr(slide.damage.as_deref()),
    )
}

fn pptx_structure_repr(pptx: &SharedPptxStructure) -> String {
    format!(
        "PptxStructure(slides={}, has_macros={}, unreadable_parts={}, entries_truncated={}, text_truncated={})",
        structure_list_repr(&pptx.slides, |slide| pptx_slide_repr(slide)),
        pptx.has_macros,
        structure_list_repr(&pptx.unreadable_parts, |part| text_preview_repr(part)),
        pptx.entries_truncated,
        pptx.text_truncated,
    )
}

fn odf_scalar_repr(value: &documents_impl::OdfScalar) -> String {
    match value {
        documents_impl::OdfScalar::Empty => "None".to_string(),
        documents_impl::OdfScalar::Bool(true) => "True".to_string(),
        documents_impl::OdfScalar::Bool(false) => "False".to_string(),
        documents_impl::OdfScalar::Number(number) => format!("{number:?}"),
        documents_impl::OdfScalar::Text(text) => text_preview_repr(text),
        _ => "<unsupported OdfScalar>".to_string(),
    }
}

fn odf_cell_repr(cell: &documents_impl::OdfCell) -> String {
    format!(
        "OdfCell(row={}, col={}, value={}, text={}, formula={}, row_span={}, col_span={}, covered={}, value_truncated={}, formula_truncated={})",
        cell.row,
        cell.col,
        odf_scalar_repr(&cell.value),
        text_preview_repr(&cell.text),
        option_text_preview_repr(cell.formula.as_deref()),
        cell.row_span,
        cell.col_span,
        cell.covered,
        cell.value_truncated,
        cell.formula_truncated,
    )
}

fn odf_link_repr(link: &documents_impl::OdfLink) -> String {
    format!(
        "OdfLink(text={}, href={}, title={})",
        text_preview_repr(&link.text),
        option_text_preview_repr(link.href.as_deref()),
        option_text_preview_repr(link.title.as_deref()),
    )
}

fn odf_image_repr(image: &documents_impl::OdfImage) -> String {
    format!(
        "OdfImage(href={}, name={}, alt_text={})",
        option_text_preview_repr(image.href.as_deref()),
        option_text_preview_repr(image.name.as_deref()),
        option_text_preview_repr(image.alt_text.as_deref()),
    )
}

fn odf_table_repr(table: &SharedOdfTable) -> String {
    format!(
        "OdfTable(name={}, rows={}, cols={}, header_rows={}, cells={})",
        option_text_preview_repr(table.name.as_deref()),
        table.rows,
        table.cols,
        table.header_rows,
        structure_list_repr(&table.cells, |cell| odf_cell_repr(cell)),
    )
}

fn odf_block_repr(block: &SharedOdfBlock) -> String {
    format!(
        "OdfBlock(kind={:?}, text={}, level={}, style_name={}, table={}, links={}, images={})",
        block.kind,
        text_preview_repr(&block.text),
        option_match_repr(block.level),
        option_text_preview_repr(block.style_name.as_deref()),
        block
            .table
            .as_deref()
            .map(odf_table_repr)
            .unwrap_or_else(|| "None".to_string()),
        structure_list_repr(&block.links, |link| odf_link_repr(link)),
        structure_list_repr(&block.images, |image| odf_image_repr(image)),
    )
}

fn odt_structure_repr(odt: &SharedOdtStructure) -> String {
    format!(
        "OdtStructure(blocks={}, footnotes={}, endnotes={}, comments={}, unreadable_parts={}, entries_truncated={}, text_truncated={})",
        structure_list_repr(&odt.blocks, |block| odf_block_repr(block)),
        structure_list_repr(&odt.footnotes, |block| odf_block_repr(block)),
        structure_list_repr(&odt.endnotes, |block| odf_block_repr(block)),
        structure_list_repr(&odt.comments, |block| odf_block_repr(block)),
        structure_list_repr(&odt.unreadable_parts, |part| text_preview_repr(part)),
        odt.entries_truncated,
        odt.text_truncated,
    )
}

fn ods_structure_repr(ods: &SharedOdsStructure) -> String {
    format!(
        "OdsStructure(sheets={}, unreadable_parts={}, entries_truncated={}, text_truncated={})",
        structure_list_repr(&ods.sheets, |sheet| odf_table_repr(sheet)),
        structure_list_repr(&ods.unreadable_parts, |part| text_preview_repr(part)),
        ods.entries_truncated,
        ods.text_truncated,
    )
}

fn odp_slide_repr(slide: &SharedOdpSlide) -> String {
    format!(
        "OdpSlide(index={}, name={}, blocks={}, notes={}, comments={})",
        slide.index,
        option_text_preview_repr(slide.name.as_deref()),
        structure_list_repr(&slide.blocks, |block| odf_block_repr(block)),
        structure_list_repr(&slide.notes, |block| odf_block_repr(block)),
        structure_list_repr(&slide.comments, |block| odf_block_repr(block)),
    )
}

fn odp_structure_repr(odp: &SharedOdpStructure) -> String {
    format!(
        "OdpStructure(slides={}, unreadable_parts={}, entries_truncated={}, text_truncated={})",
        structure_list_repr(&odp.slides, |slide| odp_slide_repr(slide)),
        structure_list_repr(&odp.unreadable_parts, |part| text_preview_repr(part)),
        odp.entries_truncated,
        odp.text_truncated,
    )
}

fn xlsx_cell_repr(cell: &documents_impl::XlsxCell) -> String {
    format!(
        "XlsxCell(ref={}, row={}, col={}, type={:?}, value={}, formula={}, has_cached_value={}, raw_serial={}, number_format_id={}, number_format={}, value_truncated={}, formula_truncated={})",
        text_preview_repr(&cell.reference),
        cell.row,
        cell.col,
        cell.kind,
        xlsx_scalar_repr(cell.value.as_ref()),
        option_text_preview_repr(cell.formula.as_deref()),
        cell.has_cached_value,
        option_float64_repr(cell.raw_serial),
        option_match_repr(cell.number_format_id),
        option_text_preview_repr(cell.number_format.as_deref()),
        cell.value_truncated,
        cell.formula_truncated,
    )
}

fn xlsx_scalar_repr(value: Option<&documents_impl::XlsxScalar>) -> String {
    match value {
        None => "None".to_string(),
        Some(documents_impl::XlsxScalar::Bool(true)) => "True".to_string(),
        Some(documents_impl::XlsxScalar::Bool(false)) => "False".to_string(),
        Some(documents_impl::XlsxScalar::Number(number)) => format!("{number:?}"),
        // A cell's text can be thousands of characters: the repr is a
        // shape preview, so bounded exactly like the other text fields.
        Some(documents_impl::XlsxScalar::Text(text)) => text_preview_repr(text),
        Some(_) => "<unsupported XlsxScalar>".to_string(),
    }
}

fn xlsx_hyperlink_repr(link: &documents_impl::XlsxHyperlink) -> String {
    format!(
        "XlsxHyperlink(cell_ref={}, href={}, anchor={}, tooltip={}, text_truncated={})",
        text_preview_repr(&link.cell_ref),
        option_text_preview_repr(link.href.as_deref()),
        option_text_preview_repr(link.anchor.as_deref()),
        option_text_preview_repr(link.tooltip.as_deref()),
        link.text_truncated,
    )
}

fn xlsx_comment_repr(comment: &documents_impl::XlsxComment) -> String {
    format!(
        "XlsxComment(cell_ref={}, author={}, text={}, text_truncated={})",
        text_preview_repr(&comment.cell_ref),
        option_text_preview_repr(comment.author.as_deref()),
        text_preview_repr(&comment.text),
        comment.text_truncated,
    )
}

fn xlsx_defined_name_repr(name: &documents_impl::XlsxDefinedName) -> String {
    format!(
        "XlsxDefinedName(name={}, value={}, local_sheet_id={}, local_sheet_name={}, hidden={}, text_truncated={})",
        text_preview_repr(&name.name),
        text_preview_repr(&name.value),
        option_match_repr(name.local_sheet_id),
        option_text_preview_repr(name.local_sheet_name.as_deref()),
        name.hidden,
        name.text_truncated,
    )
}

fn xlsx_sheet_repr(sheet: &SharedXlsxSheet) -> String {
    format!(
        "XlsxSheet(name={}, state={:?}, used_range={}, declared_dimension={}, max_row={}, max_col={}, cells={}, merged_cells={}, hyperlinks={}, comments={}, formulas_dropped={}, comments_truncated={}, damage={})",
        text_preview_repr(&sheet.name),
        sheet.state,
        option_text_preview_repr(sheet.used_range.as_deref()),
        option_text_preview_repr(sheet.declared_dimension.as_deref()),
        option_match_repr(sheet.max_row),
        option_match_repr(sheet.max_col),
        structure_list_repr(&sheet.cells, |cell| xlsx_cell_repr(cell)),
        structure_list_repr(&sheet.merged_cells, |range| text_preview_repr(range)),
        structure_list_repr(&sheet.hyperlinks, |link| xlsx_hyperlink_repr(link)),
        structure_list_repr(&sheet.comments, |comment| xlsx_comment_repr(comment)),
        sheet.formulas_dropped,
        sheet.comments_truncated,
        option_text_preview_repr(sheet.damage.as_deref()),
    )
}

fn xlsx_tab_repr(tab: &SharedXlsxTab) -> String {
    format!(
        "XlsxTab(name={}, kind={:?})",
        text_preview_repr(&tab.name),
        tab.kind,
    )
}

fn xlsx_structure_repr(xlsx: &SharedXlsxStructure) -> String {
    format!(
        "XlsxStructure(sheets={}, chartsheets={}, tabs={}, defined_names={}, date1904={}, unreadable_sheets={}, unreadable_parts={}, entries_truncated={}, text_truncated={}, number_format_omitted={})",
        structure_list_repr(&xlsx.sheets, |sheet| xlsx_sheet_repr(sheet)),
        structure_list_repr(&xlsx.chartsheets, |name| text_preview_repr(name)),
        structure_list_repr(&xlsx.tabs, |tab| xlsx_tab_repr(tab)),
        structure_list_repr(&xlsx.defined_names, |name| xlsx_defined_name_repr(name)),
        xlsx.date1904,
        structure_list_repr(&xlsx.unreadable_sheets, |name| text_preview_repr(name)),
        structure_list_repr(&xlsx.unreadable_parts, |part| text_preview_repr(part)),
        xlsx.entries_truncated,
        xlsx.text_truncated,
        xlsx.number_format_omitted,
    )
}

fn html_annotation_repr(annotation: &documents_impl::HtmlAnnotation) -> String {
    format!(
        "HtmlAnnotation(kind={:?}, start={}, end={}, url={}, title={})",
        annotation.kind,
        annotation.start,
        annotation.end,
        option_text_preview_repr(annotation.url.as_deref()),
        option_text_preview_repr(annotation.title.as_deref()),
    )
}

fn html_grid_cell_repr(cell: &documents_impl::HtmlGridCell) -> String {
    format!(
        "HtmlGridCell(row={}, col={}, row_span={}, col_span={}, is_header={}, content={})",
        cell.row,
        cell.col,
        cell.row_span,
        cell.col_span,
        cell.is_header,
        text_preview_repr(&cell.content),
    )
}

fn html_grid_repr(grid: &SharedHtmlGrid) -> String {
    format!(
        "HtmlGrid(rows={}, cols={}, cells={})",
        grid.rows,
        grid.cols,
        structure_list_repr(&grid.cells, |cell| html_grid_cell_repr(cell)),
    )
}

/// The html node's attribute-map repr: at most the three lexicographically
/// smallest keys, in that order, each key and value a bounded text preview.
/// A node's map is file-controlled, and a repr is a shape preview, so the
/// selection runs in one pass over the map through three fixed slots — never
/// a key vector sorted just to truncate it.
fn html_attributes_repr(attributes: Option<&std::collections::HashMap<String, String>>) -> String {
    let Some(map) = attributes else {
        return "None".to_string();
    };
    // Ascending insertion into `REPR_PREVIEW_ENTRIES` slots: when the
    // candidate sorts before an occupied slot, it takes that slot and the
    // displaced key continues towards the next one (an insertion sort bounded
    // by the slots).
    let mut smallest: [Option<&str>; REPR_PREVIEW_ENTRIES] = [None; REPR_PREVIEW_ENTRIES];
    for key in map.keys() {
        let mut candidate = key.as_str();
        for slot in &mut smallest {
            match slot {
                None => {
                    *slot = Some(candidate);
                    break;
                }
                Some(current) if candidate < *current => {
                    candidate = std::mem::replace(current, candidate);
                }
                Some(_) => {}
            }
        }
    }
    let pairs = smallest
        .iter()
        .flatten()
        .map(|key| {
            format!(
                "{}: {}",
                text_preview_repr(key),
                text_preview_repr(&map[*key])
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    match map.len().saturating_sub(REPR_PREVIEW_ENTRIES) {
        0 => format!("{{{pairs}}}"),
        rest => format!("{{{pairs}, … {rest} more}}"),
    }
}

fn html_node_repr(node: &SharedHtmlNode) -> String {
    format!(
        "HtmlNode(id={}, kind={:?}, text={}, level={}, parent={}, attributes={}, annotations={})",
        text_preview_repr(&node.id),
        node.kind,
        option_text_preview_repr(node.text.as_deref()),
        option_match_repr(node.level),
        option_match_repr(node.parent),
        html_attributes_repr(node.attributes.as_deref()),
        structure_list_repr(&node.annotations, |annotation| html_annotation_repr(
            annotation
        )),
    )
}

fn html_structure_repr(html: &SharedHtmlStructure) -> String {
    format!(
        "HtmlStructure(nodes={}, entries_truncated={})",
        structure_list_repr(&html.nodes, |node| html_node_repr(node)),
        html.entries_truncated,
    )
}

fn msg_person_repr(person: &tors::msg_impl::MsgPerson) -> String {
    format!(
        "MsgPerson(name={}, address={}, address_type={})",
        option_text_preview_repr(person.name.as_deref()),
        option_text_preview_repr(person.address.as_deref()),
        option_text_preview_repr(person.address_type.as_deref()),
    )
}

fn msg_attachment_repr(attachment: &tors::msg_impl::MsgAttachment) -> String {
    format!(
        "MsgAttachment(index={}, filename={}, mime_type={}, content_id={}, size_bytes={}, method={:?}, is_inline={})",
        attachment.index,
        option_text_preview_repr(attachment.filename.as_deref()),
        option_text_preview_repr(attachment.mime_type.as_deref()),
        option_text_preview_repr(attachment.content_id.as_deref()),
        option_match_repr(attachment.size_bytes),
        attachment.method,
        attachment.is_inline,
    )
}

/// The msg payload's repr. `body_text`/`body_html` stay out of it: each can
/// be a 16 MiB body, and a repr that materializes one is a debugging hazard
/// rather than a help (the getters carry them).
fn msg_structure_repr(message: &SharedMsgStructure) -> String {
    let sender = message
        .sender
        .as_deref()
        .map(msg_person_repr)
        .unwrap_or_else(|| "None".to_string());
    format!(
        "MsgStructure(sender={}, to={}, cc={}, bcc={}, subject={}, message_class={}, sent_at={}, received_at={}, message_id={}, in_reply_to={}, body_format={:?}, has_rtf={}, attachments={}, unreadable_parts={}, entries_truncated={})",
        sender,
        structure_list_repr(&message.to, |person| msg_person_repr(person)),
        structure_list_repr(&message.cc, |person| msg_person_repr(person)),
        structure_list_repr(&message.bcc, |person| msg_person_repr(person)),
        option_text_preview_repr(message.subject.as_deref()),
        option_text_preview_repr(message.message_class.as_deref()),
        option_text_preview_repr(message.sent_at.as_deref()),
        option_text_preview_repr(message.received_at.as_deref()),
        option_text_preview_repr(message.message_id.as_deref()),
        option_text_preview_repr(message.in_reply_to.as_deref()),
        message.body_format,
        message.has_rtf,
        structure_list_repr(&message.attachments, |attachment| {
            msg_attachment_repr(attachment)
        }),
        structure_list_repr(&message.unreadable_parts, |part| text_preview_repr(part)),
        message.entries_truncated,
    )
}

/// The unified WebVTT/SRT cue shape for reprs.
fn vtt_cue_repr(cue: &SharedVttCue) -> String {
    format!(
        "VttCue(index={}, cue_id={}, start_ms={}, end_ms={}, speakers={}, text={})",
        cue.index,
        option_text_preview_repr(cue.cue_id.as_deref()),
        cue.start_ms,
        cue.end_ms,
        structure_list_repr(&cue.speakers, |speaker| text_preview_repr(speaker)),
        text_preview_repr(&cue.text),
    )
}

/// The unified WebVTT/SRT transcript payload repr.
fn vtt_structure_repr(vtt: &SharedVttStructure) -> String {
    format!(
        "VttStructure(cues={}, header={}, notes={}, unreadable_parts={}, entries_truncated={}, text_truncated={})",
        structure_list_repr(&vtt.cues, |cue| vtt_cue_repr(cue)),
        option_text_preview_repr(vtt.header.as_deref()),
        structure_list_repr(&vtt.notes, |note| text_preview_repr(note)),
        structure_list_repr(&vtt.unreadable_parts, |part| text_preview_repr(part)),
        vtt.entries_truncated,
        vtt.text_truncated,
    )
}

/// The unified WebVTT/SRT transcript payload (the `document_structure`
/// report's `payload` for a vtt or srt): thin getters over the
/// binding-private shared view of the core's struct; frozen and read-only,
/// with structural `==`.
#[pyclass(frozen, module = "_tors_documents")]
pub struct VttStructure {
    inner: Arc<SharedVttStructure>,
}

#[pymethods]
impl VttStructure {
    /// The timed cues in document order (never sorted: overlaps,
    /// nonmonotonic starts, zero-duration, and inverted cues stay
    /// verbatim).
    #[getter]
    fn cues(&self) -> Vec<VttCue> {
        self.inner
            .cues
            .iter()
            .map(|cue| VttCue {
                inner: Arc::clone(cue),
            })
            .collect()
    }

    /// Raw WebVTT header text (signature-line trailing text plus pre-cue
    /// header lines); `None` when empty and always `None` for SRT.
    #[getter]
    fn header(&self) -> Option<&str> {
        self.inner.header.as_deref()
    }

    /// WebVTT `NOTE` bodies in document order; always empty for SRT.
    #[getter]
    fn notes(&self) -> Vec<&str> {
        self.inner.notes.iter().map(AsRef::as_ref).collect()
    }

    /// Bounded `"line N: <reason>"` diagnostics for skipped malformed cue
    /// blocks, stray non-cue blocks, and cues past the nesting depth cap.
    #[getter]
    fn unreadable_parts(&self) -> Vec<&str> {
        self.inner
            .unreadable_parts
            .iter()
            .map(AsRef::as_ref)
            .collect()
    }

    /// True when the structure budget or diagnostic cap stopped emission.
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// True when the cumulative text budget omitted an entry or a metadata
    /// field was capped at 32,768 Unicode scalar values.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// Structural equality (all six fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        vtt_structure_repr(&self.inner)
    }
}

/// One timed WebVTT or SRT cue: frozen and read-only, with structural `==`.
#[pyclass(frozen, module = "_tors_documents")]
pub struct VttCue {
    inner: Arc<SharedVttCue>,
}

#[pymethods]
impl VttCue {
    /// Contiguous 0-based position in the emitted `cues` list.
    #[getter]
    fn index(&self) -> usize {
        self.inner.index
    }

    /// Verbatim cue identifier (WebVTT identifier or SRT counter string);
    /// `None` when omitted.
    #[getter]
    fn cue_id(&self) -> Option<&str> {
        self.inner.cue_id.as_deref()
    }

    /// Exact start time in integer milliseconds.
    #[getter]
    fn start_ms(&self) -> u64 {
        self.inner.start_ms
    }

    /// Exact end time in integer milliseconds.
    #[getter]
    fn end_ms(&self) -> u64 {
        self.inner.end_ms
    }

    /// Distinct nonempty WebVTT `<v>` voice names in first-appearance
    /// order; always empty for SRT.
    #[getter]
    fn speakers(&self) -> Vec<&str> {
        self.inner.speakers.iter().map(AsRef::as_ref).collect()
    }

    /// Derived convenience property: `speakers[0]` iff exactly one distinct
    /// speaker, otherwise `None`.
    #[getter]
    fn speaker(&self) -> Option<&str> {
        match self.inner.speakers.as_ref() {
            [only] => Some(only.as_ref()),
            _ => None,
        }
    }

    /// Semantic plain cue text with markup stripped and internal `\n`
    /// preserved.
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// Structural equality (all six stored fields; `speaker` is derived).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        vtt_cue_repr(&self.inner)
    }
}

/// The DOCX payload (the `document_structure` report's `payload` for a
/// docx): thin getters over the binding-private shared view of the core's
/// struct; `==` is structural.
#[pyclass(module = "_tors_documents")]
pub struct DocxStructure {
    inner: Arc<SharedDocxStructure>,
}

#[pymethods]
impl DocxStructure {
    /// The body's blocks, body order.
    #[getter]
    fn blocks(&self) -> Vec<DocxBlock> {
        self.inner
            .blocks
            .iter()
            .map(|block| DocxBlock {
                inner: Arc::clone(block),
            })
            .collect()
    }

    /// The body partition law over the admitted break prefix:
    /// `section_breaks.len() + 1` (check `entries_truncated` when the entry
    /// budget cut raw breaks).
    #[getter]
    fn sections(&self) -> usize {
        self.inner.sections
    }

    /// The admitted prefix of `body.section_breaks` (check `entries_truncated`
    /// when raw breaks were cut; anchor math for `block.section`).
    #[getter]
    fn section_breaks(&self) -> &[usize] {
        &self.inner.section_breaks
    }

    /// Footnote body count.
    #[getter]
    fn footnotes(&self) -> usize {
        self.inner.footnotes
    }

    /// Endnote body count.
    #[getter]
    fn endnotes(&self) -> usize {
        self.inner.endnotes
    }

    /// Comment body count.
    #[getter]
    fn comments(&self) -> usize {
        self.inner.comments
    }

    /// The raw layer's unreadable parts, bounded and capped (the report-the-loss
    /// law).
    #[getter]
    fn unreadable_parts(&self) -> Vec<&str> {
        self.inner
            .unreadable_parts
            .iter()
            .map(AsRef::as_ref)
            .collect()
    }

    /// True when the budget stopped the build at `MAX_STRUCTURE_ENTRIES`
    /// (blocks, nested tables, cells, links, images, section breaks, and
    /// reported footnote/endnote/comment counts all spend it) or the raw
    /// layer omitted unreadable parts past its own report cap.
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// True when the cumulative text budget omitted an entry (its text went
    /// with it), or a bounded metadata field was capped at 32,768 scalar
    /// values. Prose is never shortened: a paragraph that does not fit is
    /// omitted whole.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// The document part's `vbaProject` relationship signal: a cheap hint,
    /// never a security decision (the standalone fail-closed `has_macros()`
    /// check is the authority).
    #[getter]
    fn has_macros(&self) -> bool {
        self.inner.has_macros
    }

    /// Structural equality (all ten fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        docx_structure_repr(&self.inner)
    }
}

/// One DOCX body block.
#[pyclass(module = "_tors_documents")]
pub struct DocxBlock {
    inner: Arc<SharedDocxBlock>,
}

#[pymethods]
impl DocxBlock {
    /// Position in `body.elements` (the stable container anchor).
    #[getter]
    fn index(&self) -> usize {
        self.inner.index
    }

    /// The covering section (the count of `section_breaks <= index`).
    #[getter]
    fn section(&self) -> usize {
        self.inner.section
    }

    /// `"heading" | "list_item" | "paragraph" | "table"` — the heading
    /// wins over the list (a numbered heading is a heading carrying
    /// numPr).
    #[getter]
    fn kind(&self) -> &str {
        self.inner.kind
    }

    /// The block's visible text (the walk's own rules; `""` for table
    /// blocks — the cells carry the text).
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// Headings only: the markdown depth, clamped 1..=6.
    #[getter]
    fn level(&self) -> Option<u8> {
        self.inner.level
    }

    /// Headings only: the ladder's raw 0-based outline level.
    #[getter]
    fn outline_level(&self) -> Option<u8> {
        self.inner.outline_level
    }

    /// The raw `w:pStyle` string.
    #[getter]
    fn style_id(&self) -> Option<&str> {
        self.inner.style_id.as_deref()
    }

    /// The numbering instance, whenever the EFFECTIVE properties carry
    /// `numPr` with `numId != 0` (a numbered heading's included).
    #[getter]
    fn num_id(&self) -> Option<u32> {
        self.inner.num_id
    }

    /// The numbering level.
    #[getter]
    fn ilvl(&self) -> Option<u8> {
        self.inner.ilvl
    }

    /// The resolved number format's own name ("decimal", "bullet", …).
    #[getter]
    fn list_format(&self) -> Option<&str> {
        self.inner.list_format.as_deref()
    }

    /// The level's effective start (startOverride-aware).
    #[getter]
    fn start_number(&self) -> Option<u32> {
        self.inner.start_number
    }

    /// `kind == "table"` only: the grid.
    #[getter]
    fn table(&self) -> Option<DocxTable> {
        self.inner.table.as_ref().map(|table| DocxTable {
            inner: Arc::clone(table),
        })
    }

    /// The block's hyperlinks, in order.
    #[getter]
    fn links(&self) -> Vec<DocxLink> {
        self.inner
            .links
            .iter()
            .map(|link| DocxLink {
                inner: Arc::clone(link),
            })
            .collect()
    }

    /// The block's real pictures, in order.
    #[getter]
    fn images(&self) -> Vec<DocxImage> {
        self.inner
            .images
            .iter()
            .map(|image| DocxImage {
                inner: Arc::clone(image),
            })
            .collect()
    }

    /// Structural equality.
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        docx_block_repr(&self.inner)
    }
}

/// One DOCX table's grid.
#[pyclass(module = "_tors_documents")]
pub struct DocxTable {
    inner: Arc<SharedDocxTable>,
}

#[pymethods]
impl DocxTable {
    /// The grid's row count.
    #[getter]
    fn rows(&self) -> usize {
        self.inner.rows
    }

    /// The grid's column count (`grid.len()`).
    #[getter]
    fn cols(&self) -> usize {
        self.inner.cols
    }

    /// The `w:tblGrid` column widths, twips, verbatim.
    #[getter]
    fn col_widths_twips(&self) -> &[i32] {
        &self.inner.col_widths_twips
    }

    /// The present cells, row-major (vMerge-continue cells emitted as
    /// their own cells, inside the Restart span).
    #[getter]
    fn cells(&self) -> Vec<DocxCell> {
        self.inner
            .cells
            .iter()
            .map(|cell| DocxCell {
                inner: Arc::clone(cell),
            })
            .collect()
    }

    /// The `w:tblCaption` accessibility caption.
    #[getter]
    fn caption(&self) -> Option<&str> {
        self.inner.caption.as_deref()
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        docx_table_repr(&self.inner)
    }
}

/// One DOCX table cell.
#[pyclass(module = "_tors_documents")]
pub struct DocxCell {
    inner: Arc<documents_impl::DocxCell>,
}

#[pymethods]
impl DocxCell {
    /// 0-based row.
    #[getter]
    fn row(&self) -> usize {
        self.inner.row
    }

    /// 0-based starting column (gridSpan accumulation).
    #[getter]
    fn col(&self) -> usize {
        self.inner.col
    }

    /// The cell's text.
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The row span (the vMerge walk; 1 otherwise).
    #[getter]
    fn row_span(&self) -> usize {
        self.inner.row_span
    }

    /// The column span (`w:gridSpan`, clamped 1..=1000).
    #[getter]
    fn col_span(&self) -> usize {
        self.inner.col_span
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        docx_cell_repr(&self.inner)
    }
}

/// One DOCX hyperlink.
#[pyclass(module = "_tors_documents")]
pub struct DocxLink {
    inner: Arc<documents_impl::DocxLink>,
}

#[pymethods]
impl DocxLink {
    /// The hyperlink's runs' text.
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The external URL (rels-resolved); `None` for an internal link.
    #[getter]
    fn href(&self) -> Option<&str> {
        self.inner.href.as_deref()
    }

    /// The internal bookmark name; `None` for an external link.
    #[getter]
    fn anchor(&self) -> Option<&str> {
        self.inner.anchor.as_deref()
    }

    /// The URI fragment when an external link also declares `w:anchor`.
    #[getter]
    fn fragment(&self) -> Option<&str> {
        self.inner.fragment.as_deref()
    }

    /// The screen-tip tooltip, when declared.
    #[getter]
    fn tooltip(&self) -> Option<&str> {
        self.inner.tooltip.as_deref()
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        docx_link_repr(&self.inner)
    }
}

/// One DOCX picture.
#[pyclass(module = "_tors_documents")]
pub struct DocxImage {
    inner: Arc<documents_impl::DocxImage>,
}

#[pymethods]
impl DocxImage {
    /// The relationship id (joins to the package's image parts; bytes
    /// never cross this surface).
    #[getter]
    fn relationship_id(&self) -> &str {
        &self.inner.relationship_id
    }

    /// The image part's extension from the package's map ("png", …).
    #[getter]
    fn file_ext(&self) -> Option<&str> {
        self.inner.file_ext.as_deref()
    }

    /// The alt text (`wp:docPr/@descr`).
    #[getter]
    fn description(&self) -> Option<&str> {
        self.inner.description.as_deref()
    }

    /// The declared width, points (EMU ÷ 12700.0); `None` when the
    /// declared extent is not positive.
    #[getter]
    fn width_pt(&self) -> Option<f32> {
        self.inner.width_pt
    }

    /// The declared height, points (the same law).
    #[getter]
    fn height_pt(&self) -> Option<f32> {
        self.inner.height_pt
    }

    /// True for an inline drawing, false for a floating anchor.
    #[getter]
    fn inline(&self) -> bool {
        self.inner.inline
    }

    /// The `adec:decorative` flag (the alt-less placeholder).
    #[getter]
    fn decorative(&self) -> bool {
        self.inner.decorative
    }

    /// Structural equality (all seven fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        docx_image_repr(&self.inner)
    }
}

/// The PPTX payload (the `document_structure` report's `payload` for a
/// pptx): thin getters over the binding-private shared view of the core's
/// struct; `==` is structural.
#[pyclass(module = "_tors_documents")]
pub struct PptxStructure {
    inner: Arc<SharedPptxStructure>,
}

#[pymethods]
impl PptxStructure {
    /// The slides, presentation order (hidden slides included).
    #[getter]
    fn slides(&self) -> Vec<PptxSlide> {
        self.inner
            .slides
            .iter()
            .map(|slide| PptxSlide {
                inner: Arc::clone(slide),
            })
            .collect()
    }

    /// The presentation part's `vbaProject` relationship signal: a cheap
    /// hint, never a security decision (the standalone fail-closed
    /// `has_macros()` check is the authority).
    #[getter]
    fn has_macros(&self) -> bool {
        self.inner.has_macros
    }

    /// Parts that could not be used, as `part: reason`.
    #[getter]
    fn unreadable_parts(&self) -> Vec<&str> {
        self.inner
            .unreadable_parts
            .iter()
            .map(AsRef::as_ref)
            .collect()
    }

    /// True when the entry budget stopped the build.
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// True when the cumulative text budget omitted an entry or a bounded
    /// metadata field was capped.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        pptx_structure_repr(&self.inner)
    }
}

/// One PPTX slide.
#[pyclass(module = "_tors_documents")]
pub struct PptxSlide {
    inner: Arc<SharedPptxSlide>,
}

#[pymethods]
impl PptxSlide {
    /// 0-based presentation order (the container anchor).
    #[getter]
    fn index(&self) -> usize {
        self.inner.index
    }

    /// The slide's `<p:cSld name>`.
    #[getter]
    fn name(&self) -> Option<&str> {
        self.inner.name.as_deref()
    }

    /// `<p:sld show="0">`: the author hid the slide from the show.
    #[getter]
    fn hidden(&self) -> bool {
        self.inner.hidden
    }

    /// The slide's shapes, flattened iteratively in preorder.
    #[getter]
    fn shapes(&self) -> Vec<PptxShape> {
        self.inner
            .shapes
            .iter()
            .map(|shape| PptxShape {
                inner: Arc::clone(shape),
            })
            .collect()
    }

    /// The speaker notes' paragraphs (empty when the slide has no notes).
    #[getter]
    fn notes(&self) -> Vec<PptxParagraph> {
        self.inner
            .notes
            .iter()
            .map(|paragraph| PptxParagraph {
                inner: Arc::clone(paragraph),
            })
            .collect()
    }

    /// The slide's comments.
    #[getter]
    fn comments(&self) -> Vec<PptxComment> {
        self.inner
            .comments
            .iter()
            .map(|comment| PptxComment {
                inner: Arc::clone(comment),
            })
            .collect()
    }

    /// Why the slide's part could not be read, when it could not.
    #[getter]
    fn damage(&self) -> Option<&str> {
        self.inner.damage.as_deref()
    }

    /// Structural equality (all seven fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        pptx_slide_repr(&self.inner)
    }
}

/// One PPTX shape (flattened).
#[pyclass(module = "_tors_documents")]
pub struct PptxShape {
    inner: Arc<SharedPptxShape>,
}

#[pymethods]
impl PptxShape {
    /// Position in the slide's flattened shape list.
    #[getter]
    fn index(&self) -> usize {
        self.inner.index
    }

    /// The containing group's `index`; `None` for a top-level shape.
    #[getter]
    fn parent(&self) -> Option<usize> {
        self.inner.parent
    }

    /// The shape's `cNvPr` id.
    #[getter]
    fn id(&self) -> u32 {
        self.inner.id
    }

    /// `"shape" | "picture" | "group" | "table" | "graphic" |
    /// "connector" | "ole_object"`.
    #[getter]
    fn kind(&self) -> &str {
        self.inner.kind
    }

    /// The shape's name.
    #[getter]
    fn name(&self) -> Option<&str> {
        self.inner.name.as_deref()
    }

    /// The shape's text body paragraphs.
    #[getter]
    fn paragraphs(&self) -> Vec<PptxParagraph> {
        self.inner
            .paragraphs
            .iter()
            .map(|paragraph| PptxParagraph {
                inner: Arc::clone(paragraph),
            })
            .collect()
    }

    /// The accessibility description.
    #[getter]
    fn alt_text(&self) -> Option<&str> {
        self.inner.alt_text.as_deref()
    }

    /// The placeholder role (`p:ph type`).
    #[getter]
    fn placeholder(&self) -> Option<&str> {
        self.inner.placeholder.as_deref()
    }

    /// The placeholder index (`p:ph idx`).
    #[getter]
    fn placeholder_index(&self) -> Option<u32> {
        self.inner.placeholder_index
    }

    /// `kind == "table"` only: the grid.
    #[getter]
    fn table(&self) -> Option<PptxTable> {
        self.inner.table.as_ref().map(|table| PptxTable {
            inner: Arc::clone(table),
        })
    }

    /// A picture shape's metadata (never its bytes).
    #[getter]
    fn image(&self) -> Option<PptxImage> {
        self.inner.image.as_ref().map(|image| PptxImage {
            inner: Arc::clone(image),
        })
    }

    /// The shape's own click-action link.
    #[getter]
    fn link(&self) -> Option<PptxLink> {
        self.inner.link.as_ref().map(|link| PptxLink {
            inner: Arc::clone(link),
        })
    }

    /// Structural equality (all twelve fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        pptx_shape_repr(&self.inner)
    }
}

/// One PPTX paragraph.
#[pyclass(module = "_tors_documents")]
pub struct PptxParagraph {
    inner: Arc<SharedPptxParagraph>,
}

#[pymethods]
impl PptxParagraph {
    /// `"paragraph" | "list_item"`.
    #[getter]
    fn kind(&self) -> &str {
        self.inner.kind
    }

    /// Outline level (`a:pPr lvl`), 0-based.
    #[getter]
    fn level(&self) -> u32 {
        self.inner.level
    }

    /// The paragraph's visible text.
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// `"char" | "auto_num" | "picture"` when the file declares a bullet.
    #[getter]
    fn list_format(&self) -> Option<&str> {
        self.inner.list_format
    }

    /// `auto_num` only: the declared start, when it is not 1.
    #[getter]
    fn start_number(&self) -> Option<u32> {
        self.inner.start_number
    }

    /// `char` only: the literal marker character.
    #[getter]
    fn marker(&self) -> Option<&str> {
        self.inner.marker.as_deref()
    }

    /// The hyperlinks of the runs inside this paragraph.
    #[getter]
    fn links(&self) -> Vec<PptxLink> {
        self.inner
            .links
            .iter()
            .map(|link| PptxLink {
                inner: Arc::clone(link),
            })
            .collect()
    }

    /// Structural equality (all seven fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        pptx_paragraph_repr(&self.inner)
    }
}

/// One PPTX table.
#[pyclass(module = "_tors_documents")]
pub struct PptxTable {
    inner: Arc<SharedPptxTable>,
}

#[pymethods]
impl PptxTable {
    /// Row count.
    #[getter]
    fn rows(&self) -> usize {
        self.inner.rows
    }

    /// Column count (the widest cell extent, `col + col_span`, so a cell
    /// stays inside the grid even when the file declares a contradictory
    /// `gridSpan` on an `hMerge` continuation).
    #[getter]
    fn cols(&self) -> usize {
        self.inner.cols
    }

    /// `<a:tblPr firstRow="1">`.
    #[getter]
    fn first_row_header(&self) -> bool {
        self.inner.first_row_header
    }

    /// `<a:tblPr lastRow="1">`.
    #[getter]
    fn last_row_header(&self) -> bool {
        self.inner.last_row_header
    }

    /// The cells, row-major.
    #[getter]
    fn cells(&self) -> Vec<PptxCell> {
        self.inner
            .cells
            .iter()
            .map(|cell| PptxCell {
                inner: Arc::clone(cell),
            })
            .collect()
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        pptx_table_repr(&self.inner)
    }
}

/// One PPTX table cell.
#[pyclass(module = "_tors_documents")]
pub struct PptxCell {
    inner: Arc<SharedPptxCell>,
}

#[pymethods]
impl PptxCell {
    /// 0-based row.
    #[getter]
    fn row(&self) -> usize {
        self.inner.row
    }

    /// 0-based starting column. An `hMerge` continuation takes the next
    /// physical cell slot, normally inside a preceding `gridSpan`; any other
    /// cell starts after earlier non-continuation spans.
    #[getter]
    fn col(&self) -> usize {
        self.inner.col
    }

    /// The cell's text (its paragraphs joined, one per line).
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The declared `rowSpan` (1 when undeclared).
    #[getter]
    fn row_span(&self) -> usize {
        self.inner.row_span
    }

    /// The declared `gridSpan` (1 when undeclared); the declared column
    /// extent starts at `col` and always ends within `cols`.
    #[getter]
    fn col_span(&self) -> usize {
        self.inner.col_span
    }

    /// True when this cell is a horizontal merge continuation.
    #[getter]
    fn h_merge(&self) -> bool {
        self.inner.h_merge
    }

    /// True when this cell is a vertical merge continuation.
    #[getter]
    fn v_merge(&self) -> bool {
        self.inner.v_merge
    }

    /// The hyperlinks of the runs inside this cell.
    #[getter]
    fn links(&self) -> Vec<PptxLink> {
        self.inner
            .links
            .iter()
            .map(|link| PptxLink {
                inner: Arc::clone(link),
            })
            .collect()
    }

    /// Structural equality (all eight fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        pptx_cell_repr(&self.inner)
    }
}

/// One PPTX hyperlink.
#[pyclass(module = "_tors_documents")]
pub struct PptxLink {
    inner: Arc<documents_impl::PptxLink>,
}

#[pymethods]
impl PptxLink {
    /// The hyperlinked runs' text (empty for a shape-level click action).
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The external URL; `None` for an internal target.
    #[getter]
    fn href(&self) -> Option<&str> {
        self.inner.href.as_deref()
    }

    /// The internal target (`ppaction://…` included).
    #[getter]
    fn anchor(&self) -> Option<&str> {
        self.inner.anchor.as_deref()
    }

    /// The hover tooltip, when declared.
    #[getter]
    fn tooltip(&self) -> Option<&str> {
        self.inner.tooltip.as_deref()
    }

    /// Structural equality (all four fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        pptx_link_repr(&self.inner)
    }
}

/// One PPTX picture's metadata (bytes never cross this surface).
#[pyclass(module = "_tors_documents")]
pub struct PptxImage {
    inner: Arc<documents_impl::PptxImage>,
}

#[pymethods]
impl PptxImage {
    /// The relationship id the picture embeds.
    #[getter]
    fn relationship_id(&self) -> Option<&str> {
        self.inner.relationship_id.as_deref()
    }

    /// The image part's format ("png", "jpeg", …).
    #[getter]
    fn file_ext(&self) -> Option<&str> {
        self.inner.file_ext.as_deref()
    }

    /// A linked picture's external target.
    #[getter]
    fn link_target(&self) -> Option<&str> {
        self.inner.link_target.as_deref()
    }

    /// Structural equality (all three fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        pptx_image_repr(&self.inner)
    }
}

/// One PPTX slide comment.
#[pyclass(module = "_tors_documents")]
pub struct PptxComment {
    inner: Arc<documents_impl::PptxComment>,
}

#[pymethods]
impl PptxComment {
    /// The author name when the deck's author list resolves it.
    #[getter]
    fn author(&self) -> Option<&str> {
        self.inner.author.as_deref()
    }

    /// The comment body text.
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// Structural equality (both fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        pptx_comment_repr(&self.inner)
    }
}

/// The ODT payload (the `document_structure` report's `payload` for an odt):
/// thin getters over the binding-private shared view of the core's struct;
/// `==` is structural.
#[pyclass(module = "_tors_documents")]
pub struct OdtStructure {
    inner: Arc<SharedOdtStructure>,
}

#[pymethods]
impl OdtStructure {
    /// The body's blocks, document order.
    #[getter]
    fn blocks(&self) -> Vec<OdfBlock> {
        self.inner
            .blocks
            .iter()
            .map(|block| OdfBlock {
                inner: Arc::clone(block),
            })
            .collect()
    }

    /// The footnote bodies, reference order.
    #[getter]
    fn footnotes(&self) -> Vec<OdfBlock> {
        self.inner
            .footnotes
            .iter()
            .map(|block| OdfBlock {
                inner: Arc::clone(block),
            })
            .collect()
    }

    /// The endnote bodies, reference order.
    #[getter]
    fn endnotes(&self) -> Vec<OdfBlock> {
        self.inner
            .endnotes
            .iter()
            .map(|block| OdfBlock {
                inner: Arc::clone(block),
            })
            .collect()
    }

    /// The comment bodies, document order.
    #[getter]
    fn comments(&self) -> Vec<OdfBlock> {
        self.inner
            .comments
            .iter()
            .map(|block| OdfBlock {
                inner: Arc::clone(block),
            })
            .collect()
    }

    /// Parts that could not be used (a corrupt, unreadable, or over-cap
    /// (> 2 MiB) manifest reported without inspecting its declarations once
    /// the plaintext content parsed; a readable manifest within the 2 MiB cap
    /// declaring `manifest:encryption-data` refuses fail-closed).
    #[getter]
    fn unreadable_parts(&self) -> Vec<&str> {
        self.inner
            .unreadable_parts
            .iter()
            .map(AsRef::as_ref)
            .collect()
    }

    /// True when the entry budget or cumulative text budget stopped the build.
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// True when the cumulative text budget omitted an entry or a bounded
    /// metadata field was capped.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// Structural equality (all seven fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        odt_structure_repr(&self.inner)
    }
}

/// The ODS payload (the `document_structure` report's `payload` for an ods).
#[pyclass(module = "_tors_documents")]
pub struct OdsStructure {
    inner: Arc<SharedOdsStructure>,
}

#[pymethods]
impl OdsStructure {
    /// The sheets, document order.
    #[getter]
    fn sheets(&self) -> Vec<OdfTable> {
        self.inner
            .sheets
            .iter()
            .map(|sheet| OdfTable {
                inner: Arc::clone(sheet),
            })
            .collect()
    }

    /// Parts that could not be used.
    #[getter]
    fn unreadable_parts(&self) -> Vec<&str> {
        self.inner
            .unreadable_parts
            .iter()
            .map(AsRef::as_ref)
            .collect()
    }

    /// True when the entry budget or cumulative text budget stopped the build.
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// True when the cumulative text budget omitted an entry or a bounded
    /// metadata field or cell value was capped.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// Structural equality (all four fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        ods_structure_repr(&self.inner)
    }
}

/// The ODP payload (the `document_structure` report's `payload` for an odp).
#[pyclass(module = "_tors_documents")]
pub struct OdpStructure {
    inner: Arc<SharedOdpStructure>,
}

#[pymethods]
impl OdpStructure {
    /// The slides, document order.
    #[getter]
    fn slides(&self) -> Vec<OdpSlide> {
        self.inner
            .slides
            .iter()
            .map(|slide| OdpSlide {
                inner: Arc::clone(slide),
            })
            .collect()
    }

    /// Parts that could not be used.
    #[getter]
    fn unreadable_parts(&self) -> Vec<&str> {
        self.inner
            .unreadable_parts
            .iter()
            .map(AsRef::as_ref)
            .collect()
    }

    /// True when the entry budget or cumulative text budget stopped the build.
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// True when the cumulative text budget omitted an entry or a bounded
    /// metadata field was capped.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// Structural equality (all four fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        odp_structure_repr(&self.inner)
    }
}

/// One ODP slide.
#[pyclass(module = "_tors_documents")]
pub struct OdpSlide {
    inner: Arc<SharedOdpSlide>,
}

#[pymethods]
impl OdpSlide {
    /// 0-based document order (the container anchor).
    #[getter]
    fn index(&self) -> usize {
        self.inner.index
    }

    /// The `draw:name` attribute.
    #[getter]
    fn name(&self) -> Option<&str> {
        self.inner.name.as_deref()
    }

    /// The slide's blocks, document order.
    #[getter]
    fn blocks(&self) -> Vec<OdfBlock> {
        self.inner
            .blocks
            .iter()
            .map(|block| OdfBlock {
                inner: Arc::clone(block),
            })
            .collect()
    }

    /// The `presentation:notes` bodies.
    #[getter]
    fn notes(&self) -> Vec<OdfBlock> {
        self.inner
            .notes
            .iter()
            .map(|block| OdfBlock {
                inner: Arc::clone(block),
            })
            .collect()
    }

    /// The `office:annotation` bodies.
    #[getter]
    fn comments(&self) -> Vec<OdfBlock> {
        self.inner
            .comments
            .iter()
            .map(|block| OdfBlock {
                inner: Arc::clone(block),
            })
            .collect()
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        odp_slide_repr(&self.inner)
    }
}

/// One ODF block.
#[pyclass(module = "_tors_documents")]
pub struct OdfBlock {
    inner: Arc<SharedOdfBlock>,
}

#[pymethods]
impl OdfBlock {
    /// `"heading" | "paragraph" | "list" | "list_item" | "table" | "frame" |
    /// "group"`.
    #[getter]
    fn kind(&self) -> &str {
        self.inner.kind
    }

    /// The block's visible text.
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// Headings: the declared outline level. Lists and list items: the
    /// 0-based nesting depth.
    #[getter]
    fn level(&self) -> Option<u32> {
        self.inner.level
    }

    /// The raw `text:style-name` / `draw:style-name`.
    #[getter]
    fn style_name(&self) -> Option<&str> {
        self.inner.style_name.as_deref()
    }

    /// `kind == "table"` only: the grid.
    #[getter]
    fn table(&self) -> Option<OdfTable> {
        self.inner.table.as_ref().map(|table| OdfTable {
            inner: Arc::clone(table),
        })
    }

    /// The block's hyperlinks, document order. On ODT/ODP `"table"` blocks,
    /// hyperlinks from table cells are attached here in row-major order.
    #[getter]
    fn links(&self) -> Vec<OdfLink> {
        self.inner
            .links
            .iter()
            .map(|link| OdfLink {
                inner: Arc::clone(link),
            })
            .collect()
    }

    /// The block's image references, document order (metadata only). On
    /// ODT/ODP `"table"` blocks, inline images from table cells are attached
    /// here in row-major order.
    #[getter]
    fn images(&self) -> Vec<OdfImage> {
        self.inner
            .images
            .iter()
            .map(|image| OdfImage {
                inner: Arc::clone(image),
            })
            .collect()
    }

    /// Structural equality (all seven fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        odf_block_repr(&self.inner)
    }
}

/// One ODF table or spreadsheet sheet.
#[pyclass(module = "_tors_documents")]
pub struct OdfTable {
    inner: Arc<SharedOdfTable>,
}

#[pymethods]
impl OdfTable {
    /// The declared `table:name`.
    #[getter]
    fn name(&self) -> Option<&str> {
        self.inner.name.as_deref()
    }

    /// The populated grid's row extent.
    #[getter]
    fn rows(&self) -> usize {
        self.inner.rows
    }

    /// The populated grid's column extent.
    #[getter]
    fn cols(&self) -> usize {
        self.inner.cols
    }

    /// The number of grid rows declared inside `table:table-header-rows`.
    #[getter]
    fn header_rows(&self) -> usize {
        self.inner.header_rows
    }

    /// The populated cells, row-major.
    #[getter]
    fn cells(&self) -> Vec<OdfCell> {
        self.inner
            .cells
            .iter()
            .map(|cell| OdfCell {
                inner: Arc::clone(cell),
            })
            .collect()
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        odf_table_repr(&self.inner)
    }
}

/// One ODF table cell.
#[pyclass(module = "_tors_documents")]
pub struct OdfCell {
    inner: Arc<documents_impl::OdfCell>,
}

#[pymethods]
impl OdfCell {
    /// 0-based row.
    #[getter]
    fn row(&self) -> usize {
        self.inner.row
    }

    /// 0-based starting column.
    #[getter]
    fn col(&self) -> usize {
        self.inner.col
    }

    /// The cell's typed value: bool | float | str | None, as the file states
    /// it (`office:value-type`). ODS `date`/`time` values are declared typed
    /// strings (`str`), so unlike xlsx decoded temporals they are capped by
    /// `max_cell_chars` and set `value_truncated`.
    #[getter]
    fn value(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match &self.inner.value {
            documents_impl::OdfScalar::Empty => Ok(py.None().into_any()),
            documents_impl::OdfScalar::Bool(value) => {
                let Ok(obj) = value.into_pyobject(py);
                Ok(obj.to_owned().into_any().unbind())
            }
            documents_impl::OdfScalar::Number(value) => {
                let Ok(obj) = value.into_pyobject(py);
                Ok(obj.into_any().unbind())
            }
            documents_impl::OdfScalar::Text(value) => {
                let Ok(obj) = value.as_str().into_pyobject(py);
                Ok(obj.into_any().unbind())
            }
            _ => Err(PyValueError::new_err("unsupported ODF cell scalar variant")),
        }
    }

    /// The cell's visible text (its paragraphs joined, one per line).
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The declared `table:formula`, verbatim.
    #[getter]
    fn formula(&self) -> Option<&str> {
        self.inner.formula.as_deref()
    }

    /// The declared `table:number-rows-spanned` (1 when undeclared), clamped
    /// to the 1,048,576 grid ceiling.
    #[getter]
    fn row_span(&self) -> usize {
        self.inner.row_span
    }

    /// The declared `table:number-columns-spanned` (1 when undeclared),
    /// clamped to the 1,048,576 grid ceiling.
    #[getter]
    fn col_span(&self) -> usize {
        self.inner.col_span
    }

    /// True for a `table:covered-table-cell`.
    #[getter]
    fn covered(&self) -> bool {
        self.inner.covered
    }

    /// True when this cell's `value` text was capped at the per-field limit.
    #[getter]
    fn value_truncated(&self) -> bool {
        self.inner.value_truncated
    }

    /// True when this cell's formula text was capped at the per-field limit.
    #[getter]
    fn formula_truncated(&self) -> bool {
        self.inner.formula_truncated
    }

    /// Structural equality (all ten fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        odf_cell_repr(&self.inner)
    }
}

/// One ODF hyperlink.
#[pyclass(module = "_tors_documents")]
pub struct OdfLink {
    inner: Arc<documents_impl::OdfLink>,
}

#[pymethods]
impl OdfLink {
    /// The linked runs' text.
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The `xlink:href` target.
    #[getter]
    fn href(&self) -> Option<&str> {
        self.inner.href.as_deref()
    }

    /// The `xlink:title` hover text.
    #[getter]
    fn title(&self) -> Option<&str> {
        self.inner.title.as_deref()
    }

    /// Structural equality (all three fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        odf_link_repr(&self.inner)
    }
}

/// One ODF image reference (bytes never cross this surface).
#[pyclass(module = "_tors_documents")]
pub struct OdfImage {
    inner: Arc<documents_impl::OdfImage>,
}

#[pymethods]
impl OdfImage {
    /// The `xlink:href` target.
    #[getter]
    fn href(&self) -> Option<&str> {
        self.inner.href.as_deref()
    }

    /// The enclosing frame's `draw:name`.
    #[getter]
    fn name(&self) -> Option<&str> {
        self.inner.name.as_deref()
    }

    /// The accessibility text (`svg:title`, then `svg:desc`).
    #[getter]
    fn alt_text(&self) -> Option<&str> {
        self.inner.alt_text.as_deref()
    }

    /// Structural equality (all three fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        odf_image_repr(&self.inner)
    }
}

/// The XLSX payload (the `document_structure` report's `payload` for an
/// xlsx): thin getters over the binding-private shared view of the core's
/// struct; `==` is structural.
#[pyclass(module = "_tors_documents")]
pub struct XlsxStructure {
    inner: Arc<SharedXlsxStructure>,
}

#[pymethods]
impl XlsxStructure {
    /// The worksheets, sheet order, hidden and macro sheets served.
    #[getter]
    fn sheets(&self) -> Vec<XlsxSheet> {
        self.inner
            .sheets
            .iter()
            .map(|sheet| XlsxSheet {
                inner: Arc::clone(sheet),
            })
            .collect()
    }

    /// The workbook's chart/dialog sheet names, capped at `max_cell_chars`.
    #[getter]
    fn chartsheets(&self) -> Vec<&str> {
        self.inner.chartsheets.iter().map(AsRef::as_ref).collect()
    }

    /// The workbook's declared tabs in `xl/workbook.xml` order: each a
    /// declared name plus kind (`worksheet | macro | chart | dialog |
    /// unreadable | unknown`), capped at `max_cell_chars`. `tabs[i]` is the
    /// declared workbook ordinal for the emitted prefix; the list is a
    /// prefix when the entry or text budget stops it. Untruncated, `sheets`
    /// lists parsed worksheets/macros in the same order as their resolved
    /// tabs, except that an ambiguous duplicate-name group keeps its parsed
    /// sheets while all its tabs are `unknown`.
    #[getter]
    fn tabs(&self) -> Vec<XlsxTab> {
        self.inner
            .tabs
            .iter()
            .map(|tab| XlsxTab {
                inner: Arc::clone(tab),
            })
            .collect()
    }

    /// The workbook-level defined names.
    #[getter]
    fn defined_names(&self) -> Vec<XlsxDefinedName> {
        self.inner
            .defined_names
            .iter()
            .map(|name| XlsxDefinedName {
                inner: Arc::clone(name),
            })
            .collect()
    }

    /// The 1904 date system flag.
    #[getter]
    fn date1904(&self) -> bool {
        self.inner.date1904
    }

    /// Names of sheets whose part could not be parsed (the intact sheets
    /// are served; the loss is on record), capped at `max_cell_chars`.
    #[getter]
    fn unreadable_sheets(&self) -> Vec<&str> {
        self.inner
            .unreadable_sheets
            .iter()
            .map(AsRef::as_ref)
            .collect()
    }

    /// Names of non-sheet package parts that could not be read or parsed
    /// (such as a malformed `xl/styles.xml` or a damaged relationship part),
    /// capped at `max_cell_chars`. When `xl/styles.xml` fails to parse,
    /// numeric date serials stay ordinary `"number"` cells and the failed
    /// part is recorded here.
    #[getter]
    fn unreadable_parts(&self) -> Vec<&str> {
        self.inner
            .unreadable_parts
            .iter()
            .map(AsRef::as_ref)
            .collect()
    }

    /// True when emission stopped at `MAX_STRUCTURE_ENTRIES` (shared across
    /// metadata entries and cells), when upstream omitted unreadable sheets
    /// or parts past its own report cap, or when the cumulative 64 MiB
    /// emitted-text budget omitted sheets, cells, or metadata entries.
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// True when any file-controlled variable-length text field was capped
    /// at `max_cell_chars`, or when the cumulative text budget omitted an
    /// entry.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// True when a number format's code exceeded
    /// `MAX_XLSX_NUMBER_FORMAT_CHARS` (255) and was omitted: the cells that
    /// named it stay non-temporal with `number_format=None`.
    #[getter]
    fn number_format_omitted(&self) -> bool {
        self.inner.number_format_omitted
    }

    /// Structural equality (all ten fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        xlsx_structure_repr(&self.inner)
    }
}

/// One declared workbook tab: its declared name and resolved kind.
#[pyclass(module = "_tors_documents")]
pub struct XlsxTab {
    inner: Arc<SharedXlsxTab>,
}

#[pymethods]
impl XlsxTab {
    /// The tab's declared name, capped at `max_cell_chars`.
    #[getter]
    fn name(&self) -> &str {
        &self.inner.name
    }

    /// `"worksheet" | "macro" | "chart" | "dialog" | "unreadable" |
    /// "unknown"`: the raw sheet kind; `"unreadable"` when the declared name
    /// matched `unreadable_sheets`; `"unknown"` when neither resolved
    /// unambiguously (including mixed duplicate outcomes or reports omitted
    /// past the upstream cap).
    #[getter]
    fn kind(&self) -> &str {
        self.inner.kind
    }

    /// Structural equality (both fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        xlsx_tab_repr(&self.inner)
    }
}

/// One XLSX worksheet.
#[pyclass(module = "_tors_documents")]
pub struct XlsxSheet {
    inner: Arc<SharedXlsxSheet>,
}

#[pymethods]
impl XlsxSheet {
    /// The sheet's display name, capped at `max_cell_chars`.
    #[getter]
    fn name(&self) -> &str {
        &self.inner.name
    }

    /// `"visible" | "hidden" | "veryHidden"`.
    #[getter]
    fn state(&self) -> &str {
        self.inner.state
    }

    /// The used range, computed from the parsed cells (styled-empty
    /// cells included); `None` for a sheet with no cells.
    #[getter]
    fn used_range(&self) -> Option<&str> {
        self.inner.used_range.as_deref()
    }

    /// The declared `<dimension>` string, capped at `max_cell_chars`
    /// (provenance, never the used range's source).
    #[getter]
    fn declared_dimension(&self) -> Option<&str> {
        self.inner.declared_dimension.as_deref()
    }

    /// The used range's max row index, 0-based; `None` for an empty
    /// sheet.
    #[getter]
    fn max_row(&self) -> Option<usize> {
        self.inner.max_row
    }

    /// The used range's max column index, 0-based; `None` for an empty
    /// sheet.
    #[getter]
    fn max_col(&self) -> Option<usize> {
        self.inner.max_col
    }

    /// The present cells, row-major, sparse.
    #[getter]
    fn cells(&self) -> Vec<XlsxCell> {
        self.inner
            .cells
            .iter()
            .map(|cell| XlsxCell {
                inner: Arc::clone(cell),
            })
            .collect()
    }

    /// The merged ranges as ref strings, capped at `max_cell_chars`.
    #[getter]
    fn merged_cells(&self) -> Vec<&str> {
        self.inner.merged_cells.iter().map(AsRef::as_ref).collect()
    }

    /// The sheet's hyperlinks.
    #[getter]
    fn hyperlinks(&self) -> Vec<XlsxHyperlink> {
        self.inner
            .hyperlinks
            .iter()
            .map(|link| XlsxHyperlink {
                inner: Arc::clone(link),
            })
            .collect()
    }

    /// The sheet's cell comments.
    #[getter]
    fn comments(&self) -> Vec<XlsxComment> {
        self.inner
            .comments
            .iter()
            .map(|comment| XlsxComment {
                inner: Arc::clone(comment),
            })
            .collect()
    }

    /// Number of formulas dropped upstream by the parser (e.g. an oversized
    /// shared-formula master or followers past the parser's text budget).
    #[getter]
    fn formulas_dropped(&self) -> usize {
        self.inner.formulas_dropped
    }

    /// True when comments were omitted from this sheet (either upstream by
    /// the parser or locally because `MAX_STRUCTURE_ENTRIES` or the
    /// cumulative 64 MiB text budget stopped emitting this sheet's comments).
    #[getter]
    fn comments_truncated(&self) -> bool {
        self.inner.comments_truncated
    }

    /// Set when the worksheet's XML is malformed or truncated and only rows
    /// before the damage were salvaged: describes what was kept and where
    /// parsing stopped. Capped at `max_cell_chars`; `None` for intact sheets.
    #[getter]
    fn damage(&self) -> Option<&str> {
        self.inner.damage.as_deref()
    }

    /// Structural equality (all thirteen fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        xlsx_sheet_repr(&self.inner)
    }
}

/// One XLSX cell: the value as the file states it, discriminated by
/// `type`, never coerced.
#[pyclass(module = "_tors_documents")]
pub struct XlsxCell {
    inner: Arc<documents_impl::XlsxCell>,
}

#[pymethods]
impl XlsxCell {
    /// The cell reference ("B3").
    #[getter]
    #[pyo3(name = "ref")]
    fn cell_reference(&self) -> &str {
        &self.inner.reference
    }

    /// 0-based row.
    #[getter]
    fn row(&self) -> usize {
        self.inner.row
    }

    /// 0-based column.
    #[getter]
    fn col(&self) -> usize {
        self.inner.col
    }

    /// `"number" | "string" | "boolean" | "error" | "date" |
    /// "datetime" | "time" | "duration" | "empty"`. A numeric cell whose
    /// cell-level number format (`<c s="...">`) is a date, datetime, time
    /// or elapsed-duration format is decoded to its ISO-8601 value (row-
    /// and column-carried styles on `<row s="...">` / `<col style="...">`
    /// are not inherited); a serial Excel cannot represent keeps its
    /// declared kind with `value=None` and `raw_serial` set.
    #[getter]
    #[pyo3(name = "type")]
    fn cell_type(&self) -> &str {
        self.inner.kind
    }

    /// The value by `type`: bool | float | str | None — a decoded temporal
    /// cell carries its ISO-8601 string. Text is bounded at the per-cell
    /// cap (`value_truncated` says whether it was cut); temporal values are
    /// bounded by construction.
    #[getter]
    fn value(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        match &self.inner.value {
            None => Ok(py.None().into_any()),
            Some(documents_impl::XlsxScalar::Bool(value)) => {
                let Ok(obj) = value.into_pyobject(py);
                Ok(obj.to_owned().into_any().unbind())
            }
            Some(documents_impl::XlsxScalar::Number(value)) => {
                let Ok(obj) = value.into_pyobject(py);
                Ok(obj.into_any().unbind())
            }
            Some(documents_impl::XlsxScalar::Text(value)) => {
                let Ok(obj) = value.as_ref().into_pyobject(py);
                Ok(obj.into_any().unbind())
            }
            Some(_) => Err(PyValueError::new_err(
                "unsupported XLSX cell scalar variant",
            )),
        }
    }

    /// The resolved `<f>` formula text (including shared-formula follower
    /// expansion), capped at `max_cell_chars`.
    #[getter]
    fn formula(&self) -> Option<&str> {
        self.inner.formula.as_deref()
    }

    /// Formula cells: whether a cached value rode the file.
    #[getter]
    fn has_cached_value(&self) -> bool {
        self.inner.has_cached_value
    }

    /// The numeric value exactly as the file stores it, on a numeric cell
    /// whose number format decoded as temporal (an invalid serial
    /// included); `None` everywhere else.
    #[getter]
    fn raw_serial(&self) -> Option<f64> {
        self.inner.raw_serial
    }

    /// The effective number-format id from the cell's stylesheet entry
    /// (`<c s="...">`, one-level `cellStyleXfs` fallback included; row- and
    /// column-carried styles on `<row s="...">` / `<col style="...">` are
    /// not inherited); `None` when unstyled or the unoverridden General
    /// format.
    #[getter]
    fn number_format_id(&self) -> Option<u32> {
        self.inner.number_format_id
    }

    /// The effective number-format code (canonical built-in or
    /// workbook-declared, at most 255 scalar values); `None` when unstyled,
    /// General, omitted for size, or a locale built-in whose canonical text
    /// the engine does not carry.
    #[getter]
    fn number_format(&self) -> Option<&str> {
        self.inner.number_format.as_deref()
    }

    /// True when this cell's value text was capped at `max_cell_chars`;
    /// numeric, boolean, temporal and empty cells are never cut.
    #[getter]
    fn value_truncated(&self) -> bool {
        self.inner.value_truncated
    }

    /// True when this cell's formula text was capped at `max_cell_chars`.
    #[getter]
    fn formula_truncated(&self) -> bool {
        self.inner.formula_truncated
    }

    /// Structural equality (all twelve fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        xlsx_cell_repr(&self.inner)
    }
}

/// One defined name.
#[pyclass(module = "_tors_documents")]
pub struct XlsxDefinedName {
    inner: Arc<documents_impl::XlsxDefinedName>,
}

#[pymethods]
impl XlsxDefinedName {
    /// The name, capped at `max_cell_chars`.
    #[getter]
    fn name(&self) -> &str {
        &self.inner.name
    }

    /// The formula/reference value, capped at `max_cell_chars`.
    #[getter]
    fn value(&self) -> &str {
        &self.inner.value
    }

    /// The sheet the name is scoped to, 0-based into the WORKBOOK's own
    /// sheet list (chartsheets included), verbatim; `None` for a
    /// workbook-level name.
    #[getter]
    fn local_sheet_id(&self) -> Option<u32> {
        self.inner.local_sheet_id
    }

    /// That sheet's display name, resolved from the workbook's sheet
    /// list when in range, capped at `max_cell_chars`.
    #[getter]
    fn local_sheet_name(&self) -> Option<&str> {
        self.inner.local_sheet_name.as_deref()
    }

    /// The name's hidden flag.
    #[getter]
    fn hidden(&self) -> bool {
        self.inner.hidden
    }

    /// True when `name`, `value`, or `local_sheet_name` was capped at
    /// `max_cell_chars`.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// Structural equality (all six fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        xlsx_defined_name_repr(&self.inner)
    }
}

/// One XLSX sheet hyperlink.
#[pyclass(module = "_tors_documents")]
pub struct XlsxHyperlink {
    inner: Arc<documents_impl::XlsxHyperlink>,
}

#[pymethods]
impl XlsxHyperlink {
    /// The cell the link sits on, capped at `max_cell_chars`.
    #[getter]
    fn cell_ref(&self) -> &str {
        &self.inner.cell_ref
    }

    /// The external URL, capped at `max_cell_chars`; `None` for an internal
    /// location.
    #[getter]
    fn href(&self) -> Option<&str> {
        self.inner.href.as_deref()
    }

    /// The internal location, capped at `max_cell_chars`; `None` for a URL.
    #[getter]
    fn anchor(&self) -> Option<&str> {
        self.inner.anchor.as_deref()
    }

    /// The tooltip, capped at `max_cell_chars`, when declared.
    #[getter]
    fn tooltip(&self) -> Option<&str> {
        self.inner.tooltip.as_deref()
    }

    /// True when `cell_ref`, `href`, `anchor`, or `tooltip` was capped at
    /// `max_cell_chars`.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        xlsx_hyperlink_repr(&self.inner)
    }
}

/// One XLSX cell comment.
#[pyclass(module = "_tors_documents")]
pub struct XlsxComment {
    inner: Arc<documents_impl::XlsxComment>,
}

#[pymethods]
impl XlsxComment {
    /// The cell the comment is attached to, capped at `max_cell_chars`.
    #[getter]
    fn cell_ref(&self) -> &str {
        &self.inner.cell_ref
    }

    /// The comment's author, capped at `max_cell_chars`, when the part
    /// names one.
    #[getter]
    fn author(&self) -> Option<&str> {
        self.inner.author.as_deref()
    }

    /// The comment's text, capped at `max_cell_chars`.
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// True when `cell_ref`, `author`, or `text` was capped at
    /// `max_cell_chars`.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// Structural equality (all four fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        xlsx_comment_repr(&self.inner)
    }
}

/// The HTML payload (the `document_structure` report's `payload` for
/// html): thin getters over the binding-private shared view of the core's
/// struct; `==` is structural.
#[pyclass(module = "_tors_documents")]
pub struct HtmlStructure {
    inner: Arc<SharedHtmlStructure>,
}

#[pymethods]
impl HtmlStructure {
    /// The nodes, reading order, parents before children.
    #[getter]
    fn nodes(&self) -> Vec<HtmlNode> {
        self.inner
            .nodes
            .iter()
            .map(|node| HtmlNode {
                inner: Arc::clone(node),
            })
            .collect()
    }

    /// True when nodes stopped at `MAX_STRUCTURE_ENTRIES` (the kept
    /// prefix stays index-sound; children filtered to kept indices).
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// Structural equality (both fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        html_structure_repr(&self.inner)
    }
}

/// One HTML node (the nine reachable kinds).
#[pyclass(module = "_tors_documents")]
pub struct HtmlNode {
    inner: Arc<SharedHtmlNode>,
}

#[pymethods]
impl HtmlNode {
    /// The crate's deterministic node id.
    #[getter]
    fn id(&self) -> &str {
        &self.inner.id
    }

    /// The parent node's index (`None` for roots) — always earlier.
    #[getter]
    fn parent(&self) -> Option<u32> {
        self.inner.parent
    }

    /// The children's indices, reading order.
    #[getter]
    fn children(&self) -> &[u32] {
        &self.inner.children
    }

    /// The crate's per-node attribute map — headings carry `{"id": …}`
    /// when the source heading had one; image nodes carry `None` (the
    /// collector drops img attributes: declared dimensions are NOT
    /// served — the disclosed v1 gap).
    #[getter]
    fn attributes(&self) -> Option<&std::collections::HashMap<String, String>> {
        self.inner.attributes.as_deref()
    }

    /// The node kind: `"heading" | "paragraph" | "list" | "list_item" |
    /// "table" | "image" | "code" | "quote" | "group"` — the nine the
    /// live collector emits (an unreachable variant is a typed refusal,
    /// never a silent kind=None).
    #[getter]
    fn kind(&self) -> &str {
        self.inner.kind
    }

    /// The node's text (heading/paragraph/list_item/code).
    #[getter]
    fn text(&self) -> Option<&str> {
        self.inner.text.as_deref()
    }

    /// Heading level 1-6 (a Group: the level that created it).
    #[getter]
    fn level(&self) -> Option<u8> {
        self.inner.level
    }

    /// List: whether ordered.
    #[getter]
    fn ordered(&self) -> Option<bool> {
        self.inner.ordered
    }

    /// Code: the language, when declared.
    #[getter]
    fn language(&self) -> Option<&str> {
        self.inner.language.as_deref()
    }

    /// Group: the section label — the creating heading's text (the
    /// crate's `label` and `heading_text` are the same string).
    #[getter]
    fn label(&self) -> Option<&str> {
        self.inner.label.as_deref()
    }

    /// Image: the src URL.
    #[getter]
    fn src(&self) -> Option<&str> {
        self.inner.src.as_deref()
    }

    /// Image: the alt text.
    #[getter]
    fn alt(&self) -> Option<&str> {
        self.inner.alt.as_deref()
    }

    /// Table: the grid.
    #[getter]
    fn grid(&self) -> Option<HtmlGrid> {
        self.inner.grid.as_ref().map(|grid| HtmlGrid {
            inner: Arc::clone(grid),
        })
    }

    /// Inline annotations, byte offsets into `text`.
    #[getter]
    fn annotations(&self) -> Vec<HtmlAnnotation> {
        self.inner
            .annotations
            .iter()
            .map(|annotation| HtmlAnnotation {
                inner: Arc::clone(annotation),
            })
            .collect()
    }

    /// Structural equality (all fourteen fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        html_node_repr(&self.inner)
    }
}

/// One HTML table grid.
#[pyclass(module = "_tors_documents")]
pub struct HtmlGrid {
    inner: Arc<SharedHtmlGrid>,
}

#[pymethods]
impl HtmlGrid {
    /// The grid's row count.
    #[getter]
    fn rows(&self) -> u32 {
        self.inner.rows
    }

    /// The grid's column count.
    #[getter]
    fn cols(&self) -> u32 {
        self.inner.cols
    }

    /// The origin cells, ordered by (row, col), sparse under spans.
    #[getter]
    fn cells(&self) -> Vec<HtmlGridCell> {
        self.inner
            .cells
            .iter()
            .map(|cell| HtmlGridCell {
                inner: Arc::clone(cell),
            })
            .collect()
    }

    /// Structural equality (all three fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        html_grid_repr(&self.inner)
    }
}

/// One HTML grid cell.
#[pyclass(module = "_tors_documents")]
pub struct HtmlGridCell {
    inner: Arc<documents_impl::HtmlGridCell>,
}

#[pymethods]
impl HtmlGridCell {
    /// The cell's text.
    #[getter]
    fn content(&self) -> &str {
        &self.inner.content
    }

    /// 0-based row.
    #[getter]
    fn row(&self) -> u32 {
        self.inner.row
    }

    /// 0-based column.
    #[getter]
    fn col(&self) -> u32 {
        self.inner.col
    }

    /// The row span (1 unless a merge covers).
    #[getter]
    fn row_span(&self) -> u32 {
        self.inner.row_span
    }

    /// The column span (1 unless a merge covers).
    #[getter]
    fn col_span(&self) -> u32 {
        self.inner.col_span
    }

    /// Whether this is a header cell (`<th>`).
    #[getter]
    fn is_header(&self) -> bool {
        self.inner.is_header
    }

    /// Structural equality (all six fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        html_grid_cell_repr(&self.inner)
    }
}

/// One inline annotation on an HTML node's text.
#[pyclass(module = "_tors_documents")]
pub struct HtmlAnnotation {
    inner: Arc<documents_impl::HtmlAnnotation>,
}

#[pymethods]
impl HtmlAnnotation {
    /// The annotation kind ("link", "bold", …).
    #[getter]
    fn kind(&self) -> &str {
        self.inner.kind
    }

    /// Start byte offset into the node's text (inclusive).
    #[getter]
    fn start(&self) -> u32 {
        self.inner.start
    }

    /// End byte offset (exclusive).
    #[getter]
    fn end(&self) -> u32 {
        self.inner.end
    }

    /// Link: the href, verbatim (no decoding, no resolution).
    #[getter]
    fn url(&self) -> Option<&str> {
        self.inner.url.as_deref()
    }

    /// Link: the `title` attribute, when declared.
    #[getter]
    fn title(&self) -> Option<&str> {
        self.inner.title.as_deref()
    }

    /// Structural equality (all five fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        html_annotation_repr(&self.inner)
    }
}

/// The msg payload (the `document_structure` report's `payload` for a
/// `.msg` message): thin getters over `Arc<SharedMsgStructure>`, the
/// binding-private shared view of the core's struct; `==` is structural.
/// Every body part is reported raw — no engine ran on it — and the
/// attachments are metadata only (payload bytes never cross this surface).
#[pyclass(module = "_tors_documents")]
pub struct MsgStructure {
    inner: Arc<SharedMsgStructure>,
}

#[pymethods]
impl MsgStructure {
    /// The sender (the `From:` parts), when the message names one.
    #[getter]
    fn sender(&self) -> Option<MsgPerson> {
        self.inner.sender.as_ref().map(|inner| MsgPerson {
            inner: Arc::clone(inner),
        })
    }

    /// The To recipients, in the message's recipient order.
    #[getter]
    fn to(&self) -> Vec<MsgPerson> {
        people(&self.inner.to)
    }

    /// The Cc recipients.
    #[getter]
    fn cc(&self) -> Vec<MsgPerson> {
        people(&self.inner.cc)
    }

    /// The Bcc recipients.
    #[getter]
    fn bcc(&self) -> Vec<MsgPerson> {
        people(&self.inner.bcc)
    }

    /// `PidTagSubject`, verbatim (trailing NULs stripped).
    #[getter]
    fn subject(&self) -> Option<&str> {
        self.inner.subject.as_deref()
    }

    /// `PidTagMessageClass` ("IPM.Note", …).
    #[getter]
    fn message_class(&self) -> Option<&str> {
        self.inner.message_class.as_deref()
    }

    /// `PidTagClientSubmitTime`, RFC 3339 UTC; never conflated with
    /// `received_at`.
    #[getter]
    fn sent_at(&self) -> Option<&str> {
        self.inner.sent_at.as_deref()
    }

    /// `PidTagMessageDeliveryTime`, RFC 3339 UTC.
    #[getter]
    fn received_at(&self) -> Option<&str> {
        self.inner.received_at.as_deref()
    }

    /// `PidTagInternetMessageId`.
    #[getter]
    fn message_id(&self) -> Option<&str> {
        self.inner.message_id.as_deref()
    }

    /// `PidTagInReplyToId`.
    #[getter]
    fn in_reply_to(&self) -> Option<&str> {
        self.inner.in_reply_to.as_deref()
    }

    /// Which body part the property table selects: `"html"`,
    /// `"rtf"`, `"plain"`, or `"none"`.
    #[getter]
    fn body_format(&self) -> &str {
        self.inner.body_format
    }

    /// The raw `PR_BODY` text, decoded through the message codepage.
    #[getter]
    fn body_text(&self) -> Option<&str> {
        self.inner.body_text.as_deref()
    }

    /// The raw decoded `PR_HTML`: UNTRUSTED raw email HTML, so sanitize
    /// it before rendering in a browser or webview. Read from the first
    /// present `PtypBinary`, `PtypString`, or `PtypString8` spelling
    /// (`PtypString` decodes as UTF-16LE; `PtypBinary` and `PtypString8`
    /// decode through `PidTagInternetCodepage`, `PidTagMessageCodepage`,
    /// or HTML encoding detection). `None` for an MS-OXRTFEX `\fromhtml1`
    /// message: V1 does not de-encapsulate the HTML, and the payload says
    /// so rather than handing back markup it did not extract.
    #[getter]
    fn body_html(&self) -> Option<&str> {
        self.inner.body_html.as_deref()
    }

    /// Whether an RTF body property is present.
    #[getter]
    fn has_rtf(&self) -> bool {
        self.inner.has_rtf
    }

    /// The attachments, metadata only, in the message's own order.
    #[getter]
    fn attachments(&self) -> Vec<MsgAttachment> {
        self.inner
            .attachments
            .iter()
            .map(|attachment| MsgAttachment {
                inner: Arc::clone(attachment),
            })
            .collect()
    }

    /// Independent metadata losses the parse worked around (an unassigned
    /// codepage, an unrepresentable timestamp, a missing value or payload
    /// stream, a recipient without a usable type, a non-storage root entry
    /// carrying a collection prefix, or a declared collection count above
    /// the storages found), capped at 32.
    #[getter]
    fn unreadable_parts(&self) -> Vec<&str> {
        self.inner
            .unreadable_parts
            .iter()
            .map(AsRef::as_ref)
            .collect()
    }

    /// True when a list cap stopped the build (the recipient/attachment
    /// caps or the `unreadable_parts` cap); never set for a resource-safety
    /// refusal, which fails the call.
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// Structural equality (all seventeen fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        msg_structure_repr(&self.inner)
    }
}

fn people(entries: &[Arc<tors::msg_impl::MsgPerson>]) -> Vec<MsgPerson> {
    entries
        .iter()
        .map(|person| MsgPerson {
            inner: Arc::clone(person),
        })
        .collect()
}

/// One message address (a sender or a recipient).
#[pyclass(module = "_tors_documents")]
pub struct MsgPerson {
    inner: Arc<tors::msg_impl::MsgPerson>,
}

#[pymethods]
impl MsgPerson {
    /// The display name.
    #[getter]
    fn name(&self) -> Option<&str> {
        self.inner.name.as_deref()
    }

    /// The address: an SMTP spelling wins over an X.500 DN.
    #[getter]
    fn address(&self) -> Option<&str> {
        self.inner.address.as_deref()
    }

    /// `"SMTP"` when the address came from an SMTP property; otherwise the
    /// message's own address type (`"EX"` for an X.500 DN).
    #[getter]
    fn address_type(&self) -> Option<&str> {
        self.inner.address_type.as_deref()
    }

    /// Structural equality (all three fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        msg_person_repr(&self.inner)
    }
}

/// One attachment's metadata. The payload bytes never cross this surface.
#[pyclass(module = "_tors_documents")]
pub struct MsgAttachment {
    inner: Arc<tors::msg_impl::MsgAttachment>,
}

#[pymethods]
impl MsgAttachment {
    /// The message's own attachment number (`__attach_version1.0_#<hex>`).
    #[getter]
    fn index(&self) -> u32 {
        self.inner.index
    }

    /// The filename (long over short over display name), NUL-stripped and
    /// UNTRUSTED: the message chooses it, so never use it as a path
    /// without the caller's own containment check.
    #[getter]
    fn filename(&self) -> Option<&str> {
        self.inner.filename.as_deref()
    }

    /// `PidTagAttachMimeTag`.
    #[getter]
    fn mime_type(&self) -> Option<&str> {
        self.inner.mime_type.as_deref()
    }

    /// `PidTagAttachContentId`, the inline-part identifier.
    #[getter]
    fn content_id(&self) -> Option<&str> {
        self.inner.content_id.as_deref()
    }

    /// A by-value payload stream's declared length, read from the
    /// container's directory entry; the bytes are never read. `None` for
    /// every other method, which keeps its payload elsewhere.
    #[getter]
    fn size_bytes(&self) -> Option<u64> {
        self.inner.size_bytes
    }

    /// `"by_value" | "embedded_msg" | "reference" | "ole" | "other"`.
    #[getter]
    fn method(&self) -> &str {
        self.inner.method
    }

    /// Whether the attachment is an inline part (`content_id` present).
    #[getter]
    fn is_inline(&self) -> bool {
        self.inner.is_inline
    }

    /// Structural equality (all seven fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        msg_attachment_repr(&self.inner)
    }
}

/// `tors.documents.pdf_link_uris(path, data=None, password=None,
/// backend="auto", max_bytes=None, max_pages=None) -> list[list[str]]`: or
/// `pdf_link_uris(data=...)`: the
/// `/Annots` link walk: for every page,
/// the URIs of its `/Subtype /Link` annotations whose action is a URI
/// (`/A << /S /URI /URI (...) >>`), in annotation order: one `list[str]`
/// per page, page order, empty lists for pages without link annotations.
///
/// Why this exists alongside the markdown's inline `[text](uri)` links:
/// the two answer different questions. The markdown carries links whose
/// visible text belongs in prose; this walk carries the raw URI list:
/// including URIs behind link rectangles whose text is not itself a link
/// (a "click here" button, an image, a bare rectangle) which no text
/// rendering surfaces at all. The caller that motivated it measured the
/// difference on real resumes: 60 documents, 16 links from the text layer,
/// 34 from the annotations: a quarter of candidates gained a
/// LinkedIn/GitHub URL no text shape would show. Deduplication and
/// canonicalization are deliberately not done here: the verbatim
/// engine-read list is the honest output, and callers canonicalize
/// differently (per-page review panels vs whole-document projections).
///
/// Scope, narrow: URI actions only. `GoTo` (in-document
/// navigation) and `GoToR` (a remote file) contribute nothing and are not
/// fabricated into `file://` shapes. Non-link annotations are skipped by
/// the subtype filter; malformed annotation dictionaries are skipped by
/// pdf_oxide (its parse tolerates them) rather than poisoning the page.
///
/// `backend` names the engine lane, the same vocabulary the conversion
/// pair takes: `"auto"` (the default; the native layer takes `None` as
/// the same choice) and `"oxide"` both run pdf_oxide:
/// the mapping `engine_for` makes for PDF ("oxide" is the oxide-family
/// engine for this format), byte-identical output either way (the
/// annotation walk is pdf_oxide's reader). `"anydoc"` is refused before
/// any work runs, a named `ValueError` raised under the GIL ahead of the
/// detach and the encrypted door check: a capability refusal, not the
/// format-level UnsupportedBackend (PDF+anydoc is a usable conversion
/// pair): anydoc's PDF surface is whole-document markdown only
/// (~anydoc-0.2.5/src/formats/pdf.rs), and it has no annotation surface
/// at all to walk. Whole-document conversion is the conversion pair's
/// call: `to_markdown`/`to_text` with `backend="anydoc"`
/// (`NeedsOcrError` is that lane's scanned-page signal).
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`).
/// An explicit budget binds this family pre-read exactly as it binds the
/// conversion pair, the shared source-spine gate: the `path=`'s size at
/// the stat and again on the open handle, the `data=` length before the
/// copy; never a byte over budget is read or copied, and it overrides the
/// default in either direction. `None` (the default) still runs no
/// lane-specific policy on the pdf lane, the unchanged doctrine: the
/// 32 MiB default ceiling is the core's post-read check on the
/// amplified lanes (anydoc/office_oxide/html/msg), lanes these PDF-only calls never run
/// (pdf_oxide's own resource limits govern here); the pdf lane instead
/// reads under [`MAX_INPUT_READ`], the finite 512 MiB backstop, a
/// memory-safety floor rather than a lane policy.
///
/// `max_pages=` is the family's pre-inspection ceiling, charged against the
/// document's total page count (this surface has no `pages=` selection): an
/// over-limit call raises the plain `ValueError` (`PDF extraction count {n}
/// exceeds the max_pages ceiling of {limit}`) with `.kind =
/// "page_limit_exceeded"` before the output vector is sized or the first
/// page's annotations are read, so it is refused even when the first page is
/// damaged. It is parsed last among the options and before the read, so a
/// `bool` or non-`int` is a `TypeError`, a value below one a `ValueError`, and
/// an unrepresentable int `ValueError("max_pages ... is too large")`; values
/// above the document's own 50,000-page cap are accepted. `None` (the default)
/// leaves that cap as the only limit, and the cap itself stays untagged.
///
/// Errors: `OSError` (matched subclass) for a missing/unreadable `path=`;
/// `ValueError` for bytes that do not parse as a PDF, and for a
/// FIFO/device/socket `path=` (regular files only, the shared source
/// spine); the capability `ValueError` for `backend="anydoc"` (under the
/// GIL, before any work runs, so an encrypted document under it
/// surfaces the backend refusal, never the door-check error); the
/// ceiling `ValueError` for an input over an explicit `max_bytes` (both
/// sizes named, refused before the read or copy); the caller ceiling's
/// plain `ValueError` for a document with more pages than `max_pages=`.
/// Same GIL model as
/// `pdf_classify`: the source marshalling under the GIL, the
/// read+page-tree+annotation walk under one `py.detach`, the nested list
/// marshalling (O(annotations)) after the reacquire.
#[pyfunction(signature = (
    path = None,
    data = None,
    password = None,
    backend = None,
    max_bytes = None,
    max_pages = None,
))]
pub fn pdf_link_uris(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_pages: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<Vec<String>>> {
    let source = parse_source(path, data, "pdf_link_uris")?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    if backend == Backend::Anydoc {
        return Err(refuse_anydoc(
            "the /Annots link walk (it has no annotation surface)",
        ));
    }
    let max_bytes = parse_max_bytes(max_bytes)?;
    let max_pages = parse_max_pages(max_pages)?;
    finish_pdf_lane(
        py,
        py.detach(move || {
            let bytes = source.into_bytes(max_bytes)?;
            tors::pdf_impl::link_uris_with_max_pages(bytes, password.as_deref(), max_pages)
                .map_err(PdfLaneError::from)
        }),
    )
}

/// `tors.documents.pdf_outlines(path, data=None, password=None,
/// backend="auto", max_bytes=None, max_pages=None) -> list[PdfOutlineItem]`:
/// the document's bookmarks in flat preorder, safely and deterministically.
///
/// Each item carries its decoded `/Title` (`""` when absent or non-string),
/// 0-based `level` and `parent` preorder index (`parent` is `None` exactly
/// when `level == 0`, otherwise strictly less than its own index), the
/// resolved physical `page_index` (or `None` when absent, dangling, or
/// non-local), and `uri` for an `/A << /S /URI /URI (...) >>` action
/// only. `/Dest` takes precedence over `/A`; remote `/GoToR` and other
/// actions never map to a local page. Named destinations resolve through a
/// lazy single-pass index over `/Dests` and `/Names -> /Dests` preserving
/// raw byte keys.
///
/// Cyclic or shared outline items, name-tree cycles and DAGs, over-deep
/// graphs, and the published per-call resource caps (at most 100 graph
/// levels, 200,000 examined graph nodes, and 16 MiB of decoded text) fail
/// closed with `ValueError` rather than looping, recursing, or emitting
/// partial output. An absent or `null` `/Outlines` is `[]`; a non-dictionary
/// `/Outlines` fails closed.
///
/// `backend` is `"auto"`/`"oxide"` (the pdf_oxide lane, byte-identical;
/// `"anydoc"` is refused under the GIL before any work runs because its PDF
/// lane has no bookmark surface). `password` unlocks an encrypted PDF (`None`
/// leaves the fail-closed door: a locked PDF raises a plain `ValueError`
/// carrying `.kind == "encrypted"`; a wrong password raises one without
/// `.kind`). An explicit `max_bytes` binds before the read, `None` retains
/// the finite 512 MiB read backstop. `max_pages` is a pre-inspection ceiling
/// on the document's page count, refused as `.kind == "page_limit_exceeded"`
/// before any outline work runs. Same GIL model as `pdf_link_uris`: source
/// marshalling under the GIL, one `py.detach` across read+open+walk, and
/// O(items) pyclass construction after the reacquire.
#[pyfunction(signature = (
    path = None,
    data = None,
    password = None,
    backend = None,
    max_bytes = None,
    max_pages = None,
))]
pub fn pdf_outlines(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_pages: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<PdfOutlineItem>> {
    let source = parse_source(path, data, "pdf_outlines")?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    if backend == Backend::Anydoc {
        return Err(refuse_anydoc(
            "the /Outlines bookmark tree (it has no bookmark surface)",
        ));
    }
    let max_bytes = parse_max_bytes(max_bytes)?;
    let max_pages = parse_max_pages(max_pages)?;
    let items = finish_pdf_lane(
        py,
        py.detach(move || {
            let bytes = source.into_bytes(max_bytes)?;
            tors::pdf_impl::outlines_with_max_pages(bytes, password.as_deref(), max_pages)
                .map_err(PdfLaneError::from)
        }),
    )?;
    Ok(items
        .into_iter()
        .map(|inner| PdfOutlineItem { inner })
        .collect())
}

/// `tors.documents.pdf_form_fields(path, data=None, password=None,
/// backend="auto", max_bytes=None, max_pages=None) -> list[PdfFormField]`:
/// the document's AcroForm terminal fields and their visual widgets.
///
/// Only terminal fields are emitted (non-terminal grouping containers and
/// anonymous junk are skipped); `/FT`, `/Ff`, and `/V` inherit down `/Kids`
/// with local overrides (an absent `/Ff` inherits from its parent and defaults
/// to `0` at root, while a present `null` `/Ff` overrides inherited flags to
/// `0`), `/T` composes by dot-join, and `/TU` and choice
/// `/Opt` stay local. Text, checkbox (`/No` is `True`), radio, pushbutton,
/// combo/list choice, signature (presence only, not cryptographic
/// verification), and unknown fields follow their typed value rules; stream
/// `/V` text values return `None`. Missing or unrecognized `/FT` reports
/// `"unknown"` instead of failing the document.
///
/// Widget placement resolves `/P` through a lazy page index; only widgets
/// without a resolvable `/P` trigger one `/Annots` fallback scan, charging
/// every examined annotation. Unplaced widgets report `page_index = None`
/// and `bbox = None` without failing the document; placed widgets transform
/// `/Rect` through the page's CropBox-and-`/Rotate` render frame.
///
/// Cyclic or shared field references, contradictory radio+pushbutton `/Btn`
/// flags, every other non-integer, negative, or `> u32::MAX` `/Ff` value, and
/// the published per-call caps (at most 100 graph levels, 200,000 examined
/// graph nodes, and 16 MiB of decoded text) fail closed with `ValueError` and
/// no partial output.
///
/// `backend` is `"auto"`/`"oxide"` (the pdf_oxide lane, byte-identical;
/// `"anydoc"` is refused under the GIL before any work runs because its PDF
/// lane has no form-field surface). `password` unlocks an encrypted PDF
/// (`None` leaves the fail-closed door: a locked PDF raises a plain
/// `ValueError` carrying `.kind == "encrypted"`; a wrong password raises
/// one without `.kind`). An explicit `max_bytes` binds before the read;
/// `max_pages` is a pre-inspection ceiling on the document's page count,
/// refused as `.kind == "page_limit_exceeded"` before any form work runs.
/// Same GIL model as `pdf_outlines`: source marshalling under the GIL, one
/// `py.detach` across read+open+walk+shared-view construction, and O(fields)
/// pyclass construction after the reacquire.
#[pyfunction(signature = (
    path = None,
    data = None,
    password = None,
    backend = None,
    max_bytes = None,
    max_pages = None,
))]
pub fn pdf_form_fields(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_pages: Option<&Bound<'_, PyAny>>,
) -> PyResult<Vec<PdfFormField>> {
    let source = parse_source(path, data, "pdf_form_fields")?;
    let password = parse_password(password)?;
    let backend = parse_backend(backend)?;
    if backend == Backend::Anydoc {
        return Err(refuse_anydoc(
            "the AcroForm field tree (it has no form-field surface)",
        ));
    }
    let max_bytes = parse_max_bytes(max_bytes)?;
    let max_pages = parse_max_pages(max_pages)?;
    let fields = finish_pdf_lane(
        py,
        py.detach(move || {
            let bytes = source.into_bytes(max_bytes)?;
            tors::pdf_impl::form_fields_with_max_pages(bytes, password.as_deref(), max_pages)
                .map(|fields| {
                    fields
                        .into_iter()
                        .map(|field| Arc::new(SharedFormField::from(field)))
                        .collect::<Vec<_>>()
                })
                .map_err(PdfLaneError::from)
        }),
    )?;
    Ok(fields
        .into_iter()
        .map(|inner| PdfFormField { inner })
        .collect())
}

/// `tors.documents.to_markdown(path, data=None, format=None,
/// backend="auto", pages=None, password=None, max_bytes=None,
/// exclude_tags=None)
/// -> (format, markdown)` (or `to_markdown(data=...)`): convert
/// any working-format document: pdf, doc/docx, xls/xlsx, ppt/pptx, rtf,
/// odt/ods/odp, epub, csv, html, msg, vtt/srt, to GitHub-Flavored Markdown, on the
/// measured-best engine for its format. Exactly one of `path` (a file, the
/// only positional) or `data` (the document's bytes: the in-memory
/// caller's entry, no temp-file roundtrip; a `data=` call has no name to
/// consult, so format resolution rests on `format=` and the content
/// markers alone, `sniff`'s doctrine): passing both or neither raises
/// before any work runs.
///
/// `format` names the format explicitly (extension spelling, no dot,
/// case-insensitive: `"pdf"`, `"html"`, `"docx"`, `"xlsx"`, `"pptx"`,
/// `"doc"`, `"xls"`, `"ppt"`, `"rtf"`, `"odt"`, `"ods"`, `"odp"`,
/// `"epub"`, `"csv"`, `"msg"`, `"vtt"` (alias `"webvtt"`), and `"srt"`,
/// plus container variants like `"docm"`/`"xlsm"`).
/// `None` (the default) sniffs it from the file's content markers: the
/// PDF header, the RTF open group, OLE stream names, the ZIP package
/// mimetype, the WebVTT/SRT signatures, the HTML document marker, and the bounded 64 KiB CSV
/// delimiter heuristic: with the path's extension as the fallback for
/// inputs content sniffing declines (such as single-column CSV or an HTML
/// fragment), so a mislabeled file still converts correctly. The returned
/// `format` is the name the conversion actually used.
///
/// `password` unlocks an encrypted PDF (the PDF kinds only: a password
/// on any other format is a `ValueError`, never a silently-ignored
/// argument). Without one, every PDF entry fails closed: the door check
/// at open raises, never empty output masquerading as "no content" (the
/// pre-fix shape, measured on an RC4-128 fixture: the markdown
/// and text surfaces returned `""` on a locked document while classify
/// raised). A wrong password is its own clean `ValueError`.
///
/// `max_bytes` is the caller's input budget in bytes (a positive `int`).
/// An explicit budget is binding on every engine lane: it is enforced
/// before a byte is read (a `path=`'s size at open, a `data=` call's
/// length): the engine lane is unknowable before the container sniff
/// that these very bytes feed, so a budget that waited for the lane to
/// be known would be a budget the pdf/HTML lanes never see (the pre-fix
/// shape, probed: `max_bytes=1` on a real PDF converted
/// unmolested; and worse, `to_text(path="/dev/zero", max_bytes=65536)`
/// read forever: the ceiling ran only in the core, only after the
/// read). `None` (the default) keeps the default-ceiling doctrine
/// exactly as before: the measured 32 MiB, enforced during the path read
/// and, on the data lane, over the caller's resident bytes, on the lanes that
/// amplify input into resident
/// memory: anydoc
/// (~36x on benign csv shapes but ~146x worst case on adversarial ones (a
/// 24 MiB many-short-cells csv peaked at 3.4 GiB, stable across sizes,
/// so the 32 MiB default ceiling budgets ~4.6 GiB worst case: size
/// workers for that or pass a lower `max_bytes`), office_oxide
/// 0.1.17 (per-part decompression caps of 512 MiB, declared and actual; a
/// 1,000× inflate-ratio cap past a 64 MiB floor; a 2 GiB package-wide
/// decompressed-byte account; a per-document text budget (256 Mi-character
/// ceiling, scaled down for small inputs) that truncates with an explicit
/// notice; XML nesting depth 100 on its own 16 MB
/// parse stack) with the tors-documents seam's stricter 512 MiB
/// total-across-parts audit in front of it (declared sizes summed, then
/// the parts re-inflated under a hard remaining-budget bound of one byte
/// past what the earlier parts left, so a lying header cannot get past it
/// and no part inflates a second ceiling's worth), HTML (~23x input: the
/// converter holds the whole input and output at once; a 48 MiB doctype HTML peaked at
/// 1118 MiB, measured), and msg (the whole container plus bounded MAPI
/// streams, with a 16 MiB decompressed-RTF cap), and WebVTT/SRT (decoded text,
/// buffered cues, and rendered output). The pdf lane runs no lane-specific 32 MiB
/// policy under the default (pdf_oxide's own resource limits govern
/// there), but it no longer reads unbounded either: it reads under
/// [`MAX_INPUT_READ`], the finite 512 MiB backstop, a memory-safety
/// floor rather than a lane policy.
///
/// `backend` picks the engine where they overlap: `"auto"` (the default;
/// the native layer takes `None` as the same choice) routes by the
/// measured table in `tors-core`'s `documents_impl`: PDF to pdf_oxide (two-column reading order, link annotations, line structure),
/// HTML to html-to-markdown-rs (script/style dropped by construction),
/// Outlook msg to the bounded native MAPI engine, WebVTT/SRT to the native
/// transcript parser, and the office/text formats to anydoc (style-based docx headings, list markers,
/// rtf/odt/epub/csv coverage); `"oxide"` forces the oxide family
/// (pdf_oxide for PDF, office_oxide for docx/xlsx/pptx and legacy
/// doc/xls/ppt) and `"anydoc"` forces anydoc: both raise `ValueError` on
/// a format the forced engine cannot read, never a silent fallback.
///
/// `pages` selects a PDF page subset (PDF on the pdf_oxide lane only, else
/// `ValueError`): a single `int` (one 0-based page), a `list` of ints (the
/// explicit set), or a 2-tuple `(start, stop)` (a half-open range, Python
/// convention: `(1, 3)` is the second and third pages; indices are
/// 0-based). The selection is deduped into
/// document order and the per-page conversions are joined with pdf_oxide's
/// own inter-page separator, so a full range is byte-identical to the
/// whole-document conversion.
///
/// `exclude_tags` drops HTML elements from the conversion, together with
/// every nested descendant: the web-page ingestion caller's boilerplate
/// filter (`to_markdown(..., exclude_tags=tors.documents.HTML_BOILERPLATE_TAGS)`
/// for navigation, sidebars, footers, scripts, styles). Each entry must be
/// one tag name: ASCII letters, digits, or `-`, starting with a letter;
/// names are lowercased and deduped. A wrong Python type (a non-sequence,
/// a bare `str`, a non-`str` entry) is a `TypeError`; a CSS selector
/// spelling (a combinator, class, id, attribute, or pseudo-class), a
/// lone-surrogate entry, or a sequence yielding more entries than the
/// exclusion list's batch cap allows is a
/// `ValueError`. The engine *silently skips* a selector it cannot parse,
/// so a malformed exclusion would pass the very content the caller asked to
/// drop. `None` (the default) and an empty sequence convert unchanged. On
/// any format other than HTML a non-empty `exclude_tags` is a
/// `ValueError`: the exclusion applies to the HTML element tree only, and
/// could otherwise only be
/// ignored (`pages=`' non-PDF refusal, same doctrine). A caller that needs
/// the document's `<title>` should read it before excluding (`head`
/// included): the exclusion is content filtering, not metadata routing.
///
/// Errors: argument refusals raise under the GIL, before any work runs,
/// each naming the argument and repr'ing the offending value:
/// `TypeError` for a wrong-typed `format=`/`backend=`/`path`/`pages=`
/// (a non-string format or backend; a bool, float, or str where a page
/// index belongs), `ValueError` for a wrong value or shape (an unknown
/// or empty `backend=` name; a negative, empty, or backwards `pages=`
/// range, a range endpoint no PDF can carry (past the 8,388,607-object
/// cross-reference ceiling, refused before the range is built); a
/// non-Unicode path; a path with an embedded NUL byte:
/// CPython's own `open()` refusal). The input-side and document
/// failures are constructed after the GIL is reacquired: `OSError` for
/// a missing/unreadable file (the matched subclass:
/// `FileNotFoundError`, `IsADirectoryError`: directories keep their
/// pinned shape); `ValueError` naming `path` and the kind for a
/// FIFO/device/socket `path=` (regular files only, so the unbounded
/// `/dev/zero` read and the no-writer FIFO block can never begin), and
/// the ceiling `ValueError`: both sizes named, the core's own message
/// on the metered lanes: for any input over an explicit `max_bytes`
/// (refused before the read or copy); `NeedsOcrError` (a `ValueError`
/// subclass carrying `.pages` and `.page_count`) when the anydoc
/// backend hits a PDF with scanned pages: route the document to OCR;
/// `ValueError` for an unknown format name, an undetectable file, an
/// unusable backend/format pair, an out-of-bounds `pages=` selection
/// (the core's message names the page count), or a
/// malformed/encrypted/over-limit document.
///
/// GIL model: the whole argument marshalling (path, format, backend,
/// pages: validation and normalization) under the GIL, the whole
/// read+sniff+convert pass under one `py.detach`, then the two-string
/// tuple marshalling, O(output).
#[pyfunction(signature = (
    path = None,
    data = None,
    format = None,
    backend = None,
    pages = None,
    password = None,
    max_bytes = None,
    exclude_tags = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn to_markdown(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    format: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    pages: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    exclude_tags: Option<&Bound<'_, PyAny>>,
) -> PyResult<(&'static str, String)> {
    convert(
        py,
        path,
        data,
        format,
        backend,
        pages,
        password,
        max_bytes,
        exclude_tags,
        "to_markdown",
        documents_impl::to_markdown_with_cow,
    )
}

/// `tors.documents.to_text(path, data=None, format=None, backend="auto",
/// pages=None, password=None, max_bytes=None, exclude_tags=None)
/// -> (format, text)` (or `to_text(data=...)`): the same conversion,
/// routing, sniffing, source, `pages=`, `password=`, `max_bytes=`, and
/// `exclude_tags=` semantics as `to_markdown`,
/// with the markdown normalized to
/// plain text: one text shape for every format and engine (headings keep
/// their text, list items keep indentation and numbering, table rows keep
/// cell boundaries as `" | "` joins, code blocks keep their content without
/// fences, links become `label (url)`), instead of each engine's own
/// plain-text surface (pdf_oxide's, measured, merges two-column layouts
/// line-by-line; the normalization keeps the markdown converter's
/// reading-order blocks). A plain `.msg` body is already literal text and
/// bypasses Markdown stripping. WebVTT/SRT cues likewise render directly,
/// preserving literal `*`, `_`, and `\`.
///
/// Same arguments, same errors, same GIL model as `to_markdown` (any
/// Markdown strip runs inside the same detached pass).
#[pyfunction(signature = (
    path = None,
    data = None,
    format = None,
    backend = None,
    pages = None,
    password = None,
    max_bytes = None,
    exclude_tags = None,
))]
#[expect(
    clippy::too_many_arguments,
    reason = "pyo3 pyfunction requires flat Rust parameters matching the Python API"
)]
pub fn to_text(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    format: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    pages: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    exclude_tags: Option<&Bound<'_, PyAny>>,
) -> PyResult<(&'static str, String)> {
    convert(
        py,
        path,
        data,
        format,
        backend,
        pages,
        password,
        max_bytes,
        exclude_tags,
        "to_text",
        documents_impl::to_text_with_cow,
    )
}

/// The core conversion entry points `convert` routes between: the exact
/// signature `tors-core`'s borrowing `_cow` twins share (named for the
/// clippy `type_complexity` lint; one alias, both functions). The core is bytes-in: the name hint is the `path=` the
/// payload read, the `data=` entry passing none (see [`Source`]). The
/// bytes are a [`Cow`] so a `data=` call's borrow reaches the core without
/// a copy; the lifetime is the caller's buffer, independent of
/// `ConvertOptions`' own.
type CoreConvert = for<'a, 'bytes> fn(
    Cow<'bytes, [u8]>,
    Option<&str>,
    Option<&str>,
    Backend,
    Option<Vec<usize>>,
    documents_impl::ConvertOptions<'a>,
) -> Result<Converted, DocumentError>;

/// The marshalling spine `to_markdown` and `to_text` share: they differ
/// in nothing but which core function the detached pass calls (`to_text`'s
/// strip runs inside the core, so the binding sees one shape for both):
/// marshal and validate every argument under the GIL (`parse_path`,
/// `parse_format`, `parse_backend`, `parse_pages`, `parse_exclude_tags`,
/// every refusal naming
/// its argument: repr'ing the value, except the content-bearing
/// `data=`, which names the type only), run the whole native pass: file
/// read (regular files only, under an explicit budget), format sniff,
/// engine conversion: under one `py.detach`, then
/// the error mapping and the two-string return after the GIL is
/// reacquired. `what` is the caller's own name (`"to_markdown"`/
/// `"to_text"`), riding into `parse_source`'s both/neither refusals so
/// each function's messages are attributed to itself: the shared spine
/// must not hardcode one twin's name into the other's errors. The
/// contract docstrings stay per-function: they are the surface callers
/// read. (The argument count mirrors the two pyfunction signatures it
/// marshals: see to_markdown's allow rationale.)
#[expect(
    clippy::too_many_arguments,
    reason = "shared marshalling helper mirroring the flat to_markdown and to_text pyfunction signatures"
)]
fn convert(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    format: Option<&Bound<'_, PyAny>>,
    backend: Option<&Bound<'_, PyAny>>,
    pages: Option<&Bound<'_, PyAny>>,
    password: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    exclude_tags: Option<&Bound<'_, PyAny>>,
    what: &str,
    core: CoreConvert,
) -> PyResult<(&'static str, String)> {
    let source = parse_source(path, data, what)?;
    let format = parse_format(format)?;
    let backend = parse_backend(backend)?;
    // The pages= shape refusals (empty selection, negative, non-index
    // types) are the binding's, parsed under the GIL here before the
    // detach and therefore before the encrypted door (two-tier refusal
    // order: pages=[] on a locked document answers the shape refusal,
    // not the encryption refusal). The core's range validation (an index
    // past the page count) runs post-open, after the door. The pdf_impl
    // docstring states the PDF leg alone.
    let pages = parse_pages(pages)?;
    let password = parse_password(password)?;
    // The zero budget threads through (see `parse_max_bytes_on`): the
    // core's sequenced check is this surface's zero refusal, so a capability
    // or format refusal is never masked by max_bytes=0. Conversion, geometry,
    // and structure all share that precedence.
    let max_bytes = parse_max_bytes_on(max_bytes, ZeroRefusal::CoreSide)?;
    // The exclude_tags= names are validated under the GIL too (the house
    // rule: a bad argument raises before any native work). The
    // format-kind refusal is the core's, after format resolution inside
    // the detached pass: "HTML only" is a statement about the resolved
    // document, not about the argument.
    let exclude_tags = parse_exclude_tags(exclude_tags, what)?;
    let converted = match py.detach(move || {
        let (bytes, hint, resolved) = source
            .into_input(max_bytes, format, backend)
            .map_err(input_document_error)?;
        let format = core_format_for_zero_budget(max_bytes, resolved, format);
        core(
            bytes,
            hint.as_deref(),
            format,
            backend,
            pages,
            documents_impl::ConvertOptions {
                password: password.as_deref(),
                max_bytes,
                exclude_tags: exclude_tags.as_deref(),
            },
        )
    }) {
        Ok(converted) => converted,
        Err(err) => return Err(document_error(py, err)?),
    };
    // Converted.format is &'static (the vocabulary's own name spelling),
    // so the resolved-format half of the pair marshals straight to a
    // Python str with no intermediate Rust String.
    Ok((converted.format, converted.output))
}

/// `tors.documents.html_title(path=None, *, data=None, max_bytes=None,
/// max_chars=None) -> str | None` (or `html_title(data=...)`): the
/// document's own `<title>` text, read from a file or from bytes.
///
/// Raw HTML bytes are decoded at the boundary via BOM sniffing (UTF-8,
/// UTF-16LE, UTF-16BE), a bounded 1,024-byte WHATWG `<meta>` prescan, a
/// zero-copy valid UTF-8 fast path, and a bounded `chardetng` fallback.
///
/// Exactly one of `path` (a regular file: FIFOs, devices, and sockets are
/// refused before the read, and the read is bounded) or `data` (the
/// page's bytes: no name to consult). `None` is the ordinary answer for a
/// document with no title, an empty one, or one holding only
/// whitespace/controls: not an error.
///
/// The parse is a zero-DOM `html5ever::tokenizer` pass
/// ([`documents_impl::html_title`]): a streaming token sink that captures the
/// first HTML `<title>` element's text in strictly O(n) time without building
/// a DOM tree or scanning an open-element stack for ordinary HTML elements.
/// Comments, bogus comments (`<!DOCTYPE …>`, `<?…?>`), the raw-text
/// elements (`<script>`, `<style>`, `<noscript>`, `<textarea>`,
/// `<xmp>`/`<iframe>`/`<noembed>`/`<noframes>`/`<plaintext>`), a `<template>`
/// fragment, and an SVG/MathML-namespace `<title>` element never yield a
/// document title, and the first real HTML-namespace `<title>` element in
/// the document tree does. Foreign content is tracked using HTML5 namespace
/// and integration-point rules, so a template's end tag inside foreign content
/// ends that template and a breakout tag ends the foreign content; an HTML
/// integration point's children are HTML again, so a `<title>` under
/// `<foreignObject>` or `<mtext>` IS an HTML title; nor does a `<title>` token
/// win where a frameset document drops it (a frameset document can hold no
/// title element at all). The
/// extracted text is markup-stripped
/// (`Q3 <b>Results</b>` → `Q3 Results`), entity-decoded once, and sanitized
/// for a database column: C0 controls and DEL become spaces (a NUL arrives
/// as U+FFFD and is kept — no NUL
/// ever survives into PostgreSQL), Unicode whitespace collapses to single
/// spaces and trims, and `max_chars` truncates at that many codepoints
/// (a positive int: `0` and negatives are refused, not silently empty).
///
/// `max_bytes` is binding on every lane before a byte is read (path) or
/// handed to the scan (data: the caller's `bytes` are borrowed, never
/// copied); with `None`, the `path=` read is bounded by the HTML
/// lane's 32 MiB default ceiling, and `data=` (bytes the caller already
/// holds) is scanned as given. Apart from that decode window (valid UTF-8 is
/// scanned in place), the bounded feed chunk (an 8 KiB slice, at most 5×
/// grown by the `&`-escape for the decode policy above), and the context
/// stack tracking open `<template>`, foreign-content, and HTML-in-foreign
/// frames before the early exit, temporary
/// buffers are raw-title-sized; `max_chars` bounds the returned string, not
/// those pre-truncation buffers.
///
/// `data=` is strict `bytes` (anything else a `TypeError` naming the
/// argument and the type only, the shared source-spine convention).
///
/// GIL model: the whole argument marshalling under the GIL (`parse_source`,
/// `parse_max_bytes`, `parse_max_chars`), the whole read+scan pass under
/// one `py.detach`, then the `str | None` return.
#[pyfunction(signature = (path = None, *, data = None, max_bytes = None, max_chars = None))]
pub fn html_title(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_chars: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<String>> {
    let source = parse_source(path, data, "html_title")?;
    let max_bytes = parse_max_bytes(max_bytes)?;
    let max_chars = parse_max_chars(max_chars)?;
    match py.detach(move || {
        // The HTML lane's read gate: `format` settles the provisional
        // ceiling (html is a metered lane, so `None` reads under the 32
        // MiB default), and an explicit `max_bytes` binds either lane
        // before the read or the copy.
        let (bytes, _, _) = source
            .into_input(max_bytes, Some("html"), Backend::Auto)
            .map_err(input_document_error)?;
        Ok(documents_impl::html_title(&bytes, max_chars))
    }) {
        Ok(title) => Ok(title),
        Err(err) => Err(document_error(py, err)?),
    }
}

/// The `html_extract` result: the document's own title (`None` when it has
/// none) and its boilerplate-stripped GFM markdown, from ONE read of one
/// HTML document. Exposed directly (no re-typing wrapper: both fields are
/// already the surface's types); the getters are read-only, `==` is
/// structural over the two fields, and `__repr__` previews the markdown
/// rather than serializing a document-sized string.
#[pyclass(frozen, module = "_tors_documents")]
pub struct HtmlExtractResult {
    title: Option<String>,
    markdown: String,
}

#[pymethods]
impl HtmlExtractResult {
    /// The document's `<title>` text, normalized the way
    /// `tors.documents.html_title` normalizes it (nested markup stripped,
    /// entities decoded, C0 controls and DEL as spaces, whitespace
    /// collapsed): `None` for a document with no title, an empty one, or
    /// one holding only whitespace/controls.
    #[getter]
    fn title(&self) -> Option<String> {
        self.title.clone()
    }

    /// The GFM markdown with every `exclude_tags=` element (and its nested
    /// descendants) dropped, and no YAML frontmatter: the page's `<title>`
    /// is `.title`, not body content.
    #[getter]
    fn markdown(&self) -> &str {
        &self.markdown
    }

    /// Structural equality (both fields).
    fn __eq__(&self, other: &Self) -> bool {
        self.title == other.title && self.markdown == other.markdown
    }

    fn __repr__(&self) -> String {
        html_extract_result_repr(self.title.as_deref(), &self.markdown)
    }
}

/// One clickable HTML hyperlink (`<a>` or `<area>`) in document order,
/// exposed as the native frozen pyclass. `tag` is `"a"` or `"area"`,
/// `text` is the normalized visible anchor text (`<area>` uses the normalized
/// `alt` attribute), `href` is the raw tokenizer-decoded attribute,
/// `resolved_href` is the WHATWG-resolved URL only for `http`, `https`,
/// `mailto`, and `tel` targets, and `rel`/`title` are the raw decoded
/// attributes (`None` when absent, `""` when present and empty). `==` is
/// structural over all six fields and `__repr__` previews each text field.
#[pyclass(frozen, module = "_tors_documents")]
pub struct HtmlLink {
    inner: Arc<documents_impl::HtmlLink>,
}

#[pymethods]
impl HtmlLink {
    /// `"a"` or `"area"`.
    #[getter]
    fn tag(&self) -> &'static str {
        self.inner.tag
    }

    /// Normalized visible anchor text (`<area>` uses the normalized `alt`
    /// attribute, or `""` when absent).
    #[getter]
    fn text(&self) -> &str {
        &self.inner.text
    }

    /// The raw tokenizer-decoded `href` attribute, never trimmed, re-escaped,
    /// or canonicalized.
    #[getter]
    fn href(&self) -> &str {
        &self.inner.href
    }

    /// The WHATWG-resolved URL when resolution succeeds and the scheme is
    /// one of `http`, `https`, `mailto`, or `tel`; `None` for disallowed
    /// schemes, unusable relative URLs, or any truncated or over-budget URL.
    #[getter]
    fn resolved_href(&self) -> Option<&str> {
        self.inner.resolved_href.as_deref()
    }

    /// The raw decoded `rel` attribute, or `None` when absent.
    #[getter]
    fn rel(&self) -> Option<&str> {
        self.inner.rel.as_deref()
    }

    /// The raw decoded `title` attribute, or `None` when absent.
    #[getter]
    fn title(&self) -> Option<&str> {
        self.inner.title.as_deref()
    }

    /// Structural equality over all six fields.
    fn __eq__(&self, other: &Self) -> bool {
        self.inner == other.inner
    }

    fn __repr__(&self) -> String {
        html_link_repr(&self.inner)
    }
}

/// The shared `html_links` result payload: the links are held behind `Arc`
/// so each `links` getter materializes fresh native objects without copying
/// the result's text on every access.
struct HtmlLinksResultData {
    links: Vec<Arc<documents_impl::HtmlLink>>,
    base_url: Option<String>,
    entries_truncated: bool,
    text_truncated: bool,
}

/// The `html_links` result: the admitted links in document order, the
/// effective base URL (field-capped at 32,768 scalar values), and the two
/// truncation flags. Exposed as the native frozen pyclass; `==` is structural
/// over all four fields and `__repr__` previews at most four links with
/// 120-codepoint string previews.
#[pyclass(frozen, module = "_tors_documents")]
pub struct HtmlLinksResult {
    inner: Arc<HtmlLinksResultData>,
}

impl HtmlLinksResult {
    fn from_result(result: documents_impl::HtmlLinksResult) -> Self {
        Self {
            inner: Arc::new(HtmlLinksResultData {
                links: result.links.into_iter().map(Arc::new).collect(),
                base_url: result.base_url,
                entries_truncated: result.entries_truncated,
                text_truncated: result.text_truncated,
            }),
        }
    }
}

#[pymethods]
impl HtmlLinksResult {
    /// The admitted links in document order, duplicates preserved verbatim.
    /// Each access materializes a fresh list of native objects sharing the
    /// result's text without copying it.
    #[getter]
    fn links(&self) -> Vec<HtmlLink> {
        self.inner
            .links
            .iter()
            .map(|link| HtmlLink {
                inner: Arc::clone(link),
            })
            .collect()
    }

    /// The effective base URL, or `None` when no usable base exists.
    #[getter]
    fn base_url(&self) -> Option<&str> {
        self.inner.base_url.as_deref()
    }

    /// True when the entry ceiling or the cumulative text budget omitted a
    /// link (or the links after it).
    #[getter]
    fn entries_truncated(&self) -> bool {
        self.inner.entries_truncated
    }

    /// True when a metadata field was capped, an entry's text was omitted by
    /// the text budget, or a resolved URL was truncated or over budget.
    #[getter]
    fn text_truncated(&self) -> bool {
        self.inner.text_truncated
    }

    /// Structural equality over all four fields.
    fn __eq__(&self, other: &Self) -> bool {
        self.inner.links == other.inner.links
            && self.inner.base_url == other.inner.base_url
            && self.inner.entries_truncated == other.inner.entries_truncated
            && self.inner.text_truncated == other.inner.text_truncated
    }

    fn __repr__(&self) -> String {
        html_links_result_repr(&self.inner)
    }
}

/// How many links an `HtmlLinksResult` repr previews before the remainder
/// marker.
const HTML_LINKS_REPR_PREVIEW: usize = 4;

fn html_link_repr(link: &documents_impl::HtmlLink) -> String {
    format!(
        "HtmlLink(tag={:?}, text={}, href={}, resolved_href={}, rel={}, title={})",
        link.tag,
        text_preview_repr(&link.text),
        text_preview_repr(&link.href),
        option_text_preview_repr(link.resolved_href.as_deref()),
        option_text_preview_repr(link.rel.as_deref()),
        option_text_preview_repr(link.title.as_deref()),
    )
}

fn html_links_result_repr(result: &HtmlLinksResultData) -> String {
    let shown = result.links.len().min(HTML_LINKS_REPR_PREVIEW);
    let mut links = result.links[..shown]
        .iter()
        .map(|link| html_link_repr(link))
        .collect::<Vec<_>>()
        .join(", ");
    if result.links.len() > shown {
        if !links.is_empty() {
            links.push_str(", ");
        }
        links.push_str(&format!("\u{2026} {} more", result.links.len() - shown));
    }
    format!(
        "HtmlLinksResult(links=[{links}], base_url={}, entries_truncated={}, text_truncated={})",
        option_text_preview_repr(result.base_url.as_deref()),
        result.entries_truncated,
        result.text_truncated,
    )
}

/// The `HtmlExtractResult` repr, the Python shape (the repr law: never the
/// Rust Debug): both text fields bounded to previews — a page's title and
/// markdown can each be document-sized, and the repr is a shape preview,
/// never a serialization (the `PageLayout` list cap's doctrine).
fn html_extract_result_repr(title: Option<&str>, markdown: &str) -> String {
    let title = match title {
        Some(title) => text_preview_repr(title),
        None => "None".to_string(),
    };
    format!(
        "HtmlExtractResult(title={title}, markdown={})",
        text_preview_repr(markdown)
    )
}

/// A quoted text preview, bounded by codepoints and char-boundary safe. The
/// suffix counts the bytes not shown, so the preview stays useful for UTF-8
/// text without walking or allocating the remainder.
pub(crate) fn text_preview_repr(text: &str) -> String {
    // 120 codepoints is the shape of a document opening (a heading or
    // two), enough to recognize the page without printing a book.
    const PREVIEW_CHARS: usize = 120;
    match text.char_indices().nth(PREVIEW_CHARS) {
        None => format!("{text:?}"),
        Some((cut, _)) => format!("{:?} + {} more bytes", &text[..cut], text.len() - cut),
    }
}

/// `tors.documents.html_extract(path=None, *, data=None, exclude_tags=None,
/// max_bytes=None, max_title_chars=None, main_content=False) ->
/// HtmlExtractResult` (or `html_extract(data=...)`): one file read, one
/// decode, one detached native call, and the document's own title plus its
/// boilerplate-stripped GFM markdown.
///
/// The fused pass for HTML ingestion: the caller that wants both answers
/// would otherwise read the file twice and run two detached native calls.
/// The bytes are an HTML document by contract (the lane's forced-format
/// contract, `format="html"` on `to_markdown`): no resolution step, and
/// nothing else is sniffed. `.title` is scanned from the RAW input BEFORE
/// `exclude_tags` reaches the converter, so excluding `head`/`title` can
/// never erase the title; `.markdown` is the HTML lane's conversion with
/// `exclude_tags` and no YAML frontmatter (a body that legitimately opens
/// with a `---` rule keeps it).
///
/// `exclude_tags` takes validated bare element names as a sequence
/// (`HTML_BOILERPLATE_TAGS` is the ready-made web-page set): each entry is
/// lowercased and deduplicated, an empty sequence is the identity, and a
/// malformed name is a `ValueError` (a wrong type is a `TypeError`). An
/// exclusion drops the element and its nested descendants, never merely
/// unwrapping it.
///
/// `main_content` is a strict `bool` (default `False`; an explicit `None`,
/// `int`, or `str` is a `TypeError`). With `True`, the raw title is still
/// scanned first, `exclude_tags` runs as a bounded source-HTML subtree
/// filter before extraction (so excluding `h1`/`h2`/`table` is applied to the
/// source rather than after Legible's heading rewrite, enforcing 200,000
/// elements, 256 depth, and a 256 MiB serialized output ceiling), a bounded
/// zero-DOM preflight enforces the element, depth, heading, meta, title/heading
/// scalar, and Markdown prefix-amplification ceilings, and Legible selects
/// the primary article body with classes preserved for fenced code blocks.
/// There is no whole-page boilerplate fallback: a document with no readable
/// content raises `ValueError("html main-content extraction found no readable
/// content")`. Readability is heuristic, so a link-index page may still yield
/// a body candidate rather than raising. When exclusions remove the last
/// visible body content and no retained image/script content remains,
/// `.markdown` is `""` and the raw title is still returned.
///
/// `max_title_chars` bounds the title's codepoints (a positive int: `0` and
/// negatives are refused, not silently empty); the markdown is unbounded by
/// it. An explicit `max_bytes` binds before a byte is read (path) or before
/// an engine sees the `data=` bytes. Under `None` the conversion lane's
/// 32 MiB default ceiling applies
/// on both lanes: a `path=` read is refused pre-read at the provisional
/// ceiling, while a `data=` call is refused before the title scan or the
/// conversion (the same ordering `to_markdown(data=...)` has), and the
/// caller's `bytes` are borrowed rather than copied. `data=` is strict
/// `bytes`, the shared source-spine convention.
///
/// GIL model: the whole argument marshalling under the GIL (`parse_source`,
/// `parse_max_bytes`, `parse_exclude_tags`, `parse_max_title_chars`,
/// `parse_main_content`), the whole read+scan+convert pass under one
/// `py.detach`, then the result's marshalling. Errors are the conversion
/// pair's own: `OSError` for an unreadable file, `ValueError` for a refusal.
#[pyfunction(
    signature = (path = None, *, data = None, exclude_tags = None, max_bytes = None, max_title_chars = None, main_content = None)
)]
pub fn html_extract(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    exclude_tags: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_title_chars: Option<&Bound<'_, PyAny>>,
    #[pyo3(from_py_with = preserve_explicit_none)] main_content: Option<&Bound<'_, PyAny>>,
) -> PyResult<HtmlExtractResult> {
    let source = parse_source(path, data, "html_extract")?;
    let max_bytes = parse_max_bytes(max_bytes)?;
    let exclude_tags = parse_exclude_tags(exclude_tags, "html_extract")?;
    let max_title_chars = parse_max_title_chars(max_title_chars)?;
    let main_content = parse_main_content(main_content)?;
    match py.detach(move || {
        // The HTML lane's read gate, exactly `html_title`'s: the regular-file
        // refusal and the explicit `max_bytes` before a byte is read or
        // copied, the 32 MiB provisional ceiling under `None`.
        let (bytes, _, _) = source
            .into_input(max_bytes, Some("html"), Backend::Auto)
            .map_err(input_document_error)?;
        documents_impl::html_extract_with_options_cow(
            bytes,
            max_title_chars,
            documents_impl::HtmlExtractOptions::new(
                documents_impl::ConvertOptions {
                    max_bytes,
                    exclude_tags: exclude_tags.as_deref(),
                    ..Default::default()
                },
                main_content,
            ),
        )
    }) {
        Ok(extracted) => Ok(HtmlExtractResult {
            title: extracted.title,
            markdown: extracted.markdown,
        }),
        Err(err) => Err(document_error(py, err)?),
    }
}

/// `tors.documents.html_links(path=None, *, data=None, base_url=None,
/// max_bytes=None, max_links=None) -> HtmlLinksResult` (or
/// `html_links(data=...)`): the clickable HTML hyperlinks (`<a>` and `<area>`
/// elements carrying an `href`) in document order, duplicates preserved
/// verbatim, with two-phase `<base href>` resolution, scheme allow-listing,
/// and bounded output.
///
/// The pass is one zero-DOM `html5ever::tokenizer` walk over the shared
/// bounded 8 KiB decoded windows (`documents_impl::html_links`): one file
/// read, one byte-boundary decode, one detached native call. No DOM is built,
/// comments and raw-text bodies never yield links, `<template>` and foreign
/// `<svg>`/`<math>` non-integration content are skipped while HTML integration
/// points are ordinary HTML again, and anchor nesting follows the HTML5 scope
/// rules: a nested `<a>` closes an in-scope outer anchor, while a nested `<a>`
/// beyond a scope barrier such as `<table>` leaves the outer anchor open until
/// that barrier closes, so their shared descendants contribute to both texts.
/// `<link>` and `<base>` are never emitted as links;
/// an empty `href=""` is emitted. `text` is the normalized visible anchor text
/// (`<area>` uses the normalized `alt` attribute); `href`, `rel`, and `title`
/// are the raw tokenizer-decoded attributes (entities decoded once by the
/// tokenizer, never trimmed or re-escaped).
///
/// `base_url` is an optional absolute, base-capable `http` or `https` URL with
/// a host, validated under the GIL before any file is read (`TypeError` on a
/// non-str, `ValueError` on a malformed, relative, or non-HTTP(S) value). The
/// first HTML-namespace `<base>` carrying `href` outside a `<template>`
/// consumes the document-base slot (even when invalid, disallowed, or
/// truncated); it resolves against the caller fallback, setting
/// `text_truncated` when cut and falling back to the caller `base_url` rather
/// than trying a later `<base>` (without a fallback, relative hrefs remain
/// unresolved while absolute allowed-scheme hrefs can still resolve). Retained
/// links resolve after the scan, so a late `<base>` applies to earlier links
/// too; `resolved_href` is `Some` only for `http`/`https`/`mailto`/`tel`
/// results, `None` for active schemes, malformed URLs, relative URLs without a
/// usable base, and any truncated or over-budget URL.
///
/// `max_links` bounds the retained entries (`None` keeps the 200,000 hard cap;
/// zero or negative values are `ValueError`, bool or non-int `TypeError`;
/// values above the hard cap are accepted). Observing one link past the cap
/// sets `entries_truncated`. Pathological nesting past 4,096 simultaneously
/// open element frames fails closed with `ValueError` (flat and properly
/// closed pages of any element count stream cleanly). `max_bytes` binds
/// strictly before the read
/// (`path=`) or before the scan (`data=`); under `None`, `path=` is bounded by
/// the HTML lane's 32 MiB default read ceiling while caller-held `data=` is
/// scanned as supplied, matching `html_title`. Metadata fields are capped at
/// 32,768 scalar values and anchor text is bounded by the cumulative 64 MiB
/// text budget, with any cut reported by `text_truncated`; a truncated raw
/// `href` or an over-cap/over-budget resolved URL always leaves
/// `resolved_href` as `None`.
///
/// `data=` is strict `bytes` (anything else a `TypeError` naming the type
/// only). The whole argument marshal and validation runs under the GIL, the
/// read, scan, and resolution pass under one `py.detach`, and the result's
/// marshalling after it. Errors are the conversion pair's own: `OSError` for
/// an unreadable file, `ValueError` for a refusal.
#[pyfunction(
    signature = (path = None, *, data = None, base_url = None, max_bytes = None, max_links = None)
)]
pub fn html_links(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
    base_url: Option<&Bound<'_, PyAny>>,
    max_bytes: Option<&Bound<'_, PyAny>>,
    max_links: Option<&Bound<'_, PyAny>>,
) -> PyResult<HtmlLinksResult> {
    let source = parse_source(path, data, "html_links")?;
    let max_bytes = parse_max_bytes(max_bytes)?;
    let mut options = parse_html_links_base_url(base_url)?;
    let max_links = parse_max_links(max_links)?;
    if let Some(max_bytes) = max_bytes {
        options = options.with_max_bytes(max_bytes);
    }
    if let Some(max_links) = max_links {
        options = options.with_max_links(max_links);
    }
    match py.detach(move || {
        let (bytes, _, _) = source
            .into_input(max_bytes, Some("html"), Backend::Auto)
            .map_err(input_document_error)?;
        documents_impl::html_links(&bytes, &options)
    }) {
        Ok(result) => Ok(HtmlLinksResult::from_result(result)),
        Err(err) => Err(document_error(py, err)?),
    }
}

/// `tors.documents.sniff(data=None, *, path=None) -> str | None`: the
/// standalone content-marker format detector: what `to_markdown`/`to_text`
/// would resolve the same bytes to from content alone, with no extension
/// fallback and no name hint: the PDF header, the RTF open group, OLE stream
/// names, the ZIP package metadata, the WebVTT/SRT signatures (including
/// BOM-prefixed UTF-16/UTF-32 transcripts), the HTML document marker (after a
/// UTF-8, UTF-16LE, or UTF-16BE BOM, whitespace, and optional `<?xml …?>` prologue;
/// UTF-16 marker detection inspects at most the first 2,048 bytes / 1,024 code
/// units after the BOM), and the CSV delimiter-agreement heuristic (bounded to
/// the first 64 KiB UTF-8 prefix). The routing caller's mislabeled-download
/// answer: the bytes' verdict overrides any label the download carried, so a
/// garbage file named `evil.pdf` answers `None`.
///
/// Either `data` (the bytes, positional or keyword) or `path` (a regular
/// file, read through the same stat/open/fstat regular-file gate as every
/// other `path=` surface: FIFOs, devices, and sockets are refused with
/// `ValueError` before `open(2)`). The `path` lane reads only metadata: the
/// 64 KiB prefix, and for a ZIP package a bounded tail window plus, past it,
/// the bounded central-directory region and the small package metadata parts.
/// Both lanes answer from content alone, so `sniff(path=...)` and
/// `sniff(data=...)` agree on the same bytes within the 64 KiB HTML window.
/// A package whose central directory region exceeds the `path=` lane's 17 MiB
/// bounded seek window answers `None` there, while an in-memory call can still
/// walk a valid directory that large. In-memory calls are not exempt from the
/// request-local directory-walk bounds, which are independent of
/// `ZipAuditLimits` and `max_bytes=`: at most 4,096 distinct `(base, delta)`
/// directory states, signature-index tables of 262,144 central-directory
/// offsets and 65,536 ZIP64 matches, and a bounded cumulative
/// central-directory record walk. Crossing them fails closed: typed surfaces
/// raise `ValueError`, and `sniff` returns `None` on both the `data=` and
/// `path=` lanes.
///
/// `None` is not an error: it covers unrecognized content (unstructured
/// prose, single-column text needing an extension or `format=`, a declined
/// shape such as JSON-lines, or not a document at all), ZIP packages whose
/// metadata exceeds the sniff caps or whose directory walk crosses those
/// request-local bounds, and OLE containers rejected by the pre-open
/// directory guard. A `path` that cannot be opened raises the same `OSError`
/// the read surfaces raise.
///
/// Cost: `sniff` inspects ZIP packages via a bounded metadata-only preflight
/// (reading the central directory and capped package metadata streams
/// without inflating full document payloads), walks OLE container
/// directory/FAT chains behind a pre-open 50,000-entry directory guard
/// before opening the container (for an OLE container anydoc cannot name,
/// the `.msg` check then inspects the root `__properties_version1.0`
/// directory entry under that same guard), and limits the CSV delimiter
/// heuristic to the first 64 KiB UTF-8 prefix. Its ZIP directory walk is
/// bounded independently of `ZipAuditLimits` and `max_bytes=` by the 4,096
/// directory-state memo, the 262,144-entry central-directory offset table,
/// the 65,536-entry ZIP64 match table, and the cumulative record-walk
/// budget; crossing any of them answers `None`. It is a single short,
/// bounded native pass rather than a full document parse. (A `max_bytes`
/// knob for `sniff` alone is deliberately out of scope: the convert lane's
/// ceiling is the convert lane's.)
///
/// `data=` is strict `bytes`: anything else is a `TypeError` naming the
/// argument, the house convention (the raw pyo3 cast error the manual
/// marshal replaces, `'bytearray' object is not an instance of 'bytes'`,
/// probed on the 0.5.0 wheel, named neither); `bytearray`/`memoryview`
/// callers pass `bytes(data)`, the same strict contract as the convert
/// lane's `data=`. Passing both sources, or neither, is the argument
/// contract's own typed refusal (a `ValueError` for both, a `TypeError` for
/// neither), shared with every other `path`/`data` surface.
///
/// GIL model: the bytes-in zero-copy borrow or `path` marshal under the GIL,
/// the regular-file gate and bounded detection pass under `py.detach`, and
/// the `str | None` return (the name is
/// `&'static` (the vocabulary's own spelling) so no owned String is built
/// just to be copied into the Python str): the bytes-in family's
/// `utf8_is_valid` residue class, no marshalling beyond the answer itself.
#[pyfunction]
#[pyo3(signature = (data=None, *, path=None))]
pub fn sniff(
    py: Python<'_>,
    data: Option<&Bound<'_, PyAny>>,
    path: Option<&Bound<'_, PyAny>>,
) -> PyResult<Option<&'static str>> {
    let source = parse_source(path, data, "sniff")?;
    match py.detach(|| sniff_source(source)) {
        Ok(answer) => Ok(answer),
        Err(err) => Err(document_error(py, err)?),
    }
}

/// [`sniff`]'s detached half: the borrowed bytes straight to the content
/// sniffer, or the opened file through the seekable sniffer. Neither lane
/// reads the container's payload.
fn sniff_source(source: Source<'_>) -> Result<Option<&'static str>, DocumentError> {
    match source {
        Source::Data(bytes) => Ok(documents_impl::sniff(bytes)),
        Source::Path(path) => {
            let (mut file, meta) = open_document_file(&path).map_err(input_document_error)?;
            documents_impl::sniff_reader(&mut file, meta.len()).map_err(DocumentError::Io)
        }
    }
}

/// `tors.documents.has_macros(path=None, *, data=None) -> bool`: the
/// fail-closed macro detector for OOXML packages, ODF packages, and OLE2
/// compound files. Path-first like the other `path=` surfaces, with `data=` as
/// the in-memory spelling.
///
/// `True` means the container carries macro evidence: OOXML's
/// `vbaProject.bin`, Word's `vbaData` part, XLM macro sheets, a macro content
/// type in `[Content_Types].xml` or macro relationship type in `_rels/.rels`
/// or the three fixed main-part relationship files (`word/_rels/document.xml.rels`,
/// `xl/_rels/workbook.xml.rels`, `ppt/_rels/presentation.xml.rels`); ODF's
/// `Basic/` or `Scripts/` entries or script/StarBasic declarations in
/// `META-INF/manifest.xml`; or an OLE2 `Macros`/`_VBA_PROJECT_CUR` storage, a
/// corroborated `PROJECT`+`VBA` project, a Word 6.0/95 macro-text count, an
/// Excel `ObProj` record or macro/VBA-module sheet, or a PowerPoint
/// `VBAInfoAtom` naming a project. `False` means non-ZIP/non-OLE input (plain
/// text, PDF, HTML, etc.), a valid generic ZIP or CFB container without macro
/// evidence, or an inspected office container with none (including a
/// macro-enabled `*.docm`/`.xlsm`/`.pptm` with no macro part, or a clean ODF
/// document).
///
/// The answer fails closed: a corrupt, truncated, over-cap, encrypted-
/// uninspectable, or otherwise unreadable ZIP or OLE2 container raises
/// `ValueError`, never `False`, so a damaged package can never be read as a
/// clean one. The ZIP directory walk also carries request-local bounds
/// independent of `ZipAuditLimits` and `max_bytes=`: at most 4,096 distinct
/// `(base, delta)` directory states, signature-index tables of 262,144
/// central-directory offsets and 65,536 ZIP64 matches, and a cumulative
/// central-directory record-walk budget. Crossing them fails closed: typed
/// surfaces raise `ValueError` unless positive macro evidence decides the
/// answer first, and `sniff` returns `None` on both the `data=` and `path=`
/// lanes. Positive evidence is evaluated first and short-circuits, so a
/// container that declares its macro part cannot hide it behind damaged or
/// encrypted auxiliary bytes. Inspection is non-recursive: embedded documents
/// and attachments (such as an OOXML package inside an `.msg` attachment
/// stream) are not opened or scanned. A `path` that cannot be opened raises
/// the same `OSError` the read surfaces raise, and a FIFO/device/socket is
/// refused with `ValueError` before `open(2)`.
///
/// Cost: one bounded pass over the container's metadata. A ZIP package's
/// 1 MiB tail window and, past it, its bounded central-directory region
/// (17 MiB total: 16 MiB of directory records plus the 1 MiB tail, and
/// 100,000 entries) and small metadata parts are read. The request-local
/// directory-walk bounds (at most 4,096 distinct `(base, delta)` directory
/// states, signature-index tables of 262,144 central-directory offsets and
/// 65,536 ZIP64 matches, and a cumulative central-directory record-walk
/// budget) apply independently of `ZipAuditLimits` and `max_bytes=`;
/// crossing them fails closed with `ValueError` rather than `False` unless
/// positive macro evidence decides the answer first, while `sniff` returns
/// `None` on both input lanes. An OLE2 container's directory
/// and the specific streams and records the evidence lives in are accessed
/// by seek. No large part, slide, worksheet, or presentation stream is
/// materialized, so a 500 MiB file costs metadata-sized reads. GIL model:
/// the argument marshal under the GIL, the regular-file gate and whole
/// inspection under `py.detach`.
#[pyfunction]
#[pyo3(signature = (path=None, *, data=None))]
pub fn has_macros(
    py: Python<'_>,
    path: Option<&Bound<'_, PyAny>>,
    data: Option<&Bound<'_, PyAny>>,
) -> PyResult<bool> {
    let source = parse_source(path, data, "has_macros")?;
    match py.detach(|| has_macros_source(source)) {
        Ok(found) => Ok(found),
        Err(err) => Err(document_error(py, err)?),
    }
}

/// [`has_macros`]'s detached half: the borrowed bytes straight to the
/// detector, or the opened file through its seekable twin.
fn has_macros_source(source: Source<'_>) -> Result<bool, DocumentError> {
    match source {
        Source::Data(bytes) => documents_impl::has_macros(bytes),
        Source::Path(path) => {
            let (mut file, meta) = open_document_file(&path).map_err(input_document_error)?;
            documents_impl::has_macros_reader(&mut file, meta.len())
        }
    }
}

/// Marshal the `path` argument under the GIL: a `str` (the typed wrappers
/// have already `os.fspath`'d PathLike inputs) whose content must be valid
/// Unicode and carry no NUL. All three refusal shapes name `path` and
/// repr the value: the raw pyo3 `&str`-conversion failures they replace
/// do not: a non-str path surfaces as a bare `'int' object is not an
/// instance of 'str'` that leaves a four-argument call site guessing which
/// argument failed, a lone-surrogate path (a filename that escaped a
/// POSIX-only tool) as a `UnicodeEncodeError` about 'utf-8' that reads
/// like a conversion bug in the document engine, and a NUL-bearing path
/// as a plain `OSError` from the filesystem layer where CPython's own
/// `open("a\0b")` raises `ValueError: embedded null byte`.
fn parse_path(path: &Bound<'_, PyAny>) -> PyResult<PathBuf> {
    let string = path.cast::<PyString>().map_err(|_| {
        PyTypeError::new_err(format!(
            "path must be a str or os.PathLike, not {}",
            py_repr(path)
        ))
    })?;
    match string.to_str() {
        Ok(text) if text.contains('\0') => Err(PyValueError::new_err(format!(
            "path must be a valid filesystem path (no embedded null byte; pass data=... for raw bytes), not {}",
            py_repr(path)
        ))),
        Ok(text) => Ok(PathBuf::from(text)),
        Err(_) => Err(PyValueError::new_err(format!(
            "path must be valid Unicode (no lone surrogates; pass data=... for raw bytes), not {}",
            py_repr(path)
        ))),
    }
}

/// The document's input: a `path=` the detached pass reads (regular
/// files only: [`Source::into_input`] refuses the other kinds before
/// open(2)/read can begin), or the caller's `data=` bytes, borrowed
/// zero-copy from the caller's `PyBytes`.
///
/// The borrow crossing `py.detach` is sound by construction: `sniff`'s
/// precedent, the same argument restated: the buffer is immutable
/// (nothing can mutate a `bytes` object GIL-free), and CPython holds the
/// caller's argument reference for the whole call, so the slice outlives
/// the detached pass that reads it. Nothing is copied at this seam: the
/// read hands on a [`Cow::Borrowed`] slice, and only the engines whose
/// readers demand an owned `Vec<u8>` (`pdf_oxide`, `office_oxide`) take a
/// copy, after all pre-engine route, refusal, and ceiling checks have passed.
///
/// Where that copy does run it stays inside the detach, and the placement is
/// measured rather than assumed: with the copy parse-side (GIL held) a 400 MB
/// `data=` call starved a 1 ms monitor for ~78 ms, so a 1 GiB upload was a
/// 1 GiB interpreter stall. Borrow-only lanes skip the copy entirely instead
/// of merely rescheduling it.
///
/// Do not extend this pattern to a mutable buffer (bytearray/memoryview): the
/// immutability is the whole safety argument, which is why `parse_source`
/// refuses those on the spot (strict `bytes`) and must keep refusing them.
///
/// `into_input` also yields the name hint the extension fallback of
/// format resolution consults: the path, when there was one; a `data=`
/// call has no name and rests on `format=`/content markers alone, the
/// doctrine `sniff` encodes (the core's `resolve` says the same, in its
/// own words).
pub(crate) enum Source<'a> {
    Path(PathBuf),
    Data(&'a [u8]),
}

/// The binding-layer input refusals: the shapes an `io::Error` cannot
/// carry, because they are typed value refusals, not environment
/// failures: `Io` maps to `OSError` (pyo3's matched-subclass
/// `From<io::Error>`, the existing doctrine), `Refused` to `ValueError`
/// with the message pre-built where the refusal fired (it names the
/// argument and the reason, the house convention). Returned as a value
/// out of the detached pass (nothing raises from inside the detach)
/// and mapped to a `PyErr` after the GIL is reacquired.
pub(crate) enum InputError {
    Io(std::io::Error),
    Refused(String),
}

/// The finite backstop the unmetered pdf lane reads under when the
/// caller passed no `max_bytes`: the two-phase read's `None` ceiling once the
/// prefix sniff positively resolves to pdf (the only unmetered lane; every
/// other lane meters at the 32 MiB default). Large enough to be no practical
/// limit on a real document, finite enough that a lying stat or a sparse hole
/// can no longer make the read unbounded.
pub(crate) const MAX_INPUT_READ: usize = 512 * 1024 * 1024;
/// The prefix read before the content-only lane guess: 64 KiB is enough for
/// every content marker `resolve` consults, and is far under any ceiling the
/// guess can pick (>= 32 MiB), so the prefix read is never itself "over".
/// Single-sourced from [`documents_impl::SNIFF_PREFIX_BYTES`] so the reader
/// prefix and the CSV sniff bound cannot drift.
const SNIFF_PREFIX: usize = documents_impl::SNIFF_PREFIX_BYTES;

/// An opened `path=` input kept from the pre-read capability probe so the
/// authoritative read never opens the file a second time: the handle, the
/// post-open `fstat` the probe gated on, the bounded sniff prefix
/// already read from it (the handle's offset sits at the prefix's end), and
/// the ZIP container kind its own directory named when that directory lay
/// past the prefix.
/// Dropping it releases the fd, so every exit from the probe and the
/// option phase — success, refusal, option error, I/O error — is leak-free
/// by `Drop`, never by a hand-written close.
struct ProbedFile {
    file: std::fs::File,
    meta: std::fs::Metadata,
    prefix: Vec<u8>,
    /// [`documents_impl::sniff_late_zip_container`]'s answer: `None` when the
    /// prefix covers the whole input, is not ZIP, or the outer container's
    /// directory did not resolve within its window.
    container: Option<documents_impl::Kind>,
}

/// The pre-read capability probe's outcome: the routing table's answer and
/// the opened handle the authoritative read reuses.
struct Probe {
    /// `Err` = the probed row is one this surface/backend cannot serve.
    /// `Ok(None)` = the format did not resolve, only an extension answered for
    /// a ZIP whose directory did not resolve within its window, or the probe
    /// could not open/read the input: the core's authoritative resolve on the
    /// real bytes, post-read, stays the only truth.
    capability: Result<Option<documents_impl::Kind>, DocumentError>,
    /// The `path=` lane's kept handle; `None` on the `data=` lane (its
    /// bytes are resident), when the input could not be opened/read (the
    /// authoritative read then raises the real `OSError`/refusal), and
    /// when the row was refused (the handle is dropped immediately).
    file: Option<ProbedFile>,
}

impl Probe {
    /// Nothing probed and nothing refused: the read opens the path itself.
    fn deferred() -> Self {
        Self {
            capability: Ok(None),
            file: None,
        }
    }
}

/// One surface's pre-read capability table
/// ([`documents_impl::probe_geometry_capability_with_container`] /
/// [`documents_impl::probe_structure_capability_with_container`]): the two share this
/// signature, so the probe machinery is written once.
type CapabilityProbe = fn(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    container: Option<documents_impl::Kind>,
) -> Result<Option<documents_impl::Kind>, DocumentError>;

/// The pre-read capability probe, split so no filesystem access and no
/// content sniff runs under the GIL:
///
/// 1. **name-only, under the GIL** — an explicit `format=` that resolves to
///    a non-Excel kind decides from the name alone: zero filesystem access
///    and zero detach. The refusal must fire ahead of a chmod-000 file's
///    `PermissionError`, a directory's `IsADirectoryError`, or a missing
///    path's `FileNotFoundError`.
/// 2. **content, off-GIL** — the `data=` lane sniffs the bounded
///    [`SNIFF_PREFIX`] head plus, for a late ZIP, the bounded tail directory
///    and capped metadata parts (never a whole-buffer scan), and the `path=`
///    lane stats, opens, re-stats the open handle (`fstat`,
///    the authority a stat/open race cannot fool), gates the kind on both
///    stats, and reads the same bounded prefix. The handle and prefix are
///    kept in the returned [`Probe`] for the authoritative read.
///
/// A FIFO/device is refused before `open(2)`: a no-writer FIFO blocks inside
/// open, and `/dev/zero` reads unboundedly. Any I/O or non-regular failure
/// during the probe drops the handle and defers to the authoritative read,
/// so option parsing runs first and the read raises the exact pinned
/// `OSError`/non-regular `ValueError`. A capability refusal drops the handle
/// immediately and is returned ahead of option parsing.
fn probe_source(
    py: Python<'_>,
    source: &Source<'_>,
    format: Option<&str>,
    backend: Backend,
    capability: CapabilityProbe,
) -> Probe {
    if name_decides_probe(format) {
        return Probe {
            capability: capability(&[], None, format, backend, None),
            file: None,
        };
    }
    py.detach(|| probe_content(source, format, backend, capability))
}

/// The geometry surfaces' probe: their refusals are anydoc-only, so the
/// `auto`/`oxide` rows serve every format and pay for no probe at all.
fn probe_geometry(
    py: Python<'_>,
    source: &Source<'_>,
    format: Option<&str>,
    backend: Backend,
) -> Probe {
    if backend != Backend::Anydoc {
        return Probe::deferred();
    }
    probe_source(
        py,
        source,
        format,
        backend,
        documents_impl::probe_geometry_capability_with_container,
    )
}

/// [`probe_source`]'s content phase: the part that must never run under the
/// GIL.
fn probe_content(
    source: &Source<'_>,
    format: Option<&str>,
    backend: Backend,
    capability: CapabilityProbe,
) -> Probe {
    match source {
        // The data= lane's own byte budget: the bounded 64 KiB head the path
        // lane reads, plus a late ZIP's bounded tail and capped metadata —
        // never a whole-buffer scan (`looks_like_html` is a lossy-UTF-8 walk
        // of the whole slice it is given), and a 128 MiB blob held the GIL
        // 356.5 ms max (measured) when this ran pre-detach. The Excel
        // carve-out survives here (name-decided calls
        // never reach this phase), so the OLE-container union decision still
        // fires pre-read.
        Source::Data(bytes) => {
            let prefix = &bytes[..bytes.len().min(SNIFF_PREFIX)];
            // A prefix can contain an embedded archive's complete footer
            // while the outer package's directory is still beyond it. The
            // resident tail can resolve that outer package without scanning
            // the full buffer; only unresolved ambiguity defers to the core.
            let late_zip =
                documents_impl::zip_prefix_may_be_late(prefix, bytes.len() as u64, format);
            let container = documents_impl::sniff_late_zip_bytes(bytes, prefix, format);
            if late_zip && container.is_none() {
                return Probe::deferred();
            }
            Probe {
                capability: capability(prefix, None, format, backend, container),
                file: None,
            }
        }
        Source::Path(path) => {
            let Ok(mut probed) = open_probe_file(path) else {
                return Probe::deferred();
            };
            // A ZIP's directory past the sniff bound leaves the prefix with
            // only the file's extension to offer, and a misleading suffix is
            // exactly that: resolve the container from the file itself so the
            // capability decision — and the read ceiling — key on the format
            // the package names rather than on what it is called. A read
            // failure here defers like every other probe I/O failure: the
            // authoritative read raises the real error.
            let late_zip =
                documents_impl::zip_prefix_may_be_late(&probed.prefix, probed.meta.len(), format);
            probed.container = documents_impl::sniff_late_zip_container(
                &mut probed.file,
                probed.meta.len(),
                &probed.prefix,
                format,
            )
            .ok()
            .flatten();
            let capability = if late_zip && probed.container.is_none() {
                // An inner footer may have resolved in the prefix, but the
                // outer directory did not resolve in its bounded window.
                // Defer rather than naming the wrong package.
                Ok(None)
            } else {
                capability(
                    &probed.prefix,
                    path.to_str(),
                    format,
                    backend,
                    probed.container,
                )
            };
            if capability.is_err() {
                // Refused: nothing will read the handle; drop it now.
                return Probe {
                    capability,
                    file: None,
                };
            }
            Probe {
                capability,
                file: Some(probed),
            }
        }
    }
}

/// Open `path` once for a document read: the pre-open stat refusal, the open,
/// the post-open `fstat` refusal, and the handle with the metadata the bounded
/// readers anchor their windows on.
pub(crate) fn open_document_file(
    path: &std::path::Path,
) -> Result<(std::fs::File, std::fs::Metadata), InputError> {
    let pre = std::fs::metadata(path).map_err(InputError::Io)?;
    refuse_non_regular(path, pre.file_type())?;
    let file = std::fs::File::open(path).map_err(InputError::Io)?;
    let meta = file.metadata().map_err(InputError::Io)?;
    refuse_non_regular(path, meta.file_type())?;
    Ok((file, meta))
}

/// Open `path` for the content probe: [`open_document_file`]'s regular-file
/// gate plus the bounded sniff-prefix read.
fn open_probe_file(path: &std::path::Path) -> Result<ProbedFile, InputError> {
    let (mut file, meta) = open_document_file(path)?;
    let (prefix, _over) = documents_impl::read_bounded_into(&mut file, Vec::new(), SNIFF_PREFIX)
        .map_err(InputError::Io)?;
    Ok(ProbedFile {
        file,
        meta,
        prefix,
        container: None,
    })
}

/// Whether an explicit `format=` alone decides this probe: the name resolves
/// to a kind, and that kind is not Excel (the one kind whose probe consults
/// bytes — the OLE-container decision).
fn name_decides_probe(format: Option<&str>) -> bool {
    matches!(
        format.map(documents_impl::Kind::from_name),
        Some(Some(kind)) if kind != documents_impl::Kind::Excel
    )
}

impl<'a> Source<'a> {
    /// The bytes alone: the PDF family's entry (no name to consult:
    /// those functions are PDF-only by construction). `max_bytes` is the
    /// caller's explicit budget, binding pre-read on this family exactly
    /// as on the conversion pair: the same [`Source::into_input`] gate
    /// runs: the path stat, the open-fd fstat, and the `data=` slice,
    /// all before a byte is read or copied, because a budget that
    /// skipped this family would be a budget the pdf lane never saw (the
    /// `max_bytes=` the PDF-only functions now take had nowhere to land
    /// before). `None` runs no lane-specific policy on the pdf lane, the
    /// unchanged doctrine: the 32 MiB default is the core's post-read
    /// check on the amplified lanes (anydoc/office_oxide/html/msg/vtt/srt):
    /// lanes these PDF-only calls never run; the pdf lane instead reads under
    /// [`MAX_INPUT_READ`], the finite 512 MiB backstop.
    fn into_bytes(self, max_bytes: Option<usize>) -> Result<Vec<u8>, InputError> {
        // The PDF-only calls have no format/backend to sniff by; a real PDF
        // resolves to the unmetered lane and gets the MAX_INPUT_READ fallback,
        // which is the correct ceiling for them. They are the one family that
        // always needs the owned buffer (every one of them hands the bytes to
        // `pdf_impl`), so this is where the zero-copy borrow ends by design.
        // `pdf_impl` gains no `_cow` entrypoints: its readers take `Vec<u8>`
        // too, and a second borrowing surface there would only move the copy.
        self.into_input(max_bytes, None, Backend::Auto)
            .map(|(b, _, _)| b.into_owned())
    }

    /// The bytes, name hint, and any late-resolved outer ZIP kind: the
    /// convert spine's entry (the extension fallback's last resort; `None`
    /// for a `data=` call). The last item preserves capability ordering when
    /// a zero budget leaves only the sniff prefix for the core.
    ///
    /// `max_bytes` is the caller's explicit budget (the absurd values
    /// were already refused under the GIL by `parse_max_bytes`):
    /// `Some(limit)` is binding here, before a byte is read or copied,
    /// on every lane: the engine lane is unknowable before the
    /// container sniff that these very bytes feed, so an explicit budget
    /// cannot wait for the lane to be known (otherwise `max_bytes=65536`
    /// on `/dev/zero` would read forever before a post-read check ran,
    /// and a caller budgeting on a PDF would still get a full read).
    /// `None` keeps the core's post-read 32 MiB check on the
    /// amplified lanes (anydoc, office_oxide, HTML, msg, and vtt/srt) exactly
    /// as before; the pdf lane runs no
    /// lane-specific policy, but reads under
    /// [`MAX_INPUT_READ`], the finite 512 MiB backstop this function
    /// enforces via the two-phase read below, rather than unbounded.
    fn into_input(
        self,
        max_bytes: Option<usize>,
        format: Option<&str>,
        backend: Backend,
    ) -> Result<ResolvedInput<'a>, InputError> {
        self.read_input_with_probed(max_bytes, format, backend, Spine::Conversion, None)
    }

    /// The bytes and the name hint: the GEOMETRY probe's entry. The
    /// divergence from [`Source::into_input`] is two halves, both keyed
    /// on the geometry capability table (the locked §6, which says the
    /// read metering keys on the table the surface actually routes by):
    ///
    /// - the provisional read ceiling (the `None` budget's two-phase
    ///   guess) keys on [`documents_impl::provisional_geometry_read_ceiling_with_container`]
    ///   — the office and content-resolved msg rows meter at 32 MiB; the
    ///   pdf row and other no-geometry rows read under [`MAX_INPUT_READ`], so a
    ///   40 MiB HTML answers `[None]` on `path=` exactly as on `data=`
    ///   (the parity the conversion table's ceiling broke), and a 34 MiB
    ///   PDF is read (its own limits govern) instead of refused by a
    ///   lane it never runs.
    /// - the no-read door: an explicit `format=` naming a no-geometry
    ///   format settles the answer before any byte — the core's resolve
    ///   short-circuits on the name, the geometry table runs no engine
    ///   on the row, and the entry is the format-determined `[None]` —
    ///   so the regular-file gates still run (a missing path is the same
    ///   `OSError`, a FIFO the same refusal) but nothing is read. A
    ///   directory keeps its pinned EISDIR read refusal, so only regular
    ///   files pass.
    ///
    /// `probed` is the capability probe's kept handle and prefix: where
    /// present the read continues from it instead of opening the path again.
    fn into_geometry_input(
        self,
        max_bytes: Option<usize>,
        format: Option<&str>,
        backend: Backend,
        probed: Option<ProbedFile>,
    ) -> Result<ResolvedInput<'a>, InputError> {
        self.read_input_with_probed(max_bytes, format, backend, Spine::Geometry, probed)
    }

    /// The bytes and the name hint: the STRUCTURE surface's entry. No
    /// no-read door: every served row consumes the bytes (the office
    /// legs parse the container, the html lane parses the markup), and
    /// every refused row is refused earlier — the binding-level
    /// capability probe (fired for every backend, from `format=`/the 64
    /// KiB prefix/extension alone) rejects them before this read runs.
    /// Reusing either sibling spine's read is the trap the review
    /// closed: `into_geometry_input`'s no-read door would answer
    /// `format="html"` with ZERO bytes (html is a no-geometry format —
    /// an empty structure where the real one lives), and the conversion
    /// spine's ceiling treats pdf as unmetered and meters refused rows,
    /// so a 40 MiB odt would get a ceiling refusal instead of "no
    /// structure surface for odt". Every served row meters at the 32
    /// MiB default; an explicit budget binds pre-read as everywhere;
    /// the zero value threads through (CoreSide). `probed` is the capability
    /// probe's kept handle and prefix: where present the read continues from
    /// it instead of opening the path again.
    fn into_structure_input(
        self,
        max_bytes: Option<usize>,
        format: Option<&str>,
        backend: Backend,
        probed: Option<ProbedFile>,
    ) -> Result<ResolvedInput<'a>, InputError> {
        self.read_input_with_probed(max_bytes, format, backend, Spine::Structure, probed)
    }

    /// [`Source::into_input`]/[`Source::into_geometry_input`]/
    /// [`Source::into_structure_input`]'s shared body, keyed by which
    /// routing table meters the read. `probed` is the capability probe's
    /// kept handle: where present the input is neither re-opened nor
    /// re-stat'd, and the read continues from the probe's offset; the
    /// `data=` lane never carries one (its bytes are resident).
    ///
    /// A `path=` read returns an owned buffer; a no-read door returns an empty
    /// borrow. The `data=` lane borrows the caller's `PyBytes` until either
    /// [`Source::into_bytes`] or a core `pdf_oxide`/`office_oxide` leg needs
    /// an owned buffer.
    fn read_input_with_probed(
        self,
        max_bytes: Option<usize>,
        format: Option<&str>,
        backend: Backend,
        spine: Spine,
        probed: Option<ProbedFile>,
    ) -> Result<ResolvedInput<'a>, InputError> {
        match self {
            Source::Path(path) => {
                // parse_path already validated the Unicode, so the hint is
                // always representable; `.to_str()` cannot fail here.
                let hint_name = path.to_str().map(str::to_string);
                let (file, meta, prefix) = match probed {
                    // The probe already ran both kind gates on this exact
                    // handle (the pre-open stat and the post-open fstat), so
                    // only the budget gate and the no-read door rerun.
                    Some(ProbedFile {
                        file,
                        meta,
                        prefix,
                        container,
                    }) => (
                        file,
                        meta,
                        Some(ProbedPrefix {
                            bytes: prefix,
                            container,
                        }),
                    ),
                    None => {
                        // The fast refusal, before open(2) is ever entered:
                        // a FIFO with no writer blocks inside open (the GIL
                        // released, the thread unreclaimable), and /dev/zero
                        // reads unboundedly once opened, so the exotic kinds
                        // must be turned away at the stat, not at the open.
                        // This is the cheap gate; the fstat below is the
                        // authority.
                        let pre = std::fs::metadata(&path).map_err(InputError::Io)?;
                        refuse_non_regular(&path, pre.file_type())?;
                        refuse_over_ceiling(max_bytes, Some(pre.file_type()), pre.len())?;
                        // The authority: fstat on the open handle; whatever a
                        // stat/open race did to the path in between, this is
                        // the file the read below actually reads, and it must
                        // be a regular file under the same budget.
                        // (Directories deliberately flow past both checks:
                        // their pinned refusal is the read's own EISDIR
                        // OSError, unchanged.)
                        let file = std::fs::File::open(&path).map_err(InputError::Io)?;
                        let meta = file.metadata().map_err(InputError::Io)?;
                        refuse_non_regular(&path, meta.file_type())?;
                        (file, meta, None)
                    }
                };
                refuse_over_ceiling(max_bytes, Some(meta.file_type()), meta.len())?;

                // The geometry spine's no-read door (the method's doc): an
                // explicit format name that settles the row as no-geometry
                // answers without the file. Directories fall through to the
                // read — the EISDIR refusal is the read's own, and the door
                // must not swallow it.
                if spine == Spine::Geometry
                    && !meta.is_dir()
                    && format.is_some_and(documents_impl::is_no_geometry_format)
                {
                    return Ok((Cow::Borrowed(&[]), hint_name, None));
                }

                // The stat is no longer the authority on how much to read: a
                // lying stat (procfs' st_size=0) or a sparse hole made the
                // old read_to_end unbounded. The bounded read is the ceiling.
                let (bytes, over, used_ceiling, resolved) = read_open_file(
                    file,
                    prefix,
                    meta.len(),
                    max_bytes,
                    ReadRouting {
                        hint_name: hint_name.as_deref(),
                        format,
                        backend,
                        spine,
                    },
                )?;
                if over {
                    // The honest number: the ceiling phase 2 actually enforced
                    // (the explicit budget, or the provisional lane ceiling under
                    // None), never the 512 MiB backstop when a metered lane's
                    // 32 MiB was what was hit.
                    return Err(over_ceiling_refusal(max_bytes, used_ceiling));
                }
                Ok((Cow::Owned(bytes), hint_name, resolved))
            }
            Source::Data(bytes) => {
                // The data lane's twin gate: the budget refuses before the
                // core sees a byte (the bytes are already resident: the
                // caller's own memory, but the parse they would feed is not
                // free). No new backstop: resident bytes cannot grow past
                // themselves.
                refuse_over_ceiling(max_bytes, None, bytes.len() as u64)?;
                // The geometry spine's no-read door, the `path=` arm's twin:
                // an explicit format name that settles the row as
                // no-geometry answers `[None]` without any engine seeing the
                // caller's bytes. The ceiling gate above still runs first, so
                // an over-budget `data=` call refuses before it can learn the
                // row needed nothing. (The `path=` arm guards the door on
                // `!meta.is_dir()`: a resident buffer is never a directory, so
                // the EISDIR refusal that guard protects cannot exist here.)
                if spine == Spine::Geometry
                    && format.is_some_and(documents_impl::is_no_geometry_format)
                {
                    return Ok((Cow::Borrowed(&[]), None, None));
                }
                // The caller's bytes stay WHOLE even under a zero budget: the
                // core's resolve reads them (the zero VALUE refusal is
                // sequenced after resolve/capability/password-kind in the
                // core, and resolve is the step that needs the truth).
                Ok((Cow::Borrowed(bytes), None, None))
            }
        }
    }
}

/// Bytes and routing provenance returned by the shared input reader. The
/// optional kind is the outer ZIP container resolved from a late directory;
/// it is needed only by the core's zero-budget, prefix-only refusal sequence.
type ResolvedInput<'a> = (Cow<'a, [u8]>, Option<String>, Option<documents_impl::Kind>);

/// The sniff head the capability probe already read from a `path=`, with the
/// ZIP container kind its own directory named beyond that prefix.
struct ProbedPrefix {
    /// The bytes; the handle's offset sits at its end.
    bytes: Vec<u8>,
    /// [`documents_impl::sniff_late_zip_container`]'s answer, computed by the
    /// probe so the read never repeats the tail read.
    container: Option<documents_impl::Kind>,
}

/// The routing context the two-phase read's ceiling keys on: the caller's
/// `format=`/`backend=`, the `path=` lane's name hint, and which routing table
/// ([`Spine`]) meters this surface's reads.
#[derive(Clone, Copy)]
struct ReadRouting<'a> {
    hint_name: Option<&'a str>,
    format: Option<&'a str>,
    backend: Backend,
    spine: Spine,
}

/// Return the bounded sniff prefix and resolved outer ZIP container kind for an
/// open handle, reusing `prefix` when a prior probe already read it. When
/// `prefix` is `None`, reads up to [`SNIFF_PREFIX`] bytes and, on
/// [`Spine::Geometry`], pays one bounded tail-window read
/// (`LATE_ZIP_WINDOW_BYTES`) via [`documents_impl::sniff_late_zip_container`]
/// for late-directory ZIPs (`read_open_file`'s `Some(0)` arm performs the
/// equivalent tail probe for zero-budget [`Spine::Conversion`]).
fn read_prefix_and_container(
    file: &mut std::fs::File,
    prefix: Option<ProbedPrefix>,
    len: u64,
    format: Option<&str>,
    spine: Spine,
) -> Result<(Vec<u8>, Option<documents_impl::Kind>), InputError> {
    match prefix {
        Some(ProbedPrefix { bytes, container }) => Ok((bytes, container)),
        None => {
            let bytes = documents_impl::read_bounded_into(&mut *file, Vec::new(), SNIFF_PREFIX)
                .map_err(map_read_err)?
                .0;
            // Only the geometry spine changes its ceiling or zero-budget
            // resolution when a late ZIP container resolves (every ZIP-backed
            // kind is metered on the conversion table, and structure/anydoc
            // probes already supply this value through ProbedPrefix), so no
            // other spine pays for the bounded `LATE_ZIP_WINDOW_BYTES` tail read.
            let container = if spine == Spine::Geometry {
                documents_impl::sniff_late_zip_container(file, len, &bytes, format)
                    .map_err(map_read_err)?
            } else {
                None
            };
            Ok((bytes, container))
        }
    }
}

/// The authoritative read over an already-open, already-gated handle: the
/// two-phase read, the zero-budget prefix return, and the ceiling answer.
/// `prefix` is the probe's already-read sniff head — the handle's offset
/// sits at its end — or `None` when this read itself opens the bytes.
/// `len` is the handle's stat'd length, used to bound the late-container
/// directory window when the routing spine needs it.
/// Returns the bytes, whether the input exceeded the enforced ceiling, that
/// ceiling, and the outer ZIP kind when a late directory resolved it. The last
/// value lets a zero-budget caller preserve resolve/capability ordering without
/// mistaking an embedded prefix footer for the outer document.
fn read_open_file(
    mut file: std::fs::File,
    prefix: Option<ProbedPrefix>,
    len: u64,
    max_bytes: Option<usize>,
    routing: ReadRouting<'_>,
) -> Result<(Vec<u8>, bool, usize, Option<documents_impl::Kind>), InputError> {
    let ReadRouting { format, spine, .. } = routing;
    match max_bytes {
        // Explicit budget: it is the ceiling. The zero value itself is the
        // CORE's sequenced refusal on this surface (§6: after the capability
        // and password-kind checks), so bounded sniff metadata, never a full
        // document read, establishes routing before that refusal fires.
        Some(0) => {
            let (prefix, container) =
                read_prefix_and_container(&mut file, prefix, len, format, spine)?;
            // Conversion has no capability probe to retain the outer ZIP kind.
            // Resolve its late directory here so the core's capability refusal
            // still precedes the zero-value refusal instead of trusting a
            // misleading extension or an embedded archive's prefix footer.
            let container = if spine == Spine::Conversion && container.is_none() {
                documents_impl::sniff_late_zip_container(&mut file, len, &prefix, format)
                    .map_err(map_read_err)?
            } else {
                container
            };
            // If the outer ZIP remains unresolved, its prefix can name an
            // embedded document rather than the outer one. Give the core an
            // empty content view so its ordinary extension/no-name fallback
            // decides; the zero check fires before any engine sees the bytes.
            let bytes = if container.is_none()
                && documents_impl::zip_prefix_may_be_late(&prefix, len, format)
            {
                Vec::new()
            } else {
                prefix
            };
            Ok((bytes, false, SNIFF_PREFIX, container))
        }
        Some(limit) => {
            // The probe's prefix is this read's first phase: when it alone is
            // over the budget, the input is over the budget, and a second
            // read would only discover the same thing.
            let prefix = prefix.map(|prefix| prefix.bytes);
            if prefix.as_ref().is_some_and(|prefix| prefix.len() > limit) {
                return Ok((Vec::new(), true, limit, None));
            }
            let (bytes, over) =
                documents_impl::read_bounded_into(file, prefix.unwrap_or_default(), limit)
                    .map_err(map_read_err)?;
            Ok((bytes, over, limit, None))
        }
        None => {
            // Phase 1: a bounded prefix, then a content-only lane guess. A
            // prefix the probe already read skips the first phase (its `over`
            // flag is ignored: it is true for any file over 64 KiB, while the
            // real ceiling, >= 32 MiB, governs the refusal).
            let (prefix, container) =
                read_prefix_and_container(&mut file, prefix, len, format, spine)?;
            let ceiling = if spine == Spine::Geometry
                && container.is_none()
                && documents_impl::zip_prefix_may_be_late(&prefix, len, format)
            {
                // The outer directory was not resolved. A prefix footer can
                // belong to an embedded no-geometry archive, so fail safe at
                // the metered ceiling instead of trusting that inner answer.
                documents_impl::DEFAULT_ANYDOC_INPUT_LIMIT
            } else {
                provisional_ceiling(&prefix, container, routing)
            };
            // Phase 2: continue from the SAME handle (its position is already
            // past the prefix), prepending the prefix already read.
            let (bytes, over) =
                documents_impl::read_bounded_into(file, prefix, ceiling).map_err(map_read_err)?;
            Ok((bytes, over, ceiling, container))
        }
    }
}

/// A zero-budget core call still resolves and checks capability before its
/// value refusal. When the read had only a prefix, use the outer ZIP kind the
/// probe/read already resolved so an embedded footer or misleading suffix
/// cannot change that established order. Explicit formats remain authoritative.
fn core_format_for_zero_budget(
    max_bytes: Option<usize>,
    resolved: Option<documents_impl::Kind>,
    format: Option<&str>,
) -> Option<&str> {
    if max_bytes == Some(0) && format.is_none() {
        resolved.map(documents_impl::Kind::name)
    } else {
        format
    }
}

/// The two-phase read's provisional lane ceiling, keyed on the routing table
/// that meters the read. `container` is the outer ZIP kind a late directory
/// named ([`documents_impl::sniff_late_zip_container`]); only the geometry spine's
/// ceiling consults it, because that is the one lane whose answer a ZIP-backed
/// no-geometry row changes (the conversion table meters every ZIP-backed kind,
/// and the structure surface's refused rows are refused by its probe, before
/// this read runs).
fn provisional_ceiling(
    prefix: &[u8],
    container: Option<documents_impl::Kind>,
    routing: ReadRouting<'_>,
) -> usize {
    let ReadRouting {
        hint_name,
        format,
        backend,
        spine,
    } = routing;
    match spine {
        Spine::Conversion => documents_impl::provisional_read_ceiling(
            prefix,
            hint_name,
            format,
            backend,
            MAX_INPUT_READ,
        ),
        Spine::Geometry => documents_impl::provisional_geometry_read_ceiling_with_container(
            prefix,
            hint_name,
            format,
            backend,
            MAX_INPUT_READ,
            container,
        ),
        // The structure surface's every served row meters at the 32 MiB
        // default (the html lane included: the conversion lane's ~23x
        // measured amplification is a LOWER bound for the structure lane,
        // which also holds the node array); refused rows never reach this
        // read — the capability probe refuses them, resolving a ZIP
        // container whose directory lies past the prefix from the file itself
        // so a late `.odt` cannot spend the ceiling where it should spend the
        // refusal — and an unresolvable prefix meters: the safe direction, the
        // core's authoritative resolve refusing it post-read anyway.
        Spine::Structure => documents_impl::DEFAULT_ANYDOC_INPUT_LIMIT,
    }
}

/// Which routing table keys the two-phase read's provisional ceiling (and
/// whether the no-read door exists): the conversion spine's own
/// ([`documents_impl::provisional_read_ceiling`] — the anydoc,
/// office_oxide, HTML, msg, and vtt/srt lanes meter at the 32 MiB default) or the
/// geometry surface's ([`documents_impl::provisional_geometry_read_ceiling_with_container`]
/// — the office and content-resolved msg rows meter; the pdf row and other
/// no-geometry rows carry no default ceiling). The structure spine
/// ([`Source::into_structure_input`]) is the third: no no-read door, and
/// every served row meters at the 32 MiB default.
#[derive(Clone, Copy, PartialEq)]
enum Spine {
    Conversion,
    Geometry,
    Structure,
}

/// io::OutOfMemory from the bounded reader means the input was too large to
/// buffer within the ceiling: a value refusal (ValueError), not an
/// environment failure. Every other io error stays Io (OSError).
fn map_read_err(e: std::io::Error) -> InputError {
    if e.kind() == std::io::ErrorKind::OutOfMemory {
        InputError::Refused(
            "the document is too large to buffer within the read ceiling: \
             split the file or pass a smaller max_bytes"
                .into(),
        )
    } else {
        InputError::Io(e)
    }
}

/// Refuse a `path` that names anything but a regular file (or a
/// directory: those keep their pinned EISDIR `OSError`): FIFOs,
/// character/block devices, and sockets are valid paths of unusable
/// input kind: a value refusal (`ValueError`), per the module's
/// type-vs-value convention: naming `path` and the kind, so the caller
/// can act on what the path actually is.
fn refuse_non_regular(
    path: &std::path::Path,
    file_type: std::fs::FileType,
) -> Result<(), InputError> {
    if file_type.is_file() || file_type.is_dir() {
        return Ok(());
    }
    Err(InputError::Refused(format!(
        "path must name a regular file (the document's bytes), not {}: {}",
        input_kind(&file_type),
        path.display()
    )))
}

/// The explicit-budget pre-gate: `Some(limit)` with the input over it is
/// the same ceiling `ValueError` the engine lanes raise, fired before
/// the read (path) or before any engine sees the bytes (data): same class,
/// same two rendered sizes. Where the core's message names the engine lane
/// (knowable only
/// after the sniff), this one names the knob and states the doctrine:
/// an explicit budget binds every lane; the 32 MiB default is the
/// core's post-read check on the anydoc/oxide/HTML/msg/ODF/vtt/srt lanes. `None` never
/// refuses here. Directories flow past untouched, the same deliberate
/// pass `refuse_non_regular` gives them: a directory is a kind refusal
/// (the read's own EISDIR `OSError`, the pinned doctrine), never a size
/// one, so the budget never pre-empts it. `file_type` is `None` on the
/// data lane, which cannot name a directory.
fn refuse_over_ceiling(
    max_bytes: Option<usize>,
    file_type: Option<std::fs::FileType>,
    size: u64,
) -> Result<(), InputError> {
    let Some(limit) = max_bytes else {
        return Ok(());
    };
    // The directory doctrine, refuse_non_regular's own pass: the kind
    // refusal (the read's EISDIR) is never pre-empted by a size one.
    if file_type.is_some_and(|ft| ft.is_dir()) {
        return Ok(());
    }
    // usize -> u64 is lossless on every platform; the stat side is u64
    // natively, so the gate compares in the wider type.
    if size <= limit as u64 {
        return Ok(());
    }
    // A zero LIMIT is never a size refusal: the conversion, structure, and
    // geometry surfaces thread the zero value through to the core's
    // sequenced value refusal (after capability and password-kind checks,
    // so binding-side pre-emption never masks a backend capability refusal),
    // while the PDF-only probes and the HTML title/extract pair refuse zero
    // binding-side before a budget exists. Skipping keeps the zero case out
    // of the ceiling vocabulary entirely ("must be positive" names it,
    // never a 0-byte ceiling).
    if limit == 0 {
        return Ok(());
    }
    Err(InputError::Refused(format!(
        "the document is {} and the input ceiling is {} (an explicit max_bytes is binding \
         on every engine lane — pdf and HTML included — and is checked before any work \
         runs; under the default max_bytes=None the read is bounded in two phases: the \
         metered anydoc, office_oxide, HTML, msg, ODF, and vtt/srt lanes refuse during the read at the 32 MiB \
         ceiling, while the pdf lane reads under the 512 MiB backstop): split \
         the file, or pass a larger max_bytes",
        render_size(size as usize),
        render_size(limit),
    )))
}

/// The over-the-read-ceiling refusal. Renders the CEILING, not the bytes
/// read: past the cap the real size is unknown, so "the document is N" would
/// be a false size. When `max_bytes` was explicit it names the knob; under
/// None it names the lane ceiling that was hit (the 32 MiB default on the
/// metered lanes, the MAX_INPUT_READ backstop on pdf) and how to raise it.
fn over_ceiling_refusal(max_bytes: Option<usize>, ceiling: usize) -> InputError {
    let detail = if max_bytes.is_some() {
        format!(
            "exceeds the max_bytes ceiling of {}: split the file or pass a larger max_bytes",
            render_size(ceiling)
        )
    } else {
        format!(
            "exceeds the {} default read ceiling: pass an explicit max_bytes to raise it",
            render_size(ceiling)
        )
    };
    InputError::Refused(format!("the document {detail}"))
}

/// The stat kind of an irregular input, for the refusal message: the
/// caller can act on the kind (a FIFO means a stuck producer; a
/// character device means /dev/zero's unbounded read), not on a bare
/// "not a regular file". Unix names them precisely; elsewhere the
/// honest generic is all stat gives.
#[cfg(unix)]
fn input_kind(file_type: &std::fs::FileType) -> &'static str {
    use std::os::unix::fs::FileTypeExt as _;
    if file_type.is_fifo() {
        "a FIFO"
    } else if file_type.is_char_device() {
        "a character device"
    } else if file_type.is_block_device() {
        "a block device"
    } else if file_type.is_socket() {
        "a socket"
    } else {
        "not a regular file"
    }
}

#[cfg(not(unix))]
fn input_kind(_: &std::fs::FileType) -> &'static str {
    "not a regular file"
}

/// `InputError` to the convert lane's core error: `Io` rides as `Io`
/// (the existing `OSError` mapping), a typed refusal as `Convert` (the
/// `ValueError` arm of `document_error`): the refusal crosses out of
/// the detach as a value and becomes a Python `ValueError` after the
/// GIL is reacquired, like every other document refusal.
pub(crate) fn input_document_error(err: InputError) -> DocumentError {
    match err {
        InputError::Io(io) => DocumentError::Io(io),
        InputError::Refused(what) => DocumentError::Convert(what),
    }
}

/// The PDF family's detach-pass error: the engine's own `PdfError`, the
/// `pages=` selection refusal kept distinct from it, the caller's
/// `max_pages=` ceiling, or the input refusal. The distinctions are the
/// point: only `PdfError::InvalidPdf` renders with the `"Invalid PDF: "`
/// prefix (the other `PdfError` variants carry their own error shapes), and
/// neither an input refusal nor a selection refusal was ever a statement
/// about the document's bytes (a FIFO path or an oversized file was never
/// read, let alone parsed; an out-of-range page index is the caller's
/// argument), so "invalid PDF" about either would be a lie in the message.
/// Each arm maps to its own `PyErr` after the GIL is reacquired.
enum PdfLaneError {
    Pdf(tors::pdf_impl::PdfError),
    Pages(String),
    PageLimitExceeded(String),
    Input(InputError),
}

impl From<InputError> for PdfLaneError {
    fn from(err: InputError) -> Self {
        PdfLaneError::Input(err)
    }
}

impl From<tors::pdf_impl::PagesError> for PdfLaneError {
    fn from(err: tors::pdf_impl::PagesError) -> Self {
        match err {
            tors::pdf_impl::PagesError::Pdf(err) => PdfLaneError::Pdf(err),
            tors::pdf_impl::PagesError::Pages(what) => PdfLaneError::Pages(what),
            err @ tors::pdf_impl::PagesError::PageLimitExceeded { .. } => {
                PdfLaneError::PageLimitExceeded(err.to_string())
            }
            // A future core variant reports as the untagged `ValueError` its
            // own `Display` spells, never as a classified refusal this lane
            // did not measure.
            other => PdfLaneError::Pages(other.to_string()),
        }
    }
}

impl From<tors::pdf_impl::PdfError> for PdfLaneError {
    fn from(err: tors::pdf_impl::PdfError) -> Self {
        PdfLaneError::Pdf(err)
    }
}

/// [`PdfLaneError`] to the Python side: the engine arm keeps
/// `pdf_error`'s mapping (`Io` → the matched `OSError` subclass,
/// everything else "not a readable PDF" → `ValueError`, with the
/// `EncryptedPdf` refusal carrying `.kind = "encrypted"`), the selection
/// arm raises the core's own message verbatim as a `ValueError` (no engine
/// prefix: the bytes were readable, the argument was not), the ceiling arm
/// raises the same verbatim message with `.kind = "page_limit_exceeded"`
/// (a policy refusal, told apart from a malformed `pages=` without matching
/// text), and the input arm maps its own way (`Io` → `OSError`, a typed
/// refusal → `ValueError` with the message verbatim, no engine prefix). Runs
/// under the GIL, after the detached region; the engine arm's encryption
/// refusal and the caller ceiling are the only tagged refusals, the
/// selection and input refusals stay unclassified.
fn pdf_lane_error(py: Python<'_>, err: PdfLaneError) -> PyResult<PyErr> {
    match err {
        PdfLaneError::Pdf(err) => pdf_error(py, err),
        PdfLaneError::Pages(what) => Ok(PyValueError::new_err(what)),
        PdfLaneError::PageLimitExceeded(what) => {
            value_error_with_kind(py, what, KIND_PAGE_LIMIT_EXCEEDED)
        }
        PdfLaneError::Input(InputError::Io(io)) => Ok(PyErr::from(io)),
        PdfLaneError::Input(InputError::Refused(what)) => Ok(PyValueError::new_err(what)),
    }
}

/// A detached PDF-lane job's result to the Python side, under the GIL: the
/// value passes through, a refusal becomes its `PyErr` through
/// [`pdf_lane_error`] (whose engine arm is the one place the encryption
/// refusal is tagged). This is a function rather than `map_err` because the
/// mapping is fallible (`setattr` can fail) and that failure must propagate.
fn finish_pdf_lane<T>(py: Python<'_>, result: Result<T, PdfLaneError>) -> PyResult<T> {
    match result {
        Ok(value) => Ok(value),
        Err(err) => Err(pdf_lane_error(py, err)?),
    }
}

/// The `path`/`data` pair to one [`Source`], under the GIL: exactly one of
/// the two: both is a `ValueError`, neither a `TypeError` (the
/// missing-required-argument convention; the function name rides in
/// `what` so the message reads like Python's own). A `data=` that is not
/// `bytes` is a `TypeError` naming the argument and the type only (the
/// `password=` doctrine, extended to the one other content-bearing
/// argument: the pre-fix repr rode a rejected 1 MiB bytearray's whole
/// ~4 MB content into the exception message (straight into logged
/// tracebacks) and a `memoryview` repr leaked a raw heap address; both
/// probed). Strict `bytes`, matching the typed surface's
/// signature: `bytearray`/`memoryview` callers pass `bytes(data)`, the
/// copy they are paying anyway. A `data=` call borrows the buffer here
/// (see [`Source`]'s docs for the soundness argument); any engine-required
/// copy runs inside the detach.
pub(crate) fn parse_source<'a>(
    path: Option<&'a Bound<'_, PyAny>>,
    data: Option<&'a Bound<'_, PyAny>>,
    what: &str,
) -> PyResult<Source<'a>> {
    match (path, data) {
        (Some(_), Some(_)) => Err(PyValueError::new_err(format!(
            "{what}: pass either path or data, not both"
        ))),
        (None, None) => Err(PyTypeError::new_err(format!(
            "{what}: missing required argument — pass path (a file path) or data (the document bytes)"
        ))),
        (Some(path), None) => Ok(Source::Path(parse_path(path)?)),
        (None, Some(data)) => {
            let bytes = data.cast::<PyBytes>().map_err(|_| {
                PyTypeError::new_err(format!(
                    "data must be bytes (the document's content), not {}",
                    type_name(data)
                ))
            })?;
            Ok(Source::Data(bytes.as_bytes()))
        }
    }
}

/// Marshal the `format=` argument under the GIL: `None` (sniff from
/// content, the default) or a format-name `str`, borrowed straight from
/// the argument. A non-str is a `TypeError` naming the argument: the raw
/// pyo3 conversion failure (`'int' object is not an instance of 'str'`)
/// names neither. The name itself is the core's vocabulary to referee: an
/// empty or unknown name passes through and fails in the detached pass as
/// `ValueError: unknown format name ...` (the core's message, measured
/// clean), so this layer does not duplicate the vocabulary.
pub(crate) fn parse_format<'a>(format: Option<&'a Bound<'_, PyAny>>) -> PyResult<Option<&'a str>> {
    let Some(format) = format else {
        return Ok(None);
    };
    let string = format.cast::<PyString>().map_err(|_| {
        PyTypeError::new_err(format!(
            "format must be a format-name string like \"pdf\" (or None to sniff it from the content), not {}",
            py_repr(format)
        ))
    })?;
    match string.to_str() {
        Ok(name) => Ok(Some(name)),
        Err(_) => Err(PyValueError::new_err(format!(
            "format must be valid Unicode (no lone surrogates), not {}",
            py_repr(format)
        ))),
    }
}

/// Marshal the `password=` argument under the GIL: `None` (the default:
/// pdf_oxide's fail-closed doctrine, the empty password tried at open) or
/// a `str`, owned so it can ride into the detached pass. A non-str is a
/// `TypeError` naming the argument, the same convention as `format=`:
/// with the one doctrine `format=` does not carry: `password` is the only
/// secret-bearing argument, so its refusals never repr the value (a
/// secret echoed into a message rides into the logged tracebacks those
/// messages land in, probed on the 0.5.0 wheel: `password=b"s3cret-pw"`
/// refused as "..., not b's3cret-pw'", the secret in the record). The
/// non-str refusal names the type only ([`type_name`]); the surrogate
/// refusal names the shape, never the text.
fn parse_password(password: Option<&Bound<'_, PyAny>>) -> PyResult<Option<String>> {
    let Some(password) = password else {
        return Ok(None);
    };
    let string = password.cast::<PyString>().map_err(|_| {
        PyTypeError::new_err(format!(
            "password must be a str (the PDF's password), not {}",
            type_name(password)
        ))
    })?;
    match string.to_str() {
        Ok(text) => Ok(Some(text.to_string())),
        Err(_) => Err(PyValueError::new_err(
            "password must be valid Unicode (no lone surrogates), not a str carrying them",
        )),
    }
}

/// Marshal the `max_bytes=` argument under the GIL: `None` (the default:
/// the measured 32 MiB engine-lane ceiling, see the core's
/// `DEFAULT_ANYDOC_INPUT_LIMIT`: the name is historical, the ceiling
/// covers the anydoc, office_oxide, HTML, msg, and vtt/srt lanes) or a positive `int` the
/// caller budgets instead. An explicit budget is binding on every lane
/// and is enforced pre-read by the binding itself (see
/// [`Source::into_input`]); `None` keeps the core's post-read default
/// doctrine. Wrong types raise `TypeError` (bool first: it launders as
/// an int), wrong values `ValueError` (negative, zero, i64-overflow).
fn parse_max_bytes(max_bytes: Option<&Bound<'_, PyAny>>) -> PyResult<Option<usize>> {
    parse_max_bytes_on(max_bytes, ZeroRefusal::Binding)
}

/// Whether a zero budget is refused at the parse or threaded through.
/// The PDF-only probes, HTML title/extract pair, and `document_images` limits
/// refuse it here (the house rule: a nonsense argument never reaches the
/// engines). Conversion,
/// the geometry surfaces (`page_geometry`, `page_layout`), and
/// `document_structure` sequence the zero value refusal core-side
/// after the capability (and, for geometry, the password-kind) checks —
/// so e.g. `page_geometry(data=docx, backend="anydoc", max_bytes=0)`
/// reports the capability refusal rather than the max_bytes error — and
/// zero threads through as `Some(0)` for the core's own zero check to
/// name.
#[derive(Clone, Copy)]
pub(crate) enum ZeroRefusal {
    /// Refuse zero at the parse (the PDF-only probes, HTML title/extract
    /// pair, and `document_images` limits).
    Binding,
    /// Thread zero through as `Some(0)`; the core's sequenced check
    /// refuses it (conversion, the geometry surfaces `page_geometry` and
    /// `page_layout`, and `document_structure`'s `max_bytes` and
    /// `max_cell_chars`).
    CoreSide,
}

fn parse_max_bytes_on(
    max_bytes: Option<&Bound<'_, PyAny>>,
    zero: ZeroRefusal,
) -> PyResult<Option<usize>> {
    parse_positive_count(
        max_bytes,
        "max_bytes",
        "the input ceiling in bytes, binding on every lane when explicit",
        zero,
    )
}

/// The positive-int marshal shared by `max_bytes=`, `max_chars=`, `max_pages=`,
/// and the `document_images` limits: `None` passes through, a wrong type is a
/// `TypeError` naming the argument (bool first: it launders as an int), a
/// non-positive value a `ValueError` naming the argument and the value, and an
/// i64-overflowing int a `ValueError`. `detail` is the argument's own
/// description, so each message says what the count is for without the two
/// spellings drifting.
pub(crate) fn parse_positive_count(
    value: Option<&Bound<'_, PyAny>>,
    name: &str,
    detail: &str,
    zero: ZeroRefusal,
) -> PyResult<Option<usize>> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(format!(
            "{name} must be an int ({detail}), not a bool"
        )));
    }
    let Ok(count) = value.extract::<i64>() else {
        if value.cast::<PyInt>().is_ok() {
            return Err(PyValueError::new_err(format!(
                "{name} {} is too large",
                py_repr(value)
            )));
        }
        return Err(PyTypeError::new_err(format!(
            "{name} must be an int ({detail}), not {}",
            py_repr(value)
        )));
    };
    // Negative counts are refused at the parse on EVERY surface,
    // `page_geometry` included: they are unrepresentable in the core's
    // `usize` count, so they are argument-contract refusals (the same
    // class as a non-int), not sequenced value refusals — zero is the
    // only representable value refusal, and only it can sequence.
    if count < 0 || (count == 0 && matches!(zero, ZeroRefusal::Binding)) {
        return Err(PyValueError::new_err(format!(
            "{name} must be positive ({detail}), not {count}"
        )));
    }
    // Belt-and-braces (wheels are 64-bit-only): a 32-bit `as` would silently lower the caller's count.
    let count = usize::try_from(count)
        .map_err(|_| PyValueError::new_err(format!("{name} {count} is too large")))?;
    Ok(Some(count))
}

/// Marshal the `max_chars=` argument under the GIL: `None` (the whole
/// title) or the positive codepoint budget a caller truncates to. Same
/// type-vs-value convention as `max_bytes=`: a bool/non-int is a
/// `TypeError`, zero or a negative count a `ValueError`, both naming the
/// argument.
fn parse_max_chars(max_chars: Option<&Bound<'_, PyAny>>) -> PyResult<Option<usize>> {
    parse_positive_count(
        max_chars,
        "max_chars",
        "the maximum number of title characters",
        ZeroRefusal::Binding,
    )
}

/// Marshal the `max_pages=` argument of the PDF extraction and inspection
/// surfaces under the GIL: `None` leaves the document's own cap, otherwise a
/// positive page budget with the same type-vs-value convention as `max_bytes=` (bool or
/// non-int `TypeError`, zero or negative `ValueError`). Values above the
/// hard 50,000-page safety cap are accepted here: that cap is the document's,
/// enforced independently at open, so a caller budget above it is simply not
/// the binding limit.
fn parse_max_pages(max_pages: Option<&Bound<'_, PyAny>>) -> PyResult<Option<usize>> {
    parse_positive_count(
        max_pages,
        "max_pages",
        "the maximum number of pages to extract",
        ZeroRefusal::Binding,
    )
}

/// Marshal `document_structure`'s `max_cell_chars=` argument under the
/// GIL: the per-cell cap on emitted xlsx cell text, in Unicode scalar
/// values. Same type-vs-value convention as `max_bytes=`: a bool/non-int
/// is a `TypeError` and a negative count a `ValueError`, both naming the
/// argument. Zero threads through to the core, whose sequenced check
/// refuses it after the capability refusal (the same precedence
/// `max_bytes=0` follows).
fn parse_max_cell_chars(max_cell_chars: Option<&Bound<'_, PyAny>>) -> PyResult<Option<usize>> {
    parse_positive_count(
        max_cell_chars,
        "max_cell_chars",
        "the per-field character cap on emitted xlsx text",
        ZeroRefusal::CoreSide,
    )
}

/// Marshal `html_extract`'s `max_title_chars=` argument under the GIL: the
/// same positive-codepoint budget as `html_title`'s `max_chars=`, under the
/// fused function's own name, so the refusal is attributed to the argument
/// the caller actually passed.
fn parse_max_title_chars(max_title_chars: Option<&Bound<'_, PyAny>>) -> PyResult<Option<usize>> {
    parse_positive_count(
        max_title_chars,
        "max_title_chars",
        "the maximum number of title characters",
        ZeroRefusal::Binding,
    )
}

/// Marshal `html_links`'s `max_links=` argument under the GIL: `None` keeps
/// the shared 200,000-entry hard cap, otherwise a positive int. A bool or
/// non-int is a `TypeError`, zero or negative a `ValueError`; values above
/// the hard cap are accepted and the core caps them at 200,000.
fn parse_max_links(max_links: Option<&Bound<'_, PyAny>>) -> PyResult<Option<usize>> {
    parse_positive_count(
        max_links,
        "max_links",
        "the maximum number of links to extract",
        ZeroRefusal::Binding,
    )
}

/// Marshal `html_links`'s `base_url=` argument under the GIL and validate it
/// into parsed options before any file is read or bytes are scanned: `None`
/// leaves the caller fallback unset, a non-str is a `TypeError`, and a
/// malformed, relative, or non-HTTP(S) URL is a `ValueError`.
fn parse_html_links_base_url(
    base_url: Option<&Bound<'_, PyAny>>,
) -> PyResult<documents_impl::HtmlLinksOptions> {
    let Some(base_url) = base_url else {
        return documents_impl::HtmlLinksOptions::new(None)
            .map_err(|err| PyValueError::new_err(err.to_string()));
    };
    let text = base_url
        .cast::<PyString>()
        .map_err(|_| {
            PyTypeError::new_err(format!(
                "base_url must be a str (an absolute http or https URL), not {}",
                type_name(base_url)
            ))
        })?
        .to_str()
        .map_err(|_| {
            PyValueError::new_err(
                "base_url must be valid Unicode (no lone surrogates), not a str carrying them",
            )
        })?;
    documents_impl::HtmlLinksOptions::new(Some(text))
        .map_err(|err| PyValueError::new_err(err.to_string()))
}

/// Preserve a supplied optional argument, including Python's `None`. PyO3's
/// ordinary `Option` extraction maps both an omitted argument and an explicit
/// `None` to Rust's `None`; this extractor runs only for a supplied argument, so
/// the body's validator can reject explicit `None` without losing the omitted
/// default. Validation stays in the body, after the family's earlier arguments,
/// rather than jumping ahead of their refusals during PyO3 extraction.
pub(crate) fn preserve_explicit_none<'a, 'py>(
    value: &'a Bound<'py, PyAny>,
) -> PyResult<Option<&'a Bound<'py, PyAny>>> {
    Ok(Some(value))
}

/// Parse and validate the `main_content=` flag under the GIL, before any work
/// runs: `None` is the omitted argument's default, while an explicit Python
/// `None` arrives as `Some` and is refused. Anything but a `bool` is a
/// `TypeError` naming the argument.
fn parse_main_content(value: Option<&Bound<'_, PyAny>>) -> PyResult<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    match value.cast::<PyBool>() {
        Ok(flag) => Ok(flag.is_true()),
        Err(_) => Err(PyTypeError::new_err(format!(
            "main_content must be a bool (true to extract the primary article body), not {}",
            py_repr(value)
        ))),
    }
}

/// Parse and validate the `treat_invisible_text_as_scanned=` flag under the
/// GIL, before any work runs: `None` is the omitted argument's default, while
/// an explicit Python `None` arrives as `Some` and is refused. Anything but a
/// `bool` is a `TypeError` naming the argument and repr'ing the value. An `int`
/// is refused even though Python's `bool` is its subclass: `1` is a different
/// word for "yes", not the caller spelling this flag.
fn parse_treat_invisible_text_as_scanned(value: Option<&Bound<'_, PyAny>>) -> PyResult<bool> {
    let Some(value) = value else {
        return Ok(false);
    };
    match value.cast::<PyBool>() {
        Ok(flag) => Ok(flag.is_true()),
        Err(_) => Err(PyTypeError::new_err(format!(
            "treat_invisible_text_as_scanned must be a bool (the `true` that reports \
             an OCR-sidecar text layer over a scan as the scan it is), not {}",
            py_repr(value)
        ))),
    }
}

/// Parse and validate the `layout=` argument under the GIL, before any work
/// runs: `None` is the omitted argument's default, while an explicit Python
/// `None` arrives as `Some` and is refused. A non-str is a `TypeError` and a str
/// outside the vocabulary (the empty string included) a `ValueError`, both
/// naming the argument and repr'ing the value (`parse_backend`'s convention).
fn parse_text_layout(layout: Option<&Bound<'_, PyAny>>) -> PyResult<tors::pdf_impl::PdfTextLayout> {
    use tors::pdf_impl::PdfTextLayout;
    let Some(layout) = layout else {
        return Ok(PdfTextLayout::Raw);
    };
    let name = layout
        .cast::<PyString>()
        .map_err(|_| {
            PyTypeError::new_err(format!(
                "layout must be one of ('raw', 'visual', 'paragraphs'), not {}",
                py_repr(layout)
            ))
        })?
        .to_str()
        .map_err(|_| {
            PyValueError::new_err(format!(
                "layout must be valid Unicode (no lone surrogates), not {}",
                py_repr(layout)
            ))
        })?;
    match name {
        "raw" => Ok(PdfTextLayout::Raw),
        "visual" => Ok(PdfTextLayout::Visual),
        "paragraphs" => Ok(PdfTextLayout::Paragraphs),
        other => Err(PyValueError::new_err(format!(
            "layout must be one of ('raw', 'visual', 'paragraphs'), not {other:?}"
        ))),
    }
}

/// Parse and validate the `backend=` argument under the GIL, before any
/// work runs: the house rule (invalid input raises before the detach, so
/// nothing native ever runs for a call that will fail anyway). `None` (the
/// native layer's default; the typed wrappers pass `Backend.AUTO`, the
/// same choice) routes by the measured table. A non-str is a `TypeError`
/// and a non-vocabulary str (the empty string included) a `ValueError`,
/// both naming the argument and repr'ing the value.
fn parse_backend(backend: Option<&Bound<'_, PyAny>>) -> PyResult<Backend> {
    let Some(backend) = backend else {
        return Ok(Backend::Auto);
    };
    let name = backend
        .cast::<PyString>()
        .map_err(|_| {
            PyTypeError::new_err(format!(
                "backend must be one of ('auto', 'oxide', 'anydoc'), not {}",
                py_repr(backend)
            ))
        })?
        .to_str()
        .map_err(|_| {
            PyValueError::new_err(format!(
                "backend must be valid Unicode (no lone surrogates), not {}",
                py_repr(backend)
            ))
        })?;
    match name {
        "auto" => Ok(Backend::Auto),
        "oxide" => Ok(Backend::Oxide),
        "anydoc" => Ok(Backend::Anydoc),
        other if other.len() > REPR_PREVIEW_ITEMS => Err(PyValueError::new_err(format!(
            "backend must be one of ('auto', 'oxide', 'anydoc'), not {}",
            py_repr(backend)
        ))),
        other => Err(PyValueError::new_err(format!(
            "backend must be one of ('auto', 'oxide', 'anydoc'), not {other:?}"
        ))),
    }
}

/// The PDF family's `backend="anydoc"` gate: `documents_impl`'s
/// capability refusal (the doctrine text lives with the routing table,
/// so the PDF-only family's messages cannot drift), raised here: under
/// the GIL, at argument-contract time, ahead of the detach and the
/// encrypted door check. The ordering is the point: a contract failure
/// precedes work, so an encrypted PDF under `backend="anydoc"` surfaces
/// this refusal, not the door-check error, and no byte is read for a
/// call that could never run. A plain `ValueError`: the `Convert` arm's
/// own mapping, a value refusal per the module's type-vs-value
/// convention (this is not the format-level UnsupportedBackend, which
/// only the conversion pair can raise). The family is PDF-only by
/// construction, so the refusal's format is always `"pdf"` (the
/// byte-pinned historical text); `page_geometry`'s format-aware refusal
/// is raised in the core, where the resolved format lives.
fn refuse_anydoc(capability: &str) -> PyErr {
    PyValueError::new_err(documents_impl::anydoc_capability_refusal(capability, "pdf").to_string())
}

/// The largest page index any PDF can carry, and therefore the ceiling a
/// `pages=` range endpoint is refused above, under the GIL, before the
/// range materializes: a page is an object with a cross-reference entry,
/// and the PDF implementation limits (PDF Reference 1.7, Appendix C) cap
/// both an array and a cross-reference section at 8,388,607 (2^23-1)
/// elements/entries, so no document any reader accepts can index a page
/// above it. Chosen over the other two candidates with the pin's own
/// measurements (tests/test_documents_pdf_crashes.py's docstring):
/// `usize::MAX / 8` is the theoretical `Vec` bound and `u32::MAX` the PDF
/// integer bound, but both license allocations no valid PDF justifies:
/// the measured bug was SIGABRT (`handle_alloc_error`, exit -6) at
/// stop=10**11 (800 GiB requested), with 10**10 surviving overcommit only
/// to waste 7.6 s. At 8,388,607 the materialized half-open range costs at
/// worst 8 × 8,388,607 = 64 MiB of `usize`, once, bounded by construction.
const PDF_MAX_PAGE_INDEX: usize = 8_388_607;

/// Parse and normalize the `pages=` argument under the GIL, before any
/// work runs: a single `int` (one 0-based page), a `list` of ints (the
/// explicit set), or a 2-tuple `(start, stop)` (a half-open range, Python
/// convention). Wrong types raise `TypeError`: Python's own convention
/// (`range(1.0)` and `seq[1.0]` both raise TypeError), with the bool
/// checked first because pyo3's `extract::<i64>` launders `True`/`False`
/// to 1/0 (`isinstance(True, int)` holds): `pages=True` on the pre-fix
/// wheel silently selected page 1. Wrong values or shapes
/// raise `ValueError`: a negative, an empty list, an empty or backwards
/// range, a tuple that is not a 2-tuple, an index too large for i64, or a
/// range endpoint past the 8,388,607-object cross-reference ceiling
/// ([`PDF_MAX_PAGE_INDEX`]: no PDF can carry it; refused before the range
/// materializes, so the request can never allocate past 64 MiB of
/// indices). The
/// selection is then deduped into document order (the contract the core
/// assumes), and bounds are validated against the real page count inside
/// the detached pass.
fn parse_pages(pages: Option<&Bound<'_, PyAny>>) -> PyResult<Option<Vec<usize>>> {
    let Some(pages) = pages else {
        return Ok(None);
    };
    let selected: Vec<usize> = if pages.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(
            "booleans are not page indices: pages= takes 0-based ints",
        ));
    } else if let Ok(one) = pages.extract::<i64>() {
        if one < 0 {
            return Err(PyValueError::new_err(format!(
                "page indices are 0-based and cannot be negative, not {one}"
            )));
        }
        // Belt-and-braces (wheels are 64-bit-only): a 32-bit `as` would silently select the wrong page.
        vec![
            usize::try_from(one)
                .map_err(|_| PyValueError::new_err(format!("page index {one} is too large")))?,
        ]
    } else if let Ok(tuple) = pages.cast::<PyTuple>() {
        if tuple.len() != 2 {
            return Err(PyValueError::new_err(
                "a pages= tuple is a (start, stop) range: pass a list for an explicit page set",
            ));
        }
        let start = index_of(&tuple.get_item(0)?)?;
        let stop = index_of(&tuple.get_item(1)?)?;
        if start >= stop {
            return Err(PyValueError::new_err(format!(
                "the pages= range ({start}, {stop}) selects no pages (ranges are half-open, indices 0-based: (1, 3) is the second and third pages)"
            )));
        }
        // The endpoint no PDF can carry, refused before the materialization
        // below allocates it: [`PDF_MAX_PAGE_INDEX`] for the bound's own
        // derivation (the measured bug: (start..stop).collect() under the
        // GIL asked the allocator for 800 PB at stop=10**17 and died by
        // SIGABRT, before anything read the document, which here is not
        // even valid PDF bytes).
        for endpoint in [start, stop] {
            if endpoint > PDF_MAX_PAGE_INDEX {
                return Err(PyValueError::new_err(format!(
                    "the pages= range ({start}, {stop}) cannot name a page: page index \
                     {endpoint} is beyond what any PDF can carry (every page is an object \
                     with a cross-reference entry, and the implementation limit is \
                     {PDF_MAX_PAGE_INDEX} entries), so the range is refused before it \
                     can be built"
                )));
            }
        }
        (start..stop).collect()
    } else if let Ok(list) = pages.cast::<PyList>() {
        let mut selected = Vec::with_capacity(list.len());
        for item in list.iter() {
            selected.push(index_of(&item)?);
        }
        selected
    } else if pages.cast::<PyInt>().is_ok() {
        // The only int that fails extract::<i64> is one that overflows it
        // (10**30 and friends): type-correct, value-absurd; a value
        // refusal, per the convention above.
        return Err(PyValueError::new_err(format!(
            "page index {} is too large",
            py_repr(pages)
        )));
    } else {
        return Err(PyTypeError::new_err(format!(
            "pages must be an int (one 0-based page), a list of ints, or a (start, stop) tuple, not {}",
            py_repr(pages)
        )));
    };
    if selected.is_empty() {
        return Err(PyValueError::new_err(
            "pages= selected no pages: pass None for the whole document",
        ));
    }
    // Dedup into document order: the conversion joins in page order, so
    // caller-supplied order and repeats are normalized away here, under
    // the GIL, before anything native runs.
    let mut deduped = selected;
    deduped.sort_unstable();
    deduped.dedup();
    Ok(Some(deduped))
}

/// The cap on `exclude_tags=` entries: an exclusion list names elements
/// from a finite vocabulary (~120 elements in the HTML Living Standard),
/// so no honest list approaches this. It is the DoS backstop the walk
/// needs: [`parse_exclude_tags`] never reads `__len__`, so only the
/// yielded count is bounded, and a lying or unbounded sequence dies as a
/// catchable `ValueError` instead of running forever (the
/// `bounded_str_list` discipline, at this argument's own honest scale).
const MAX_EXCLUDE_TAGS: usize = 256;

/// Parse and validate the `exclude_tags=` argument under the GIL, before
/// any work runs: the caller's HTML boilerplate filter, as a sequence of
/// element names. Each entry must be a `str` naming one bare HTML element:
/// ASCII letters, digits, or `-`, starting with a letter
/// (`^[A-Za-z][A-Za-z0-9-]*$`). Anything else: a CSS selector spelling
/// (`nav a`, `div > p`, `.menu`, `#ad`, `a[href]`, `li:first-child`), an
/// empty string, a non-ASCII name: is refused here rather than handed to
/// the HTML engine, which silently skips a selector it cannot parse and
/// would pass the excluded content straight through. Accepted names are
/// lowercased (HTML tag names are case-insensitive; the selector engine is
/// not) and deduped in first-seen order. An empty sequence means "nothing
/// to exclude" and normalizes to `None`, the identity conversion.
///
/// House convention: `TypeError` for a wrong Python type (a bare `str`,
/// which is a sequence of characters and would otherwise validate one
/// letter at a time; a non-`Sequence`; a non-`str` entry), `ValueError`
/// for an invalid value (a malformed name, a lone-surrogate entry, or a
/// sequence yielding more than [`MAX_EXCLUDE_TAGS`] entries). The walk
/// iterates the argument and never reads `__len__`, so a `Sequence` whose
/// `__len__` lies cannot make it reserve memory the real items do not
/// need.
fn parse_exclude_tags(
    exclude_tags: Option<&Bound<'_, PyAny>>,
    what: &str,
) -> PyResult<Option<Vec<String>>> {
    let Some(items) = exclude_tags else {
        return Ok(None);
    };
    if items.is_instance_of::<PyString>() {
        return Err(PyTypeError::new_err(format!(
            "{what}() exclude_tags must be a sequence of HTML tag names like \"nav\", \
             not a str (a str is a sequence of its own characters)"
        )));
    }
    let sequence = items.cast::<PySequence>().map_err(|_| {
        PyTypeError::new_err(format!(
            "{what}() exclude_tags must be a sequence of HTML tag names like \"nav\", not {}",
            type_name(items)
        ))
    })?;
    let mut tags: Vec<String> = Vec::new();
    for (index, handle) in sequence.try_iter()?.enumerate() {
        let handle = handle?;
        if index == MAX_EXCLUDE_TAGS {
            return Err(PyValueError::new_err(format!(
                "{what}() exclude_tags sequence yielded too many items: refusing an unbounded \
                 batch past {MAX_EXCLUDE_TAGS} tag names"
            )));
        }
        let tag = handle.cast::<PyString>().map_err(|_| {
            PyTypeError::new_err(format!(
                "{what}() exclude_tags entries must be tag-name strings like \"nav\", not {}",
                type_name(&handle)
            ))
        })?;
        let name = tag.to_str().map_err(|_| {
            PyValueError::new_err(format!(
                "{what}() exclude_tags entries must be valid Unicode HTML tag names, \
                 not a str carrying lone surrogates"
            ))
        })?;
        if !is_html_tag_name(name) {
            return Err(PyValueError::new_err(format!(
                "{what}() exclude_tags entries must be HTML tag names like \"nav\": ASCII \
                 letters, digits, or '-', starting with a letter; a CSS selector is not a tag \
                 name (give each excluded element its own entry), not {name:?}"
            )));
        }
        // Tag names are case-insensitive in HTML, and the selector engine is
        // not: normalize here so `NAV` and `nav` cannot select differently.
        let name = name.to_ascii_lowercase();
        if !tags.contains(&name) {
            tags.push(name);
        }
    }
    Ok((!tags.is_empty()).then_some(tags))
}

/// Whether `name` is one bare HTML tag name: the `exclude_tags=` allow-list
/// (`^[A-Za-z][A-Za-z0-9-]*$`). Custom elements (`my-widget`) are included
/// deliberately: the vocabulary is the document's, not a fixed list, and the
/// engine's selector engine resolves any bare name.
fn is_html_tag_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// One `pages=` index: the scalar value, or one item of a list or range
/// tuple: to a 0-based `usize`. `TypeError` for a non-index type (bool
/// first, then floats, strs, and anything else without `__index__`),
/// `ValueError` for a negative or an i64-overflowing int.
fn index_of(item: &Bound<'_, PyAny>) -> PyResult<usize> {
    if item.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(
            "booleans are not page indices: pages= takes 0-based ints",
        ));
    }
    let Ok(index) = item.extract::<i64>() else {
        if item.cast::<PyInt>().is_ok() {
            return Err(PyValueError::new_err(format!(
                "page index {} is too large",
                py_repr(item)
            )));
        }
        return Err(PyTypeError::new_err(format!(
            "pages= indices must be ints, not {}",
            py_repr(item)
        )));
    };
    if index < 0 {
        return Err(PyValueError::new_err(format!(
            "page indices are 0-based and cannot be negative, not {index}"
        )));
    }
    // Belt-and-braces (wheels are 64-bit-only): a 32-bit `as` would silently select the wrong page.
    usize::try_from(index)
        .map_err(|_| PyValueError::new_err(format!("page index {index} is too large")))
}

/// The value's type name (`"bytes"`, `"int"`, …) for the refusals that
/// must not carry the value: `password=`'s (a secret never rides into a
/// message), `sniff`'s bytes refusal, and `parse_source`'s `data=`
/// refusal (document content never rides into one either: a rejected
/// 1 MiB bytearray's repr was a ~4 MB message, probed). The
/// complement of [`py_repr`]: names the type, never the
/// value; cannot fail on a real object (every type has a `__name__`), the
/// placeholder the same belt as `py_repr`'s.
fn type_name(value: &Bound<'_, PyAny>) -> String {
    value
        .get_type()
        .name()
        .and_then(|name| name.to_str().map(str::to_string))
        .unwrap_or_else(|_| "<unknown type>".to_string())
}

const REPR_PREVIEW_ITEMS: usize = 120;
const REPR_PREVIEW_MAX_BYTES: usize = 256;

fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Bounded repr() for argument-validation errors: shows scalar values directly
/// (`None`, `True`, `123`, `1.5`), slices long `str`/`bytes`/`bytearray` values
/// before calling `repr()` so a multi-megabyte blob never allocates a huge
/// exception message, and formats containers or generic objects by type name
/// (`<list>`, `<dict>`, etc.) without calling `.repr()`.
pub(crate) fn py_repr(value: &Bound<'_, PyAny>) -> String {
    let py = value.py();
    if value.is_none() {
        return "None".to_string();
    }
    if value.is_instance_of::<PyBool>() {
        return if value.is_truthy().unwrap_or(false) {
            "True"
        } else {
            "False"
        }
        .to_string();
    }
    if value.is_instance_of::<PyInt>() {
        return match value.extract::<i128>() {
            Ok(n) => n.to_string(),
            Err(_) => format!("<{}>", type_name(value)),
        };
    }
    if value.is_instance_of::<PyFloat>() {
        return value
            .repr()
            .and_then(|repr| repr.to_str().map(str::to_string))
            .unwrap_or_else(|_| format!("<{}>", type_name(value)));
    }
    if value.is_instance_of::<PyString>() {
        if let Ok(total) = value.len() {
            if total > REPR_PREVIEW_ITEMS {
                if let Ok(slice) =
                    value.get_item(PySlice::new(py, 0, REPR_PREVIEW_ITEMS as isize, 1))
                    && let Ok(repr) = slice.repr()
                    && let Ok(text) = repr.to_str()
                {
                    return format!(
                        "{}... ({total} chars)",
                        truncate_utf8(text, REPR_PREVIEW_MAX_BYTES)
                    );
                }
                return format!("<str ({total} chars)>");
            }
            if let Ok(repr) = value.repr()
                && let Ok(text) = repr.to_str()
            {
                return if text.len() > REPR_PREVIEW_MAX_BYTES {
                    format!("{}...", truncate_utf8(text, REPR_PREVIEW_MAX_BYTES))
                } else {
                    text.to_string()
                };
            }
        }
        return format!("<{}>", type_name(value));
    }
    if value.is_instance_of::<PyBytes>() || value.is_instance_of::<PyByteArray>() {
        if let Ok(total) = value.len() {
            if total > REPR_PREVIEW_ITEMS {
                if let Ok(slice) =
                    value.get_item(PySlice::new(py, 0, REPR_PREVIEW_ITEMS as isize, 1))
                    && let Ok(repr) = slice.repr()
                    && let Ok(text) = repr.to_str()
                {
                    return format!(
                        "{}... ({total} bytes)",
                        truncate_utf8(text, REPR_PREVIEW_MAX_BYTES)
                    );
                }
                return format!("<{} ({total} bytes)>", type_name(value));
            }
            if let Ok(repr) = value.repr()
                && let Ok(text) = repr.to_str()
            {
                return if text.len() > REPR_PREVIEW_MAX_BYTES {
                    format!("{}...", truncate_utf8(text, REPR_PREVIEW_MAX_BYTES))
                } else {
                    text.to_string()
                };
            }
        }
        return format!("<{}>", type_name(value));
    }
    format!("<{}>", type_name(value))
}

/// The `.kind` the fail-closed encryption door tags its `ValueError` with:
/// callers read `getattr(exc, "kind", None) == "encrypted"`. It is the
/// encryption-gate classification (the door refused an encrypted document),
/// not a promise that supplying a password unlocks it: a malformed
/// `/Encrypt` dict and an unsupported `/V`/`/R` revision collapse to
/// `EncryptedPdf` too.
const KIND_ENCRYPTED: &str = "encrypted";

/// The `.kind` the caller `max_pages=` ceiling tags its `ValueError` with:
/// callers read `getattr(exc, "kind", None) == "page_limit_exceeded"`. It
/// classifies a policy refusal (the caller's own budget, or the normalized
/// selection's length against it), so it is never attached to a malformed
/// `pages=`, a non-PDF applicability refusal, or the document's own
/// 50,000-page safety cap.
const KIND_PAGE_LIMIT_EXCEEDED: &str = "page_limit_exceeded";

/// The classified-refusal shape both `.kind`s share: a plain `ValueError`
/// (type and message unchanged) with one `.kind` attribute set on the
/// materialized instance, under the GIL. The `setattr` failure propagates
/// (`?`) rather than leaving an instance that silently lacks the attribute,
/// matching `document_error`'s `NeedsOcr` discipline.
fn value_error_with_kind(py: Python<'_>, message: String, kind: &str) -> PyResult<PyErr> {
    let exc = PyValueError::new_err(message);
    exc.value(py).setattr("kind", kind)?;
    Ok(exc)
}

/// pdf_oxide's error to the Python side (the direct PDF lane's mapping):
/// IO failures are environment failures
/// (`OSError`: pyo3's `From<io::Error>` picks the matched subclass,
/// `FileNotFoundError`/`IsADirectoryError`/`PermissionError`, where the
/// previous `PyOSError::new_err(io.to_string())` always raised a plain
/// `OSError` with the errno buried in the message); every other variant
/// means "these bytes are not a readable PDF" (`ValueError`).
///
/// `EncryptedPdf` is the one classified refusal: the plain `ValueError`
/// (type and message unchanged) also carries `.kind = "encrypted"`, so a
/// caller can tell a password-locked PDF from any other `ValueError` in one
/// parse instead of matching the message or re-reading the bytes with
/// `pdf_security`. Runs after the detached region, under the GIL; the
/// `setattr` failure propagates (`?`) rather than leaving an instance that
/// silently lacks the attribute, matching `document_error`'s `NeedsOcr`
/// discipline.
fn pdf_error(py: Python<'_>, err: tors::pdf_impl::PdfError) -> PyResult<PyErr> {
    match err {
        tors::pdf_impl::PdfError::Io(io) => Ok(PyErr::from(io)),
        tors::pdf_impl::PdfError::EncryptedPdf => {
            value_error_with_kind(py, err.to_string(), KIND_ENCRYPTED)
        }
        other => Ok(PyValueError::new_err(other.to_string())),
    }
}

/// `documents_impl`'s error to the Python side: `Io` → `OSError` (pyo3's
/// `From<io::Error>`, the matched subclass: see `pdf_error`);
/// `NeedsOcr` → `NeedsOcrError` carrying `.pages`/`.page_count`;
/// `PageLimitExceeded` → the plain ceiling `ValueError` carrying
/// `.kind = "page_limit_exceeded"`; everything else → `ValueError`. All
/// mapping happens after the detached region, and the attributes are set on
/// the materialized exception instance under the GIL. `.pages` holds 0-based
/// page indices: the core re-bases anydoc's 1-based numbers once, at its
/// seam, so every page number this payload names (`pages=`,
/// `pages_needing_ocr`, `pdf_extract`'s list positions, `.pages`) carries one
/// convention. The trailing wildcard is the untagged fallback for future
/// `#[non_exhaustive]` variants: a new refusal reports its own message and
/// claims no classification this mapper did not measure.
pub(crate) fn document_error(py: Python<'_>, err: DocumentError) -> PyResult<PyErr> {
    match err {
        DocumentError::Io(io) => Ok(PyErr::from(io)),
        DocumentError::NeedsOcr { pages, page_count } => {
            let exc = NeedsOcrError::new_err(format!(
                "pages {} of {page_count} need OCR (indices are 0-based, like pages=): \
                 route this document to an OCR stage",
                pages
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
            let value = exc.value(py);
            // Propagated (`?`), not `let _`-swallowed: an instance that
            // silently lacked .pages/.page_count would break the contract
            // far from its cause: the caller's attribute read would
            // AttributeError with no pointer back to this raise. It cannot
            // fail in practice (NeedsOcrError instances are plain
            // BaseException subclasses with a __dict__, and the values are
            // a list and an int), but if it ever could, failing loudly at
            // the raise site beats a silently-missing attribute.
            value.setattr("pages", pages)?;
            value.setattr("page_count", page_count)?;
            Ok(exc)
        }
        DocumentError::UnknownFormat(what) => Ok(PyValueError::new_err(what)),
        DocumentError::UnsupportedBackend { format, backend } => Ok(PyValueError::new_err(
            format!("backend {backend:?} cannot read format {format:?}: use backend='auto'"),
        )),
        DocumentError::Pages(what) => Ok(PyValueError::new_err(what)),
        DocumentError::ExcludeTags(what) => Ok(PyValueError::new_err(what)),
        DocumentError::Convert(what) => Ok(PyValueError::new_err(what)),
        err @ DocumentError::PageLimitExceeded { .. } => {
            value_error_with_kind(py, err.to_string(), KIND_PAGE_LIMIT_EXCEEDED)
        }
        other => Ok(PyValueError::new_err(other.to_string())),
    }
}

/// `tors.documents.PdfDocument`: a PDF opened once and read many times.
///
/// `PdfDocument.open(path=..., ...)` runs the standalone family's source,
/// password, backend, and `max_bytes` validation plus the core's scans, parse,
/// fail-closed encryption door, page-tree walk, and checked page count once.
/// The seventeen read operations then run over that one open document: cached
/// `page_count` and `security`, and the fifteen engine-backed calls
/// (`classify`, `extract`, `link_uris`, `outlines`, `form_fields`, `page_labels`,
/// `page_markdown`, `page_text`, `to_markdown`, `to_text`, `page_geometry`,
/// `page_layout`, `page_tables`, `page_images`, `page_text_chars`). Each engine-backed call
/// releases the GIL and runs on the core's parser stack, exactly as its
/// standalone twin does, and both paths share the core's per-page passes so
/// their answers cannot drift.
///
/// Lifecycle: `closed` is safe after `close()`, `close()` is idempotent, and
/// every read after close raises `ValueError("PdfDocument is closed")`. The
/// class is a context manager (`with PdfDocument.open(...) as doc:`) whose
/// `__exit__` closes and returns `None`.
///
/// A read refused by the caller's `max_pages=` ceiling raises its standalone
/// twin's plain `ValueError` carrying `.kind = "page_limit_exceeded"`.
///
/// Concurrency: the class holds the handle behind a `Mutex<Option<Arc<...>>>`.
/// Readers briefly clone the `Arc` and never hold the lock across a read;
/// `close()` takes the `Arc` out of the lock and drops it in a detached
/// region, and the native `Drop` releases it off the GIL too, so a large
/// document's final deallocation does not stall the interpreter.
#[pyclass(frozen, module = "_tors_documents")]
pub struct PdfDocument {
    state: Mutex<Option<Arc<tors::pdf_impl::PdfDocumentHandle>>>,
}

/// The exact post-close refusal every read raises.
fn closed_pdf_document() -> PyErr {
    PyValueError::new_err("PdfDocument is closed")
}

/// Run one engine-backed handle method under the GIL release, moving the
/// handle `Arc` into the detached job. Parser-stack containment is owned by
/// `PdfDocumentHandle` itself.
fn detached_pages<T>(
    py: Python<'_>,
    handle: Arc<tors::pdf_impl::PdfDocumentHandle>,
    job: impl FnOnce(&tors::pdf_impl::PdfDocumentHandle) -> Result<T, tors::pdf_impl::PagesError> + Send,
) -> PyResult<T>
where
    T: Send,
{
    finish_pdf_lane(
        py,
        py.detach(move || job(&handle)).map_err(PdfLaneError::from),
    )
}

/// [`detached_pages`] for the `PdfError`-returning read (`page_labels`,
/// which has no caller ceiling).
fn detached_pdf<T>(
    py: Python<'_>,
    handle: Arc<tors::pdf_impl::PdfDocumentHandle>,
    job: impl FnOnce(&tors::pdf_impl::PdfDocumentHandle) -> Result<T, tors::pdf_impl::PdfError> + Send,
) -> PyResult<T>
where
    T: Send,
{
    finish_pdf_lane(
        py,
        py.detach(move || job(&handle)).map_err(PdfLaneError::from),
    )
}

impl PdfDocument {
    /// The live handle, cloned out of the lock. The clone is the only work
    /// under the lock; no engine call runs while it is held.
    fn handle(&self) -> PyResult<Arc<tors::pdf_impl::PdfDocumentHandle>> {
        self.state().clone().ok_or_else(closed_pdf_document)
    }

    /// The state lock, recovering a poisoned lock. The critical sections only
    /// clone or take the `Option<Arc<...>>` and never panic, so a poisoned
    /// lock still holds a consistent value; panicking on it would turn a
    /// closed document into a confusing runtime error far from its cause.
    fn state(&self) -> std::sync::MutexGuard<'_, Option<Arc<tors::pdf_impl::PdfDocumentHandle>>> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }
}

impl Drop for PdfDocument {
    fn drop(&mut self) {
        let state = match self.state.get_mut() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(handle) = state.take() else {
            return;
        };
        // Release the engine document off the GIL when the interpreter can be
        // attached. `try_attach` returns `None` during GC traversal (where the
        // GIL is held), interpreter shutdown, or on non-Python threads; in
        // those cases the closure drops `handle` in place on the current thread.
        let _ = Python::try_attach(|py| py.detach(move || drop(handle)));
    }
}

#[pymethods]
impl PdfDocument {
    /// Open a PDF once for repeated reads.
    ///
    /// `open(path=None, data=None, password=None, backend="auto",
    /// max_bytes=None) -> PdfDocument` (or `PdfDocument.open(data=...)`).
    /// Exactly one of `path`/`data` is required, with the standalone family's
    /// exact validation and its fail-closed door: a locked PDF raises here
    /// (`ValueError`) unless `password` unlocks it, while `pdf_security`
    /// remains the non-raising locked-state probe. That refusal carries
    /// `.kind == "encrypted"` (read it as
    /// `getattr(exc, "kind", None) == "encrypted"`), so a caller separates a
    /// password-locked PDF from any other `ValueError` in one parse instead of
    /// matching the message or re-reading the bytes; it classifies the
    /// encryption gate and does not promise that some password unlocks the
    /// document. A wrong password is a plain `ValueError` without `.kind`.
    /// `backend="anydoc"` is refused before any work runs (this surface needs
    /// the per-page engine anydoc's PDF lane does not expose).
    #[staticmethod]
    #[pyo3(signature = (
        path = None,
        data = None,
        password = None,
        backend = None,
        max_bytes = None,
    ))]
    fn open(
        py: Python<'_>,
        path: Option<&Bound<'_, PyAny>>,
        data: Option<&Bound<'_, PyAny>>,
        password: Option<&Bound<'_, PyAny>>,
        backend: Option<&Bound<'_, PyAny>>,
        max_bytes: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let source = parse_source(path, data, "PdfDocument.open")?;
        let password = parse_password(password)?;
        let backend = parse_backend(backend)?;
        if backend == Backend::Anydoc {
            return Err(refuse_anydoc(
                "the reusable PDF handle (its reader exposes whole-document markdown only)",
            ));
        }
        let max_bytes = parse_max_bytes(max_bytes)?;
        let handle = finish_pdf_lane(
            py,
            py.detach(move || {
                let bytes = source.into_bytes(max_bytes)?;
                Ok(tors::pdf_impl::PdfDocumentHandle::open(
                    bytes,
                    password.as_deref(),
                )?)
            }),
        )?;
        Ok(Self {
            state: Mutex::new(Some(Arc::new(handle))),
        })
    }

    /// Whether the document has been closed. Safe to read after close.
    #[getter]
    fn closed(&self) -> bool {
        self.state().is_none()
    }

    /// The document's physical page count, cached at open. `O(1)`, no parser
    /// thread. Raises `ValueError("PdfDocument is closed")` after close.
    #[getter]
    fn page_count(&self) -> PyResult<usize> {
        Ok(self.handle()?.page_count())
    }

    /// The security snapshot captured at open: the same four fields
    /// `pdf_security` reports, with the empty-password result read before any
    /// supplied attempt. `O(1)`, no parser thread; raises
    /// `ValueError("PdfDocument is closed")` after close.
    fn security(&self) -> PyResult<PdfSecurity> {
        Ok(pdf_security_inner(self.handle()?.security()))
    }

    /// Close the document. Idempotent: a second call is a no-op. The engine
    /// document is released off the GIL, never while the state lock is held.
    fn close(&self, py: Python<'_>) -> PyResult<()> {
        let taken = { self.state().take() };
        if let Some(handle) = taken {
            py.detach(move || drop(handle));
        }
        Ok(())
    }

    /// Enter the context manager. Raises `ValueError("PdfDocument is
    /// closed")` on a closed document; returns the document itself.
    fn __enter__(slf: PyRef<'_, Self>) -> PyResult<PyRef<'_, Self>> {
        if slf.closed() {
            return Err(closed_pdf_document());
        }
        Ok(slf)
    }

    /// Leave the context manager: closes the document and returns `None`
    /// (never suppresses an exception).
    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_value: Option<&Bound<'_, PyAny>>,
        _traceback: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<()> {
        self.close(py)
    }

    /// A bounded repr: the page count while open, `closed=True` after close.
    fn __repr__(&self) -> String {
        let page_count = self.state().as_ref().map(|handle| handle.page_count());
        match page_count {
            Some(count) => format!("PdfDocument(page_count={count}, closed=False)"),
            None => "PdfDocument(closed=True)".to_string(),
        }
    }

    /// The text-vs-image preflight over the whole document or a `pages=`
    /// selection. Same options and answer as `pdf_classify`.
    #[pyo3(signature = (
        treat_invisible_text_as_scanned = None,
        pages = None,
        max_pages = None,
    ))]
    fn classify(
        &self,
        py: Python<'_>,
        #[pyo3(from_py_with = preserve_explicit_none)] treat_invisible_text_as_scanned: Option<
            &Bound<'_, PyAny>,
        >,
        pages: Option<&Bound<'_, PyAny>>,
        max_pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<PdfClassification> {
        let handle = self.handle()?;
        let invisible_text_policy =
            if parse_treat_invisible_text_as_scanned(treat_invisible_text_as_scanned)? {
                tors::pdf_impl::InvisibleTextPolicy::Reocr
            } else {
                tors::pdf_impl::InvisibleTextPolicy::UseExisting
            };
        let pages = parse_pages(pages)?;
        let max_pages = parse_max_pages(max_pages)?;
        let classification = detached_pages(py, handle, move |handle| {
            handle.classify(
                pages.as_deref(),
                tors::pdf_impl::ClassifyOptions::new(invisible_text_policy),
                max_pages,
            )
        })?;
        Ok(PdfClassification {
            page_count: classification.page_count,
            pages_needing_ocr: classification.pages_needing_ocr,
            pages: classification.pages,
        })
    }

    /// Per-page plain text plus the whole-document markdown. Same options and
    /// answer as `pdf_extract`.
    #[pyo3(signature = (layout = None, max_pages = None))]
    fn extract(
        &self,
        py: Python<'_>,
        #[pyo3(from_py_with = preserve_explicit_none)] layout: Option<&Bound<'_, PyAny>>,
        max_pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<(Vec<String>, String)> {
        let handle = self.handle()?;
        let options = tors::pdf_impl::PdfTextOptions::new(parse_text_layout(layout)?);
        let max_pages = parse_max_pages(max_pages)?;
        let extracted =
            detached_pages(py, handle, move |handle| handle.extract(options, max_pages))?;
        Ok((extracted.pages, extracted.markdown))
    }

    /// The `/Link` URI actions, one list per page, with the same
    /// pre-inspection `max_pages=` ceiling as `pdf_link_uris`. Same answer as
    /// `pdf_link_uris`.
    #[pyo3(signature = (max_pages = None))]
    fn link_uris(
        &self,
        py: Python<'_>,
        max_pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<Vec<String>>> {
        let handle = self.handle()?;
        let max_pages = parse_max_pages(max_pages)?;
        detached_pages(py, handle, move |handle| handle.link_uris(max_pages))
    }

    /// The document's bookmarks in flat preorder, with the same
    /// pre-inspection `max_pages=` ceiling as `pdf_outlines`. Same answer as
    /// `pdf_outlines`.
    #[pyo3(signature = (max_pages = None))]
    fn outlines(
        &self,
        py: Python<'_>,
        max_pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<PdfOutlineItem>> {
        let handle = self.handle()?;
        let max_pages = parse_max_pages(max_pages)?;
        let items = detached_pages(py, handle, move |handle| handle.outlines(max_pages))?;
        Ok(items
            .into_iter()
            .map(|inner| PdfOutlineItem { inner })
            .collect())
    }

    /// The document's AcroForm terminal fields and widgets, with the same
    /// pre-inspection `max_pages=` ceiling as `pdf_form_fields`. Same answer
    /// as `pdf_form_fields`.
    #[pyo3(signature = (max_pages = None))]
    fn form_fields(
        &self,
        py: Python<'_>,
        max_pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<PdfFormField>> {
        let handle = self.handle()?;
        let max_pages = parse_max_pages(max_pages)?;
        let fields = detached_pages(py, handle, move |handle| {
            handle.form_fields(max_pages).map(|fields| {
                fields
                    .into_iter()
                    .map(|field| Arc::new(SharedFormField::from(field)))
                    .collect::<Vec<_>>()
            })
        })?;
        Ok(fields
            .into_iter()
            .map(|inner| PdfFormField { inner })
            .collect())
    }

    /// The display label a reader shows per page. Same answer as
    /// `pdf_page_labels`.
    fn page_labels(&self, py: Python<'_>) -> PyResult<Vec<Option<String>>> {
        detached_pdf(py, self.handle()?, |handle| handle.page_labels())
    }

    /// One GFM markdown string per selected page (`pdf_page_markdown`'s
    /// answer).
    #[pyo3(signature = (pages = None, max_pages = None))]
    fn page_markdown(
        &self,
        py: Python<'_>,
        pages: Option<&Bound<'_, PyAny>>,
        max_pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<String>> {
        let handle = self.handle()?;
        let pages = parse_pages(pages)?;
        let max_pages = parse_max_pages(max_pages)?;
        detached_pages(py, handle, move |handle| {
            handle.page_markdown(pages.as_deref(), max_pages)
        })
    }

    /// One plain-text string per selected page (`pdf_page_text`'s answer).
    #[pyo3(signature = (pages = None, layout = None, max_pages = None))]
    fn page_text(
        &self,
        py: Python<'_>,
        pages: Option<&Bound<'_, PyAny>>,
        #[pyo3(from_py_with = preserve_explicit_none)] layout: Option<&Bound<'_, PyAny>>,
        max_pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<String>> {
        let handle = self.handle()?;
        let pages = parse_pages(pages)?;
        let options = tors::pdf_impl::PdfTextOptions::new(parse_text_layout(layout)?);
        let max_pages = parse_max_pages(max_pages)?;
        detached_pages(py, handle, move |handle| {
            handle.page_text(pages.as_deref(), options, max_pages)
        })
    }

    /// The selected pages' markdown joined with the document separator
    /// (`to_markdown`'s PDF answer).
    #[pyo3(signature = (pages = None))]
    fn to_markdown(&self, py: Python<'_>, pages: Option<&Bound<'_, PyAny>>) -> PyResult<String> {
        let handle = self.handle()?;
        let pages = parse_pages(pages)?;
        detached_pages(py, handle, move |handle| {
            handle.to_markdown(pages.as_deref())
        })
    }

    /// The same markdown normalized to plain text (`to_text`'s PDF answer).
    #[pyo3(signature = (pages = None))]
    fn to_text(&self, py: Python<'_>, pages: Option<&Bound<'_, PyAny>>) -> PyResult<String> {
        let handle = self.handle()?;
        let pages = parse_pages(pages)?;
        detached_pages(py, handle, move |handle| handle.to_text(pages.as_deref()))
    }

    /// Every page's declared render box (`page_geometry`'s PDF answer).
    #[pyo3(signature = (max_pages = None))]
    fn page_geometry(
        &self,
        py: Python<'_>,
        max_pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<Option<PageGeometry>>> {
        let handle = self.handle()?;
        let max_pages = parse_max_pages(max_pages)?;
        let entries = detached_pages(py, handle, move |handle| handle.page_geometry(max_pages))?;
        Ok(entries
            .into_iter()
            .map(|entry| {
                entry.map(|box_| PageGeometry {
                    inner: documents_impl::PageGeometry::from_page_box(box_),
                })
            })
            .collect())
    }

    /// Every selected page's layout with its column analysis
    /// (`page_layout`'s PDF answer).
    #[pyo3(signature = (pages = None, max_pages = None))]
    fn page_layout(
        &self,
        py: Python<'_>,
        pages: Option<&Bound<'_, PyAny>>,
        max_pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<PageLayout>> {
        let handle = self.handle()?;
        let pages = parse_pages(pages)?;
        let max_pages = parse_max_pages(max_pages)?;
        let entries = detached_pages(py, handle, move |handle| {
            handle
                .page_layout_with_analysis(pages.as_deref(), "pdf", max_pages)
                .map(|entries| {
                    entries
                        .into_iter()
                        .map(|inner| Arc::new(SharedPageLayout::from(inner)))
                        .collect::<Vec<_>>()
                })
        })?;
        Ok(entries
            .into_iter()
            .map(|inner| PageLayout { inner })
            .collect())
    }

    /// Every selected page's table boxes (`page_tables`' PDF answer).
    #[pyo3(signature = (pages = None))]
    fn page_tables(
        &self,
        py: Python<'_>,
        pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<PageTables>> {
        let handle = self.handle()?;
        let pages = parse_pages(pages)?;
        let entries = detached_pages(py, handle, move |handle| {
            handle.page_tables(pages.as_deref(), "pdf").map(|entries| {
                entries
                    .into_iter()
                    .map(|inner| Arc::new(SharedPageTables::from(inner)))
                    .collect::<Vec<_>>()
            })
        })?;
        Ok(entries
            .into_iter()
            .map(|inner| PageTables { inner })
            .collect())
    }

    /// Every selected page's image entries (`page_images`' PDF answer).
    #[pyo3(signature = (pages = None, decode = None, max_image_bytes = None))]
    fn page_images(
        &self,
        py: Python<'_>,
        pages: Option<&Bound<'_, PyAny>>,
        decode: Option<&Bound<'_, PyAny>>,
        max_image_bytes: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<PageImagesData>> {
        let handle = self.handle()?;
        let pages = parse_pages(pages)?;
        let decode = parse_image_decode(decode)?;
        let max_image_bytes = parse_max_image_bytes(max_image_bytes)?;
        let entries = detached_pages(py, handle, move |handle| {
            handle
                .page_images(pages.as_deref(), "pdf", decode, max_image_bytes)
                .map(|entries| {
                    entries
                        .into_iter()
                        .map(|entry| Arc::new(SharedPageImages::from(entry)))
                        .collect::<Vec<_>>()
                })
        })?;
        Ok(entries
            .into_iter()
            .map(|inner| PageImagesData { inner })
            .collect())
    }

    /// Every selected page's character boxes (`page_text_chars`' PDF answer).
    #[pyo3(signature = (pages = None))]
    fn page_text_chars(
        &self,
        py: Python<'_>,
        pages: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Vec<PageCharsData>> {
        let handle = self.handle()?;
        let pages = parse_pages(pages)?;
        let entries = detached_pages(py, handle, move |handle| {
            handle
                .page_text_chars(pages.as_deref(), "pdf")
                .map(|entries| {
                    entries
                        .into_iter()
                        .map(|inner| Arc::new(SharedPageCharsData::from(inner)))
                        .collect::<Vec<_>>()
                })
        })?;
        Ok(entries
            .into_iter()
            .map(|inner| PageCharsData { inner })
            .collect())
    }
}

#[pymodule]
fn _tors_documents(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // The wheel's version, baked from this crate's Cargo.toml at build
    // time: release-please bumps Cargo.toml, pyproject.toml, and the root
    // crate together (extra-files: one release, two wheels), so this is
    // the wheel's version by construction. Chosen over reading
    // importlib.metadata at import time (a site-packages scan on every
    // import, plus a static fallback pin that drifts stale in source
    // checkouts); the payload's Python layer re-exports it as
    // tors_documents.__version__.
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("NeedsOcrError", m.py().get_type::<NeedsOcrError>())?;
    m.add_class::<PdfClassification>()?;
    m.add_class::<PageClassification>()?;
    m.add_class::<PageGeometry>()?;
    m.add_class::<PageLayout>()?;
    m.add_class::<ColumnLayout>()?;
    m.add_class::<TextSpan>()?;
    m.add_class::<TextLine>()?;
    m.add_class::<Word>()?;
    m.add_class::<ImageBox>()?;
    m.add_class::<PageTables>()?;
    m.add_class::<Table>()?;
    m.add_class::<Row>()?;
    m.add_class::<Cell>()?;
    m.add_class::<PageImagesData>()?;
    m.add_class::<PageImageEntry>()?;
    m.add_class::<ImageBytes>()?;
    m.add_class::<PageCharsData>()?;
    m.add_class::<TextChar>()?;
    m.add_class::<PdfSecurity>()?;
    m.add_class::<PdfPermissions>()?;
    m.add_class::<PdfOutlineItem>()?;
    m.add_class::<PdfFormWidget>()?;
    m.add_class::<PdfFormField>()?;
    m.add_class::<PdfDocument>()?;
    m.add_class::<DocumentStructure>()?;
    m.add_class::<DocxStructure>()?;
    m.add_class::<DocxBlock>()?;
    m.add_class::<DocxTable>()?;
    m.add_class::<DocxCell>()?;
    m.add_class::<DocxLink>()?;
    m.add_class::<DocxImage>()?;
    m.add_class::<PptxStructure>()?;
    m.add_class::<PptxSlide>()?;
    m.add_class::<PptxShape>()?;
    m.add_class::<PptxParagraph>()?;
    m.add_class::<PptxTable>()?;
    m.add_class::<PptxCell>()?;
    m.add_class::<PptxLink>()?;
    m.add_class::<PptxImage>()?;
    m.add_class::<PptxComment>()?;
    m.add_class::<OdtStructure>()?;
    m.add_class::<OdsStructure>()?;
    m.add_class::<OdpStructure>()?;
    m.add_class::<OdpSlide>()?;
    m.add_class::<OdfBlock>()?;
    m.add_class::<OdfTable>()?;
    m.add_class::<OdfCell>()?;
    m.add_class::<OdfLink>()?;
    m.add_class::<OdfImage>()?;
    m.add_class::<XlsxStructure>()?;
    m.add_class::<XlsxTab>()?;
    m.add_class::<XlsxSheet>()?;
    m.add_class::<XlsxCell>()?;
    m.add_class::<XlsxDefinedName>()?;
    m.add_class::<XlsxHyperlink>()?;
    m.add_class::<XlsxComment>()?;
    m.add_class::<HtmlStructure>()?;
    m.add_class::<HtmlNode>()?;
    m.add_class::<HtmlGrid>()?;
    m.add_class::<HtmlGridCell>()?;
    m.add_class::<HtmlAnnotation>()?;
    m.add_class::<MsgStructure>()?;
    m.add_class::<MsgPerson>()?;
    m.add_class::<MsgAttachment>()?;
    m.add_class::<VttStructure>()?;
    m.add_class::<VttCue>()?;
    m.add_class::<HtmlExtractResult>()?;
    m.add_class::<FurniturePattern>()?;
    m.add_class::<FurnitureLine>()?;
    m.add_class::<PageFurniture>()?;
    m.add_class::<HtmlLink>()?;
    m.add_class::<HtmlLinksResult>()?;
    m.add_class::<DocumentImage>()?;
    m.add_class::<DocumentImagesResult>()?;
    m.add_function(wrap_pyfunction!(furniture::detect_page_furniture, m)?)?;
    m.add_function(wrap_pyfunction!(page_geometry, m)?)?;
    m.add_function(wrap_pyfunction!(page_layout, m)?)?;
    m.add_function(wrap_pyfunction!(page_tables, m)?)?;
    m.add_function(wrap_pyfunction!(page_images, m)?)?;
    m.add_function(wrap_pyfunction!(page_text_chars, m)?)?;
    m.add_function(wrap_pyfunction!(document_structure, m)?)?;
    m.add_function(wrap_pyfunction!(document_images, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_classify, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_extract, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_link_uris, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_outlines, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_form_fields, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_page_count, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_page_labels, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_page_markdown, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_page_text, m)?)?;
    m.add_function(wrap_pyfunction!(pdf_security, m)?)?;
    m.add_function(wrap_pyfunction!(to_markdown, m)?)?;
    m.add_function(wrap_pyfunction!(to_text, m)?)?;
    m.add_function(wrap_pyfunction!(html_title, m)?)?;
    m.add_function(wrap_pyfunction!(html_extract, m)?)?;
    m.add_function(wrap_pyfunction!(html_links, m)?)?;
    m.add_function(wrap_pyfunction!(sniff, m)?)?;
    m.add_function(wrap_pyfunction!(has_macros, m)?)?;
    Ok(())
}

#[cfg(test)]
mod repr_tests {
    use std::collections::HashMap;

    use super::html_attributes_repr;

    fn attributes(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn an_absent_attribute_map_reprs_none_and_an_empty_one_reprs_an_empty_dict() {
        assert_eq!(html_attributes_repr(None), "None");
        assert_eq!(html_attributes_repr(Some(&HashMap::new())), "{}");
    }

    #[test]
    fn a_map_under_the_cap_reprs_every_pair_in_key_order() {
        let map = attributes(&[("id", "top"), ("class", "lead")]);
        assert_eq!(
            html_attributes_repr(Some(&map)),
            r#"{"class": "lead", "id": "top"}"#
        );
    }

    #[test]
    fn a_map_past_the_cap_reprs_the_three_smallest_keys_and_the_remainder() {
        // the html structure collector serves at most a heading's `id`, so this
        // pure formatter contract is the only place a wider map is exercised
        let map = attributes(&[
            ("z", "1"),
            ("a", "2"),
            ("m", "3"),
            ("b", "4"),
            ("y", "5"),
            ("c", "6"),
        ]);
        assert_eq!(
            html_attributes_repr(Some(&map)),
            r#"{"a": "2", "b": "4", "c": "6", … 3 more}"#
        );
    }

    #[test]
    fn attribute_keys_and_values_past_the_preview_cap_count_their_bytes() {
        let value = "v".repeat(150);
        let map = attributes(&[("id", value.as_str())]);
        let rendered = html_attributes_repr(Some(&map));
        assert_eq!(
            rendered,
            format!("{{\"id\": \"{}\" + 30 more bytes}}", "v".repeat(120))
        );

        let key = "é".repeat(121);
        let map = attributes(&[(key.as_str(), "value")]);
        let rendered = html_attributes_repr(Some(&map));
        assert_eq!(
            rendered,
            format!("{{\"{}\" + 2 more bytes: \"value\"}}", "é".repeat(120))
        );
    }
}

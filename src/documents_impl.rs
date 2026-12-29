//! The multi-format document extraction core (the `tors-documents`
//! payload crate's bindings): resolve a format, route it to the measured
//! best engine, convert to GitHub-Flavored Markdown, and optionally
//! normalize that markdown to plain text. Pure Rust, no pyo3: the binding
//! layer lives in `tors-documents/src/lib.rs`, which releases the GIL
//! around this whole pass.
//!
//! # Engine routing, and why exactly this split
//!
//! Six engines, chosen per family by head-to-head measurement (over
//! hand-built deterministic fixtures: two-column and link-annotation PDFs,
//! style-bearing docx with numbering/hyperlink/table, pptx with speaker
//! notes, odt, csv, a polluted-head HTML page, plus the `tests/documents.py`
//! corpus):
//!
//! - **PDF → pdf_oxide.** Measured wins that pdf-inspector (anydoc's PDF
//!   engine) lacks: two-column layouts come back as separate reading-order
//!   blocks instead of an interleaved table; `/Link` annotations render as
//!   `[text](uri)` instead of being dropped; line structure is preserved.
//! - **HTML → html-to-markdown-rs** (`extract_metadata: false`). The only
//!   measured engine that drops `<script>`/`<style>` by construction:
//!   htmd routes them through its generic block handler, leaking CSS/JS
//!   text into the body markdown, which is disqualifying for web-page
//!   ingestion; fast_html2md omits the GFM table delimiter row (tables
//!   render as prose). Also measured on the pick: padded GFM tables with
//!   delimiter rows, indented nested lists, fully decoded entities, clean
//!   code fences. The `<title>` would surface as YAML frontmatter;
//!   suppressed by the option (verified), the output is exactly the body.
//! - **Everything else → anydoc** (doc/docx, xls/xlsx, ppt/pptx, rtf,
//!   odt/ods/odp, epub, csv). Measured wins over office_oxide (which rides
//!   along compiled-in via pdf_oxide's tree): anydoc renders style-based
//!   docx headings (`pStyle` → `#`) and list markers that office_oxide
//!   drops entirely, and covers rtf/odt/epub/csv office_oxide cannot read
//!   at all. anydoc's one measured loss is cosmetic: `&` is HTML-escaped
//!   in its markdown (`&amp;`), which [`gfm_strip_impl`] un-escapes for
//!   plain-text output.
//! - **office_oxide is the caller-selectable `backend="oxide"` lane** for
//!   the OOXML + legacy office formats (docx/xlsx/pptx, doc/xls/ppt): it
//!   is already compiled in via pdf_oxide's tree, so exposing it costs no
//!   weight, and it measured one real win (exact entity text, no
//!   `&`-escaping) against the heading/list losses above: a documented
//!   alternative, never the default. `backend="oxide"` on any other format
//!   is an error, never a silent fallback.
//! - **Outlook `.msg` → this crate's own `msg_impl`.** No third-party
//!   engine in the tree reads MS-OXMSG, and a `.msg` shares the OLE magic
//!   with the legacy office containers, so the lane is the bounded CFB/MAPI
//!   engine: guarded container open, codepage/UTF-16LE property decoding,
//!   and the bounded LZFu/MELA RTF decompressor. Forced `backend="oxide"`/
//!   `"anydoc"` is a capability refusal there, never a silent fallback.
//! - **WebVTT/SRT transcripts → this crate's own [`vtt`] parser.** Chosen
//!   over third-party subtitle crates for bounded, pure-safe-Rust parsing
//!   (see `docs/dependencies.md`); the native parser sniffs the wire-true
//!   signatures, extracts unified cues under `StructureBudget`, and renders
//!   conversion directly without the markdown strip pass.
//!
//! The backend is caller-selectable where engines overlap:
//! `Backend::Auto` routes by the table above; `Backend::Oxide` and
//! `Backend::Anydoc` force one engine and error on a format that engine
//! cannot read.
//!
//! # Format resolution
//!
//! An explicit format name (extension spelling, no dot, case-insensitive:
//! anydoc's `Format::from_extension` vocabulary plus `html`/`htm`/`xhtml`
//! and `tsv`, HTML's and the delimiter-separated family's name-only
//! spellings, plus `msg` and the transcript names `vtt`/`webvtt`/`srt`, the
//! engines this crate ships itself) beats everything. Without one, the format is sniffed from
//! the bytes' content markers (PDF header, RTF open group, OLE stream
//! names, ZIP mimetype, WebVTT/SRT signatures, HTML document marker, and the
//! bounded 64 KiB CSV delimiter heuristic) with the input name's
//! extension as the last resort for formats content cannot name (such as
//! single-column CSV or HTML fragments): the
//! `path=` the payload read, when there was one; the `data=` entry has no
//! name and rests on `format=`/markers alone, the doctrine [`sniff`]
//! encodes, and the extension resolves through the same [`Kind::from_name`]
//! vocabulary the
//! explicit name uses, so one table owns both spellings. anydoc's
//! doctrine, reused here so a mislabeled file still converts correctly.
//! [`sniff`] exposes the content-marker half standalone, over bytes or a
//! seekable reader, reporting the same container-true name a conversion would.
//!
//! # Plain-text output
//!
//! `to_text` converts to markdown first and then normalizes via
//! [`gfm_strip_impl::strip`]: one text shape for every format and engine,
//! except transcripts, whose parsed cues render plain text directly so literal
//! `*`, `_`, and `\` survive, instead of each engine's ad-hoc plain-text surface (pdf_oxide's native
//! plain text, measured, merges two-column layouts line-by-line; the strip
//! keeps the markdown converter's reading-order blocks). The entity policy
//! is per-engine: anydoc HTML-escapes `&` in its markdown, so its output is
//! un-escaped; pdf_oxide, office_oxide, and html-to-markdown-rs emit text
//! literally, so theirs is passed through untouched. A message's header
//! keeps a separate literal-text form so Markdown punctuation in untrusted
//! header values is not interpreted by the strip pass. A plain `.msg` body
//! is likewise already literal text and bypasses Markdown stripping.
//!
//! # Page subsets
//!
//! `pages=` (0-based PDF page indices, deduped, in document order, as the
//! binding layer delivers them) converts each selected page and joins with
//! pdf_oxide's own inter-page separator: measured, a full range is
//! byte-identical to the whole-document conversion. PDF on the pdf_oxide
//! lane only: any other format, or `backend="anydoc"` on a PDF, is a
//! `Pages` error, never a silent whole-document fallback.
//!
//! # HTML titles
//!
//! [`html_title`] parses via `html5ever`'s streaming tokenizer driven by a
//! zero-DOM title token sink: a page's own `<title>` text, sanitized for a
//! database column (no NUL, and no C0/DEL control, ever survives). Markup
//! structure alone decides what a title is, and the scanner tracks foreign
//! content, integration points, `<template>` fragments, and frameset
//! eligibility in strictly O(n) time without building a DOM tree: a `<title>`
//! spelling is the document's title only as an HTML-namespace `<title>`
//! element in the document tree — never from a comment, a bogus comment, a
//! raw-text element, a `<template>` fragment, or an SVG/MathML-namespace
//! `<title>` element. An HTML integration point's children are HTML again, so
//! a `<title>` under `<foreignObject>`/`<mtext>`/`text/html` `annotation-xml`
//! IS an HTML title (and, being first, the answer); a `<title>` token a
//! frameset document's rules drop opens no element. The extracted text is
//! RCDATA's content, not a DOM: nested markup is stripped, controls become
//! spaces, whitespace collapses, and the result truncates at a caller-supplied
//! codepoint budget.
//!
//! # Module layout
//!
//! This module is the routing spine: the engine tables, the conversion surface,
//! content resolution, and the read ceilings. Each cohesive surface lives in a
//! private submodule whose public items are re-exported here, so every path
//! stays `documents_impl::*`: `types` holds the shared vocabulary, `zip` the
//! container classification and the oxide decompression audit, `macros` the
//! fail-closed OOXML/ODF/OLE2 macro inspection, `html` the
//! markdown lane and the title and link scans, `images` the embedded-image API and
//! budget engine, `docx_images`/`pptx_images`/`xlsx_images` its OOXML walkers,
//! `ooxml_images` their shared media admission, `opc`/`xml` the checked package
//! helpers, `pages` the geometry/layout/table/image surfaces,
//! `structure` the structure table and entry points, `docx`, `xlsx`,
//! `pptx`, and `odf` their structure builders, `furniture` the cross-page
//! running header/footer detector and exact stripper, `vtt` the WebVTT/SRT
//! parser, and `budget` the entry and text ceilings those builders share. The
//! byte-level leaves (`bounded_io`,
//! `html_encoding`, `zip_audit`) sit outside this module and depend on no
//! document type. MSG shares `bounded_io` and `html_encoding`; dependencies
//! point from this tree and MSG into the leaves, never back.

// The cohesive submodules this routing module is built from. All private: the
// public surface is the `pub use` block below, so every item stays reachable at
// `documents_impl::*` exactly as it was when this was one file.
mod budget;
mod docx;
mod docx_images;
mod furniture;
mod html;
mod images;
mod macros;
mod odf;
mod ooxml_images;
mod opc;
mod pages;
mod pptx;
mod pptx_images;
mod structure;
#[cfg(test)]
mod tests;
mod types;
mod vtt;
mod xlsx;
mod xlsx_images;
mod xml;
mod zip;

use std::borrow::Cow;
use std::io::Cursor;

use anydoc::ConvertError as AnydocError;
use anydoc::Format;
use encoding_rs::Encoding;

use crate::gfm_strip_impl;
use crate::msg_impl;
use crate::pdf_impl;
use crate::zip_audit::{ZIP_LOCAL_HEADER_SIG, is_ole_container};

use self::html::{html_markdown, html_markdown_from_str};
use self::types::DocumentError::{Convert, Io};
use self::vtt::{TranscriptDialect, looks_like_srt, looks_like_vtt};
use self::xlsx::xlsx_markdown;
use self::zip::{
    audit_anydoc_container, audit_oxide_container, sniff_zip_bounded, sniff_zip_parts,
};

pub use self::budget::DEFAULT_STRUCTURE_FIELD_CHARS;
pub use self::furniture::{
    FurnitureBand, FurnitureError, FurnitureEvidence, FurnitureFingerprint, FurnitureLine,
    FurnitureLineExpectation, FurnitureLineTerminator, FurnitureOptions, FurnitureParity,
    FurniturePattern, FurnitureReport, FurnitureStripBand, FurnitureStripResult,
    detect_page_furniture, strip, strip_with_expected,
};
pub use self::html::{
    html_extract, html_extract_cow, html_extract_with_options, html_extract_with_options_cow,
    html_links, html_title,
};
pub use self::images::{
    document_images, document_images_reader, document_images_reader_probed,
    probe_images_capability_with_container,
};
pub use self::macros::{has_macros, has_macros_reader};
pub use self::pages::{
    is_no_geometry_format, page_geometry, page_geometry_cow, page_geometry_with_max_pages,
    page_geometry_with_max_pages_cow, page_images, page_images_cow, page_layout, page_layout_cow,
    page_layout_with_analysis, page_layout_with_analysis_and_max_pages,
    page_layout_with_analysis_and_max_pages_cow, page_layout_with_analysis_cow,
    page_layout_with_max_pages, page_layout_with_max_pages_cow, page_tables, page_tables_cow,
    page_text_chars, page_text_chars_cow, probe_geometry_capability,
    probe_geometry_capability_with_container, provisional_geometry_read_ceiling,
    provisional_geometry_read_ceiling_with_container,
};
pub use self::structure::{
    document_structure, document_structure_cow, probe_structure_capability,
    probe_structure_capability_with_container,
};
pub use self::types::{
    ConvertOptions, Converted, DEFAULT_ANYDOC_INPUT_LIMIT, DEFAULT_MAX_DOCUMENT_IMAGE_BYTES,
    DEFAULT_MAX_DOCUMENT_IMAGES, DEFAULT_MAX_DOCUMENT_IMAGES_TOTAL_BYTES, DEFAULT_XLSX_CELL_CHARS,
    DocumentError, DocumentImage, DocumentImagesOptions, DocumentImagesResult, DocxBlock, DocxCell,
    DocxImage, DocxLink, DocxStructure, DocxTable, HtmlAnnotation, HtmlExtractOptions,
    HtmlExtracted, HtmlGrid, HtmlGridCell, HtmlLink, HtmlLinksOptions, HtmlLinksResult, HtmlNode,
    HtmlStructure, Kind, MAX_DOCUMENT_IMAGE_BYTES, MAX_DOCUMENT_IMAGES,
    MAX_DOCUMENT_IMAGES_TOTAL_BYTES, MAX_STRUCTURE_ENTRIES, MAX_STRUCTURE_TEXT_BYTES,
    MAX_XLSX_STRUCTURE_TEXT_BYTES, OXIDE_MAX_TOTAL_DECOMPRESSED, OdfBlock, OdfCell, OdfImage,
    OdfLink, OdfScalar, OdfTable, OdpSlide, OdpStructure, OdsStructure, OdtStructure, PageGeometry,
    PptxCell, PptxComment, PptxImage, PptxLink, PptxParagraph, PptxShape, PptxSlide, PptxStructure,
    PptxTable, StructureOptions, StructurePayload, StructureReport, VttCue, VttStructure, XlsxCell,
    XlsxComment, XlsxDefinedName, XlsxHyperlink, XlsxScalar, XlsxSheet, XlsxStructure, XlsxTab,
    validate_structure_cell_cap,
};
pub use self::zip::{sniff_late_zip_bytes, sniff_late_zip_container, zip_prefix_may_be_late};
pub use crate::bounded_io::read_bounded_into;
pub use crate::xlsx_temporal::MAX_XLSX_NUMBER_FORMAT_CHARS;
#[doc(hidden)]
pub use crate::xlsx_temporal::{XlsxTemporalSample, xlsx_temporal_sample};

/// Which engine a conversion runs on. `Auto` follows the routing table in
/// the module docs; the explicit variants force one engine and error on
/// formats it cannot read (parsed from the Python `backend=` string in the
/// binding layer, before any work runs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Auto,
    Oxide,
    Anydoc,
}

fn backend_name(backend: Backend) -> &'static str {
    match backend {
        Backend::Auto => "auto",
        Backend::Oxide => "oxide",
        Backend::Anydoc => "anydoc",
    }
}

/// The engine lane's own name for the ceiling refusal (and only there:
/// routing answers speak in backend terms, resource answers in engine
/// ones: the ceiling is an engine-lane property).
fn engine_name(engine: Engine) -> &'static str {
    match engine {
        Engine::PdfOxide => "pdf_oxide",
        Engine::OfficeOxide => "office_oxide",
        Engine::Anydoc => "anydoc",
        Engine::Html2Md => "html-to-markdown-rs",
        Engine::Msg => "msg",
        Engine::Vtt(_) => "vtt",
    }
}

/// One size for the ceiling refusal, legible at every scale: MiB where
/// that rounding stays honest, raw bytes below it (a 52 KiB refusal used
/// to round to "0.0 MiB … 0.0 MiB": two sizes, neither readable).
///
/// `tors-documents` is the binding's production caller: its pre-read
/// refusal and the core's post-read refusal must render identically, so
/// the spelling lives here once, shared through the hidden seam (the
/// [`to_markdown_with_cow`] convention).
#[doc(hidden)]
pub fn render_size(size: usize) -> String {
    let mib = size as f64 / (1024.0 * 1024.0);
    if mib < 0.1 {
        format!("{size} bytes")
    } else {
        format!("{mib:.1} MiB")
    }
}

/// The engine a (format, backend) pair runs on. Derived, never stored: the
/// routing table is one function, the single place the decision exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Engine {
    PdfOxide,
    OfficeOxide,
    Anydoc,
    Html2Md,
    Msg,
    Vtt(TranscriptDialect),
}

fn engine_for(kind: Kind, backend: Backend) -> Result<Engine, DocumentError> {
    match (kind, backend) {
        (Kind::Pdf, Backend::Auto) | (Kind::Pdf, Backend::Oxide) => Ok(Engine::PdfOxide),
        (Kind::Pdf, Backend::Anydoc) => Ok(Engine::Anydoc),
        (Kind::Msg, Backend::Auto) => Ok(Engine::Msg),
        // The .msg lane is this crate's own: neither third-party engine
        // reads MS-OXMSG, so a forced backend is a capability refusal, never
        // a silent fall-back to the msg engine.
        (Kind::Msg, Backend::Oxide) | (Kind::Msg, Backend::Anydoc) => {
            Err(DocumentError::UnsupportedBackend {
                format: "msg",
                backend: backend_name(backend),
            })
        }
        (Kind::Html, Backend::Auto) => Ok(Engine::Html2Md),
        (Kind::Html, Backend::Oxide) | (Kind::Html, Backend::Anydoc) => {
            Err(DocumentError::UnsupportedBackend {
                format: "html",
                backend: backend_name(backend),
            })
        }
        (Kind::Vtt, Backend::Auto) => Ok(Engine::Vtt(TranscriptDialect::Vtt)),
        (Kind::Srt, Backend::Auto) => Ok(Engine::Vtt(TranscriptDialect::Srt)),
        (Kind::Vtt | Kind::Srt, Backend::Oxide | Backend::Anydoc) => {
            Err(DocumentError::UnsupportedBackend {
                format: kind.name(),
                backend: backend_name(backend),
            })
        }
        (Kind::Doc | Kind::Docx | Kind::Excel | Kind::Ppt | Kind::Pptx, Backend::Oxide) => {
            Ok(Engine::OfficeOxide)
        }
        (
            Kind::Odt | Kind::Ods | Kind::Odp | Kind::Epub | Kind::Rtf | Kind::Csv,
            Backend::Oxide,
        ) => Err(DocumentError::UnsupportedBackend {
            format: kind.name(),
            backend: "oxide",
        }),
        (_, Backend::Auto) | (_, Backend::Anydoc) => Ok(Engine::Anydoc),
    }
}

/// The PDF-family payload calls' `backend="anydoc"` refusal: a
/// capability-level refusal, deliberately not the format-level
/// [`DocumentError::UnsupportedBackend`] (that one answers "can this
/// engine read this format", and PDF+anydoc can: `engine_for` routes
/// the pair; this one answers "can this engine serve this call"). The
/// probe-rich calls need per-engine surfaces anydoc's PDF reader
/// structurally lacks: its entire PDF surface is `to_markdown(bytes)`
/// whole-document markdown (~anydoc-0.2.5/src/formats/pdf.rs: no
/// per-page text, no page-count success return, no per-page
/// classification, no annotation walk, no page-box read), while
/// `pdf_extract`'s per-page probe is the OCR-routing signal,
/// `pdf_page_count` walks the page tree, `pdf_classify` classifies per
/// page, `pdf_link_uris` walks `/Annots`, and `page_geometry` reads the
/// declared page boxes. The doctrine text lives here, next to the routing
/// table, so the messages cannot drift apart; the binding layer raises
/// them under the GIL at argument-contract time where the lane is known
/// without reading bytes (the PDF-only family), and out of the detached
/// pass otherwise (`page_geometry`, whose refusal is format-aware and so
/// needs the resolved format first). Message shape follows
/// [`DocumentError::UnsupportedBackend`]'s Display: name the backend and
/// the value, name the lack, point at the fix.
///
/// `format` selects the doctrine text: `"pdf"` is the byte-pinned
/// historical message (the PDF-only family's text, unchanged); any
/// other format name is the geometry surface's office-family refusal —
/// same shape, the format named, the lack restated for the lane anydoc
/// has no geometry surface on at all. Both strings are pinned in the
/// core tests.
pub fn anydoc_capability_refusal(capability: &str, format: &str) -> DocumentError {
    DocumentError::Convert(if format == "pdf" {
        format!(
            "backend \"anydoc\" cannot serve {capability}: anydoc's PDF surface is \
             whole-document conversion only — to_markdown/to_text with backend=\"anydoc\" \
             (NeedsOcrError is that lane's scanned-page signal); use backend='auto' or \
             'oxide' here"
        )
    } else {
        format!(
            "backend \"anydoc\" cannot serve {capability} for {format}: anydoc has no \
             geometry surface; use backend='auto' or 'oxide' here"
        )
    })
}

/// The name a resolved kind reports back as: the Excel kind's one
/// container-aware case: the OLE signature is legacy `xls`, anything else
/// (a ZIP local-file header) is the `xlsx` family, so the reported name
/// matches the container the bytes actually are (the same container check
/// `office_markdown` makes for the engine choice, applied to the report:
/// and to [`sniff`]'s answer, which routes through here for the same
/// reason).
fn resolved_name(kind: Kind, bytes: &[u8]) -> &'static str {
    if kind == Kind::Excel && is_ole_container(bytes) {
        return "xls";
    }
    kind.name()
}

/// Convert document bytes to GitHub-Flavored Markdown on the routed (or
/// forced) engine. `name_hint` is the input's name: the `path=` the
/// payload read, when there was one: used only by the extension fallback
/// of format resolution (the `data=` entry passes `None`, and resolution
/// then rests on the explicit `format=` or the content markers alone, the
/// same doctrine [`sniff`] encodes). `pages` (a deduped, document-order
/// selection of 0-based PDF indices, delivered by the binding layer) is
/// PDF-on-pdf_oxide only. [`ConvertOptions::default`] for the knobs.
pub fn to_markdown(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
) -> Result<Converted, DocumentError> {
    to_markdown_with(
        bytes,
        name_hint,
        format,
        backend,
        pages,
        ConvertOptions::default(),
    )
}

/// [`to_markdown`] with the caller-tuned knobs (password, input ceiling, HTML exclusions).
pub fn to_markdown_with<'a>(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: ConvertOptions<'a>,
) -> Result<Converted, DocumentError> {
    to_markdown_with_cow(
        Cow::Owned(bytes),
        name_hint,
        format,
        backend,
        pages,
        options,
    )
}

/// [`to_markdown_with`], borrowing the caller's buffer instead of taking
/// ownership of it: the binding layer's entry, so a `data=` call hands the
/// caller's `PyBytes` through as [`Cow::Borrowed`]. The ordinary anydoc, HTML,
/// and `.msg` lanes and every pre-engine refusal read that memory directly;
/// `pdf_oxide`, `office_oxide`, and anydoc's guarded zero-slide PPTX fallback
/// call [`Cow::into_owned`], after all route, refusal, and ceiling checks have
/// passed. `tors-documents` is its production caller, hence the hidden surface.
#[doc(hidden)]
pub fn to_markdown_with_cow<'a>(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: ConvertOptions<'a>,
) -> Result<Converted, DocumentError> {
    let (format, rendered) = convert(bytes, name_hint, format, backend, pages, &options)?;
    Ok(Converted {
        format,
        output: rendered.into_markdown(),
    })
}

/// Convert document bytes to plain text: the markdown conversion, then
/// [`gfm_strip_impl::strip`] with the engine's entity policy. Transcripts
/// instead render parsed cues directly, preserving literal Markdown
/// punctuation. See the module docs for why other formats normalize markdown
/// rather than using each engine's own plain-text surface. Same `name_hint`/
/// `format=`/`backend=`/`pages=` contract as [`to_markdown`].
pub fn to_text(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
) -> Result<Converted, DocumentError> {
    to_text_with(
        bytes,
        name_hint,
        format,
        backend,
        pages,
        ConvertOptions::default(),
    )
}

/// [`to_text`] with the caller-tuned knobs (password, input ceiling, HTML exclusions).
pub fn to_text_with<'a>(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: ConvertOptions<'a>,
) -> Result<Converted, DocumentError> {
    to_text_with_cow(
        Cow::Owned(bytes),
        name_hint,
        format,
        backend,
        pages,
        options,
    )
}

/// [`to_text_with`], borrowing the caller's buffer: [`to_markdown_with_cow`]'s
/// contract, for the plain-text lane.
#[doc(hidden)]
pub fn to_text_with_cow<'a>(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: ConvertOptions<'a>,
) -> Result<Converted, DocumentError> {
    let (format, rendered) = convert(bytes, name_hint, format, backend, pages, &options)?;
    Ok(Converted {
        format,
        output: rendered.into_text(),
    })
}

/// The standalone content sniffer: what a content-sniffed conversion
/// (without an explicit `format=` override) would resolve these bytes to
/// from content alone — no path, no extension. Checks the PDF header, the
/// RTF open group, OLE stream names (including the `.msg` MAPI property
/// table, after a pre-open OLE directory and FAT walk capped at 50,000
/// entries), ZIP package metadata (via a bounded metadata-only preflight),
/// the WebVTT/SRT transcript signatures, the HTML document marker, and the CSV
/// delimiter-agreement heuristic (bounded to the first 64 KiB UTF-8 prefix). `None` means the content
/// names no format (unstructured prose, single-column text needing an
/// extension or `format=`, declined shapes such as JSON-lines, ZIP packages
/// whose metadata exceeds the sniff caps, or an OLE container rejected by
/// the pre-open directory guard, which conversion refuses on the same
/// guard). The reported name is the conversion's own `resolved_name` —
/// Excel's container-aware case included (an OLE workbook sniffs as `xls`,
/// a ZIP one as `xlsx`) — so content-sniffed conversion and `sniff` agree
/// on the container-true name, while an explicit `format=` overrides
/// sniffing.
pub fn sniff(bytes: &[u8]) -> Option<&'static str> {
    sniff_kind(bytes).map(|kind| resolved_name(kind, bytes))
}

/// [`sniff`] over a seekable reader whose total length is `len`: the same
/// content-marker answer for a file the caller opened, without reading the
/// whole file. The payload's `sniff(path=...)` lane hands it the handle and the
/// `fstat` length it already validated, so one open serves the answer and no
/// extension, name, or directory entry is consulted.
///
/// The pass reads only what it needs: the 64 KiB prefix ([`SNIFF_PREFIX_BYTES`])
/// for the PDF/RTF signatures, the WebVTT/SRT transcript probes, the HTML
/// document marker, and the CSV delimiter heuristic; for a ZIP package the
/// bounded tail window and, past it, the
/// bounded central-directory region (capped at 17 MiB via
/// `SEEK_DIRECTORY_REGION_CAP` and 100,000 entries, with a bounded
/// request-local signature index and directory-state memo; see
/// [`crate::zip_audit::with_seekable_zip_parts`]) plus the same capped metadata
/// parts the byte-slice sniffer reads; for a compound file the guarded directory
/// and its root storage names. A container whose metadata does not resolve
/// within those seek bounds answers `None`: this deliberately diverges from
/// in-memory [`sniff`] when a valid ZIP carries a central directory larger than
/// the 17 MiB seek region cap, since [`sniff`] already holds the whole buffer
/// while `sniff_reader` caps directory reads strictly. I/O failures surface as
/// `io::Error` rather than being folded into `None`, so a caller can tell an
/// unreadable file from an unnamed format.
pub fn sniff_reader<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    len: u64,
) -> std::io::Result<Option<&'static str>> {
    use std::io::{Read as _, SeekFrom};
    let prefix_len = usize::try_from(len)
        .unwrap_or(usize::MAX)
        .min(SNIFF_PREFIX_BYTES);
    reader.seek(SeekFrom::Start(0))?;
    let (prefix, _) = read_bounded_into(
        reader.by_ref().take(prefix_len as u64),
        Vec::new(),
        prefix_len,
    )?;
    if prefix.len() != prefix_len {
        // The file shrank under the read: an unreadable input, not an
        // unnamed one.
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the input is shorter than the length it was opened with",
        ));
    }
    if prefix.starts_with(&ZIP_LOCAL_HEADER_SIG) {
        return sniff_zip_reader(reader, len);
    }
    if is_ole_container(&prefix) {
        return sniff_ole_reader(reader, len);
    }
    Ok(sniff_non_container(&prefix, len > prefix.len() as u64).map(Kind::name))
}

/// [`sniff_reader`]'s ZIP lane: the bounded seekable directory walk, classified
/// by the same metadata rule the byte-slice sniffer uses. An unresolvable or
/// over-cap directory (including a valid directory larger than the 17 MiB
/// `SEEK_DIRECTORY_REGION_CAP`, which in-memory [`sniff`] still resolves, or a
/// walk that crosses the request-local signature-index or directory-state memo
/// caps) answers `None`. An I/O failure stays an error.
fn sniff_zip_reader<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    len: u64,
) -> std::io::Result<Option<&'static str>> {
    let walked = crate::zip_audit::with_seekable_zip_parts(reader, len, |reader, parts| {
        sniff_zip_parts(parts, |part, cap| {
            crate::zip_audit::read_zip_part_from_seekable(reader, len, part, cap)
        })
    });
    let kind = match walked {
        Ok(Some(Ok(Some(kind)))) => kind,
        Ok(Some(Ok(None)))
        | Ok(None)
        | Err(crate::zip_audit::ZipSeekError::OverCap(_))
        | Err(crate::zip_audit::ZipSeekError::Unresolved(_)) => {
            return Ok(None);
        }
        Ok(Some(Err(err))) | Err(crate::zip_audit::ZipSeekError::Io(err)) => return Err(err),
    };
    // A ZIP container's Excel package is the OOXML one; the legacy OLE
    // workbook is the other branch of `resolved_name`'s container check.
    Ok(Some(kind.name()))
}

/// [`sniff_reader`]'s compound-file lane: the guarded directory's root stream
/// names, read the way the content detector reads them (`WordDocument`,
/// `PowerPoint Document`, `Workbook`/`Book`), then the `.msg` property table.
fn sniff_ole_reader<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    len: u64,
) -> std::io::Result<Option<&'static str>> {
    let container = match msg_impl::open_guarded_seekable(&mut *reader, len) {
        Ok(container) => container,
        Err(msg_impl::OpenGuardedError::Io(err)) => return Err(err),
        Err(msg_impl::OpenGuardedError::Malformed(_)) => return Ok(None),
    };
    let mut streams: Vec<String> = Vec::new();
    for entry in container.read_root_storage() {
        if entry.is_stream() {
            streams.push(entry.name().to_owned());
        }
    }
    let has = |name: &str| streams.iter().any(|known| known.eq_ignore_ascii_case(name));
    if has("WordDocument") {
        return Ok(Some(Kind::Doc.name()));
    }
    if has("PowerPoint Document") {
        return Ok(Some(Kind::Ppt.name()));
    }
    if has("Workbook") || has("Book") {
        // The reported name is the container-true one: an OLE workbook is a
        // legacy .xls.
        return Ok(Some("xls"));
    }
    if msg_impl::is_msg_container(&container) {
        return Ok(Some(Kind::Msg.name()));
    }
    Ok(None)
}

/// A message body is either already plain text or Markdown produced by a
/// body engine. Keeping those states distinct prevents plain message text
/// from being mistaken for formatting during the `to_text` pass.
enum MessageBody {
    Plain(String),
    Markdown {
        markdown: String,
        unescape_entities: bool,
    },
}

impl MessageBody {
    fn as_str(&self) -> &str {
        match self {
            Self::Plain(text) => text,
            Self::Markdown { markdown, .. } => markdown,
        }
    }

    fn into_text(self) -> String {
        match self {
            Self::Plain(text) => text,
            Self::Markdown {
                markdown,
                unescape_entities,
            } => gfm_strip_impl::strip(&markdown, unescape_entities),
        }
    }
}

/// One engine's conversion result, in the shape `to_text` needs. Most
/// lanes produce one markdown document with one entity policy; the `.msg`
/// lane keeps the header's literal text separate from a body that may
/// come from anydoc's escaping serializer and need Markdown stripping.
enum Rendered {
    Whole {
        markdown: String,
        unescape_entities: bool,
    },
    Split {
        header: msg_impl::Header,
        body: MessageBody,
    },
    /// Lazy transcript cues: only the requested output form is rendered.
    Transcript(Vec<VttCue>),
}

impl Rendered {
    fn into_markdown(self) -> String {
        match self {
            Rendered::Whole { markdown, .. } => markdown,
            Rendered::Split { header, body } => {
                let body = body.as_str();
                let mut out = header.to_markdown(!body.trim().is_empty());
                out.push_str(body);
                out
            }
            Rendered::Transcript(cues) => vtt::render_markdown(&cues),
        }
    }

    fn into_text(self) -> String {
        match self {
            Rendered::Whole {
                markdown,
                unescape_entities,
            } => gfm_strip_impl::strip(&markdown, unescape_entities),
            Rendered::Split { header, body } => {
                join_message_text(header.to_text(), body.into_text())
            }
            Rendered::Transcript(cues) => vtt::render_text(&cues),
        }
    }
}

/// Join the two `.msg` text halves: the header keeps its own paragraph,
/// and an empty half contributes nothing.
fn join_message_text(header: String, body: String) -> String {
    match (header.is_empty(), body.is_empty()) {
        (true, true) => String::new(),
        (true, false) => body,
        (false, true) => header,
        (false, false) => format!("{}\n\n{}", header.trim_end(), body),
    }
}

/// The engine-lane input ceiling refusal: one message shape for the
/// conversion spine's metered lanes.
fn input_ceiling_refusal(engine: Engine, size: usize, limit: usize) -> DocumentError {
    let why = match engine {
        Engine::Msg => "the msg engine reads the whole container into resident memory",
        Engine::Vtt(_) => {
            "the vtt engine holds decoded text, buffered cues, and rendered output \
             in resident memory"
        }
        _ => {
            "that lane amplifies input into resident memory at a measured multiple \
             — 2026-09-09: ~146x worst case on anydoc's delimiter formats, \
             ~4100x on a zip-bombed office_oxide container"
        }
    };
    ceiling_refusal(engine_name(engine), why, size, limit)
}

/// [`input_ceiling_refusal`] for a lane whose engine is not a [`Engine`] row
/// (the structure-only ODF reader).
fn ceiling_refusal(name: &str, why: &str, size: usize, limit: usize) -> DocumentError {
    DocumentError::Convert(format!(
        "the document is {} and the {} engine lane's input ceiling is {} ({}): \
         split the file, or pass a larger max_bytes",
        render_size(size),
        name,
        render_size(limit),
        why,
    ))
}

/// Content-resolved messages pay a CFB sniff even though geometry runs no
/// engine. Bind that sniff on the data lane as well as the binding's path
/// read; an explicit format name is the zero-read exception.
fn enforce_msg_sniffing_ceiling(
    bytes: &[u8],
    kind: Kind,
    format: Option<&str>,
    options: &ConvertOptions<'_>,
) -> Result<(), DocumentError> {
    if kind != Kind::Msg || format.is_some() {
        return Ok(());
    }
    let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
    if bytes.len() > limit {
        return Err(input_ceiling_refusal(Engine::Msg, bytes.len(), limit));
    }
    Ok(())
}

/// The shared spine of both public functions: resolve, route, convert. The
/// bytes are already in hand: the payload read the `path=` (or took the
/// caller's `data=`) before calling here, so no IO happens in this seam.
/// They arrive as a [`Cow`] because none of `route`'s work needs to own
/// them: [`render`]'s PDF/office legs and anydoc's guarded zero-slide PPTX
/// fallback are the only paths that take the copy.
fn convert(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<(&'static str, Rendered), DocumentError> {
    let (kind, engine, resolved) = route(
        &bytes,
        name_hint,
        format,
        backend,
        pages.as_deref(),
        options,
    )?;
    let rendered = render(engine, bytes, kind, pages, options)?;
    Ok((resolved, rendered))
}

/// The routing preflight [`convert`] and [`html_extract`] share: resolve
/// the kind, pick the engine, enforce the cross-argument contract
/// (`pages=`, `password=`, `exclude_tags=`, in that order), then the
/// metered-lane input ceiling. The bytes are borrowed: only `resolve` and
/// `resolved_name` read them, and the caller still owns the one conversion.
/// A fused pass therefore makes exactly the refusals its underlying
/// conversion would, and comes back with the resolved name for free.
fn route(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<&[usize]>,
    options: &ConvertOptions,
) -> Result<(Kind, Engine, &'static str), DocumentError> {
    // A zero ceiling is caller nonsense, not a policy: it would either
    // refuse every input ("0.0 vs 0.0") or, on empty input, silently mean
    // "no document may exceed nothing" while converting nothing at all.
    // Keeping the check here makes the core self-sufficient and lets the
    // binding sequence it after resolve and capability routing (the same
    // self-sufficiency doctrine as markdown_pages' selection normalization).
    let kind = resolve(bytes, name_hint, format)?;
    let engine = engine_for(kind, backend)?;
    if options.max_bytes.is_some_and(|limit| limit == 0) {
        return Err(DocumentError::Convert("max_bytes must be positive".into()));
    }
    if pages.is_some() {
        if kind != Kind::Pdf {
            return Err(DocumentError::Pages(format!(
                "pages= applies to PDF documents only, not {:?}",
                kind.name()
            )));
        }
        if engine != Engine::PdfOxide {
            return Err(DocumentError::Pages(
                "pages= requires the pdf_oxide lane (backend='auto' or 'oxide')".into(),
            ));
        }
    }
    if options.password.is_some() && kind != Kind::Pdf {
        // a silently-ignored password is worse than an error: the caller
        // believes the document is protected when it is not the lane that
        // would know
        return Err(DocumentError::Convert(format!(
            "password= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    if options.password.is_some() && engine == Engine::Anydoc {
        // the anydoc PDF lane's reader takes no password at all: a correct
        // password would fail Convert("document is encrypted") exactly
        // like a wrong one: indistinguishable from having been ignored.
        // Refuse up front, mirroring the pages= lane guard.
        return Err(DocumentError::Convert(
            "password= requires the pdf_oxide lane (backend='auto' or 'oxide'); \
             anydoc's PDF reader takes no password"
                .into(),
        ));
    }
    if options.exclude_tags.is_some_and(|tags| !tags.is_empty()) && kind != Kind::Html {
        // Only the HTML lane has an element tree to drop subtrees from;
        // on any other format the exclusion would be ignored, leaving the
        // boilerplate the caller asked to drop in the output.
        return Err(DocumentError::ExcludeTags(format!(
            "exclude_tags= applies to HTML documents only, not {:?}",
            resolved_name(kind, bytes)
        )));
    }
    // The input ceiling: the lanes that amplify their input into resident
    // memory: anydoc (~146x worst case on adversarial delimiter formats, and
    // engine-side decompression caps on top; see [DEFAULT_ANYDOC_INPUT_LIMIT]),
    // office_oxide (512 MiB per part plus its package-wide and text
    // budgets, and the seam's stricter container audit below:
    // [audit_oxide_container]),
    // HTML (~23x input: the converter holds the whole input and output at
    // once; a 48 MiB doctype HTML peaked at 1118 MiB, measured), msg
    // (whole container plus bounded property/body streams), and vtt/srt
    // (decoded text, buffered cues, and rendered output).
    // What no ceiling here does is bound OUTPUT generally: inflated bytes
    // are capped on the office lanes (engine-side, and at the seam on either
    // lane), and msg's RTF decompressor has its own 16 MiB output cap.
    if matches!(
        engine,
        Engine::Anydoc | Engine::OfficeOxide | Engine::Html2Md | Engine::Msg | Engine::Vtt(_)
    ) {
        let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
        if bytes.len() > limit {
            return Err(input_ceiling_refusal(engine, bytes.len(), limit));
        }
    }
    Ok((kind, engine, resolved_name(kind, bytes)))
}

/// Render the bytes on the routed engine: the one engine match in
/// [`convert`]. The `pdf_oxide` page loader and `office_oxide` reader take an
/// owned buffer, as does anydoc's guarded zero-slide PPTX fallback; every other
/// lane reads the caller's bytes in place.
fn render(
    engine: Engine,
    bytes: Cow<'_, [u8]>,
    kind: Kind,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<Rendered, DocumentError> {
    match engine {
        Engine::PdfOxide => {
            pdf_impl::markdown_pages(bytes.into_owned(), pages.as_deref(), options.password)
                .map(|markdown| Rendered::Whole {
                    markdown,
                    unescape_entities: false,
                })
                .map_err(pages_error)
        }
        Engine::OfficeOxide => office_markdown(bytes, kind).map(|markdown| Rendered::Whole {
            markdown,
            unescape_entities: false,
        }),
        Engine::Anydoc => {
            if is_ole_container(&bytes) {
                msg_impl::check_ole_directory(&bytes)
                    .map_err(|err| Convert(msg_impl::format_ole_guard_error(&err)))?;
            }
            // ZIP-backed kinds are audited at the seam before the engine opens
            // them: anydoc's own package limits are the same numbers, but its
            // reader walks and inflates parts for a while before it refuses,
            // and the local-header agreement checks are this seam's. Only
            // legacy OLE workbooks (`Kind::Excel` with OLE magic) bypass this
            // check, matching `anydoc`'s sheet dispatcher which sends OLE bytes
            // straight to its BIFF reader instead of `zip::ZipArchive`.
            if kind.is_zip_container() && !(kind == Kind::Excel && is_ole_container(&bytes)) {
                audit_anydoc_container(&bytes)?;
            }
            let format = kind.to_anydoc().ok_or(DocumentError::UnsupportedBackend {
                format: kind.name(),
                backend: "anydoc",
            })?;
            match anydoc::to_markdown_bytes(&bytes, Some(format)) {
                Ok(markdown) => Ok(Rendered::Whole {
                    markdown,
                    // anydoc HTML-escapes `&` (and friends) in its markdown;
                    // the other engines emit text literally, so un-escaping
                    // theirs would corrupt text that contains `&amp;`.
                    unescape_entities: true,
                }),
                Err(err)
                    if kind == Kind::Pptx
                        && matches!(
                            &err,
                            AnydocError::Malformed { detail, .. }
                                if detail == "presentation has no slide list"
                        )
                        && is_valid_empty_pptx(bytes) =>
                {
                    Ok(Rendered::Whole {
                        markdown: String::new(),
                        unescape_entities: true,
                    })
                }
                Err(err) => Err(anydoc_error(err)),
            }
        }
        Engine::Html2Md => {
            html_markdown(&bytes, options.exclude_tags.unwrap_or_default()).map(|markdown| {
                Rendered::Whole {
                    markdown,
                    unescape_entities: false,
                }
            })
        }
        Engine::Msg => message_markdown(&bytes),
        Engine::Vtt(dialect) => vtt::parse_cues(&bytes, dialect).map(Rendered::Transcript),
    }
}

/// The `.msg` lane's render: parse the message and convert the selected
/// body on its own engine. A body from anydoc's RTF reader carries anydoc's
/// entity escaping, so only that body takes the unescape pass. The header
/// also carries a literal plain-text form: it is message data, not
/// engine-authored Markdown, so the Markdown escape pass would corrupt
/// values such as `\\*`.
fn message_markdown(bytes: &[u8]) -> Result<Rendered, DocumentError> {
    let message = msg_impl::parse(bytes).map_err(|err| Convert(format!("msg: {err}")))?;
    let body = match message.body {
        msg_impl::Body::Html(html) => MessageBody::Markdown {
            markdown: html_markdown_from_str(&html, &[])?,
            unescape_entities: false,
        },
        msg_impl::Body::Rtf(rtf) => MessageBody::Markdown {
            markdown: anydoc::to_markdown_bytes(&rtf, Some(Format::Rtf)).map_err(anydoc_error)?,
            unescape_entities: true,
        },
        msg_impl::Body::Plain(text) => MessageBody::Plain(text),
        msg_impl::Body::None => MessageBody::Plain(String::new()),
    };
    Ok(Rendered::Split {
        header: message.header,
        body,
    })
}

/// Confirm that a PPTX container rejected by anydoc for having no slide list
/// is actually a valid zero-slide PresentationML package (`<p:sldIdLst>`
/// absent or empty), never a corrupt presentation with dangling slide
/// relationships.
///
/// The cheap checks — the container audit and the presentation part's
/// relationship list — run first, on the borrowed bytes: a genuinely empty
/// deck has no slide relationships at all, whereas a corrupt or partially
/// written presentation carrying dangling/orphaned slide relationships must
/// fail closed rather than returning empty output. Only then does the
/// engine read the package, and it reads it through
/// [`office_oxide::Document::from_reader`], whose `Read + Seek + Send +
/// 'static` reader bound is what forces the one copy of the caller's buffer;
/// that call also parses on office_oxide's own 16 MiB stack, whereas the
/// format-specific `PptxDocument::from_reader` would recurse on whatever
/// stack this thread happens to have.
fn is_valid_empty_pptx(bytes: Cow<'_, [u8]>) -> bool {
    if audit_oxide_container(&bytes).is_err() {
        return false;
    }
    // Scoped so the OPC reader's borrow of `bytes` ends here: the parse
    // below needs the buffer owned.
    let declares_a_slide = {
        let Ok(mut opc) = office_oxide::core::opc::OpcReader::new(Cursor::new(bytes.as_ref()))
        else {
            return false;
        };
        let Ok(main_part) = opc.main_document_part() else {
            return false;
        };
        let Ok(pres_rels) = opc.read_rels_for(&main_part) else {
            return false;
        };
        pres_rels
            .first_by_type(office_oxide::core::relationships::rel_types::SLIDE)
            .is_some()
    };
    if declares_a_slide {
        return false;
    }
    let Ok(doc) = office_oxide::Document::from_reader(
        Cursor::new(bytes.into_owned()),
        office_oxide::DocumentFormat::Pptx,
    ) else {
        return false;
    };
    doc.as_pptx().is_some_and(|pptx| {
        pptx.slides.is_empty()
            && pptx.presentation.slides.is_empty()
            && pptx.unreadable_parts.is_empty()
    })
}

/// Provisional read-ceiling classification for one prefix view.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProvisionalLane {
    Metered,
    Unmetered,
}

/// Whether `bytes` opens with a binary container signature (ZIP local file
/// header or OLE2 Compound File header). All supported ZIP and OLE document
/// formats are metered on the conversion spine, and all OLE formats plus the
/// ZIP office formats are metered on the geometry spine (while ZIP-based
/// ODT/ODS/ODP/EPUB sit on the geometry no-geometry row). Used only by
/// provisional read-ceiling classification when no explicit `format=` overrides
/// content sniffing, so a container whose identifying metadata lies past the
/// sniff prefix cannot inherit an unmetered `.pdf` name-hint fallback.
fn has_metered_container_signature(bytes: &[u8]) -> bool {
    bytes.starts_with(&ZIP_LOCAL_HEADER_SIG) || is_ole_container(bytes)
}

/// Combine the newline-trimmed `head` and untrimmed `prefix` lane judgements:
/// a positive `Metered` result in EITHER view always wins (so a trimmed head
/// that lost a binary trailer or fell back to an unmetered extension can never
/// override a metered resolution in the full prefix, and vice versa). Only
/// return `fallback` when neither view is metered and at least one positively
/// resolves unmetered; an all-`None` prefix errs safe at the metered ceiling.
fn resolve_provisional_ceiling(
    prefix: &[u8],
    fallback: usize,
    lane: impl Fn(&[u8]) -> Option<ProvisionalLane>,
) -> usize {
    let p = lane(prefix);
    if p == Some(ProvisionalLane::Metered) {
        return DEFAULT_ANYDOC_INPUT_LIMIT;
    }
    // Drop a trailing partial line so the CSV witness sees only whole lines.
    let end = match memchr::memrchr(b'\n', prefix) {
        Some(nl) => nl + 1,
        None => prefix.len(),
    };
    let head = &prefix[..end];
    let h = if head.len() == prefix.len() {
        p
    } else {
        lane(head)
    };
    if h == Some(ProvisionalLane::Metered) {
        return DEFAULT_ANYDOC_INPUT_LIMIT;
    }
    if h == Some(ProvisionalLane::Unmetered) || p == Some(ProvisionalLane::Unmetered) {
        fallback
    } else {
        DEFAULT_ANYDOC_INPUT_LIMIT
    }
}

/// The most bytes worth reading before the authoritative `resolve()` runs,
/// judged from a prefix. Content markers decide, exactly as `resolve()` does,
/// so a `.pdf`-named CSV is treated as the metered lane it really is; when
/// `format` is `None`, ZIP local-header and OLE2 container signatures also
/// classify as metered before any `name_hint` fallback so a large container
/// whose directory sits past the sniff prefix cannot inherit `.pdf`. A
/// metered lane (anydoc/office_oxide/html/msg/vtt/srt) in either the
/// newline-trimmed head or the untrimmed prefix always returns `DEFAULT_ANYDOC_INPUT_LIMIT`;
/// only when neither view resolves metered and at least one POSITIVELY
/// resolves to the unmetered pdf lane does this return `fallback`. A prefix
/// whose lane cannot be told at all (a truncated ZIP central directory, a
/// content-blind leader) also returns the metered ceiling, erring safe:
/// content that never resolves is refused by `resolve()` anyway, and content
/// that resolves only past the prefix is either a metered lane (the same
/// 32 MiB ceiling, post-read — enforced here during the read) or a
/// marker-buried pdf (an explicit `max_bytes=` unlocks it). Without this, a
/// 64 KiB content-blind leader on an extensionless metered file would hand
/// the caller the fallback and move the refusal post-read.
pub fn provisional_read_ceiling(
    prefix: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    fallback: usize,
) -> usize {
    resolve_provisional_ceiling(prefix, fallback, |bytes| {
        if format.is_none() && has_metered_container_signature(bytes) {
            return Some(ProvisionalLane::Metered);
        }
        let kind = resolve(bytes, name_hint, format).ok()?;
        let engine = engine_for(kind, backend).ok()?;
        Some(match engine {
            Engine::PdfOxide => ProvisionalLane::Unmetered,
            Engine::OfficeOxide
            | Engine::Anydoc
            | Engine::Html2Md
            | Engine::Msg
            | Engine::Vtt(_) => ProvisionalLane::Metered,
        })
    })
}

/// Resolve the format, recording whether the answer is authoritative rather
/// than an extension-only fallback: the explicit name (any leading dot
/// tolerated) beats the content markers, which beat the name hint's extension,
/// and the extension resolves through the same [`Kind::from_name`] vocabulary
/// the explicit name uses, so `file.xhtml`/`file.tsv`/`file.html` work by
/// extension exactly as `format="xhtml"`/`"tsv"`/`"html"` do by name, with
/// no second spelling table to keep in step (anydoc's own extension
/// vocabulary rides inside `from_name`; its `from_path` adds nothing to
/// it). `UnknownFormat` carries what was tried: the name hint when there
/// was one, the no-hint doctrine's fix (an explicit `format=`) when the
/// bytes came in bare. An explicit name and a content marker are final; an
/// extension answer is not, because a container whose identifying metadata
/// lies beyond these bytes can still displace it.
fn resolve_with_authority(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
) -> Result<(Kind, bool), DocumentError> {
    if let Some(named) = format {
        return Kind::from_name(named)
            .map(|kind| (kind, true))
            .ok_or_else(|| DocumentError::UnknownFormat(format!("unknown format name {named:?}")));
    }
    if let Some(kind) = sniff_kind(bytes) {
        return Ok((kind, true));
    }
    if let Some(kind) = name_hint
        .and_then(|hint| hint.rsplit('.').next())
        .and_then(Kind::from_name)
    {
        return Ok((kind, false));
    }
    let what = match name_hint {
        Some(hint) => format!("unrecognized content and extension: {hint}"),
        // the data= entry: no name to consult: the fix is the explicit
        // name (or sniff() on the same bytes to see what the markers said)
        None => "unrecognized content and no name to consult: pass format= \
                 (or sniff(data) first)"
            .into(),
    };
    Err(DocumentError::UnknownFormat(what))
}

/// The format alone: [`resolve_with_authority`] without the authority flag.
fn resolve(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
) -> Result<Kind, DocumentError> {
    resolve_with_authority(bytes, name_hint, format).map(|(kind, _)| kind)
}

/// Sniff non-ZIP, non-OLE bytes in fixed precedence order: exact byte-0 binary
/// headers (`%PDF-`, `{\rtf`), then prefix-anchored WebVTT and SRT transcript
/// probes, then `anydoc`'s bounded 1 KiB preamble-prefixed `%PDF-` window,
/// then HTML and CSV heuristics. Running VTT and SRT before the 1 KiB `%PDF-`
/// scan prevents valid transcripts mentioning `%PDF-` near the start from
/// routing to the PDF engine while preserving byte-0 and preamble-prefixed PDF
/// detection.
fn sniff_non_container(bytes: &[u8], truncated: bool) -> Option<Kind> {
    if bytes.starts_with(b"%PDF-") {
        return Some(Kind::Pdf);
    }
    if bytes.starts_with(b"{\\rtf") {
        return Some(Kind::Rtf);
    }
    if looks_like_vtt(bytes) {
        return Some(Kind::Vtt);
    }
    if looks_like_srt(bytes, truncated) {
        return Some(Kind::Srt);
    }
    if let Some(format) = Format::from_bytes(bytes) {
        return Some(Kind::from_anydoc(format));
    }
    if looks_like_html(bytes) {
        return Some(Kind::Html);
    }
    looks_like_csv(bytes, truncated).then_some(Kind::Csv)
}

/// The content-marker sniffer: binary container signatures first (ZIP packages
/// through a bounded metadata-only preflight and OLE containers through the
/// pre-open directory guard), then exact byte-0 PDF/RTF headers, prefix-anchored
/// WebVTT/SRT transcript signatures, the bounded 1 KiB preamble-prefixed PDF
/// scan, the HTML document marker, and the CSV delimiter heuristic.
fn sniff_kind(bytes: &[u8]) -> Option<Kind> {
    if bytes.starts_with(&ZIP_LOCAL_HEADER_SIG) {
        return sniff_zip_bounded(bytes);
    }
    if is_ole_container(bytes) {
        // anydoc's Office detector opens OLE directories with plain
        // `CompoundFile::open`, which materializes every entry. Apply the msg
        // engine's pre-open cap before that call as well as before its own open.
        if msg_impl::check_ole_directory(bytes).is_err() {
            return None;
        }
        if let Some(format) = Format::from_bytes(bytes) {
            return Some(Kind::from_anydoc(format));
        }
        // An OLE container anydoc could not name: the .msg shape is the one
        // OLE document with a MAPI property table. The check opens the
        // container behind the directory guard, so a `.doc`/`.xls`/`.ppt`/
        // `EncryptedPackage` file (which anydoc already named, or which has no
        // property table) never reaches this row.
        return msg_impl::is_msg_ole(bytes).then_some(Kind::Msg);
    }
    sniff_non_container(bytes, bytes.len() > SNIFF_PREFIX_BYTES)
}

/// Skip leading UTF-8 whitespace without allocating or scanning past the first
/// non-whitespace codepoint (invalid UTF-8 bytes decode as U+FFFD under lossy
/// conversion and terminate leading whitespace immediately).
///
/// `0x0B` (vertical tab) is not `u8::is_ascii_whitespace` but is
/// `char::is_whitespace`, so the ASCII skip names it explicitly to keep exact
/// parity with [`str::trim_start`]. A leading non-ASCII byte is then decided by
/// a four-byte window (the longest UTF-8 codepoint) instead of validating the
/// rest of the buffer: every whitespace codepoint is at most three bytes, and a
/// truncated or malformed sequence decodes as U+FFFD, which is not whitespace.
fn skip_leading_utf8_whitespace(mut bytes: &[u8]) -> &[u8] {
    loop {
        let ascii_skip = bytes
            .iter()
            .position(|b| !(b.is_ascii_whitespace() || *b == 0x0B))
            .unwrap_or(bytes.len());
        bytes = &bytes[ascii_skip..];
        let Some(&lead) = bytes.first() else {
            return bytes;
        };
        if lead.is_ascii() {
            return bytes;
        }
        let Some(chunk) = bytes[..bytes.len().min(4)].utf8_chunks().next() else {
            return bytes;
        };
        let Some(ch) = chunk.valid().chars().next() else {
            return bytes;
        };
        if !ch.is_whitespace() {
            return bytes;
        }
        bytes = &bytes[ch.len_utf8()..];
    }
}

/// The HTML document marker on UTF-8 bytes (after any BOM has already been
/// stripped): whitespace, one optional XML declaration (`<?xml …?>`, bounded
/// to 1 KiB), then `<!doctype html` or `<html` (ASCII case-insensitive).
fn looks_like_html_utf8(head: &[u8]) -> bool {
    let mut probe = skip_leading_utf8_whitespace(head);
    if probe.starts_with(b"<?xml") {
        // `?>` is ASCII, so the byte-level search cannot land mid-codepoint;
        // the 1 KiB bound keeps the skip constant-time against adversarial
        // input (a real declaration is a few dozen bytes by spec).
        let Some(end) = probe[..probe.len().min(1024)]
            .windows(2)
            .position(|w| w == b"?>")
        else {
            // Unterminated declaration: malformed markup, not a marker:
            // the extension fallback decides.
            return false;
        };
        probe = skip_leading_utf8_whitespace(&probe[end + 2..]);
    }
    probe
        .get(..14)
        .is_some_and(|s| s.eq_ignore_ascii_case(b"<!doctype html"))
        || probe
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case(b"<html"))
}

/// The HTML document marker: after a UTF-8, UTF-16LE, or UTF-16BE BOM,
/// whitespace, and one optional XML declaration (XHTML's
/// `<?xml version="1.0"…?>` prologue, which precedes the doctype and would
/// hide it from a prefix-anchored check), the first markup is a document type
/// declaration or the `<html>` element open (case-insensitive: both
/// `<!DOCTYPE html…` and `<HTML…` are real-world spellings). A leading
/// comment (`<!--`) is not taken as a marker: it is not specific to HTML, and
/// comment-prefixed non-HTML text is rare enough that the extension fallback
/// should decide it. Nor is any leading `<tag`: an HTML fragment (no doctype,
/// no `<html>`, e.g. starting `<div>`/`<p>`) is deliberately not
/// content-resolvable: every XML vocabulary opens with a tag (`<svg`,
/// `<book`, …), so a fragment marker would claim all of them as HTML. A
/// fragment needs `format="html"` or an `.html`-family extension, both of
/// which resolve it through the shared name vocabulary.
fn looks_like_html(bytes: &[u8]) -> bool {
    match Encoding::for_bom(bytes) {
        None => looks_like_html_utf8(bytes),
        Some((enc, bom_len)) if enc == encoding_rs::UTF_8 => {
            looks_like_html_utf8(&bytes[bom_len..])
        }
        Some((enc, bom_len)) => {
            // UTF-16LE / UTF-16BE: decode a bounded, even-length prefix
            // (at most 2,048 bytes = 1,024 UTF-16 code units after the BOM,
            // bounding the scan for leading whitespace, an optional XML
            // declaration, and the HTML marker) and run the same UTF-8
            // marker check.
            let rest = &bytes[bom_len..];
            let prefix_len = rest.len().min(2048) & !1;
            let decoded = enc.decode_without_bom_handling(&rest[..prefix_len]).0;
            looks_like_html_utf8(decoded.as_bytes())
        }
    }
}

/// Maximum prefix read for two-phase content sniffing and scanned by
/// `looks_like_csv`: bounds UTF-8 validation and delimiter counting to O(1)
/// time and memory regardless of total input size, and is shared with the
/// binding crate's phase-1 prefix read so the two bounds cannot drift.
pub const SNIFF_PREFIX_BYTES: usize = 64 * 1024;

/// The CSV heuristic: the last resort of content resolution, after every
/// binary marker and the HTML check declined: text, not markup, where the
/// first up-to-64 non-empty lines within the first [`SNIFF_PREFIX_BYTES`]
/// (64 KiB) UTF-8 prefix each contain the same count (≥1) of one delimiter
/// candidate (`,` / `;` / tab, tried in that order). Two lines minimum: a
/// single line of comma-separated words is prose, not a table.
///
/// Prefix bound contract: inputs longer than 64 KiB are sliced at
/// `SNIFF_PREFIX_BYTES` before UTF-8 validation. When that artificial cut splits
/// a valid multi-byte UTF-8 scalar (`err.error_len().is_none()`), only the
/// 1..=3 trailing bytes are trimmed; genuinely invalid UTF-8 inside the 64 KiB
/// prefix or a truncated sequence at true EOF (`bytes.len() <= SNIFF_PREFIX_BYTES`)
/// is rejected. When truncated and the prefix contains at least two complete
/// non-empty lines before the last `\n`, those complete lines decide alone so
/// a mid-row cut never poisons delimiter agreement; when fewer than two
/// complete lines fit in 64 KiB (wide-row CSV), the untrimmed prefix is
/// evaluated directly.
///
/// The edge behavior, probed and pinned in the tests: a UTF-8 BOM rides
/// the first field harmlessly (it is not a delimiter); `lines()` strips a
/// trailing `\r`, so CRLF files count cleanly (a lone `\r` is not a line
/// ending: classic-Mac files are not heuristically CSV); quoted commas
/// that agree across lines route here (anydoc's quote-aware parser does
/// the real reading: the heuristic's job is routing, not parsing), while
/// quoted commas that differ are prose-shaped and rejected; a
/// single-column file carries 0 delimiters on every line and is rejected
/// (name it with `format=` if it is one); UTF-16 text fails the UTF-8
/// gate, but the `format="csv"` escape hatch reaches anydoc's BOM-aware
/// decoder. A false positive requires prose whose every line carries an
/// identical comma count: the price of resolving signature-less CSV from
/// content alone, which the no-extension routing doctrine (temp files with
/// no suffix, so content, never the name, picks the extractor) demands;
/// an explicit `format=` always overrides the heuristic, and every
/// marker-bearing format was already ruled out before it runs.
fn looks_like_csv(bytes: &[u8], truncated: bool) -> bool {
    let raw = &bytes[..bytes.len().min(SNIFF_PREFIX_BYTES)];
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s,
        Err(err) if truncated && err.error_len().is_none() => {
            std::str::from_utf8(&raw[..err.valid_up_to()]).unwrap_or("")
        }
        Err(_) => return false,
    };
    fn collect_lines(slice: &str) -> Vec<&str> {
        slice
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .take(64)
            .collect()
    }
    let lines = if truncated {
        if let Some(last_nl) = memchr::memrchr(b'\n', text.as_bytes()) {
            let complete = collect_lines(&text[..=last_nl]);
            if complete.len() >= 2 {
                complete
            } else {
                collect_lines(text)
            }
        } else {
            collect_lines(text)
        }
    } else {
        collect_lines(text)
    };
    let Some((&first, rest)) = lines.split_first() else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    // JSON-Lines is the one structured format whose comma counts agree
    // across lines (every record serializes the same keys), so the
    // delimiter witness alone would claim it, and anydoc's csv parser
    // would then mangle records that are not cells. A record line opens
    // with `{` (or `[`): not this heuristic's format. The cost is the
    // rare csv whose first field opens with a brace: name it with
    // format=, the same escape hatch every other rejected shape has.
    if first.starts_with('{') || first.starts_with('[') {
        return false;
    }
    const CANDIDATES: [u8; 3] = *b",;\t";
    CANDIDATES.iter().any(|&delim| {
        let first_count = memchr::memchr_iter(delim, first.as_bytes()).count();
        first_count >= 1
            && rest
                .iter()
                .all(|line| memchr::memchr_iter(delim, line.as_bytes()).count() == first_count)
    })
}

/// Render the bytes on the office_oxide lane ([`render`]'s office arm and
/// [`office_geometry`]'s single parse). The container audit is a refusal, so
/// it runs on the borrowed bytes first; only the engine's `from_reader`
/// bound forces the one copy.
fn office_markdown(bytes: Cow<'_, [u8]>, kind: Kind) -> Result<String, DocumentError> {
    audit_oxide_container(&bytes)?;
    let format = match kind {
        Kind::Docx => office_oxide::DocumentFormat::Docx,
        Kind::Excel => {
            if is_ole_container(&bytes) {
                office_oxide::DocumentFormat::Xls
            } else {
                office_oxide::DocumentFormat::Xlsx
            }
        }
        Kind::Pptx => office_oxide::DocumentFormat::Pptx,
        Kind::Doc => office_oxide::DocumentFormat::Doc,
        Kind::Ppt => office_oxide::DocumentFormat::Ppt,
        // unreachable by construction: engine_for only routes the OOXML and
        // legacy office kinds here.
        _ => {
            return Err(DocumentError::Convert(
                "office_oxide: unreachable kind".into(),
            ));
        }
    };
    let doc = office_oxide::Document::from_reader(Cursor::new(bytes.into_owned()), format)
        .map_err(|e| Convert(format!("office_oxide: {e}")))?;
    if let Some(xlsx) = doc.as_xlsx() {
        return Ok(xlsx_markdown(xlsx));
    }
    Ok(doc.to_markdown())
}

/// The direct PDF lane's error into the documents error: engine failures go
/// through [`pdf_error`], while a `pages=` selection refusal and the caller's
/// `max_pages=` ceiling keep their own typed arms, so the binding classifies
/// the ceiling (`.kind = "page_limit_exceeded"`) without matching message
/// text.
fn pages_error(err: pdf_impl::PagesError) -> DocumentError {
    match err {
        pdf_impl::PagesError::Pages(what) => DocumentError::Pages(what),
        pdf_impl::PagesError::PageLimitExceeded { count, limit } => {
            DocumentError::PageLimitExceeded { count, limit }
        }
        pdf_impl::PagesError::Pdf(err) => pdf_error(err),
    }
}

fn pdf_error(err: pdf_impl::PdfError) -> DocumentError {
    match err {
        pdf_impl::PdfError::Io(io) => Io(io),
        other => Convert(other.to_string()),
    }
}

fn anydoc_error(err: AnydocError) -> DocumentError {
    match err {
        AnydocError::Io(io) => Io(io),
        AnydocError::NeedsOcr { pages, page_count } => {
            // anydoc reports 1-based page numbers; this surface names pages
            // as 0-based indices everywhere, so the conversion lives here:
            // the one place the engine's answer crosses the seam.
            // `saturating_sub`: a nonsense 0 from the engine maps to the
            // first page instead of wrapping.
            let pages = pages
                .into_iter()
                .map(|page| page.saturating_sub(1))
                .collect();
            DocumentError::NeedsOcr { pages, page_count }
        }
        other => Convert(other.to_string()),
    }
}

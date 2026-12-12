//! The multi-format document extraction core (the `tors-documents`
//! payload crate's bindings): resolve a format, route it to the measured
//! best engine, convert to GitHub-Flavored Markdown, and optionally
//! normalize that markdown to plain text. Pure Rust, no pyo3: the binding
//! layer lives in `tors-documents/src/lib.rs`, which releases the GIL
//! around this whole pass.
//!
//! # Engine routing, and why exactly this split
//!
//! Five engines, chosen per family by head-to-head measurement (over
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
//! spellings, plus `msg`, the engine this crate ships itself) beats
//! everything. Without one, the format is sniffed from
//! the bytes' content markers (PDF header, RTF open group, OLE stream
//! names, ZIP mimetype, HTML document marker, and the bounded 64 KiB CSV
//! delimiter heuristic) with the input name's
//! extension as the last resort for formats content cannot name (such as
//! single-column CSV or HTML fragments): the
//! `path=` the payload read, when there was one; the `data=` entry has no
//! name and rests on `format=`/markers alone, the doctrine [`sniff`]
//! encodes, and the extension resolves through the same [`Kind::from_name`]
//! vocabulary the
//! explicit name uses, so one table owns both spellings. anydoc's
//! doctrine, reused here so a mislabeled file still converts correctly.
//! [`sniff`] exposes the content-marker half standalone, over bytes
//! alone, reporting the same container-true name a conversion would.
//!
//! # Plain-text output
//!
//! `to_text` converts to markdown first and then normalizes via
//! [`gfm_strip_impl::strip`]: one text shape for every format and engine,
//! instead of each engine's ad-hoc plain-text surface (pdf_oxide's native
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
//! zero-DOM [`TitleTokenSink`]: a page's own `<title>` text, sanitized for a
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

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::io::Cursor;
use std::sync::Arc;

use anydoc::ConvertError as AnydocError;
use anydoc::Format;
use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use encoding_rs::{CoderResult, Encoding};
use memchr::memchr;

use crate::documents_impl::DocumentError::{Convert, Io};
use crate::gfm_strip_impl;
use crate::msg_impl;
use crate::pdf_impl;
use crate::xlsx_temporal;

pub use crate::xlsx_temporal::MAX_XLSX_NUMBER_FORMAT_CHARS;
#[doc(hidden)]
pub use crate::xlsx_temporal::{XlsxTemporalSample, xlsx_temporal_sample};

use html5ever::LocalName;
use html5ever::buffer_queue::BufferQueue;
use html5ever::interface::TokenizerResult;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};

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
    }
}

/// One size for the ceiling refusal, legible at every scale: MiB where
/// that rounding stays honest, raw bytes below it (a 52 KiB refusal used
/// to round to "0.0 MiB … 0.0 MiB": two sizes, neither readable).
fn render_size(size: usize) -> String {
    let mib = size as f64 / (1024.0 * 1024.0);
    if mib < 0.1 {
        format!("{size} bytes")
    } else {
        format!("{mib:.1} MiB")
    }
}

/// The working-format vocabulary: anydoc's `Format` (which also names the
/// OOXML container variants: `docm`/`xlsm`/`xlsb`/`ppsx` map onto these),
/// plus HTML (XHTML included: it is HTML's XML serialization on the same
/// engine, which no anydoc parser reads and the lane's own engine serves)
/// and Outlook `.msg` (the crate's own MS-OXMSG engine). The names are the
/// `format=`/`Format::from_extension` vocabulary and the spelling the
/// resolved format is reported back as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Pdf,
    Html,
    Doc,
    Docx,
    Excel,
    Ppt,
    Pptx,
    Rtf,
    Odt,
    Ods,
    Odp,
    Epub,
    Csv,
    Msg,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Pdf => "pdf",
            Kind::Html => "html",
            Kind::Doc => "doc",
            Kind::Docx => "docx",
            Kind::Excel => "xlsx",
            Kind::Ppt => "ppt",
            Kind::Pptx => "pptx",
            Kind::Rtf => "rtf",
            Kind::Odt => "odt",
            Kind::Ods => "ods",
            Kind::Odp => "odp",
            Kind::Epub => "epub",
            Kind::Csv => "csv",
            Kind::Msg => "msg",
        }
    }

    /// Resolve an explicit format name: HTML's, XHTML's, and TSV's names
    /// route here (HTML/XHTML have no anydoc parser and ride this lane's
    /// own engine: XHTML is HTML's XML serialization, and its
    /// `<?xml …?>` prologue is the one prefix variant the content marker
    /// knows how to skip; TSV is the delimiter-separated family's other
    /// half: anydoc's csv parser is delimiter-separated, and the content
    /// heuristic already resolves TSV bytes, so the name is vocabulary
    /// sugar mapping onto the csv kind), everything else through anydoc's
    /// `from_extension` (which also maps the container variants:
    /// `docm` → Docx, `xlsm`/`xlsb` → Excel, `ppsx` → Pptx).
    pub fn from_name(named: &str) -> Option<Kind> {
        let spelled = named.trim_start_matches('.').trim();
        if spelled.eq_ignore_ascii_case("html")
            || spelled.eq_ignore_ascii_case("htm")
            || spelled.eq_ignore_ascii_case("xhtml")
        {
            return Some(Kind::Html);
        }
        if spelled.eq_ignore_ascii_case("tsv") {
            return Some(Kind::Csv);
        }
        // anydoc has no .msg reader, so the vocabulary names it here; the
        // engine is this crate's own (see `msg_impl`).
        if spelled.eq_ignore_ascii_case("msg") {
            return Some(Kind::Msg);
        }
        Format::from_extension(spelled).map(Kind::from_anydoc)
    }

    /// Whether this format can be packaged as a ZIP container (OOXML, ODF, or
    /// EPUB). Exhaustive so adding a new [`Kind`] must declare its container
    /// family.
    fn is_zip_container(self) -> bool {
        match self {
            Kind::Docx
            | Kind::Excel
            | Kind::Pptx
            | Kind::Odt
            | Kind::Ods
            | Kind::Odp
            | Kind::Epub => true,
            Kind::Pdf | Kind::Html | Kind::Doc | Kind::Ppt | Kind::Rtf | Kind::Csv | Kind::Msg => {
                false
            }
        }
    }

    fn from_anydoc(format: Format) -> Kind {
        match format {
            Format::Pdf => Kind::Pdf,
            Format::Docx => Kind::Docx,
            Format::Doc => Kind::Doc,
            Format::Excel => Kind::Excel,
            Format::Ppt => Kind::Ppt,
            Format::Pptx => Kind::Pptx,
            Format::Rtf => Kind::Rtf,
            Format::Odt => Kind::Odt,
            Format::Ods => Kind::Ods,
            Format::Odp => Kind::Odp,
            Format::Epub => Kind::Epub,
            Format::Csv => Kind::Csv,
        }
    }

    fn to_anydoc(self) -> Option<Format> {
        match self {
            Kind::Pdf => Some(Format::Pdf),
            Kind::Docx => Some(Format::Docx),
            Kind::Doc => Some(Format::Doc),
            Kind::Excel => Some(Format::Excel),
            Kind::Ppt => Some(Format::Ppt),
            Kind::Pptx => Some(Format::Pptx),
            Kind::Rtf => Some(Format::Rtf),
            Kind::Odt => Some(Format::Odt),
            Kind::Ods => Some(Format::Ods),
            Kind::Odp => Some(Format::Odp),
            Kind::Epub => Some(Format::Epub),
            Kind::Csv => Some(Format::Csv),
            Kind::Html | Kind::Msg => None,
        }
    }
}

/// One completed conversion: the format it actually was (the sniffed or
/// explicit format name: the caller may have passed `format=None` and wants
/// to know what came back) and the converted output (markdown for
/// `to_markdown`, plain text for `to_text`).
#[derive(Debug)]
pub struct Converted {
    pub format: &'static str,
    pub output: String,
}

/// One fused HTML extraction: the document's own title (`None` when it has
/// none) and its boilerplate-stripped GFM markdown, both taken from one
/// read of one byte buffer (see [`html_extract`]).
#[derive(Debug)]
pub struct HtmlExtracted {
    pub title: Option<String>,
    pub markdown: String,
}

/// Why a conversion could not run. The binding layer maps `Io` to `OSError`,
/// `NeedsOcr` to the payload's `NeedsOcrError` (carrying the page list), and
/// everything else to `ValueError`.
#[derive(Debug)]
pub enum DocumentError {
    /// The file could not be read.
    Io(std::io::Error),
    /// `format=None` and neither the content markers nor the extension named
    /// a known format, or an explicit format name is not in the vocabulary.
    UnknownFormat(String),
    /// The forced backend cannot read this format (`Backend::Oxide` on
    /// anything but PDF and the OOXML/legacy office family;
    /// `Backend::Anydoc` on HTML and MSG).
    UnsupportedBackend {
        format: &'static str,
        backend: &'static str,
    },
    /// The `pages=` selection is invalid for this conversion: a non-PDF
    /// format, the `anydoc` PDF lane, or (from `pdf_impl`) an out-of-range
    /// or empty selection.
    Pages(String),
    /// `exclude_tags=` was given for a non-HTML conversion. The HTML lane
    /// is the only one with an element tree to exclude from, so on any
    /// other format the exclusion could only be ignored: never silently.
    ExcludeTags(String),
    /// anydoc's page-precise signal that these pages are image-only and need
    /// OCR: routing information, not a generic failure: the caller's chain
    /// should send this document to its OCR stage. `pages` holds 0-based
    /// page indices (the surface-wide convention; anydoc's 1-based numbers
    /// are re-based once, in `anydoc_error`, where the engine's answer
    /// crosses the seam).
    NeedsOcr { pages: Vec<u32>, page_count: u32 },
    /// The document is not convertible: malformed, encrypted, over a
    /// resource limit, a required part missing, or an engine parse failure.
    Convert(String),
}

/// The error text: byte-equal to the strings the binding layer raises on
/// the Python side, so a Rust caller `?`-ing into `Box<dyn Error>`/anyhow
/// sees exactly what the payload's user sees (the payload's mapping arms
/// carry the same strings; its `UnknownFormat`/`Pages`/`Convert` arms
/// could now collapse onto `to_string()`: noted for that crate, not
/// changed here).
impl std::fmt::Display for DocumentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Io(io) => write!(f, "{io}"),
            DocumentError::UnknownFormat(what) => write!(f, "{what}"),
            DocumentError::UnsupportedBackend { format, backend } => write!(
                f,
                "backend {backend:?} cannot read format {format:?}: use backend='auto'"
            ),
            DocumentError::Pages(what) => write!(f, "{what}"),
            DocumentError::ExcludeTags(what) => write!(f, "{what}"),
            DocumentError::NeedsOcr { pages, page_count } => write!(
                f,
                "pages {} of {page_count} need OCR (indices are 0-based, like pages=): \
                 route this document to an OCR stage",
                pages
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Convert(what) => write!(f, "{what}"),
        }
    }
}

impl std::error::Error for DocumentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Io(io) => Some(io),
            DocumentError::UnknownFormat(_)
            | DocumentError::UnsupportedBackend { .. }
            | DocumentError::Pages(_)
            | DocumentError::ExcludeTags(_)
            | DocumentError::NeedsOcr { .. }
            | Convert(_) => None,
        }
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
/// engine read this format", and PDF+anydoc can: [`engine_for`] routes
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
/// historical message (the eight PDF-only calls' text, unchanged); any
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

/// One `page_geometry` entry: a unit's declared render box, in points —
/// the shared core type. `pdf_impl::PageBox` (the PDF probe's own unit)
/// maps into it, and the payload crate exposes it as the native
/// `PageGeometry` pyclass; the fields are the same law on every lane.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageGeometry {
    /// The unit's render width in points. PDF: the visible box's extent,
    /// the axes swapped for a 90/270 rotation. Office: the declared page
    /// size (twips ÷ 20 for DOCX, EMU ÷ 12700.0 for PPTX — the raw
    /// layers' honest conversions), never rotated (`w:orient` is never
    /// used to swap declared dims — dims only).
    pub width_pt: f32,
    /// The unit's render height in points (the same law).
    pub height_pt: f32,
    /// The declared rotation, engine-normalized: the PDF engine's
    /// `/Rotate` ∈ {0, 90, 180, 270} (a non-right-angle declaration
    /// reports 0); an office unit has no rotation concept and reports 0.
    pub rotation: i32,
    /// The PDF page's declared CropBox reduced to the MediaBox (the
    /// effective crop: the intersection the engine's visible box stands
    /// on), normalized corners, the unrotated source frame, points —
    /// `Some` only when a CropBox is declared AND it actually crops.
    /// `None` on every office lane (no office format declares a crop) and
    /// on PDF pages without an effective crop. (Phase 2's note, the same
    /// on `pdf_impl::PageBox`: the visible-box ORIGIN is not carried —
    /// provenance for the extent, never a rectangle to transform — and
    /// the phase-2 layout transform must fetch the corners per page
    /// itself.)
    pub crop: Option<(f32, f32, f32, f32)>,
}

impl PageGeometry {
    /// `pdf_impl::PageBox` (the PDF probe's unit) into the shared type:
    /// the fields are already the same law, so this is one of the two
    /// places the two vocabularies meet — the other is `page_layout`'s
    /// office arm, which maps the shared type back into `pdf_impl::PageBox`
    /// to serve the layout probe's uniform entry shape. Public for the
    /// same reason: the payload binding's `PageLayout.geometry` getter
    /// materializes the shared pyclass from the layout probe's `PageBox`
    /// per page.
    pub fn from_page_box(page: pdf_impl::PageBox) -> PageGeometry {
        PageGeometry {
            width_pt: page.width_pt,
            height_pt: page.height_pt,
            rotation: page.rotation,
            crop: page.crop,
        }
    }
}

/// The geometry capability table: the second routing table, documented
/// next to (never as a comment on) [`engine_for`]. Conversion routing
/// answers "who converts best"; this table answers "who can declare
/// geometry at all" — and the two deliberately disagree in places:
///
/// - `auto` and `oxide` are identical on this surface for every format
///   (the geometry lane is a property of the format, not a choice): PDF
///   pages read through pdf_oxide's page-tree walk, the office families
///   through office_oxide's raw/IR layers, and nothing else runs an
///   engine at all.
/// - `anydoc` is refused exactly where geometry is obtainable on a lane
///   the caller excluded — the pdf row and the office row — with the
///   format-aware capability refusal ([`anydoc_capability_refusal`]).
/// - The no-geometry row (html/csv/rtf/epub/odt/ods/odp/msg) runs NO engine
///   and refuses NO backend: the answer is the backend-independent
///   single `[None]` entry (unit = whole document, single-flow). This is
///   a deliberate divergence from conversion routing's `UnsupportedBackend`
///   pairs (html+oxide/anydoc, the ODF family+oxide): geometry runs no
///   engine on that row, so there is nothing to refuse and nothing is
///   silently fallen back — the same statement both backends' docs
///   carry.
///
/// The table is total: every `Kind` is one `Ok` arm (or the refusal) —
/// no format falls out of a default arm unasked.
///
/// `Ok(None)` = the no-geometry row; `Ok(Some(Engine))` = the engine the
/// geometry read runs on; `Err` = the anydoc capability refusal.
///
/// `bytes` is the (prefix of the) document the format is being resolved
/// for, so the refusal names the CONTAINER the bytes are
/// ([`resolved_name`]: the Excel kind's one container-aware case — a
/// legacy OLE workbook is `xls`, a ZIP package `xlsx`), never the kind's
/// default spelling.
fn geometry_engine(
    kind: Kind,
    backend: Backend,
    bytes: &[u8],
) -> Result<Option<Engine>, DocumentError> {
    let format_name = resolved_name(kind, bytes);
    match (kind, backend) {
        (Kind::Pdf, Backend::Anydoc) => Err(anydoc_capability_refusal(
            PDF_GEOMETRY_CAPABILITY,
            Kind::Pdf.name(),
        )),
        (Kind::Pdf, _) => Ok(Some(Engine::PdfOxide)),
        (Kind::Docx | Kind::Pptx | Kind::Excel | Kind::Doc | Kind::Ppt, Backend::Anydoc) => Err(
            anydoc_capability_refusal(OFFICE_GEOMETRY_CAPABILITY, format_name),
        ),
        (Kind::Docx | Kind::Pptx | Kind::Excel | Kind::Doc | Kind::Ppt, _) => {
            Ok(Some(Engine::OfficeOxide))
        }
        (
            Kind::Html
            | Kind::Rtf
            | Kind::Odt
            | Kind::Ods
            | Kind::Odp
            | Kind::Epub
            | Kind::Csv
            | Kind::Msg,
            _,
        ) => Ok(None),
    }
}

/// The PDF lane's capability name in the anydoc refusal (why this call
/// cannot run there): the declared page-box read anydoc's whole-document
/// PDF surface has no counterpart for.
const PDF_GEOMETRY_CAPABILITY: &str = "the declared page-box geometry (no per-page box surface)";

/// The office lane's capability name in the anydoc refusal: the spec's
/// own "page geometry" — the refusal template spells the format beside
/// it (`cannot serve page geometry for {format}`).
const OFFICE_GEOMETRY_CAPABILITY: &str = "page geometry";

/// The document-engine lanes' default input ceiling: 32 MiB, applied to
/// the metered lanes that hold or amplify their input in resident memory.
/// anydoc amplifies at a measured ~146× worst case on
/// adversarial delimiter formats (this box: a 24 MiB csv of
/// 1,258,291 rows × 10 one-char cells peaked at 3.42 GiB RSS through
/// to_text in 6.4 s, and a 12 MiB one at 1.73 GiB in 3.1 s: the
/// multiple is stable across sizes, a per-byte property: anydoc
/// materializes row structures per cell. The earlier ~36× figure (a
/// 100 MiB csv → 3.7 GiB) was a benign-shape measurement; cells per
/// byte, not file size, drives the multiple) and additionally caps
/// decompression engine-side (its own package limits: 128 MiB per entry,
/// 512 MiB total, a 4M× expansion bound). office_oxide 0.1.17 enforces
/// a 512 MiB per-part cap (declared and actual), a 2 GiB package-wide
/// decompressed-byte account, a 1,000× inflate-ratio cap past a 64 MiB
/// floor, XML nesting depth 100 on its own 16 MB parse stack, and a
/// per-document text budget (256 Mi-character ceiling, scaled down for
/// small inputs) that truncates with an explicit notice. The seam adds a
/// stricter 512 MiB total-across-parts audit before the engine parses the
/// container (see [`OXIDE_MAX_TOTAL_DECOMPRESSED`] and
/// [`audit_oxide_container`]), so this input-side bound composes with a
/// decompression-side one instead of standing alone against it. At the
/// measured ~146×, the 32
/// MiB default ceiling's honest worst case on the anydoc lane is ~4.6
/// GiB: not a survivable spike on a small ingestion worker; callers
/// with tight budgets must lower [`ConvertOptions::max_bytes`] (or
/// [`StructureOptions::max_bytes`] on `document_structure`) or split
/// the file. The name stays anydoc-branded (history: the knob was born
/// anydoc-only and the payload crate's docs reference it by this name);
/// the semantics are all amplified lanes. The pdf_oxide lane is unmetered
/// here: pdf_oxide's own resource limits govern there. The HTML lane is
/// metered like the others: its converter holds the whole input and output
/// in memory at once, measured at ~23x input peak RSS (a 48 MiB doctype
/// HTML peaked at 1118 MiB), so it gets the same input-side bound as the
/// lanes that amplify by delimiter or container. The `.msg` lane is
/// metered too: its container/MAPI parse holds the document, the property
/// table, and the selected body in memory, each already bounded by the
/// engine's own stream caps, so the same 32 MiB input-side default applies
/// (and the binding's `max_bytes=` binds it pre-read).
pub const DEFAULT_ANYDOC_INPUT_LIMIT: usize = 32 * 1024 * 1024;

/// The oxide lane's total-decompression ceiling: 512 MiB, the most one
/// container's parts may inflate to IN SUM on `backend="oxide"`, the same
/// number anydoc's package limit carries and office_oxide's per-part cap
/// names. office_oxide 0.1.17's own package-wide account is 2 GiB; this
/// seam's 512 MiB ceiling is deliberately stricter. Declared sizes are
/// attacker-controlled, so the seam checks both their sum and the actual
/// inflated bytes before the engine parses anything: see
/// [`audit_oxide_container`].
pub const OXIDE_MAX_TOTAL_DECOMPRESSED: u64 = 512 * 1024 * 1024;

/// The zip record signatures the audit walks: local file header, central
/// directory record, the two end-of-directory records (zip32 and the
/// zip64 locator/record pair).
const ZIP_LOCAL_HEADER_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const ZIP_CENTRAL_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
const ZIP_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const ZIP64_LOCATOR_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x07];
const ZIP64_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x06];

/// Little-endian field reads, bounds-checked: a truncated record is
/// `None`, never a panic (the audit runs on attacker-shaped bytes).
fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let window = bytes.get(at..end)?;
    Some(u16::from_le_bytes([window[0], window[1]]))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let window = bytes.get(at..end)?;
    Some(u32::from_le_bytes([
        window[0], window[1], window[2], window[3],
    ]))
}

fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    let window = bytes.get(at..end)?;
    Some(u64::from_le_bytes(window.try_into().ok()?))
}

/// The [MS-CFB] OLE compound-file signature: the legacy office container
/// (doc/ppt, and Excel's legacy `xls` inside the Excel kind). One
/// constant, shared by the reported-name choice in [`resolved_name`] and
/// the oxide lane's engine choice in `office_markdown`, so the two can
/// never disagree about which container the bytes are.
const OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

fn is_ole_container(bytes: &[u8]) -> bool {
    bytes.starts_with(&OLE_MAGIC)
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

/// The caller-tuned conversion knobs beyond the routing arguments: one
/// struct so later knobs (an HTML title mode, positioned-output shape,
/// …) extend the surface without re-breaking every signature. `Default`
/// is the measured-safe posture: no password, no exclusions, the default input ceiling.
#[derive(Default)]
pub struct ConvertOptions<'a> {
    /// The PDF's password, when it is encrypted. `None` keeps pdf_oxide's
    /// fail-closed doctrine (the empty password is tried at open; a
    /// document that stays locked fails its first content operation,
    /// never masked as empty output). Applies to the pdf_oxide lane only
    /// (`backend='auto'`/`'oxide'` on a PDF): a password on any other
    /// format is a `Convert` error, and so is one on the anydoc PDF lane:
    /// its reader takes no password, so a correct one would fail exactly
    /// like a wrong one, indistinguishable from ignored. Never a silently
    /// ignored argument.
    pub password: Option<&'a str>,
    /// The engine-lane input ceiling, in bytes: it bounds input size on
    /// the lanes that amplify input into resident memory: anydoc
    /// (~146× RSS worst case on adversarial delimiter formats: a 24 MiB
    /// csv → 3.42 GiB peak, a 12 MiB one → 1.73 GiB),
    /// office_oxide (bounded by the decompression audit and engine budgets
    /// below), HTML (~23× input:
    /// a 48 MiB doctype HTML → 1118 MiB peak, measured 2026-09-14), and
    /// `.msg` (the container/MAPI parse holds the document and the
    /// selected body; each stream is itself capped by the msg engine).
    /// `None` is the default:
    /// the 32 MiB [`DEFAULT_ANYDOC_INPUT_LIMIT`]; `Some(n)` raises or
    /// lowers it for callers with a bigger (or tighter) memory budget:
    /// at the measured multiple the default's anydoc-lane worst case is
    /// ~4.6 GiB, so tighter is often right. The honest limits of what it
    /// bounds: the bytes handed in, never the bytes they inflate to. The
    /// inflated side is bounded one lane deep: anydoc caps decompression
    /// engine-side (its package limits), the oxide lane caps what a
    /// container's parts inflate to in total at the seam
    /// ([`OXIDE_MAX_TOTAL_DECOMPRESSED`], 512 MiB across all parts, on
    /// top of office_oxide's 512 MiB per-part cap), and msg caps
    /// decompressed RTF at [`msg_impl::MAX_RTF_DECOMPRESSED_BYTES`]. Other
    /// lanes have no general output-size cap. The pdf_oxide lane is unmetered by
    /// this knob: its own limits govern.
    pub max_bytes: Option<usize>,
    /// HTML elements to drop from the conversion, with all of their
    /// nested descendants: the caller's boilerplate filter (navigation,
    /// sidebars, footers, scripts, styles) for web-page ingestion, applied
    /// by the HTML lane before its DOM walk renders anything. Each entry
    /// is one CSS type selector (a bare tag name, lowercased and
    /// validated by the binding layer: the engine silently skips a
    /// selector it cannot parse, which would pass excluded content
    /// straight through). `None` or an empty list leaves the conversion
    /// unchanged; a non-empty list on any other format is a
    /// [`DocumentError`] refusal, mirroring `pages=`: a silently-ignored
    /// exclusion would leave the boilerplate the caller asked to drop in
    /// the output.
    pub exclude_tags: Option<&'a [String]>,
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
/// [`gfm_strip_impl::strip`] with the engine's entity policy. See the
/// module docs for why text is normalized from the markdown rather than
/// taken from each engine's own plain-text surface. Same `name_hint`/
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
/// the HTML document marker, and the CSV delimiter-agreement heuristic
/// (bounded to the first 64 KiB UTF-8 prefix). `None` means the content
/// names no format (unstructured prose, single-column text needing an
/// extension or `format=`, declined shapes such as JSON-lines, ZIP packages
/// whose metadata exceeds the sniff caps, or an OLE container rejected by
/// the pre-open directory guard, which conversion refuses on the same
/// guard). The reported name is the conversion's own [`resolved_name`] —
/// Excel's container-aware case included (an OLE workbook sniffs as `xls`,
/// a ZIP one as `xlsx`) — so content-sniffed conversion and `sniff` agree
/// on the container-true name, while an explicit `format=` overrides
/// sniffing.
pub fn sniff(bytes: &[u8]) -> Option<&'static str> {
    sniff_kind(bytes).map(|kind| resolved_name(kind, bytes))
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
        _ => {
            "that lane amplifies input into resident memory at a measured multiple \
             — 2026-09-09: ~146x worst case on anydoc's delimiter formats, \
             ~4100x on a zip-bombed office_oxide container"
        }
    };
    DocumentError::Convert(format!(
        "the document is {} and the {} engine lane's input ceiling is {} ({}): \
         split the file, or pass a larger max_bytes",
        render_size(size),
        engine_name(engine),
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
    // The binding layer already refuses it under the GIL; this makes the
    // core self-sufficient (the same self-sufficiency doctrine as
    // markdown_pages' selection normalization).
    if options.max_bytes.is_some_and(|limit| limit == 0) {
        return Err(DocumentError::Convert("max_bytes must be positive".into()));
    }
    let kind = resolve(bytes, name_hint, format)?;
    let engine = engine_for(kind, backend)?;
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
    // budgets, and the seam's stricter total-across-parts audit below:
    // [audit_oxide_container]),
    // HTML (~23x input: the converter holds the whole input and output at
    // once; a 48 MiB doctype HTML peaked at 1118 MiB, measured), and msg
    // (whole container plus bounded property/body streams).
    // What no ceiling here does is bound OUTPUT generally: inflated bytes
    // are capped on the office lanes (engine-side, or at the seam on oxide),
    // and msg's RTF decompressor has its own 16 MiB output cap.
    if matches!(
        engine,
        Engine::Anydoc | Engine::OfficeOxide | Engine::Html2Md | Engine::Msg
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

/// Read from `reader` into `buf` (which may already hold a prefix) until EOF
/// or one byte past `ceiling`. Returns the bytes and whether the input
/// exceeded `ceiling`. Uses bounded geometric growth capped at
/// `ceiling.saturating_add(1)` (never pre-allocating `ceiling` on small reads,
/// consuming existing spare capacity before growing, and snapping to
/// `ceiling + 1` once within one chunk so power-of-two ceilings avoid a final
/// full-buffer copy for the +1 overflow sentinel; returned capacity remains at
/// least any larger caller-supplied capacity and may include allocator rounding
/// from `try_reserve_exact`). Every reservation goes through fallible
/// `try_reserve_exact` (with a single-chunk fallback under tight address-space
/// limits) and never calls infallible `reserve`, so an allocation failure
/// surfaces as an `OutOfMemory` io error rather than an abort. The read is
/// self-limiting regardless of what the file's stat claimed. Callers guarantee
/// `buf.len() <= ceiling` on entry (the prefix is always <=
/// [`SNIFF_PREFIX_BYTES`] + 1, which is below any ceiling used here).
pub fn read_bounded_into<R: std::io::Read>(
    mut reader: R,
    mut buf: Vec<u8>,
    ceiling: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    const CHUNK: usize = 64 * 1024;
    let max_cap = ceiling.saturating_add(1);
    loop {
        let start = buf.len();
        if start > ceiling {
            return Ok((buf, true));
        }
        // `start <= ceiling`, so `max_cap >= start`. The only case where
        // `remaining == 0` is `ceiling == usize::MAX && start == usize::MAX`
        // (unreachable on any real address space, since a `Vec<u8>` cannot
        // exceed `isize::MAX`).
        let remaining = max_cap - start;
        if remaining == 0 {
            return Ok((buf, false));
        }
        // Reuse existing spare capacity first; grow only when the buffer is full.
        if start == buf.capacity() {
            let mut target_cap = buf.capacity().saturating_mul(2).max(CHUNK).min(max_cap);
            if max_cap - target_cap <= CHUNK {
                target_cap = max_cap;
            }
            let min_additional = std::cmp::min(CHUNK, remaining);
            buf.try_reserve_exact(target_cap - start)
                .or_else(|_| buf.try_reserve_exact(min_additional))
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::OutOfMemory,
                        "input too large to buffer",
                    )
                })?;
        }
        let spare = buf.capacity() - start;
        let want = std::cmp::min(CHUNK, std::cmp::min(remaining, spare));
        buf.resize(start + want, 0);
        let n = match reader.read(&mut buf[start..]) {
            Ok(n) => n,
            // Retry a signal that landed mid-read, for parity with the
            // `read_to_end` this loop replaced (CPython installs handlers
            // without SA_RESTART, so EINTR reaches us). Real io errors return.
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                buf.truncate(start);
                continue;
            }
            Err(e) => return Err(e),
        };
        buf.truncate(start + n);
        if n == 0 {
            return Ok((buf, false));
        }
    }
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
/// metered lane (anydoc/office_oxide/html/msg) in either the newline-trimmed
/// head or the untrimmed prefix always returns `DEFAULT_ANYDOC_INPUT_LIMIT`;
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
            Engine::OfficeOxide | Engine::Anydoc | Engine::Html2Md | Engine::Msg => {
                ProvisionalLane::Metered
            }
        })
    })
}

/// The geometry surface's pre-read capability probe: the
/// [`anydoc_capability_refusal`] the `backend="anydoc"` call will raise,
/// resolved as far as the format resolves WITHOUT the authoritative
/// (whole-document) read — an explicit `format=` decides alone, then the
/// content markers in `bytes` (the `data=` lane's own bytes; the `path=`
/// lane's bounded 64 KiB sniff prefix), then the name hint's extension.
///
/// - `Err(refusal)`: the probed format is on a row anydoc cannot serve
///   (the pdf row, the office row — the refusal names the container, so
///   an OLE workbook says `xls`). The binding raises it after the capability
///   probe and before the authoritative read: the eight PDF-only siblings'
///   exact ordering, which this surface could not keep while its refusal
///   needed a resolved format. (§6's resolve-first clause is why the
///   probe cannot fire on an unresolvable prefix — a refusal cannot name
///   a format it has not resolved.)
/// - `Ok(None)`: the probe could not resolve the format, or has only an
///   extension answer for a ZIP whose directory lies beyond the prefix and
///   could not be read either. The core's authoritative `resolve` — on the
///   real bytes, post-read — stays the only truth; whatever refusal fires
///   there fires then.
/// - `Ok(Some(kind))`: resolved, and the row serves this backend.
///
pub fn probe_geometry_capability(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
) -> Result<Option<Kind>, DocumentError> {
    probe_geometry_capability_with_container(bytes, name_hint, format, backend, None)
}

/// Container-aware twin of [`probe_geometry_capability`] for the payload's
/// retained-file probe. `container` is the kind a ZIP container's own
/// directory named when the file extends past the prefix
/// ([`sniff_late_zip_container`]): the authority over either an extension-only
/// answer or a footer belonging to an embedded archive in that prefix.
#[doc(hidden)]
pub fn probe_geometry_capability_with_container(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    container: Option<Kind>,
) -> Result<Option<Kind>, DocumentError> {
    match probe_resolved_kind(bytes, name_hint, format, container) {
        Some(kind) => geometry_engine(kind, backend, bytes).map(|_| Some(kind)),
        None => Ok(None),
    }
}

/// The shared resolution body of the two capability probes
/// ([`probe_geometry_capability`], [`probe_structure_capability`]): an outer
/// ZIP container's answer wins whenever supplied, because a bounded prefix can
/// contain an embedded archive's footer; otherwise the prefix's authoritative
/// content, explicit format, or extension answer applies. `None` = nothing
/// resolved, so the probe defers to the core's whole-document resolve.
fn probe_resolved_kind(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    container: Option<Kind>,
) -> Option<Kind> {
    let zip_prefix = bytes.starts_with(&ZIP_LOCAL_HEADER_SIG);
    if zip_prefix
        && format.is_none()
        && let Some(kind) = container
    {
        // A footer in a bounded prefix may belong to an embedded archive;
        // the outer container's own directory is the stronger authority.
        return Some(kind);
    }
    match resolve_with_authority(bytes, name_hint, format) {
        Ok((kind, true)) => Some(kind),
        // Only the extension answered, and the extension is what a misleading
        // suffix gets wrong: a ZIP's own directory is the authority there, and
        // without it the capability decision still defers to the full read.
        Ok((_, false)) if zip_prefix => container,
        Ok((kind, false)) => Some(kind),
        Err(_) if zip_prefix => container,
        Err(_) => None,
    }
}

/// The geometry surface's provisional read ceiling —
/// [`provisional_read_ceiling`] keyed on the GEOMETRY capability table
/// ([`geometry_engine`]), not the conversion routing table, because the
/// two meter different lanes: the office leg amplifies its container into
/// resident memory, and the msg row must bound OLE sniffing even though no
/// geometry engine runs, so those rows — and, when `format` is `None`,
/// prefixes opening with OLE2 container signatures or ZIP signatures that do
/// not resolve to a ZIP-backed non-`msg` no-geometry row (such as a container
/// renamed `.pdf` or `.html`) — use the 32 MiB default (taking strict
/// precedence if resolved in either the newline-trimmed head or the untrimmed
/// prefix). The pdf row (pdf_oxide's own limits govern) and the other
/// no-geometry rows resolved from the supplied prefix carry NO default ceiling:
/// an unbounded-prefix 40 MiB HTML or resolved ODT is answered `[None]`, not
/// refused, on this surface (the parity the conversion table's ceiling broke).
/// The container-aware twin extends that parity to a ZIP whose directory lies
/// past the prefix. An explicit `max_bytes` still binds everywhere, pre-read —
/// this function is only consulted under `None`. An unresolvable prefix meters
/// — the safe direction (the office leg's post-read default still binds if the
/// full bytes resolve there), the conversion twin's own bias.
///
pub fn provisional_geometry_read_ceiling(
    prefix: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    fallback: usize,
) -> usize {
    provisional_geometry_read_ceiling_with_container(
        prefix, name_hint, format, backend, fallback, None,
    )
}

/// Container-aware twin of [`provisional_geometry_read_ceiling`] for the
/// payload's retained-file read. `container` is the ZIP kind the file's own
/// directory named when the file extends past the prefix
/// ([`sniff_late_zip_container`]). It outranks the prefix under `format=None`:
/// the prefix may offer only the file's extension, or a complete footer from an
/// embedded archive rather than the outer package. Without it the ZIP signature
/// rule above has to assume the metered direction, which refuses a valid 40 MiB
/// `.pdf`-named ODT during the read.
#[doc(hidden)]
pub fn provisional_geometry_read_ceiling_with_container(
    prefix: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    fallback: usize,
    container: Option<Kind>,
) -> usize {
    resolve_provisional_ceiling(prefix, fallback, |bytes| {
        if format.is_none() {
            if let Some(kind) = container {
                return geometry_provisional_lane(bytes, kind, backend);
            }
            if has_metered_container_signature(bytes) {
                // Every supported OLE format (`doc`/`xls`/`ppt`/`msg`) is metered
                // on the geometry spine, as are ZIP office containers and
                // containers mislabeled with non-ZIP extensions (such as `.pdf` or
                // `.html`). Only ZIP packages resolving to a ZIP-backed non-`msg`
                // no-geometry row (`geometry_engine == Ok(None)`: ODT/ODS/ODP/EPUB)
                // stay unmetered so large packages whose central directory sits
                // past the sniff prefix preserve `path=`/`data=` parity.
                if bytes.starts_with(&ZIP_LOCAL_HEADER_SIG)
                    && resolve(bytes, name_hint, None).is_ok_and(|kind| {
                        kind.is_zip_container()
                            && kind != Kind::Msg
                            && matches!(geometry_engine(kind, backend, bytes), Ok(None))
                    })
                {
                    return Some(ProvisionalLane::Unmetered);
                }
                return Some(ProvisionalLane::Metered);
            }
        }
        let kind = resolve(bytes, name_hint, format).ok()?;
        geometry_provisional_lane(bytes, kind, backend)
    })
}

/// One resolved kind's provisional lane on the geometry spine: the capability
/// table's own answer, `Msg` carved out explicitly because that row runs no
/// geometry engine yet must bound its OLE sniffing.
fn geometry_provisional_lane(
    bytes: &[u8],
    kind: Kind,
    backend: Backend,
) -> Option<ProvisionalLane> {
    if kind == Kind::Msg {
        return Some(ProvisionalLane::Metered);
    }
    match geometry_engine(kind, backend, bytes) {
        Ok(Some(Engine::OfficeOxide)) => Some(ProvisionalLane::Metered),
        Ok(Some(Engine::PdfOxide) | None) => Some(ProvisionalLane::Unmetered),
        // `geometry_engine` only returns `PdfOxide`, `OfficeOxide`, `None`,
        // or `Err(_)`; any other engine lane is unreachable and fails safe.
        Ok(Some(_)) => Some(ProvisionalLane::Metered),
        Err(_) => match geometry_engine(kind, Backend::Auto, bytes) {
            // Under `Backend::Anydoc`, office formats return a capability
            // refusal from `geometry_engine`; keep the office family
            // metered so a newline-trimmed head falling back to a
            // no-geometry extension never overrides an office prefix.
            Ok(Some(Engine::OfficeOxide)) => Some(ProvisionalLane::Metered),
            _ => None,
        },
    }
}

/// Whether an explicit format NAME lands on the geometry table's
/// no-geometry row (the format-determined single `[None]` answer): the
/// binding layer's no-read door's predicate. When the caller named the
/// format, the core's `resolve` short-circuits on the name and the
/// geometry table runs no engine on this row — so the bytes can be
/// consulted by nobody, and the file need not be read at all. Keyed on
/// the table itself, never a second spelling of its row.
pub fn is_no_geometry_format(name: &str) -> bool {
    Kind::from_name(name)
        .is_some_and(|kind| geometry_engine(kind, Backend::Auto, &[]).ok() == Some(None))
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

/// The content-marker sniffer: binary signatures first (with ZIP packages
/// inspected through a bounded metadata-only preflight so sniffing can never
/// materialize unbounded archive entries or inflate large payloads), then the
/// HTML document marker, then the CSV delimiter heuristic.
fn sniff_kind(bytes: &[u8]) -> Option<Kind> {
    if bytes.starts_with(&ZIP_LOCAL_HEADER_SIG) {
        return sniff_zip_bounded(bytes);
    }
    // anydoc's Office detector opens OLE directories with plain
    // `CompoundFile::open`, which materializes every entry. Apply the msg
    // engine's pre-open cap before that call as well as before its own open.
    if is_ole_container(bytes) && msg_impl::check_ole_directory(bytes).is_err() {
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
    if is_ole_container(bytes) && msg_impl::is_msg_ole(bytes) {
        return Some(Kind::Msg);
    }
    if looks_like_html(bytes) {
        return Some(Kind::Html);
    }
    looks_like_csv(bytes).then_some(Kind::Csv)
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
/// [`looks_like_csv`]: bounds UTF-8 validation and delimiter counting to O(1)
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
fn looks_like_csv(bytes: &[u8]) -> bool {
    let truncated = bytes.len() > SNIFF_PREFIX_BYTES;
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

/// The oxide lane's decompression audit, run on every office container
/// before [`office_oxide::Document::from_reader`] sees it: refuse a zip
/// whose parts inflate past [`OXIDE_MAX_TOTAL_DECOMPRESSED`] in total.
/// Two stages, both over the container's own zip central directory
/// (parsed here, not through the `zip` crate: it is in the lock only as
/// anydoc's and office_oxide's transitive, and the audit needs exactly
/// four record layouts, not an archive API):
///
/// 1. the **declared pass** sums every entry's declared uncompressed size
///    and refuses past the ceiling without inflating a byte: an honest
///    multi-part container over the seam's 512 MiB ceiling (e.g. 600 MiB
///    declared across two 300 MiB parts, under office_oxide 0.1.17's own
///    512 MiB per-part cap and 2 GiB package-wide account) is refused
///    here sub-ms before parsing;
/// 2. the **actual pass** does not trust those declared sizes (they are
///    attacker-controlled; while office_oxide 0.1.17 enforces per-part
///    and inflate-ratio caps plus a 2 GiB package-wide account, tors
///    independently enforces its stricter 512 MiB total ceiling before
///    parsing): it re-inflates every part itself, each under a hard
///    `take(remaining + 1)` where `remaining` is what the earlier parts
///    left of the ceiling, counts the bytes through a 64 KiB scratch
///    (nothing is ever materialized at part size), and refuses when the
///    running sum passes the ceiling. office_oxide reads a subset of the
///    entries audited here, so a container this audit passes cannot hand
///    it more than the ceiling of inflated bytes in total.
///
/// The audit reads the exact spans the reader will: data located through
/// each entry's LOCAL header (whose name/extra lengths can differ from
/// the central record's), sized by the central directory's compressed
/// size, rebased by the same prepend delta the reader computes (its
/// search for the first central-directory signature). The directory
/// resolution mirrors the reader's own ladder field for field,
/// including the two places where the zip 8.6 reader's field choice is
/// not what a spec reading would suggest: it counts records from the
/// EOCD's on-this-disk field (not the total-entries field, whose only
/// reader-visible roles are the empty-archive early accept and the
/// zip64 sentinel trigger), and a zip64 locator that parses puts the
/// candidate on a hard zip64 branch with no zip32 fallback. Both were
/// measured as live bypass shapes before this mirror existed: an EOCD
/// declaring 1 total entry against 5 on-this-disk, and one declaring 0
/// total against 2 with the directory planted after the EOCD, each
/// passed the audit while the engine inflated 600 MiB at ~2.1 GiB peak
/// RSS from a ~600 KiB input (2026-09-16). Where the audit's model and
/// the reader's acceptance can still part ways (a known extra field
/// whose content parser rejects a record is the residual family), the
/// union closes it: every end-of-directory candidate that resolves has
/// its records audited, not just the one the reader would pick, so a
/// reader that falls back to an earlier signature lands on records the
/// audit has already bounded. Anything the directory parse cannot
/// resolve is refused, never skipped: a container the reader can open
/// while the audit cannot is precisely the shape that must fail closed.
/// Legacy OLE containers (doc/xls/ppt) have no zip directory:
/// office_oxide reads them through its own CFB reader, whose sector
/// addressing is bounded by the input length.
fn audit_oxide_container(bytes: &[u8]) -> Result<(), DocumentError> {
    audit_oxide_container_within(bytes, OXIDE_MAX_TOTAL_DECOMPRESSED)
}

/// [`audit_oxide_container`] against an explicit total-inflate ceiling.
/// Production always passes [`OXIDE_MAX_TOTAL_DECOMPRESSED`]; the tests
/// drive fixture-scale ceilings so the remaining-budget arithmetic runs
/// over real containers instead of 512 MiB of inflated bytes.
fn audit_oxide_container_within(bytes: &[u8], ceiling: u64) -> Result<(), DocumentError> {
    if is_ole_container(bytes) {
        return Ok(());
    }
    let Some(parts) = zip_parts(bytes)? else {
        return Ok(());
    };
    // Stage 1: declared sizes. One number, attacker-supplied, so the pass
    // is a cheap pre-filter (sub-ms), not the bound.
    let mut declared_total: u64 = 0;
    for part in &parts {
        declared_total = declared_total.saturating_add(part.uncompressed_size);
        if declared_total > ceiling {
            return Err(Convert(format!(
                "office_oxide: decompression limit exceeded: part '{}' declares {} uncompressed \
                 bytes ({} across all parts), over this lane's {}-byte total ceiling across all \
                 parts of one container (stricter than office_oxide's 2 GiB package-wide account)",
                String::from_utf8_lossy(part.name),
                part.uncompressed_size,
                declared_total,
                ceiling,
            )));
        }
    }
    // Stage 2: the inflated bytes themselves, the bound the declared sizes
    // cannot give. Each part inflates only up to the budget the earlier
    // parts left (`remaining + 1` bytes, the one byte past the ceiling that
    // proves the breach), so the work here is bounded by the ceiling rather
    // than by parts × per-part cap.
    let mut inflated_total: u64 = 0;
    for part in &parts {
        let remaining = ceiling.saturating_sub(inflated_total);
        inflated_total =
            inflated_total.saturating_add(part_inflated_bytes(bytes, part, remaining)?);
        if inflated_total > ceiling {
            return Err(Convert(format!(
                "office_oxide: decompression limit exceeded: the container's parts inflate past \
                 this lane's {}-byte ceiling across all parts while their declared sizes sum to \
                 only {} (a declared size does not bound what a part inflates to)",
                ceiling, declared_total,
            )));
        }
    }
    Ok(())
}

/// One central-directory entry, the fields the audit and bounded sniffer
/// consume. `name` borrows directly from the archive bytes (decoded lossily
/// only on error paths); `header_start` is the LOCAL header's position after
/// the prepend rebase.
struct ZipPart<'a> {
    name: &'a [u8],
    method: u16,
    encrypted: bool,
    compressed_size: u64,
    uncompressed_size: u64,
    header_start: u64,
}

/// Per-`(base, delta)` memo for EOCD resolution: remembers the largest record
/// count already fully parsed (so duplicate/subsumed EOCD records skip in
/// O(1) without re-walking or amplifying memory) and the earliest 1-based
/// record index where parsing failed (so identical failing candidates skip in
/// O(1)).
#[derive(Default)]
struct DirState {
    parsed_max: u64,
    failed_at: Option<u64>,
}

/// Cumulative central-directory record walk ceiling across distinct EOCD
/// candidates: every physical record occupies at least 46 bytes, so legitimate
/// containers (even with embedded archives stored inside them) fit within
/// 1x `bytes.len() / 46`; 2x with a 1,024-record floor leaves headroom for a
/// genuine fallback candidate while refusing O(K × R) overlapping or
/// varying-delta amplification fail-closed.
fn max_audited_cd_records(len: usize) -> u64 {
    ((len / 46) as u64).saturating_mul(2).max(1024)
}

/// Every distinct central-directory entry the reader could resolve, or `None`
/// when the bytes carry no end-of-central-directory signature at all (not a
/// zip: office_oxide's own error paths stand, and they cannot inflate
/// anything). Zip signatures that never resolve to a valid directory are
/// an `Err`: the reader's directory search (its retry ladder, prepend
/// handling, zip64 fallbacks) accepts strictly more shapes than this
/// parse, and a container it can open while the audit cannot is the
/// evasion shape. Candidates are tried last-first, the reader's own
/// backward order, but not first-wins: the records of EVERY candidate
/// that resolves (under [`resolve_eocd`], the reader's own acceptance
/// rules) are unioned and deduplicated by `(cd_record_offset, delta)` so
/// duplicated EOCD records cannot amplify memory (`O(K × R)`) or re-inflate
/// the same central-directory record twice, while two distinct records in one
/// directory sharing a single local header keep distinct offsets and are both
/// audited. Cumulative record walks across non-subsumed candidates are bounded
/// by [`max_audited_cd_records`] and fail closed if exceeded.
fn zip_parts(bytes: &[u8]) -> Result<Option<Vec<ZipPart<'_>>>, DocumentError> {
    zip_parts_with_index(EocdScanIndex::new(bytes, 0))
}

fn zip_parts_with_index<'a>(
    mut index: EocdScanIndex<'a>,
) -> Result<Option<Vec<ZipPart<'a>>>, DocumentError> {
    let bytes = index.bytes;
    let unauditable = |why: &str| {
        Convert(format!(
            "office_oxide: the container's zip directory did not parse under this lane's \
             decompression audit: {why}"
        ))
    };
    let max_total_records = max_audited_cd_records(bytes.len());
    let mut walked_records: u64 = 0;
    let mut saw_signature = false;
    let mut resolved_any = false;
    let mut union: Vec<ZipPart<'_>> = Vec::new();
    let mut seen_dirs: HashMap<(usize, u64), DirState> = HashMap::new();
    let mut seen_parts: HashSet<(usize, u64)> = HashSet::new();
    let mut scratch: Vec<(usize, ZipPart<'_>)> = Vec::new();
    // Candidates by backward scan on the signature's last byte (the rare
    // one: memchr's search over the reader's own whole-file range);
    // `probe` shrinks past each hit so earlier signatures surface next.
    let mut probe = bytes.len();
    while let Some(hit) = memchr::memrchr(0x06, &bytes[..probe]) {
        probe = hit;
        let Some(pos) = hit.checked_sub(3) else { break };
        if !bytes[pos..=hit].starts_with(&ZIP_EOCD_SIG) {
            continue;
        }
        saw_signature = true;
        let Some(found) = (match resolve_eocd(&mut index, pos) {
            Ok(found) => found,
            Err(EocdIndexError::LimitExceeded) => {
                return Err(unauditable(
                    "end-of-directory candidates exceed this lane's signature-index budget",
                ));
            }
            Err(EocdIndexError::OutOfMemory) => {
                return Err(unauditable(
                    "insufficient memory to build this lane's end-of-directory signature index",
                ));
            }
        }) else {
            // The reader rejects this candidate (its disks, its comment,
            // its zip64 follow-ups) and tries an earlier signature: so
            // does this scan. Rejection is never silent acceptance of the
            // remaining bytes; the union below still covers every earlier
            // candidate that resolves.
            continue;
        };
        let ResolvedEocd {
            records,
            base,
            delta,
        } = found;
        if records == 0 {
            // An empty directory contributes nothing; the reader's own
            // missing-part error stands for the candidate it picks.
            resolved_any = true;
            continue;
        }
        let Some(base) = usize::try_from(base).ok() else {
            continue;
        };
        // A record needs at least its 46 fixed bytes: an entry count the
        // span between the directory's first record and the end of file
        // cannot physically hold is forged, and walking it is waste (the
        // reader's own sequential walk would die the same way, rejecting
        // the candidate).
        if records.saturating_mul(46) > bytes.len().saturating_sub(base) as u64 {
            continue;
        }
        if let Some(state) = seen_dirs.get(&(base, delta)) {
            if records <= state.parsed_max {
                resolved_any = true;
                continue;
            }
            if state.failed_at.is_some_and(|at| records >= at) {
                continue;
            }
        }
        scratch.clear();
        let mut at = base;
        let mut failed_at: Option<u64> = None;
        for idx in 0..records {
            walked_records = walked_records.saturating_add(1);
            if walked_records > max_total_records {
                return Err(unauditable(
                    "end-of-directory candidates exceed this lane's central-directory audit budget",
                ));
            }
            match parse_cd_record(bytes, at, bytes.len(), delta) {
                Some((next, part)) => {
                    scratch.push((at, part));
                    at = next;
                }
                None => {
                    failed_at = Some(idx + 1);
                    break;
                }
            }
        }
        let state = seen_dirs.entry((base, delta)).or_default();
        if let Some(at_idx) = failed_at {
            state.failed_at = Some(state.failed_at.map_or(at_idx, |prev| prev.min(at_idx)));
            continue;
        }
        // Only a candidate whose records fully parse counts as resolved:
        // one whose walk dies mid-record is a candidate the reader's own
        // walk rejects the same way, so neither side ever reads a partial
        // take.
        state.parsed_max = state.parsed_max.max(records);
        resolved_any = true;
        for (record_offset, part) in scratch.drain(..) {
            if seen_parts.insert((record_offset, delta)) {
                union.push(part);
            }
        }
    }
    if !saw_signature {
        return Ok(None);
    }
    if resolved_any {
        Ok(Some(union))
    } else {
        Err(unauditable(
            "no end-of-directory candidate resolved to a central directory",
        ))
    }
}

/// The bytes one ZIP directory walk may read, with the offset those bytes sit
/// at in the input they came from.
///
/// The whole-input callers ([`zip_parts`], [`sniff_zip_bounded`]) pass the
/// input itself at base zero, so a declared archive offset is already its own
/// buffer index. [`sniff_late_zip_container`] passes a bounded TAIL window of
/// a file whose central directory lies past the sniff prefix: `base` is that
/// window's offset, so a declared offset translates into the window with one
/// subtraction, and a container whose directory starts BEFORE the window is a
/// candidate this walk cannot see (nothing resolves there: the safe
/// direction, since an unresolved container keeps the conservative ceiling).
struct ZipWindow<'a> {
    bytes: &'a [u8],
    base: u64,
}

impl<'a> ZipWindow<'a> {
    /// The whole input, at base zero.
    fn whole(bytes: &'a [u8]) -> Self {
        Self { bytes, base: 0 }
    }
}

/// Match `zip::ZipArchive`'s first-accepting EOCD resolution under strict
/// entry-count and record-walk bounds so sniffing never materializes an
/// unbounded directory table.
fn first_eocd_zip_parts(window: ZipWindow<'_>) -> Option<Vec<ZipPart<'_>>> {
    first_eocd_zip_parts_with_index(EocdScanIndex::new(window.bytes, window.base))
}

fn first_eocd_zip_parts_with_index<'a>(mut index: EocdScanIndex<'a>) -> Option<Vec<ZipPart<'a>>> {
    const SNIFF_MAX_ZIP_ENTRIES: u64 = 100_000;
    let bytes = index.bytes;
    let max_total_records = max_audited_cd_records(bytes.len());
    let mut walked_records: u64 = 0;
    let mut seen_dirs: HashMap<(usize, u64), DirState> = HashMap::new();
    let mut scratch: Vec<ZipPart<'_>> = Vec::new();
    let mut probe = bytes.len();
    while let Some(hit) = memchr::memrchr(0x06, &bytes[..probe]) {
        probe = hit;
        let Some(pos) = hit.checked_sub(3) else { break };
        if !bytes[pos..=hit].starts_with(&ZIP_EOCD_SIG) {
            continue;
        }
        let Some(ResolvedEocd {
            records,
            base,
            delta,
        }) = (match resolve_eocd(&mut index, pos) {
            Ok(found) => found,
            Err(_) => return None,
        })
        else {
            continue;
        };
        if records == 0 {
            return Some(Vec::new());
        }
        if records > SNIFF_MAX_ZIP_ENTRIES {
            return None;
        }
        let Some(base) = usize::try_from(base).ok() else {
            continue;
        };
        if records.saturating_mul(46) > bytes.len().saturating_sub(base) as u64 {
            continue;
        }
        if seen_dirs
            .get(&(base, delta))
            .is_some_and(|state| state.failed_at.is_some_and(|at| records >= at))
        {
            continue;
        }
        scratch.clear();
        let mut at = base;
        let mut failed_at: Option<u64> = None;
        for idx in 0..records {
            walked_records = walked_records.saturating_add(1);
            if walked_records > max_total_records {
                return None;
            }
            match parse_cd_record(bytes, at, bytes.len(), delta) {
                Some((next, part)) => {
                    scratch.push(part);
                    at = next;
                }
                None => {
                    failed_at = Some(idx + 1);
                    break;
                }
            }
        }
        if let Some(at_idx) = failed_at {
            let state = seen_dirs.entry((base, delta)).or_default();
            state.failed_at = Some(state.failed_at.map_or(at_idx, |prev| prev.min(at_idx)));
            continue;
        }
        return Some(scratch);
    }
    None
}

/// Bounded ZIP format sniffer: walks the whole input's directory and
/// classifies it with [`sniff_zip_parts`].
fn sniff_zip_bounded(bytes: &[u8]) -> Option<Kind> {
    let parts = first_eocd_zip_parts(ZipWindow::whole(bytes))?;
    sniff_zip_parts(&parts, |part, cap| read_zip_part_bounded(bytes, part, cap))
}

/// The most of a file's tail [`sniff_late_zip_container`] materializes: room
/// for the end-of-directory record (22 bytes plus its 64 KiB comment bound) and
/// a central directory naming roughly twenty thousand entries at 46 fixed bytes
/// each. A container whose directory is larger than this is not resolved here:
/// its answer stays whatever the prefix gave, the conservative ceiling exactly
/// as before this reader existed.
const LATE_ZIP_WINDOW_BYTES: usize = 1024 * 1024;

/// Resolve a ZIP container that a bounded prefix cannot: its central directory
/// (and with it the `mimetype`/OPC metadata that names the format) lies past
/// the sniff prefix, so the prefix has nothing but the file's extension to
/// offer, and the extension is exactly what a misleading suffix gets wrong.
///
/// Reads only the container's bounded tail window and its small package
/// metadata parts, through the same directory walk ([`first_eocd_zip_parts`])
/// and classifier ([`sniff_zip_parts`]) the whole-input sniff uses, so there is
/// one ZIP resolver and one classification rule in the tree. The `zip` crate's
/// own directory reader is deliberately not used here either: it materializes
/// every record with no cap, which is the amplification these bounds exist to
/// stop. `file`'s cursor is left where it was found: the authoritative read
/// splices from it.
///
/// `None` when nothing needs resolving (an explicit `format=` decides, the
/// prefix is not a ZIP container, or the prefix already covers the whole
/// input) and when the container's own directory does not resolve within the
/// window. A marker found in a non-whole prefix is not sufficient: it may
/// belong to an embedded archive rather than the outer package.
///
/// Both callers are the read's own decisions: the capability probe (so a
/// refused row is refused before the read) and the provisional ceiling (so a
/// ZIP-backed no-geometry row keeps its unmetered lane). Content beats a
/// suffix either way: a `.pdf`-named ODT package is answered, and read, by its
/// real row.
pub fn sniff_late_zip_container(
    file: &mut std::fs::File,
    len: u64,
    prefix: &[u8],
    format: Option<&str>,
) -> std::io::Result<Option<Kind>> {
    use std::io::{Seek, SeekFrom};
    if !zip_prefix_may_be_late(prefix, len, format) {
        return Ok(None);
    }
    let saved = file.stream_position()?;
    let resolved = read_late_zip_container(file, len);
    // Restored before the outcome is returned, error or not: the caller's
    // read continues from this cursor, so a cursor left anywhere else would
    // splice the document from the wrong offset.
    file.seek(SeekFrom::Start(saved))?;
    resolved
}

/// Whether a ZIP prefix can be only an inner/early view of a larger file.
/// A complete embedded archive's footer is not authoritative for the outer
/// package when more bytes follow the prefix. Explicit formats and a prefix
/// that already covers the whole input need no late-directory lookup.
#[doc(hidden)]
pub fn zip_prefix_may_be_late(prefix: &[u8], len: u64, format: Option<&str>) -> bool {
    format.is_none() && len > prefix.len() as u64 && prefix.starts_with(&ZIP_LOCAL_HEADER_SIG)
}

/// The resident-byte twin of [`sniff_late_zip_container`]. Only the bounded
/// tail directory and its capped metadata parts are inspected; the full input
/// is never scanned by the probe. The part reader uses the whole slice solely
/// to address local headers named by that directory.
#[doc(hidden)]
pub fn sniff_late_zip_bytes(bytes: &[u8], prefix: &[u8], format: Option<&str>) -> Option<Kind> {
    if !zip_prefix_may_be_late(prefix, bytes.len() as u64, format) {
        return None;
    }
    let window = bytes.len().min(LATE_ZIP_WINDOW_BYTES);
    let base = bytes.len() - window;
    let parts = first_eocd_zip_parts(ZipWindow {
        bytes: &bytes[base..],
        base: base as u64,
    })?;
    sniff_zip_parts(&parts, |part, cap| read_zip_part_bounded(bytes, part, cap))
}

/// [`sniff_late_zip_container`]'s read: the bounded tail window, its directory
/// walk, and the metadata parts read back through the file.
fn read_late_zip_container(file: &mut std::fs::File, len: u64) -> std::io::Result<Option<Kind>> {
    use std::io::{Seek, SeekFrom};
    // The cast is lossless: `min` bounds the length by the window constant.
    let window = len.min(LATE_ZIP_WINDOW_BYTES as u64) as usize;
    let base = len - window as u64;
    file.seek(SeekFrom::Start(base))?;
    let (tail, over) = read_bounded_into(&mut *file, Vec::new(), window)?;
    if over {
        // The file grew past the length this read was anchored to, so the
        // window no longer ends at EOF and the walk's end-of-file rules do not
        // hold: nothing resolves, and the ceiling keeps its conservative
        // answer.
        return Ok(None);
    }
    let Some(parts) = first_eocd_zip_parts(ZipWindow { bytes: &tail, base }) else {
        return Ok(None);
    };
    Ok(sniff_zip_parts(&parts, |part, cap| {
        read_zip_part_from_file(&mut *file, part, cap)
    }))
}

/// The classification half of the bounded ZIP sniffer, over one walked
/// directory: inspects only the small package metadata
/// entries (`mimetype`, `_rels/.rels`, `[Content_Types].xml`,
/// `META-INF/manifest.xml`) under tight per-part decompression caps, assembles
/// a minimal stored-only ZIP from those bounded bytes plus zero-byte
/// conventional-path presence markers, and delegates classification to
/// `anydoc::Format::from_bytes`. Guarantees sniffing never inflates large
/// document payloads or zip bombs into memory while preserving anydoc's full
/// OPC/ODF/EPUB classification rules. `read_part` supplies one part's bytes
/// under a cap: the in-memory lane slices the input the directory came from,
/// the late-container lane seeks the file.
fn sniff_zip_parts(
    parts: &[ZipPart<'_>],
    mut read_part: impl FnMut(&ZipPart<'_>, usize) -> BoundedPart,
) -> Option<Kind> {
    const SNIFF_MIMETYPE_CAP: usize = 4 * 1024;
    const SNIFF_RELS_CAP: usize = 512 * 1024;
    const SNIFF_XML_CAP: usize = 2 * 1024 * 1024;
    const SNIFF_FALLBACK_PART_CAP: usize = 256 * 1024;
    const SNIFF_FALLBACK_MAX_PARTS: usize = 8;
    const SNIFF_FALLBACK_TOTAL_CAP: usize = 2 * 1024 * 1024;
    const CONVENTIONAL_PATHS: [&[u8]; 5] = [
        b"word/document.xml",
        b"ppt/presentation.xml",
        b"xl/workbook.xml",
        b"xl/workbook.bin",
        b"META-INF/container.xml",
    ];

    // Match `zip::ZipArchive::index_for_name`'s last-entry-wins HashMap order.
    let find_part = |name: &[u8]| parts.iter().rev().find(|part| part.name == name);

    if let Some(mime_part) = find_part(b"mimetype") {
        match read_part(mime_part, SNIFF_MIMETYPE_CAP) {
            BoundedPart::Ok(data) => {
                let mini = build_stored_zip(&[(b"mimetype", data.as_slice())]);
                return Format::from_bytes(&mini).map(Kind::from_anydoc);
            }
            BoundedPart::ExceedsCap => return None,
            BoundedPart::Unreadable => {}
        }
    }

    let mut owned_entries: Vec<(&[u8], Vec<u8>)> = Vec::new();
    let mut has_rels = false;
    for &(name, cap) in &[
        (b"_rels/.rels".as_slice(), SNIFF_RELS_CAP),
        (b"[Content_Types].xml".as_slice(), SNIFF_XML_CAP),
        (b"META-INF/manifest.xml".as_slice(), SNIFF_XML_CAP),
    ] {
        if let Some(part) = find_part(name) {
            match read_part(part, cap) {
                BoundedPart::Ok(data) => {
                    if name == b"_rels/.rels" {
                        has_rels = true;
                    }
                    owned_entries.push((name, data));
                }
                BoundedPart::ExceedsCap => return None,
                BoundedPart::Unreadable => {}
            }
        }
    }

    let mut presence_entries: Vec<&[u8]> = Vec::new();
    for &path in &CONVENTIONAL_PATHS {
        if find_part(path).is_some() {
            presence_entries.push(path);
        }
    }

    let build_and_sniff = |owned: &[(&[u8], Vec<u8>)], present: &[&[u8]]| -> Option<Kind> {
        let mut refs: Vec<(&[u8], &[u8])> = Vec::with_capacity(owned.len() + present.len());
        for (name, data) in owned {
            refs.push((name, data.as_slice()));
        }
        for &name in present {
            refs.push((name, &[]));
        }
        if refs.is_empty() {
            return None;
        }
        let mini = build_stored_zip(&refs);
        Format::from_bytes(&mini).map(Kind::from_anydoc)
    };

    if let Some(kind) = build_and_sniff(&owned_entries, &presence_entries) {
        return Some(kind);
    }

    // Rare fallback: `_rels/.rels` pointed at a non-conventional main part
    // path whose `[Content_Types].xml` was absent or generic, so anydoc needs
    // the main part's root XML element. Include only small XML parts under a
    // tight cumulative cap so a large/hostile XML part can never amplify RSS.
    if !has_rels {
        return None;
    }
    let mut fallback_total = 0usize;
    let mut fallback_count = 0usize;
    let mut seen_names: HashSet<&[u8]> = owned_entries.iter().map(|(n, _)| *n).collect();
    for part in parts.iter().rev() {
        if fallback_count >= SNIFF_FALLBACK_MAX_PARTS || fallback_total >= SNIFF_FALLBACK_TOTAL_CAP
        {
            break;
        }
        let name = part.name;
        if name.len() > u16::MAX as usize
            || !seen_names.insert(name)
            || name.len() < 4
            || !name[name.len() - 4..].eq_ignore_ascii_case(b".xml")
        {
            continue;
        }
        let remaining = SNIFF_FALLBACK_TOTAL_CAP.saturating_sub(fallback_total);
        let cap = SNIFF_FALLBACK_PART_CAP.min(remaining);
        if let BoundedPart::Ok(data) = read_part(part, cap) {
            fallback_total += data.len();
            fallback_count += 1;
            owned_entries.push((name, data));
        }
    }
    if fallback_count == 0 {
        return None;
    }
    // Drop zero-byte placeholders for any conventional path whose real bounded
    // XML body was added above so the real entry wins cleanly.
    presence_entries.retain(|path| !owned_entries.iter().any(|(name, _)| name == path));
    build_and_sniff(&owned_entries, &presence_entries)
}

/// Assemble a minimal valid stored-only ZIP archive from bounded in-memory
/// `(name, body)` entries for `anydoc::Format::from_bytes`.
fn build_stored_zip(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let mut count: u16 = 0;
    for &(name, body) in entries {
        let Ok(name_len) = u16::try_from(name.len()) else {
            continue;
        };
        let Ok(body_len) = u32::try_from(body.len()) else {
            continue;
        };
        let Ok(local_offset) = u32::try_from(out.len()) else {
            break;
        };
        let Some(next_count) = count.checked_add(1) else {
            break;
        };
        count = next_count;

        let mut crc = flate2::Crc::new();
        crc.update(body);
        let checksum = crc.sum();

        // Local file header (30 bytes + name + stored body).
        out.extend_from_slice(&ZIP_LOCAL_HEADER_SIG);
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method = stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&checksum.to_le_bytes());
        out.extend_from_slice(&body_len.to_le_bytes()); // compressed size
        out.extend_from_slice(&body_len.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name);
        out.extend_from_slice(body);

        // Central directory record (46 bytes + name).
        central.extend_from_slice(&ZIP_CENTRAL_SIG);
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0u16.to_le_bytes()); // flags
        central.extend_from_slice(&0u16.to_le_bytes()); // method = stored
        central.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central.extend_from_slice(&checksum.to_le_bytes());
        central.extend_from_slice(&body_len.to_le_bytes());
        central.extend_from_slice(&body_len.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra len
        central.extend_from_slice(&0u16.to_le_bytes()); // comment len
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);

    // End of central directory record (22 bytes).
    out.extend_from_slice(&ZIP_EOCD_SIG);
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // disk with cd
    out.extend_from_slice(&count.to_le_bytes()); // entries on this disk
    out.extend_from_slice(&count.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

/// One end-of-directory candidate, resolved the way the reader resolves
/// it: `None` (from [`resolve_eocd`]) is a candidate the reader itself
/// rejects (and so retries an earlier signature; this scan does the
/// same), and the struct carries the three numbers the reader's
/// directory walk is fully determined by: how many records it reads,
/// where the first one sits, and the prepend delta it adds to every
/// record's local-header offset.
struct ResolvedEocd {
    records: u64,
    base: u64,
    delta: u64,
}

const CENTRAL_SIG_STRIDE: usize = 1024;
const MAX_CENTRAL_INDEX_ENTRIES: usize = 262_144; // 2 MiB of usize on 64-bit
const MAX_ZIP64_INDEX_ENTRIES: usize = 65_536;

/// Budget or allocation failure while constructing a bounded [`EocdScanIndex`]
/// fallback table. Callers fail closed ([`zip_parts`] returns an unauditable
/// error; [`first_eocd_zip_parts`] returns `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EocdIndexError {
    OutOfMemory,
    LimitExceeded,
}

/// Request-local bounded lazy signature index: one per [`zip_parts`] /
/// [`first_eocd_zip_parts`] call, shared by every end-of-directory
/// candidate that call resolves.
///
/// Every candidate asks the buffer the same two questions — where the
/// central directory's records start, and which zip64 end record a locator
/// names — and answering either by rescanning the whole buffer per
/// candidate made a signature-flooded archive Theta(K x N).
///
/// Both lookups stay zero-allocation while their cumulative direct SIMD
/// scans remain below `bytes.len()`, so normal ZIP32/ZIP64 archives,
/// single-prepended archives, single-decoy inputs, and dense-hit multi-decoy
/// inputs allocate nothing. Only once direct scans spend `bytes.len()` bytes
/// does a lookup build its bounded fallback index once in O(N) time with
/// fallible allocation:
/// - ZIP32 fallback (`sparse_central_sigs`): stride-spaced central-signature
///   offsets hard-capped at `MAX_CENTRAL_INDEX_ENTRIES` (<= 2 MiB entry payload
///   on 64-bit), answering every query exactly in O(log M + stride) time.
/// - ZIP64 (`zip64_first_match`): first matching record per valid ZIP64
///   locator hard-capped at `MAX_ZIP64_INDEX_ENTRIES` (~2 MiB on 64-bit),
///   answering every query in O(1) time.
struct EocdScanIndex<'a> {
    bytes: &'a [u8],
    /// The offset `bytes` sits at in the input (zero for a whole-input walk).
    /// Declared archive offsets are input-absolute, so the three sites that
    /// compare one against a buffer position subtract this first; a declared
    /// offset before `bytes` belongs to a candidate this walk cannot see.
    base: u64,
    /// Cumulative bytes scanned directly by [`Self::locate_cd_base`] before
    /// constructing `sparse_central_sigs`.
    direct_central_scan_bytes: usize,
    /// Stride-spaced `PK\x01\x02` offsets `(stride, sigs)`, ascending, hard-
    /// capped at [`MAX_CENTRAL_INDEX_ENTRIES`].
    sparse_central_sigs: Option<(usize, Vec<usize>)>,
    /// Cumulative bytes scanned directly by [`Self::first_zip64_record`]
    /// before constructing `zip64_first_match`.
    direct_zip64_scan_bytes: usize,
    /// First matching `PK\x06\x06` record offset per valid ZIP64 locator
    /// offset, hard-capped at [`MAX_ZIP64_INDEX_ENTRIES`].
    zip64_first_match: Option<HashMap<usize, usize>>,
    #[cfg(test)]
    max_zip64_entries: usize,
}

impl<'a> EocdScanIndex<'a> {
    fn new(bytes: &'a [u8], base: u64) -> Self {
        Self {
            bytes,
            base,
            direct_central_scan_bytes: 0,
            sparse_central_sigs: None,
            direct_zip64_scan_bytes: 0,
            zip64_first_match: None,
            #[cfg(test)]
            max_zip64_entries: MAX_ZIP64_INDEX_ENTRIES,
        }
    }

    fn max_zip64_entries(&self) -> usize {
        #[cfg(test)]
        {
            self.max_zip64_entries
        }
        #[cfg(not(test))]
        {
            MAX_ZIP64_INDEX_ENTRIES
        }
    }

    /// Where the central directory's records actually start. `stated` is the
    /// declared offset ALREADY translated into this walk's buffer coordinates
    /// ([`resolve_zip32`] does that subtraction). The common
    /// case is the declared offset itself, checked directly and without the
    /// table (the direct check is not bounded by `limit`: a declared offset
    /// one byte before the end record still wins here, as it always has). A
    /// prepended container (the reader's prepend handling) moved the
    /// records together, so the fallback is the reader's own move: the first
    /// central-directory signature from the declared offset up to `limit`
    /// that fits wholly before it, and every local offset shifts by the same
    /// delta.
    fn locate_cd_base(
        &mut self,
        stated: usize,
        limit: usize,
    ) -> Result<Option<usize>, EocdIndexError> {
        let sig_len = ZIP_CENTRAL_SIG.len();
        let Some(stated_end) = stated.checked_add(sig_len) else {
            return Ok(None);
        };
        let Some(head) = self.bytes.get(stated..stated_end) else {
            return Ok(None);
        };
        if head.starts_with(&ZIP_CENTRAL_SIG) {
            return Ok(Some(stated));
        }
        let Some(window) = self.bytes.get(stated..limit) else {
            return Ok(None);
        };
        if window.len() < sig_len {
            return Ok(None);
        }
        if self.sparse_central_sigs.is_none() && self.direct_central_scan_bytes < self.bytes.len() {
            return match memchr::memmem::find(window, &ZIP_CENTRAL_SIG) {
                Some(rel) => {
                    self.direct_central_scan_bytes = self
                        .direct_central_scan_bytes
                        .saturating_add(rel.saturating_add(sig_len));
                    Ok(Some(stated + rel))
                }
                None => {
                    self.direct_central_scan_bytes =
                        self.direct_central_scan_bytes.saturating_add(window.len());
                    Ok(None)
                }
            };
        }
        if self.sparse_central_sigs.is_none() {
            self.build_sparse_central_sigs()?;
        }
        let (stride, sigs) = self
            .sparse_central_sigs
            .as_ref()
            .expect("sparse_central_sigs initialized above");
        let stride = *stride;
        let idx = sigs.partition_point(|&sig| sig < stated);
        if idx > 0 {
            let prev = sigs[idx - 1];
            // Any skipped signature s in (prev, prev + stride) ends at
            // s + sig_len <= prev + stride + sig_len - 1.
            let window_end = prev
                .saturating_add(stride)
                .saturating_add(sig_len - 1)
                .min(limit);
            if stated.saturating_add(sig_len) <= window_end
                && let Some(rel) =
                    memchr::memmem::find(&self.bytes[stated..window_end], &ZIP_CENTRAL_SIG)
            {
                return Ok(Some(stated + rel));
            }
        }
        Ok(sigs
            .get(idx)
            .copied()
            .filter(|&hit| hit.saturating_add(sig_len) <= limit))
    }

    fn build_sparse_central_sigs(&mut self) -> Result<(), EocdIndexError> {
        let stride = self
            .bytes
            .len()
            .div_ceil(MAX_CENTRAL_INDEX_ENTRIES)
            .max(CENTRAL_SIG_STRIDE);
        let mut sigs: Vec<usize> = Vec::new();
        let mut pos = 0usize;
        while pos < self.bytes.len() {
            let Some(rel) = memchr::memmem::find(&self.bytes[pos..], &ZIP_CENTRAL_SIG) else {
                break;
            };
            let sig = pos + rel;
            sigs.try_reserve(1)
                .map_err(|_| EocdIndexError::OutOfMemory)?;
            sigs.push(sig);
            pos = sig.saturating_add(stride);
        }
        self.sparse_central_sigs = Some((stride, sigs));
        Ok(())
    }

    /// The first zip64 end record at or after `declared_start` before
    /// `locator` that satisfies [`zip64_record_matches_locator`] for this
    /// locator and its `locator_disk`.
    ///
    /// A record that matches here but fails its own disk/count consistency
    /// checks in [`resolve_zip64`] hard-rejects the whole candidate without
    /// continuing to later records, so storing only the first matching record
    /// per valid locator is exact.
    fn first_zip64_record(
        &mut self,
        locator: usize,
        declared_start: usize,
        locator_disk: u32,
    ) -> Result<Option<usize>, EocdIndexError> {
        if self.zip64_first_match.is_none() && self.direct_zip64_scan_bytes < self.bytes.len() {
            let Some(window) = self.bytes.get(declared_start..locator) else {
                return Ok(None);
            };
            for rel in memchr::memmem::find_iter(window, &ZIP64_EOCD_SIG) {
                let record = declared_start + rel;
                if zip64_record_matches_locator(
                    self.bytes,
                    self.base,
                    record,
                    locator,
                    locator_disk,
                ) {
                    self.direct_zip64_scan_bytes = self
                        .direct_zip64_scan_bytes
                        .saturating_add(rel.saturating_add(ZIP64_EOCD_SIG.len()));
                    return Ok(Some(record));
                }
            }
            self.direct_zip64_scan_bytes =
                self.direct_zip64_scan_bytes.saturating_add(window.len());
            return Ok(None);
        }
        if self.zip64_first_match.is_none() {
            self.build_zip64_first_match()?;
        }
        Ok(self
            .zip64_first_match
            .as_ref()
            .and_then(|map| map.get(&locator).copied()))
    }

    fn build_zip64_first_match(&mut self) -> Result<(), EocdIndexError> {
        let bytes = self.bytes;
        let base = self.base;
        let max_entries = self.max_zip64_entries();
        let mut map: HashMap<usize, usize> = HashMap::new();
        for record in memchr::memmem::find_iter(bytes, &ZIP64_EOCD_SIG) {
            let Some(record_size) = le64(bytes, record + 4) else {
                continue;
            };
            if record_size < 40 {
                continue;
            }
            let Some(expected_locator) = (record as u64)
                .checked_add(12)
                .and_then(|v| v.checked_add(record_size))
                .and_then(|v| usize::try_from(v).ok())
            else {
                continue;
            };
            if expected_locator > bytes.len() || map.contains_key(&expected_locator) {
                continue;
            }
            let Some(eocd_pos) = expected_locator.checked_add(20) else {
                continue;
            };
            let Some(ParsedEocd::Zip64 {
                locator,
                locator_disk,
                declared_start,
            }) = parse_eocd_candidate(bytes, base, eocd_pos)
            else {
                continue;
            };
            debug_assert_eq!(locator, expected_locator);
            if record < declared_start {
                continue;
            }
            if !zip64_record_matches_locator(bytes, base, record, locator, locator_disk) {
                continue;
            }
            if map.len() >= max_entries {
                return Err(EocdIndexError::LimitExceeded);
            }
            map.try_reserve(1)
                .map_err(|_| EocdIndexError::OutOfMemory)?;
            map.insert(locator, record);
        }
        self.zip64_first_match = Some(map);
        Ok(())
    }
}

/// Whether a `PK\x06\x06` record at `record` satisfies every per-position
/// acceptance check for `locator` and `locator_disk` (a failed check here
/// skips only this position and continues the forward search).
///
/// The record's own disk/count consistency (`disk != disk_with ||
/// on_this_disk > count`) is deliberately NOT checked here: those checks
/// hard-reject the entire candidate in [`resolve_zip64`].
fn zip64_record_matches_locator(
    bytes: &[u8],
    base: u64,
    record: usize,
    locator: usize,
    locator_disk: u32,
) -> bool {
    let Some(record_size) = le64(bytes, record + 4) else {
        return false;
    };
    if record_size < 40 {
        return false;
    }
    let Some(expected_locator) = (record as u64)
        .checked_add(12)
        .and_then(|v| v.checked_add(record_size))
    else {
        return false;
    };
    if expected_locator != locator as u64 {
        return false;
    }
    // The fixed 56 bytes plus any extensible tail past the 44-byte minimum
    // must fit before the end of file: the reader reads them off the
    // whole-file cursor.
    let Some(tail) = usize::try_from(record_size.saturating_sub(44)).ok() else {
        return false;
    };
    let Some(record_end) = record.checked_add(56).and_then(|end| end.checked_add(tail)) else {
        return false;
    };
    if record_end > bytes.len() {
        return false;
    }
    let Some(disk_with) = le32(bytes, record + 20) else {
        return false;
    };
    if disk_with != locator_disk {
        return false;
    }
    // The directory has to fit before the record (the record is a buffer
    // position, the declared directory offset is input-absolute).
    let Some(count) = le64(bytes, record + 32) else {
        return false;
    };
    let Some(cd_offset) = le64(bytes, record + 48) else {
        return false;
    };
    (record as u64).saturating_add(base) >= count.saturating_mul(46).saturating_add(cd_offset)
}

/// Dispatch outcome of [`parse_eocd_candidate`]: either the zip32 ladder or the
/// hard zip64 ladder with its locator already validated in buffer coordinates.
enum ParsedEocd {
    Zip32 {
        on_this_disk: u64,
        total: u64,
        cd_offset: u64,
    },
    Zip64 {
        locator: usize,
        locator_disk: u32,
        declared_start: usize,
    },
}

/// Parse the fixed EOCD candidate at `eocd_pos` and apply the shared
/// candidate- and locator-level acceptance checks in window coordinates
/// (`base`).
///
/// Both [`resolve_eocd`] and [`EocdScanIndex::build_zip64_first_match`] call
/// this helper so the direct and indexed paths share one acceptance gate.
/// A zip64-capped candidate whose parseable locator fails `disks <= 1` or
/// `declared_start < locator` returns `None` (hard rejection, no zip32
/// fallback), matching the reader's ladder.
fn parse_eocd_candidate(bytes: &[u8], base: u64, eocd_pos: usize) -> Option<ParsedEocd> {
    if !bytes
        .get(eocd_pos..eocd_pos.checked_add(ZIP_EOCD_SIG.len())?)?
        .starts_with(&ZIP_EOCD_SIG)
    {
        return None;
    }
    let comment_len = usize::from(le16(bytes, eocd_pos + 20)?);
    let end = eocd_pos.checked_add(22)?.checked_add(comment_len)?;
    if end > bytes.len() {
        return None;
    }
    let disk_num = le16(bytes, eocd_pos + 4)?;
    let cd_disk = le16(bytes, eocd_pos + 6)?;
    if disk_num != cd_disk {
        // multi-disk: the reader's UnsupportedArchive, a candidate rejection
        return None;
    }
    let on_this_disk = u64::from(le16(bytes, eocd_pos + 8)?);
    let total = u64::from(le16(bytes, eocd_pos + 10)?);
    let cd_size = le32(bytes, eocd_pos + 12)?;
    let cd_offset = u64::from(le32(bytes, eocd_pos + 16)?);
    // The reader's may_be_zip64: any one of the three sentinel fields puts
    // the candidate on the zip64 ladder (a locator that fails to parse
    // falls back to these zip32 values, the reader's own behavior).
    let zip64_capped =
        total == u64::from(u16::MAX) || cd_size == u32::MAX || cd_offset == u64::from(u32::MAX);
    if zip64_capped
        && let Some((locator_disk, declared_record, disks)) = read_zip64_locator(bytes, eocd_pos)
    {
        let locator = eocd_pos.checked_sub(20)?;
        if disks > 1 {
            return None;
        }
        let declared_start = usize::try_from(declared_record.checked_sub(base)?).ok()?;
        if declared_start >= locator {
            return None;
        }
        return Some(ParsedEocd::Zip64 {
            locator,
            locator_disk,
            declared_start,
        });
    }
    Some(ParsedEocd::Zip32 {
        on_this_disk,
        total,
        cd_offset,
    })
}

/// Resolve one end-of-directory candidate at `pos` under the reader's own
/// acceptance ladder: the fixed fields must read (a truncated record is
/// rejected), the comment must fit to the end of file (the reader's
/// relaxed rule: it may end early against garbage-after-comment writers,
/// but never run past the end), the two disk fields must agree (the
/// reader's multi-disk refusal), and a zip64-capped record (any of the
/// three sentinel fields) with a parseable locator takes the reader's
/// HARD zip64 branch ([`resolve_zip64`]) with no zip32 fallback. An
/// absent locator leaves the zip32 values, exactly the reader's own
/// fallback, and the zip32 resolution ([`resolve_zip32`]) models the
/// two field choices that are not what the record's names suggest: the
/// record count comes from the on-this-disk field, and a total-entries
/// of zero takes the reader's early accept whose directory starts at the
/// declared offset itself. The two whole-buffer scans this ladder needs
/// come from the caller's [`EocdScanIndex`], built at most once per call
/// after the direct-scan budget is spent.
fn resolve_eocd(
    index: &mut EocdScanIndex<'_>,
    pos: usize,
) -> Result<Option<ResolvedEocd>, EocdIndexError> {
    match parse_eocd_candidate(index.bytes, index.base, pos) {
        None => Ok(None),
        Some(ParsedEocd::Zip32 {
            on_this_disk,
            total,
            cd_offset,
        }) => resolve_zip32(index, pos, on_this_disk, total, cd_offset),
        Some(ParsedEocd::Zip64 {
            locator,
            locator_disk,
            declared_start,
        }) => resolve_zip64(index, locator, locator_disk, declared_start),
    }
}

/// The zip32 resolution, the reader's two paths. A nonzero total takes the
/// search path: the directory cannot start at or after this record, and
/// its first record is the first central signature from the declared
/// offset up to this record ([`EocdScanIndex::locate_cd_base`]; prepended
/// junk moved the real directory forward, and the delta that search
/// computes rebases every local offset).
/// The record count is the on-this-disk field unioned with the total: the
/// reader counts records from the on-this-disk field alone (zip 8.6's
/// CentralDirectoryInfo reads that field, not the total, the divergence
/// this union is written for), and the total is unioned in so the audited
/// set covers either field a future reader might count from. A total of
/// zero takes the reader's early accept instead: no search, the directory
/// is the declared offset itself when that lies past this record (a
/// trailing directory, delta zero, the saturating archive offset the
/// reader computes clamps to zero), and when it does not, the directory
/// would start on this record's own signature, a magic mismatch the
/// reader's record parse rejects the whole candidate for.
///
/// `cd_offset` is the declared (input-absolute) directory offset: it is
/// translated into this walk's buffer coordinates before any comparison, and
/// a directory that starts before the buffer is a candidate this walk cannot
/// see. `delta` is the same shift in either frame, so the local offsets
/// [`parse_cd_record`] rebases stay input-absolute.
fn resolve_zip32(
    index: &mut EocdScanIndex<'_>,
    pos: usize,
    on_this_disk: u64,
    total: u64,
    cd_offset: u64,
) -> Result<Option<ResolvedEocd>, EocdIndexError> {
    let Some(stated) = cd_offset
        .checked_sub(index.base)
        .and_then(|v| usize::try_from(v).ok())
    else {
        return Ok(None);
    };
    if total == 0 {
        if on_this_disk == 0 {
            // The reader's empty archive: zero records walk, whatever the
            // declared offset was, and its missing-part error stands.
            return Ok(Some(ResolvedEocd {
                records: 0,
                base: pos as u64,
                delta: 0,
            }));
        }
        let base = stated.max(pos);
        if base == pos {
            return Ok(None);
        }
        return Ok(Some(ResolvedEocd {
            records: on_this_disk,
            base: base as u64,
            delta: 0,
        }));
    }
    if stated >= pos {
        // the reader's "Invalid CDFH offset in EOCD": the directory cannot
        // start at or after the end record on this path
        return Ok(None);
    }
    let Some(base) = index.locate_cd_base(stated, pos)? else {
        return Ok(None);
    };
    let delta = base as u64 - stated as u64;
    Ok(Some(ResolvedEocd {
        records: on_this_disk.max(total),
        base: base as u64,
        delta,
    }))
}

/// The zip64 end-of-directory locator, 20 bytes before the zip32 end
/// record: its signature and the three fields the reader's hard zip64
/// branch consumes (the disk the directory sits on, the offset of the
/// zip64 end record itself, and the disk count). `None` when the record
/// is missing or mistyped, which is NOT a candidate rejection: the
/// reader's own fallback for an unparseable locator is the zip32 values,
/// and [`resolve_eocd`] does the same.
fn read_zip64_locator(bytes: &[u8], eocd_pos: usize) -> Option<(u32, u64, u32)> {
    let locator = eocd_pos.checked_sub(20)?;
    if !bytes
        .get(locator..locator.checked_add(4)?)?
        .starts_with(&ZIP64_LOCATOR_SIG)
    {
        return None;
    }
    Some((
        le32(bytes, locator + 4)?,
        le64(bytes, locator + 8)?,
        le32(bytes, locator + 16)?,
    ))
}

/// The hard zip64 branch a parseable locator puts the candidate on: the
/// reader searches FORWARD from the locator's declared record offset for
/// the first zip64 end-record signature before the locator (it does not
/// trust the declared offset as the record's position: the delta it
/// computes for the whole archive comes from where the record is FOUND),
/// and every check along the way is a candidate rejection, never a zip32
/// fallback: the record's own size field must equal the distance from
/// the record to the locator, the record's extensible tail must fit
/// before the end of file, the record's disk must be the locator's disk
/// and its two disk fields must agree, the record must sit past
/// `count x 46 + declared directory offset` (the directory has to fit
/// before it), the on-this-disk count cannot exceed the total, and the
/// rebased directory start (`declared offset + delta`) must not wrap.
/// On success the directory is EXACTLY the rebased offset (the zip64
/// path does no first-signature search, unlike the zip32 one), and
/// `delta` rebases every local offset.
///
/// The forward search is [`EocdScanIndex::first_zip64_record`]: either a
/// direct SIMD scan while the direct budget remains, or an O(1) lookup in
/// the bounded first-match-per-locator map. The record's own disk/count
/// hard-rejection checks remain here so a rejecting first match always
/// terminates the candidate.
///
/// Both declared offsets this branch reads (the locator's record offset and
/// the record's directory offset) are input-absolute: each is translated into
/// this walk's buffer coordinates before it meets a buffer position, and one
/// that points before the buffer is a candidate this walk cannot see.
fn resolve_zip64(
    index: &mut EocdScanIndex<'_>,
    locator: usize,
    locator_disk: u32,
    declared_start: usize,
) -> Result<Option<ResolvedEocd>, EocdIndexError> {
    let bytes = index.bytes;
    let window_base = index.base;
    let Some(record) = index.first_zip64_record(locator, declared_start, locator_disk)? else {
        // The locator parsed but no record resolved: the reader rejects the
        // candidate outright: there is no zip32 fallback once the locator is
        // parseable, the divergence the old optional-zip64 enrichment missed.
        return Ok(None);
    };
    // The match is always at or after the declared offset, so the rebase
    // cannot run backwards.
    let delta = record as u64 - declared_start as u64;
    let (Some(disk), Some(disk_with), Some(on_this_disk), Some(count), Some(cd_offset)) = (
        le32(bytes, record + 16),
        le32(bytes, record + 20),
        le64(bytes, record + 24),
        le64(bytes, record + 32),
        le64(bytes, record + 48),
    ) else {
        return Ok(None);
    };
    // CentralDirectoryInfo's and read_central_header's checks: these
    // reject the whole candidate, like the reader's retry ladder.
    if disk != disk_with || on_this_disk > count {
        return Ok(None);
    }
    let Some(base) = cd_offset
        .checked_sub(window_base)
        .and_then(|v| v.checked_add(delta))
    else {
        return Ok(None);
    };
    Ok(Some(ResolvedEocd {
        records: count,
        base,
        delta,
    }))
}

/// One central-directory record: the fields the audit consumes plus the
/// next record's offset (records end before `limit`, the end of the file:
/// the reader reads records sequentially off the whole-file cursor and
/// only the file's end stops them; a record run may cross the end
/// record's own position, and a trailing directory past it is exactly the
/// total-entries-is-zero shape). `delta` is the prepend rebase the reader
/// applies to every local offset. The extra field is walked with the
/// reader's own well-formedness rules ([`zip64_extra`]): a chunk the
/// reader's parse would reject rejects the RECORD, which rejects the
/// whole candidate, never a silent fall-back to the fixed values over
/// bytes the reader would have refused.
fn parse_cd_record<'a>(
    bytes: &'a [u8],
    at: usize,
    limit: usize,
    delta: u64,
) -> Option<(usize, ZipPart<'a>)> {
    let fixed_end = at.checked_add(46)?;
    if fixed_end > limit || !bytes[at..at + 4].starts_with(&ZIP_CENTRAL_SIG) {
        return None;
    }
    let flags = le16(bytes, at + 8)?;
    let method = le16(bytes, at + 10)?;
    let mut compressed_size = le32(bytes, at + 20)? as u64;
    let mut uncompressed_size = le32(bytes, at + 24)? as u64;
    let name_len = le16(bytes, at + 28)? as usize;
    let extra_len = le16(bytes, at + 30)? as usize;
    let comment_len = le16(bytes, at + 32)? as usize;
    let mut header_start = le32(bytes, at + 42)? as u64;
    let name_end = fixed_end.checked_add(name_len)?;
    let extra_end = name_end.checked_add(extra_len)?;
    let record_end = extra_end.checked_add(comment_len)?;
    if record_end > limit {
        return None;
    }
    if let Some(extra) = bytes.get(name_end..extra_end) {
        match zip64_extra(extra, uncompressed_size, compressed_size, header_start) {
            Zip64Extra::Absent => {}
            Zip64Extra::Parsed {
                size,
                compressed,
                header,
            } => {
                uncompressed_size = size;
                compressed_size = compressed;
                header_start = header;
            }
            // A malformed extra field is a record the reader's own parse
            // rejects the whole candidate for: this walk does the same,
            // and the candidate scan moves to an earlier signature.
            Zip64Extra::Malformed => return None,
        }
    }
    let name = bytes.get(fixed_end..name_end)?;
    Some((
        record_end,
        ZipPart {
            name,
            method,
            encrypted: flags & 1 == 1,
            compressed_size,
            uncompressed_size,
            header_start: header_start.checked_add(delta)?,
        },
    ))
}

/// The extra-field ids the reader's own parse knows by number: for these,
/// a chunk whose header or content cannot be read is a parse ERROR (the
/// candidate is rejected), where an unknown id's same bytes are padding
/// the reader skips past.
const KNOWN_EXTRA_IDS: [u16; 7] = [0x0001, 0x000A, 0x5455, 0x6375, 0x7075, 0x9901, 0xA11E];

/// The walk over one record's extra field, mirroring the reader's chunk
/// loop field for field: every chunk's declared length must fit inside
/// the extra field (the reader reads the chunk's content off its cursor
/// and an overrun is a truncation error, not padding); a trailing run of
/// one byte is padding (the reader's field-id read consumes it and stops
/// the loop), while two or three trailing bytes that name a KNOWN id are
/// a header the reader cannot finish (an error), and any other trailing
/// bytes are padding. The zip64 extended-information field (id 0x0001)
/// fills any fixed size field capped at 0xFFFFFFFF, read in the order the
/// reader's own parse fills them (uncompressed, compressed, local
/// offset; a field of 24+ bytes carries all three), and the walk
/// continues past it; the reader parses every remaining chunk too, and
/// any of them can still reject the record. `Malformed` is the reader's
/// parse error; `Absent` leaves the fixed values standing, exactly the
/// reader's behavior when no zip64 field is present; later zip64 fields
/// override earlier ones, as they do in the reader's parse.
enum Zip64Extra {
    Absent,
    Malformed,
    Parsed {
        size: u64,
        compressed: u64,
        header: u64,
    },
}

fn zip64_extra(extra: &[u8], uncompressed: u64, compressed: u64, header_start: u64) -> Zip64Extra {
    let mut probe = 0;
    let mut parsed: Option<(u64, u64, u64)> = None;
    while probe + 4 <= extra.len() {
        let Some(id) = le16(extra, probe) else {
            return Zip64Extra::Malformed;
        };
        let Some(len) = le16(extra, probe + 2) else {
            return Zip64Extra::Malformed;
        };
        let Some(end) = probe
            .checked_add(4)
            .and_then(|at| at.checked_add(len as usize))
        else {
            return Zip64Extra::Malformed;
        };
        if end > extra.len() {
            // the reader reads the chunk's content off its extra-field
            // cursor: an overrun is a truncation error, never padding
            return Zip64Extra::Malformed;
        }
        if id == 0x0001 {
            let body = &extra[probe + 4..end];
            let full = body.len() >= 24;
            let mut at = 0;
            // One field read under the reader's presence rule: `Some(None)`
            // = the rule says stand pat on the fixed value, `None` = the
            // rule says read and the chunk is too short for it (the
            // reader's "ZIP64 extra field truncated" / "wrong length").
            let mut read = |present: bool| -> Option<Option<u64>> {
                if !full && !present {
                    return Some(None);
                }
                let value = le64(body, at)?;
                at += 8;
                Some(Some(value))
            };
            let size = match read(uncompressed == u64::from(u32::MAX)) {
                Some(Some(value)) => value,
                Some(None) => uncompressed,
                None => return Zip64Extra::Malformed,
            };
            let compressed = match read(compressed == u64::from(u32::MAX)) {
                Some(Some(value)) => value,
                Some(None) => compressed,
                None => return Zip64Extra::Malformed,
            };
            let header = match read(header_start == u64::from(u32::MAX)) {
                Some(Some(value)) => value,
                Some(None) => header_start,
                None => return Zip64Extra::Malformed,
            };
            parsed = Some((size, compressed, header));
        }
        probe = end;
    }
    // Two or three trailing bytes: a known id makes the header the reader
    // cannot finish (an error); anything else is padding.
    if extra.len() - probe >= 2
        && let Some(id) = le16(extra, probe)
        && KNOWN_EXTRA_IDS.contains(&id)
    {
        return Zip64Extra::Malformed;
    }
    match parsed {
        Some((size, compressed, header)) => Zip64Extra::Parsed {
            size,
            compressed,
            header,
        },
        None => Zip64Extra::Absent,
    }
}

/// Where a part's compressed bytes begin, relative to its local header: the 30
/// fixed header bytes plus that header's own name and extra-field lengths,
/// which can differ from the central record's and are therefore read from the
/// header itself. `None` when the fixed fields do not read or the bytes there
/// are not a local file header.
fn local_header_data_offset(fixed: &[u8]) -> Option<usize> {
    if !fixed.starts_with(&ZIP_LOCAL_HEADER_SIG) {
        return None;
    }
    let name_len = le16(fixed, 26)? as usize;
    let extra_len = le16(fixed, 28)? as usize;
    30usize.checked_add(name_len)?.checked_add(extra_len)
}

/// Locate a ZIP part's compressed byte span through its local file header.
fn part_compressed_span<'a>(
    bytes: &'a [u8],
    part: &ZipPart<'_>,
) -> Result<&'a [u8], DocumentError> {
    if part.encrypted {
        return Err(Convert(format!(
            "office_oxide: part '{}' is encrypted: this lane audits the bytes it inflates and \
             cannot bound encrypted ones",
            String::from_utf8_lossy(part.name),
        )));
    }
    let header = usize::try_from(part.header_start).map_err(|_| {
        Convert(format!(
            "office_oxide: part '{}' names a local header this audit cannot address",
            String::from_utf8_lossy(part.name),
        ))
    })?;
    let data_start = (|| {
        let fixed = bytes.get(header..header.checked_add(30)?)?;
        header.checked_add(local_header_data_offset(fixed)?)
    })()
    .ok_or_else(|| {
        Convert(format!(
            "office_oxide: part '{}' has an unreadable local header: the audit cannot locate \
             the bytes the reader will inflate",
            String::from_utf8_lossy(part.name),
        ))
    })?;
    let compressed = usize::try_from(part.compressed_size).unwrap_or(usize::MAX);
    let span_end = data_start.saturating_add(compressed).min(bytes.len());
    Ok(if data_start <= span_end {
        &bytes[data_start..span_end]
    } else {
        &[]
    })
}

/// The bytes one part inflates to, counted (never materialized: the only
/// buffer is a 64 KiB scratch) under a hard
/// `take(remaining + 1)`. `remaining` is what the parts audited before this
/// one left of the ceiling: stopping one byte past it is enough for the
/// caller to refuse, so a container of many parts inflates at most
/// `ceiling + 1` bytes in total instead of `ceiling + 1` per part. The span
/// is the reader's own: data located through the LOCAL header (its
/// name/extra lengths are the ones that matter and can differ from the
/// central record's), sized by the central directory's compressed size,
/// which is what the reader's `find_content` takes its compressed stream
/// to. An entry the audit cannot bound (encrypted, an unsupported
/// compression method: both are reader errors today) is refused here,
/// before it can reach the engine.
fn part_inflated_bytes(
    bytes: &[u8],
    part: &ZipPart<'_>,
    remaining: u64,
) -> Result<u64, DocumentError> {
    let span = part_compressed_span(bytes, part)?;
    match part.method {
        // Stored: the inflated bytes are the span.
        0 => Ok(span.len() as u64),
        // Deflated: count the inflate under the remaining budget.
        8 => {
            use std::io::Read as _;
            let decoder = flate2::read::DeflateDecoder::new(span);
            let mut capped = decoder.take(remaining.saturating_add(1));
            let mut scratch = [0u8; 64 * 1024];
            let mut count: u64 = 0;
            loop {
                match capped.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(n) => count += n as u64,
                    // a stream that dies mid-part: the reader's own inflate
                    // dies the same way on the same bytes, so the count so
                    // far is what it could have produced
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            Ok(count)
        }
        _ => Err(Convert(format!(
            "office_oxide: part '{}' names compression method {}: this lane audits stored and \
             deflated parts only, so the container is refused before it can inflate",
            String::from_utf8_lossy(part.name),
            part.method,
        ))),
    }
}

/// Outcome of reading a single ZIP metadata part for bounded sniffing.
enum BoundedPart {
    Ok(Vec<u8>),
    ExceedsCap,
    Unreadable,
}

/// Read one stored or deflated ZIP part into memory up to `cap` bytes,
/// stopping at `cap + 1` without trusting declared sizes.
fn read_zip_part_bounded(bytes: &[u8], part: &ZipPart<'_>, cap: usize) -> BoundedPart {
    let Ok(span) = part_compressed_span(bytes, part) else {
        return BoundedPart::Unreadable;
    };
    match part.method {
        0 => {
            if span.len() > cap {
                BoundedPart::ExceedsCap
            } else {
                BoundedPart::Ok(span.to_vec())
            }
        }
        8 => inflate_bounded(flate2::read::DeflateDecoder::new(span), cap),
        _ => BoundedPart::Unreadable,
    }
}

/// [`read_zip_part_bounded`]'s file twin: read one stored or deflated part
/// through its LOCAL header (whose name/extra lengths can differ from the
/// central record's, exactly as [`part_compressed_span`] reads them) by seeking
/// the file the directory came from, into memory up to `cap` bytes and never
/// trusting a declared size. Every unreadable header, encrypted part, or
/// unsupported method is `Unreadable`, the sniff's "this part cannot help"
/// answer.
fn read_zip_part_from_file(
    file: &mut std::fs::File,
    part: &ZipPart<'_>,
    cap: usize,
) -> BoundedPart {
    use std::io::{Read as _, Seek, SeekFrom};
    if part.encrypted {
        return BoundedPart::Unreadable;
    }
    if file.seek(SeekFrom::Start(part.header_start)).is_err() {
        return BoundedPart::Unreadable;
    }
    let mut fixed = [0u8; 30];
    if file.read_exact(&mut fixed).is_err() {
        return BoundedPart::Unreadable;
    }
    let Some(offset) = local_header_data_offset(&fixed) else {
        return BoundedPart::Unreadable;
    };
    let Some(data_start) = part.header_start.checked_add(offset as u64) else {
        return BoundedPart::Unreadable;
    };
    if file.seek(SeekFrom::Start(data_start)).is_err() {
        return BoundedPart::Unreadable;
    }
    match part.method {
        0 => {
            // Stored: the inflated bytes are the compressed span, read
            // through the +1 sentinel that tells an over-cap part apart
            // from one that merely fills the cap exactly.
            let span = part.compressed_size.min(cap as u64 + 1);
            let mut out = Vec::new();
            if file.by_ref().take(span).read_to_end(&mut out).is_err() {
                return BoundedPart::Unreadable;
            }
            if out.len() > cap {
                BoundedPart::ExceedsCap
            } else {
                BoundedPart::Ok(out)
            }
        }
        8 => inflate_bounded(
            flate2::read::DeflateDecoder::new(file.by_ref().take(part.compressed_size)),
            cap,
        ),
        _ => BoundedPart::Unreadable,
    }
}

/// Inflate a deflated ZIP part into memory up to `cap` bytes, stopping at
/// `cap + 1` without trusting declared sizes. `compressed` is the part's
/// compressed stream: a sliced span in memory, a bounded file read otherwise.
fn inflate_bounded<R: std::io::Read>(compressed: R, cap: usize) -> BoundedPart {
    use std::io::Read as _;
    let mut capped = compressed.take((cap as u64).saturating_add(1));
    let mut out = Vec::new();
    let mut scratch = [0u8; 8 * 1024];
    loop {
        match capped.read(&mut scratch) {
            Ok(0) => return BoundedPart::Ok(out),
            Ok(n) => {
                if out.len().saturating_add(n) > cap {
                    return BoundedPart::ExceedsCap;
                }
                out.extend_from_slice(&scratch[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return BoundedPart::Unreadable,
        }
    }
}

/// Maximum empty columns in an XLSX worksheet left uncompacted on
/// `backend="oxide"`. Normal spreadsheets with a handful of leading or visual
/// spacer columns keep their exact layout without cloning, while sparse sheets
/// (such as cells placed in column `XFD`, index 16,383) compact away all-empty
/// columns so GFM table rendering does not emit tens of megabytes of empty
/// `| |` padding.
const OXIDE_XLSX_MAX_EMPTY_COLS: usize = 16;

fn xlsx_cell_has_content(cell: &office_oxide::xlsx::Cell) -> bool {
    !matches!(cell.value, office_oxide::xlsx::CellValue::Empty) || cell.formula().is_some()
}

/// Collect the raw column span and sorted, deduplicated non-empty column
/// indices of one worksheet.
fn xlsx_sheet_column_profile(ws: &office_oxide::xlsx::Worksheet) -> (usize, Vec<u32>) {
    let mut raw_width = 0usize;
    let mut populated = Vec::new();
    for row in &ws.rows {
        for cell in &row.cells {
            raw_width = raw_width.max(cell.reference.col as usize + 1);
            if xlsx_cell_has_content(cell) {
                populated.push(cell.reference.col);
            }
        }
    }
    populated.sort_unstable();
    populated.dedup();
    (raw_width, populated)
}

fn xlsx_has_sparse_empty_columns(doc: &office_oxide::xlsx::XlsxDocument) -> bool {
    doc.worksheets.iter().any(|ws| {
        if ws.rows.is_empty() {
            return false;
        }
        let (raw_width, populated) = xlsx_sheet_column_profile(ws);
        raw_width.saturating_sub(populated.len()) > OXIDE_XLSX_MAX_EMPTY_COLS
    })
}

/// Compact all-empty columns in sparse worksheets to dense 0-based indices so
/// `office_oxide`'s GFM table renderer only pads populated columns.
fn compact_sparse_xlsx_columns(doc: &mut office_oxide::xlsx::XlsxDocument) {
    for ws in &mut doc.worksheets {
        if ws.rows.is_empty() {
            continue;
        }
        let (raw_width, populated) = xlsx_sheet_column_profile(ws);
        if raw_width.saturating_sub(populated.len()) <= OXIDE_XLSX_MAX_EMPTY_COLS {
            continue;
        }
        if populated.is_empty() {
            ws.rows.clear();
            continue;
        }
        for row in &mut ws.rows {
            row.cells.retain(xlsx_cell_has_content);
            for cell in &mut row.cells {
                if let Ok(dense_col) = populated.binary_search(&cell.reference.col) {
                    cell.reference.col = dense_col as u32;
                }
            }
        }
    }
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
    if let Some(xlsx) = doc.as_xlsx()
        && xlsx_has_sparse_empty_columns(xlsx)
    {
        let mut compacted = xlsx.clone();
        compact_sparse_xlsx_columns(&mut compacted);
        return Ok(compacted.to_markdown());
    }
    Ok(doc.to_markdown())
}

/// The multi-format `page_geometry` probe: one entry per unit of the
/// resolved format's geometry lane (the §6 matrix), `None` where a unit
/// declares no geometry. The spine mirrors [`convert`]'s shape — resolve,
/// route through the geometry table, refuse, run the one engine leg —
/// with the surface's own refusal order (§6, pinned): the format resolves
/// first (the capability refusal names it), then the capability refusal,
/// then the password-kind refusal, then `max_bytes` (zero refused HERE —
/// the binding layer no longer pre-empts it on this surface, so the
/// value refusal lands after the capability and password-kind checks
/// where §6 sequences it; an explicit budget is the binding layer's
/// pre-read gate and the core's post-read ceiling on the office leg;
/// `None` keeps the 32 MiB default there), then the engine legs' own
/// encrypted doors.
///
/// Per-entry `None` is the single carve-out to no-partial-success: a unit
/// whose own box declaration cannot be read (or whose declared extent is
/// non-positive/non-finite) is a `None` entry, siblings intact — see
/// `pdf_impl::page_geometry` for the PDF rule and [`office_geometry`]'s
/// per-section alignment for the office one. The no-geometry row is the
/// backend-independent `[None]`: no engine runs, no refusal fires, and a
/// `password=` is still refused (a silently-ignored password would claim
/// a check this surface never ran).
pub fn page_geometry(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    options: &ConvertOptions,
) -> Result<Vec<Option<PageGeometry>>, DocumentError> {
    page_geometry_cow(Cow::Owned(bytes), name_hint, format, backend, options)
}

/// [`page_geometry`], borrowing the caller's buffer: the geometry surfaces'
/// binding entry, with [`to_markdown_with_cow`]'s copy contract. Only the
/// office leg needs an owned container; the PDF leg's reader does too, and
/// the no-geometry row answers without touching the bytes.
#[doc(hidden)]
pub fn page_geometry_cow(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    options: &ConvertOptions,
) -> Result<Vec<Option<PageGeometry>>, DocumentError> {
    let kind = resolve(&bytes, name_hint, format)?;
    let lane = geometry_engine(kind, backend, &bytes)?;
    if options.password.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Convert(format!(
            "password= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    if options.max_bytes.is_some_and(|limit| limit == 0) {
        return Err(DocumentError::Convert("max_bytes must be positive".into()));
    }
    match lane {
        // The no-geometry row: unit = whole document (single-flow), so
        // exactly one entry, `None` (never `[]`), for every backend.
        None => {
            enforce_msg_sniffing_ceiling(&bytes, kind, format, options)?;
            Ok(vec![None])
        }
        Some(Engine::PdfOxide) => {
            let entries =
                pdf_impl::page_geometry(bytes.into_owned(), options.password).map_err(pdf_error)?;
            Ok(entries
                .into_iter()
                .map(|entry| entry.map(PageGeometry::from_page_box))
                .collect())
        }
        Some(Engine::OfficeOxide) => {
            // The office leg parses the container into resident memory (the
            // same amplification class the conversion lane meters): the
            // same input ceiling, explicit budget over the 32 MiB default.
            let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
            if bytes.len() > limit {
                return Err(input_ceiling_refusal(
                    Engine::OfficeOxide,
                    bytes.len(),
                    limit,
                ));
            }
            office_geometry(bytes, kind)
        }
        // geometry_engine's table is total: the Anydoc and Html2Md lanes
        // never come back from it.
        Some(_) => Err(DocumentError::Convert(
            "geometry: unreachable engine lane".into(),
        )),
    }
}

/// The office leg of [`page_geometry`]: the OOXML families read their RAW
/// office_oxide layers for the declared sizes (the honest `Option`s —
/// `to_ir()`'s page-setup fabrication is the hole this surface exists to
/// avoid: a margins-only DOCX sectPr or an attribute-less `<w:pgSz>`
/// fabricates Letter through the IR, and XLSX's converter substitutes
/// Letter for sheets that declare only margins), with the counts from the
/// layer the §6 matrix names. The legacy trio (and the Excel kind's OLE
/// container, which IS a legacy workbook) reads the IR for the section
/// count alone. The container audit runs first, exactly as on the
/// conversion lane, and the parse's typed errors (an encrypted-OOXML CFB
/// container named as such, a missing part) are the whole call's
/// `ValueError`s, never `None`/`[]`.
fn office_geometry(
    bytes: Cow<'_, [u8]>,
    kind: Kind,
) -> Result<Vec<Option<PageGeometry>>, DocumentError> {
    audit_oxide_container(&bytes)?;
    // The Excel kind's container decision, taken on the borrowed bytes (the
    // parse below takes the one copy): the OLE signature is
    // legacy xls, a ZIP package is xlsx — the same check the reported
    // name and the conversion lane's engine choice make.
    let legacy_xls = kind == Kind::Excel && is_ole_container(&bytes);
    let format = match kind {
        // The Excel kind's one container-aware case (office_markdown's own
        // check): the OLE signature is legacy xls, a ZIP package is xlsx —
        // the hoisted `legacy_xls`, not a second container read.
        Kind::Excel if legacy_xls => office_oxide::DocumentFormat::Xls,
        Kind::Excel => office_oxide::DocumentFormat::Xlsx,
        Kind::Docx => office_oxide::DocumentFormat::Docx,
        Kind::Pptx => office_oxide::DocumentFormat::Pptx,
        Kind::Doc => office_oxide::DocumentFormat::Doc,
        Kind::Ppt => office_oxide::DocumentFormat::Ppt,
        // unreachable by construction: geometry_engine routes only the
        // office families here.
        _ => {
            return Err(Convert("office_oxide: unreachable kind".into()));
        }
    };
    let doc = office_oxide::Document::from_reader(Cursor::new(bytes.into_owned()), format)
        .map_err(|e| Convert(format!("office_oxide: {e}")))?;
    match kind {
        // DOCX: the declared bit AND the size from the RAW sections
        // (twips ÷ 20.0, positive dims required); the section count and
        // order from `to_ir()` (the converter-internal body-window logic
        // is not replicated here), aligned by the converter's own
        // `doc.sections.get(idx)` rule: an IR section whose index reaches
        // past the raw sections is a None entry, mirroring the converter.
        Kind::Docx => {
            let count = doc.to_ir().sections.len();
            let raw = doc
                .as_docx()
                .ok_or_else(|| Convert("office_oxide: the docx parse lost its raw layer".into()))?;
            Ok((0..count)
                .map(|idx| docx_section_geometry(raw, idx))
                .collect())
        }
        // PPTX: the raw layer's deck-wide slide size, EMU ÷ 12700.0 in
        // float (NOT the IR's ÷635→twips-integer path, which truncates
        // before this surface would see it), one entry per raw slide.
        Kind::Pptx => {
            let raw = doc
                .as_pptx()
                .ok_or_else(|| Convert("office_oxide: the pptx parse lost its raw layer".into()))?;
            let count = raw.slides.len();
            let base = raw.presentation.slide_size.as_ref().and_then(|size| {
                let (width_pt, height_pt) = (size.cx as f32 / 12700.0, size.cy as f32 / 12700.0);
                let finite_positive = |value: f32| value.is_finite() && value > 0.0;
                (finite_positive(width_pt) && finite_positive(height_pt)).then_some(PageGeometry {
                    width_pt,
                    height_pt,
                    rotation: 0,
                    crop: None,
                })
            });
            Ok(vec![base; count])
        }
        // The legacy trio — the Excel kind's OLE container included: a
        // genuine .xls parsed through the legacy converter declares zero
        // geometry anywhere, and its IR carries one Section per worksheet
        // (convert_xls's sheets loop; convert_doc one for the document,
        // convert_ppt one per slide), so the answer is all-None at the IR
        // section count. The raw xlsx layer this branch must NOT reach
        // for is None by construction here (a legacy parse has no xlsx
        // raw layer to lose) — the arm the all-None answer protects.
        Kind::Doc | Kind::Ppt | Kind::Excel if legacy_xls => {
            let count = doc.to_ir().sections.len();
            Ok(vec![None; count])
        }
        // XLSX (the ZIP container): all-None — a worksheet is an
        // unbounded grid, not a page, and the IR's default substitution
        // makes Some untrustworthy anyway. The count is the RAW worksheet
        // layer's WORKSHEETS (SheetKind::Worksheet | Macro — the
        // structure surface's own filter: chartsheets and dialogs are
        // kind-tagged entries INSIDE `worksheets` in 0.1.15 and are NOT
        // geometry units; the geometry surfaces' "one per worksheet" law
        // and the structure surface's sheet list must AGREE — pre-fix
        // they counted apart, 4 vs 3 on a workbook with a chartsheet).
        Kind::Excel => {
            use office_oxide::ir::SheetKind;
            let raw = doc
                .as_xlsx()
                .ok_or_else(|| Convert("office_oxide: the xlsx parse lost its raw layer".into()))?;
            let count = raw
                .worksheets
                .iter()
                .filter(|ws| matches!(ws.kind, SheetKind::Worksheet | SheetKind::Macro))
                .count();
            Ok(vec![None; count])
        }
        // unreachable by construction: every office kind is covered above
        // (the guarded legacy arm took the OLE-container Excel case).
        _ => {
            let count = doc.to_ir().sections.len();
            Ok(vec![None; count])
        }
    }
}

/// One DOCX section's geometry: the RAW `SectionProperties` at `idx`, its
/// `page_size` if declared with positive dims (twips ÷ 20.0). `None` when
/// the index is beyond the raw sections, the section declares only
/// margins (the exact shape `to_ir()` fabricates Letter for — the hole
/// this raw-layer read exists to close), or the declared dims are
/// non-positive. Office entries always report rotation 0 and no crop.
fn docx_section_geometry(
    raw: &office_oxide::docx::DocxDocument,
    idx: usize,
) -> Option<PageGeometry> {
    let size = &raw.sections.get(idx)?.page_size.as_ref()?;
    let (width, height) = (size.width.0, size.height.0);
    (width > 0 && height > 0).then_some(PageGeometry {
        width_pt: width as f32 / 20.0,
        height_pt: height as f32 / 20.0,
        rotation: 0,
        crop: None,
    })
}

/// The multi-format `page_layout` probe: per unit of the resolved format's
/// geometry lane, the unit's geometry PLUS — PDF only — the page's text
/// spans, lines, and image boxes in the page's declared render space
/// (`pdf_impl::page_layout`: one coordinate space, one transform, one
/// open). For the same entries with each PDF page's column evidence and
/// visual reading order attached, see [`page_layout_with_analysis`]. The
/// spine is [`page_geometry`]'s exactly (resolve → capability →
/// password-kind → max_bytes → door), with the `pages=` selection the two
/// conversion probes take: delivered to the PDF leg, which normalizes it
/// with `markdown_pages`' exact rule and error strings, and returns the
/// output parallel to the NORMALIZED selection, every entry carrying its
/// `page_index`. `pages=` is PDF-ONLY (a page index cannot name a
/// section/slide/worksheet): a non-`None` selection on any non-PDF row is
/// convert()'s own typed refusal, never a silent whole-document answer.
///
/// Layout content is PDF-only ("the capability table applies to
/// page_layout identically; PDF-only for layout"): no office engine
/// exposes text/image boxes, so the office rows serve their geometry with
/// EMPTY spans/lines/images — the honest empty (no engine surface, never a
/// fabricated one), the no-geometry row its single `geometry: None` entry.
/// Every entry carries the resolved
/// format's vocabulary name (`resolved_name` spelling) as its `format`
/// field: the format — not the entry's shape — tells a consumer holding
/// only an entry why the layout lists are empty (an office row: no text
/// surfaces; a blank or scanned PDF page: the same shape on the pdf lane).
/// PDF failure semantics: per `pdf_impl::page_layout`, every error
/// `pdf_oxide` surfaces across its selected-page frame, text, and
/// image-handle reads propagates with `DocumentError::Convert` (or
/// `DocumentError::Io` on I/O errors) carrying 0-based page-index and
/// read-stage context instead of discarding errors into blank entries (for
/// example, truncated or `null` page objects, `/Count > /Kids`, missing or
/// dangling `/MediaBox` targets, unreadable indirect `/XObject` dictionary
/// targets, or surfaced single-stream `/Contents` errors such as broken
/// `/FlateDecode` or non-stream targets). Stage labels (e.g. `(media box)`,
/// `(images)`) identify the failing read call rather than the damaged
/// object (a broken `/Contents` stream may surface under `images`). Failure
/// is all-or-nothing across the selection while unselected pages outside
/// `pages=` are never inspected, so bulk callers needing healthy pages from
/// a partially damaged PDF can retry per page with `pages=[i]`. Valid
/// degenerate extents (`/MediaBox [0 0 0 0]`) short-circuit to
/// `geometry: None` + empty lists before content reads run, so content
/// corruption on a degenerate-extent page is not reported. `page_layout`
/// can only fail closed on errors `pdf_oxide` returns: failures that
/// `pdf_oxide` silently tolerates internally (for example, individual broken
/// `/Contents` array members, element-level `/MediaBox` coercion, unreadable
/// `/CropBox` fallback to `/MediaBox`, dangling or non-dictionary
/// `/Resources`/`/Font` entries falling back to defaults or empty spans, or
/// individual `Operator::Do` XObject misses) are not surfaced by the engine
/// and still return partial or default results. Valid blank pages, scanned
/// pages, undefined `/Contents` indirect references (`pdf_oxide` resolves
/// missing indirect refs to `null` per ISO 32000-1 §7.3.9), and decoded
/// content streams containing unparseable tokens succeed with geometry
/// intact and empty lists; encrypted doors fail closed.
/// Image boxes are never visibility-filtered (the engine's 2 pt drop law
/// is the TEXT walk's): a wholly-outside-the-crop image is returned with
/// out-of-range coordinates — the consumer clips to the page box.
/// A non-zero `rotation_degrees` on a span means its box is the engine's
/// flattened approximation and MUST NOT be used as a highlight box —
/// and the flag does NOT cover vertical writing (the verified T9 edge,
/// probed: a WMode-1 tategaki run carries `rotation_degrees == 0` with a
/// negative-width flattened box; see `pdf_impl::page_layout` for the
/// measured evidence).
///
/// Refusal order (the pinned §6 precedence, unchanged by the `pages=`
/// refusal): a malformed `pages=` selection or a zero `max_bytes` is
/// reported AFTER the capability refusal, never before it — the sibling
/// surfaces' behavior note, restated here because both arguments parse at
/// this seam.
pub fn page_layout(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<Vec<pdf_impl::PageLayoutData>, DocumentError> {
    page_layout_cow(
        Cow::Owned(bytes),
        name_hint,
        format,
        backend,
        pages,
        options,
    )
}

/// [`page_layout`], borrowing the caller's buffer: [`page_geometry_cow`]'s
/// copy contract.
#[doc(hidden)]
pub fn page_layout_cow(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<Vec<pdf_impl::PageLayoutData>, DocumentError> {
    page_layout_spine(bytes, name_hint, format, backend, pages, options)
}

/// [`page_layout`] plus each PDF page's structural column evidence and visual
/// reading order ([`pdf_impl::AnalyzedPageLayout`]): the same spine, the same
/// `pages=` rule, the same refusals, and the same failure semantics, with the
/// analysis attached.
///
/// Layout content is PDF-only, so every non-PDF row answers its geometry with
/// `columns: None` and `visual_order: None` — the honest absence of a text
/// surface, never a fabricated single column. The [`pdf_impl::PageLayoutData`]
/// inside each entry is exactly what `page_layout` returns, `spans` and `lines`
/// in the engine's own order.
pub fn page_layout_with_analysis(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<Vec<pdf_impl::AnalyzedPageLayout>, DocumentError> {
    page_layout_with_analysis_cow(
        Cow::Owned(bytes),
        name_hint,
        format,
        backend,
        pages,
        options,
    )
}

/// [`page_layout_with_analysis`], borrowing the caller's buffer:
/// [`page_geometry_cow`]'s copy contract.
#[doc(hidden)]
pub fn page_layout_with_analysis_cow(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<Vec<pdf_impl::AnalyzedPageLayout>, DocumentError> {
    page_layout_spine(bytes, name_hint, format, backend, pages, options)
}

/// The entry type a `page_layout` variant returns: the plain layout entry, or
/// the layout entry paired with its column analysis.
///
/// The two variants differ in nothing but the analysis, so the whole routing
/// spine — resolve, capability, `pages=`/password refusals, the engine legs —
/// lives once in [`page_layout_spine`] and each type names only what is its
/// own: how a row with no text surface is spelled, and which `pdf_impl` entry
/// point the PDF lane calls.
trait LayoutEntry: Sized {
    /// An entry for a row the PDF engine does not analyze: its layout with no
    /// analysis attached.
    fn without_analysis(layout: pdf_impl::PageLayoutData) -> Self;

    /// The PDF lane's own entry point.
    fn pdf(
        bytes: Vec<u8>,
        pages: Option<&[usize]>,
        password: Option<&str>,
        format: &'static str,
    ) -> Result<Vec<Self>, pdf_impl::PagesError>;
}

impl LayoutEntry for pdf_impl::PageLayoutData {
    fn without_analysis(layout: pdf_impl::PageLayoutData) -> Self {
        layout
    }

    fn pdf(
        bytes: Vec<u8>,
        pages: Option<&[usize]>,
        password: Option<&str>,
        format: &'static str,
    ) -> Result<Vec<Self>, pdf_impl::PagesError> {
        pdf_impl::page_layout(bytes, pages, password, format)
    }
}

impl LayoutEntry for pdf_impl::AnalyzedPageLayout {
    fn without_analysis(layout: pdf_impl::PageLayoutData) -> Self {
        pdf_impl::AnalyzedPageLayout {
            layout,
            columns: None,
            visual_order: None,
        }
    }

    fn pdf(
        bytes: Vec<u8>,
        pages: Option<&[usize]>,
        password: Option<&str>,
        format: &'static str,
    ) -> Result<Vec<Self>, pdf_impl::PagesError> {
        pdf_impl::page_layout_with_analysis(bytes, pages, password, format)
    }
}

/// The routing spine both `page_layout` variants share.
fn page_layout_spine<T: LayoutEntry>(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<Vec<T>, DocumentError> {
    let kind = resolve(&bytes, name_hint, format)?;
    let lane = geometry_engine(kind, backend, &bytes)?;
    // The entry's provenance marker: the resolved format's vocabulary
    // name (`resolved_name` spelling — the same string to_markdown
    // reports, the Excel kind's container-aware xls/xlsx case
    // included), resolved ONCE here and stamped on every entry of every
    // lane below (pdf_impl threads it through its constructors). The
    // format — not the entry's shape — tells a consumer holding only an
    // entry why its spans/lines/images are empty (an office row carries
    // declared geometry with no text surfaces; a blank or scanned PDF
    // page looks identical).
    let format_name = resolved_name(kind, &bytes);
    // `pages=` is a PDF-lane parameter: the selection indexes PAGES, and a
    // section/slide/worksheet is not a page — a non-None selection on any
    // non-PDF row is convert()'s own typed refusal (byte-identical wording,
    // the same `Pages` error), never a silent whole-document answer. The
    // capability refusal above still wins first (convert()'s ordering: the
    // engine route precedes the pages check). On the PDF row the selection
    // normalizes in `pdf_impl::page_layout` (the empty-selection and
    // out-of-range refusals, markdown_pages' byte-pinned strings).
    if pages.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Pages(format!(
            "pages= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    if options.password.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Convert(format!(
            "password= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    if options.max_bytes.is_some_and(|limit| limit == 0) {
        return Err(DocumentError::Convert("max_bytes must be positive".into()));
    }
    match lane {
        // The no-geometry row: unit = whole document (single-flow), so
        // exactly one entry with no geometry and no layout content, for
        // every backend.
        None => {
            enforce_msg_sniffing_ceiling(&bytes, kind, format, options)?;
            Ok(vec![T::without_analysis(pdf_impl::PageLayoutData {
                page_index: 0,
                format: format_name.to_string(),
                geometry: None,
                spans: Vec::new(),
                lines: Vec::new(),
                images: Vec::new(),
            })])
        }
        Some(Engine::PdfOxide) => T::pdf(
            bytes.into_owned(),
            pages.as_deref(),
            options.password,
            format_name,
        )
        .map_err(pages_error),
        Some(Engine::OfficeOxide) => {
            // The office leg parses the container into resident memory (the
            // same amplification class the conversion lane meters): the
            // same input ceiling, explicit budget over the 32 MiB default.
            let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
            if bytes.len() > limit {
                return Err(input_ceiling_refusal(
                    Engine::OfficeOxide,
                    bytes.len(),
                    limit,
                ));
            }
            Ok(office_geometry(bytes, kind)?
                .into_iter()
                .enumerate()
                .map(|(page_index, geometry)| {
                    T::without_analysis(pdf_impl::PageLayoutData {
                        page_index,
                        format: format_name.to_string(),
                        geometry: geometry.map(|g| pdf_impl::PageBox {
                            width_pt: g.width_pt,
                            height_pt: g.height_pt,
                            rotation: g.rotation,
                            crop: g.crop,
                        }),
                        spans: Vec::new(),
                        lines: Vec::new(),
                        images: Vec::new(),
                    })
                })
                .collect())
        }
        // geometry_engine's table is total: the Anydoc and Html2Md lanes
        // never come back from it.
        Some(_) => Err(DocumentError::Convert(
            "layout: unreachable engine lane".into(),
        )),
    }
}

/// The multi-format `page_tables` probe: per unit of the resolved format's
/// geometry lane, the unit's geometry PLUS — PDF only — the page's
/// detected tables with per-cell boxes in the page's declared render
/// space (`pdf_impl::page_tables`: frame-coherence gate, primitive edge
/// cap, and refusal marker). The spine matches [`page_layout`] exactly
/// (resolve → capability (`geometry_engine`) → `format_name` → `pages=`
/// non-PDF refusal → password non-PDF refusal → `max_bytes == 0` → engine
/// leg), with the same `pages=` selection semantics (PDF-only, normalized
/// with `markdown_pages`' exact rule and error strings, output parallel
/// to the normalized selection, `page_index` on every entry).
///
/// Tables are PDF-only: the office engines' IR tables carry grid and
/// cell text but no coordinates (office_oxide ir.rs `Element::Table`), and
/// "grid without boxes" is ruled out, so the office rows serve their
/// declared geometry with `tables: []` and `tables_refused: false` (`[]`
/// there is the per-format capability statement, not a per-page content
/// judgment; the entry's `format` field is the marker that says so). DOCX table→section
/// attribution needs converter-internal body-window logic the seam does
/// not replicate (see the `office_geometry` note); the grid-without-boxes
/// spelling is the v2 candidate (clean for PPTX/XLSX via `to_ir()`).
///
/// The no-geometry row: exactly one entry with `geometry: None` and no
/// tables, for every backend. Every entry carries the resolved format's
/// vocabulary name (`resolved_name` spelling) as its `format` field.
/// PDF failure semantics: per `pdf_impl::page_tables` — a page whose box
/// read fails is `geometry: None` + no tables, siblings intact; a
/// content-stream failure is no tables, geometry intact, and (unlike the
/// frame refusals) `tables_refused: false` — unknowable, documented;
/// encrypted doors fail closed. `max_bytes` is inert on the PDF lane
/// except the zero-value refusal (pdf_oxide's own limits govern there —
/// the PDF lane is unmetered); the office leg's input ceiling applies
/// even though `tables` is always `[]` there (the container still parses
/// for geometry), and it must raise identically to `page_layout`'s.
pub fn page_tables(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<Vec<pdf_impl::PageTablesData>, DocumentError> {
    page_tables_cow(
        Cow::Owned(bytes),
        name_hint,
        format,
        backend,
        pages,
        options,
    )
}

/// [`page_tables`], borrowing the caller's buffer: [`page_geometry_cow`]'s
/// copy contract.
#[doc(hidden)]
pub fn page_tables_cow(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<Vec<pdf_impl::PageTablesData>, DocumentError> {
    let kind = resolve(&bytes, name_hint, format)?;
    let lane = geometry_engine(kind, backend, &bytes)?;
    // The entry's provenance marker: the resolved format's vocabulary
    // name, resolved ONCE here and stamped on every entry (page_layout's
    // exact rule — the format, not the entry's shape, tells a consumer
    // holding only an entry why `tables` is empty: an office row's
    // per-format capability statement, a PDF page's no-tables/failure
    // shape, a refusal's skip).
    let format_name = resolved_name(kind, &bytes);
    // `pages=` is a PDF-lane parameter (page_layout's own refusal,
    // byte-identical wording): a non-None selection on any non-PDF row is
    // convert()'s typed refusal. The capability refusal above still wins
    // first; the password-kind refusal and the zero refusal follow in the
    // same order (A8).
    if pages.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Pages(format!(
            "pages= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    if options.password.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Convert(format!(
            "password= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    if options.max_bytes.is_some_and(|limit| limit == 0) {
        return Err(DocumentError::Convert("max_bytes must be positive".into()));
    }
    match lane {
        // The no-geometry row: unit = whole document (single-flow), so
        // exactly one entry with no geometry and no tables, for every
        // backend.
        None => {
            enforce_msg_sniffing_ceiling(&bytes, kind, format, options)?;
            Ok(vec![pdf_impl::PageTablesData {
                page_index: 0,
                format: format_name.to_string(),
                geometry: None,
                tables: Vec::new(),
                tables_refused: false,
            }])
        }
        Some(Engine::PdfOxide) => pdf_impl::page_tables(
            bytes.into_owned(),
            pages.as_deref(),
            options.password,
            format_name,
        )
        .map_err(pages_error),
        Some(Engine::OfficeOxide) => {
            // The office leg parses the container into resident memory (the
            // same amplification class the conversion lane meters): the
            // same input ceiling, explicit budget over the 32 MiB default.
            let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
            if bytes.len() > limit {
                return Err(input_ceiling_refusal(
                    Engine::OfficeOxide,
                    bytes.len(),
                    limit,
                ));
            }
            Ok(office_geometry(bytes, kind)?
                .into_iter()
                .enumerate()
                .map(|(page_index, geometry)| pdf_impl::PageTablesData {
                    page_index,
                    format: format_name.to_string(),
                    geometry: geometry.map(|g| pdf_impl::PageBox {
                        width_pt: g.width_pt,
                        height_pt: g.height_pt,
                        rotation: g.rotation,
                        crop: g.crop,
                    }),
                    tables: Vec::new(),
                    tables_refused: false,
                })
                .collect())
        }
        // geometry_engine's table is total: the Anydoc and Html2Md lanes
        // never come back from it.
        Some(_) => Err(DocumentError::Convert(
            "tables: unreachable engine lane".into(),
        )),
    }
}

/// The multi-format `page_images` probe: per unit of the resolved format's
/// geometry lane, the unit's geometry plus — PDF pages only — the page's
/// image handles with the bytes behind them under the opt-in `decode`
/// (`pdf_impl::page_images`). The spine matches [`page_tables`] exactly:
/// resolve → capability (`geometry_engine`) → `format_name` → `pages=`
/// non-PDF refusal → password non-PDF refusal → `max_bytes == 0` → engine
/// leg, with the same `pages=` selection semantics (PDF-only, normalized
/// with `markdown_pages`' exact rule and error strings, output parallel
/// to the normalized selection, `page_index` on every entry).
///
/// Images are PDF-only: an office row carries its declared geometry with
/// `images: []` (the per-format capability statement, not a per-page
/// content judgment — a DOCX's images are real and are not served; the
/// entry's `format` field is the marker), with no refused-marker (the
/// engine exposes no drop counts). The no-geometry row: exactly one entry
/// with `geometry: None` and no images. PDF failure semantics follow
/// `pdf_impl::page_images`. `decode=` is the core's
/// [`pdf_impl::ImageDecode`] (`None` → `Container` → `Pixels`);
/// `max_image_bytes` overrides the per-image cap (`None` = the 256 MiB
/// default; the 512 MiB per-call budget is not overridable). `max_bytes`
/// is inert on the PDF lane except the zero-value refusal, and the office
/// leg's input ceiling applies even though `images` is always `[]` there
/// (the container still parses for geometry), raising identically to
/// `page_layout`'s.
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors the public page_images surface parameters"
)]
pub fn page_images(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
    decode: pdf_impl::ImageDecode,
    max_image_bytes: Option<u64>,
) -> Result<Vec<pdf_impl::PageImagesData>, DocumentError> {
    page_images_cow(
        Cow::Owned(bytes),
        name_hint,
        format,
        backend,
        pages,
        options,
        decode,
        max_image_bytes,
    )
}

/// [`page_images`], borrowing the caller's buffer: [`page_geometry_cow`]'s
/// copy contract.
#[doc(hidden)]
#[expect(
    clippy::too_many_arguments,
    reason = "mirrors the public page_images surface parameters"
)]
pub fn page_images_cow(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
    decode: pdf_impl::ImageDecode,
    max_image_bytes: Option<u64>,
) -> Result<Vec<pdf_impl::PageImagesData>, DocumentError> {
    let kind = resolve(&bytes, name_hint, format)?;
    let lane = geometry_engine(kind, backend, &bytes)?;
    // The entry's provenance marker: the resolved format's vocabulary
    // name, resolved ONCE here and stamped on every entry (page_tables'
    // exact rule).
    let format_name = resolved_name(kind, &bytes);
    if pages.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Pages(format!(
            "pages= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    if options.password.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Convert(format!(
            "password= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    if options.max_bytes.is_some_and(|limit| limit == 0) {
        return Err(DocumentError::Convert("max_bytes must be positive".into()));
    }
    match lane {
        // The no-geometry row: unit = whole document (single-flow), so
        // exactly one entry with no geometry and no images, for every
        // backend.
        None => {
            enforce_msg_sniffing_ceiling(&bytes, kind, format, options)?;
            Ok(vec![pdf_impl::PageImagesData {
                page_index: 0,
                format: format_name.to_string(),
                geometry: None,
                images: Vec::new(),
            }])
        }
        Some(Engine::PdfOxide) => pdf_impl::page_images(
            bytes.into_owned(),
            pages.as_deref(),
            options.password,
            format_name,
            decode,
            max_image_bytes,
        )
        .map_err(pages_error),
        Some(Engine::OfficeOxide) => {
            // The office leg parses the container into resident memory (the
            // same amplification class the conversion lane meters): the
            // same input ceiling, explicit budget over the 32 MiB default.
            let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
            if bytes.len() > limit {
                return Err(input_ceiling_refusal(
                    Engine::OfficeOxide,
                    bytes.len(),
                    limit,
                ));
            }
            Ok(office_geometry(bytes, kind)?
                .into_iter()
                .enumerate()
                .map(|(page_index, geometry)| pdf_impl::PageImagesData {
                    page_index,
                    format: format_name.to_string(),
                    geometry: geometry.map(|g| pdf_impl::PageBox {
                        width_pt: g.width_pt,
                        height_pt: g.height_pt,
                        rotation: g.rotation,
                        crop: g.crop,
                    }),
                    images: Vec::new(),
                })
                .collect())
        }
        // geometry_engine's table is total: the Anydoc and Html2Md lanes
        // never come back from it.
        Some(_) => Err(DocumentError::Convert(
            "images: unreachable engine lane".into(),
        )),
    }
}

/// The multi-format `page_text_chars` probe: per unit of the resolved
/// format's geometry lane, the unit's geometry plus — PDF pages only —
/// the page's per-character boxes from the cached span parse
/// (`pdf_impl::page_text_chars`). The spine matches [`page_tables`]
/// exactly: resolve → capability → `format_name` → `pages=` non-PDF
/// refusal → password non-PDF refusal → `max_bytes == 0` → engine leg,
/// with the same `pages=` selection semantics. Chars are PDF-only: an
/// office row carries its declared geometry with `chars: []` (the
/// per-format capability statement; the `format` field is the marker), no
/// refused-marker. The no-geometry row: exactly one entry with
/// `geometry: None` and no chars. There is no decode knob (the cost is ≈
/// `page_layout`'s span leg) and no image-cap equivalent beyond the input
/// budget.
pub fn page_text_chars(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<Vec<pdf_impl::PageCharsData>, DocumentError> {
    page_text_chars_cow(
        Cow::Owned(bytes),
        name_hint,
        format,
        backend,
        pages,
        options,
    )
}

/// [`page_text_chars`], borrowing the caller's buffer: [`page_geometry_cow`]'s
/// copy contract.
#[doc(hidden)]
pub fn page_text_chars_cow(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
) -> Result<Vec<pdf_impl::PageCharsData>, DocumentError> {
    let kind = resolve(&bytes, name_hint, format)?;
    let lane = geometry_engine(kind, backend, &bytes)?;
    let format_name = resolved_name(kind, &bytes);
    if pages.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Pages(format!(
            "pages= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    if options.password.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Convert(format!(
            "password= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    if options.max_bytes.is_some_and(|limit| limit == 0) {
        return Err(DocumentError::Convert("max_bytes must be positive".into()));
    }
    match lane {
        None => {
            enforce_msg_sniffing_ceiling(&bytes, kind, format, options)?;
            Ok(vec![pdf_impl::PageCharsData {
                page_index: 0,
                format: format_name.to_string(),
                geometry: None,
                chars: Vec::new(),
            }])
        }
        Some(Engine::PdfOxide) => pdf_impl::page_text_chars(
            bytes.into_owned(),
            pages.as_deref(),
            options.password,
            format_name,
        )
        .map_err(pages_error),
        Some(Engine::OfficeOxide) => {
            let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
            if bytes.len() > limit {
                return Err(input_ceiling_refusal(
                    Engine::OfficeOxide,
                    bytes.len(),
                    limit,
                ));
            }
            Ok(office_geometry(bytes, kind)?
                .into_iter()
                .enumerate()
                .map(|(page_index, geometry)| pdf_impl::PageCharsData {
                    page_index,
                    format: format_name.to_string(),
                    geometry: geometry.map(|g| pdf_impl::PageBox {
                        width_pt: g.width_pt,
                        height_pt: g.height_pt,
                        rotation: g.rotation,
                        crop: g.crop,
                    }),
                    chars: Vec::new(),
                })
                .collect())
        }
        Some(_) => Err(DocumentError::Convert(
            "text-chars: unreachable engine lane".into(),
        )),
    }
}

/// The most entries one structure payload materializes: 200,000, applied
/// in document order to ALL THREE entry lists as ONE RUNNING BUDGET —
/// the cap counts every materialized entry object: docx BLOCKS and the
/// TABLE CELLS inside a table block (a cell is an entry object: 1M cells
/// rode inside ONE block pre-fix — blocks=1, marker false, 1M cell
/// objects in the payload), xlsx CELLS, html NODES and the GRID CELLS
/// inside a table node (300k cells rode inside ONE node pre-fix). The
/// walk stops building at zero remaining (xlsx's sheet walk has always
/// enforced the running budget; docx and html do now — the pre-fix
/// truncate-after-build let the cell lists through whole). The honest
/// statement of what this bounds: PAYLOAD CONSTRUCTION, not the parse —
/// office_oxide has already materialized every Cell and every docx block
/// by the time the seam sees them, so nothing here can un-spend the
/// parse, and the html collector has already built the node array. A
/// marshalling bound with a marker (`entries_truncated`), never a
/// refusal: per-object Python overhead (>> string bytes) is what a big
/// document costs past this point. Every format spends from the same
/// 200,000-entry running budget: DOCX blocks and table cells, HTML nodes
/// and grid cells, and XLSX metadata entries (worksheets, chartsheets,
/// unreadable sheets, unreadable parts, defined names, merged cells,
/// hyperlinks, comments) plus cells. XLSX marshals metadata in Phase 1
/// before cells in Phase 2, so normal-sized metadata survives cell-count
/// truncation while hostile metadata counts stay bounded. Truncate-with-
/// marker, never refuse — and never `page_tables`' `tables_refused` shape,
/// which is an engine-cost bail-out with per-page semantics, not a
/// truncation precedent. The stopped prefix keeps the reading-order
/// invariants: a docx table cut mid-cells keeps its grid metadata
/// (rows/cols/widths), its kept cells row-major; an html walk stopped at
/// the budget keeps parents-before-children (a parent is always earlier,
/// so the kept prefix is closed under `parent`), and cells inside a
/// stopped table drop WITH the table (a kept node's grid cells are its
/// own, below its own budget spend).
pub const MAX_STRUCTURE_ENTRIES: usize = 200_000;

/// The default per-field cap on emitted XLSX text, in Unicode scalar
/// values (32,768 — one above Excel's documented 32,767-character in-cell
/// limit). A workbook may repeat one large shared string across thousands of
/// cells, and dereferencing each cell to its full text amplifies one string
/// into a payload sized by the cell count; the cap bounds each field, the
/// SST memo bounds the copy, and [`MAX_XLSX_STRUCTURE_TEXT_BYTES`] bounds
/// the total.
pub const DEFAULT_XLSX_CELL_CHARS: usize = 32_768;

/// The cumulative UTF-8 text budget across one XLSX structure payload
/// (64 MiB — twice the default 32 MiB input ceiling). All file-controlled
/// variable-length text in the payload — workbook defined names, chartsheet,
/// unreadable-sheet, and unreadable-part names, worksheet names, declared
/// dimensions, worksheet damage notices (`XlsxSheet::damage`), merged cell
/// ranges, hyperlink refs/hrefs/anchors/tooltips,
/// comment refs/authors/text, cell string/error/temporal values, cell
/// formulas, and per-cell `number_format` strings — charges its emitted
/// UTF-8 byte length against this budget (metadata first in Phase 1, then
/// cells in document order in Phase 2). Generated or static fields whose
/// width is bounded by construction (`XlsxCell::reference`, computed
/// `XlsxSheet::used_range`, `XlsxCell::kind`, `XlsxSheet::state`) do not
/// charge it. This is a logical emitted-text budget rather than an exact
/// process-RSS bound: interned shared strings and memoized `number_format`
/// `Arc<str>`s are charged per referencing cell because PyO3 getters
/// materialize a fresh Python `str` on each access. When a charge would
/// exceed the remaining budget, emission of that list (or worksheet header)
/// stops and `entries_truncated` + `text_truncated` are set (plus
/// `XlsxSheet::comments_truncated` if a sheet's comment list stopped early).
pub const MAX_XLSX_STRUCTURE_TEXT_BYTES: usize = 64 * 1024 * 1024;

/// The structure surface's caller-tuned knobs beyond the routing
/// arguments, deliberately separate from [`ConvertOptions`]: no
/// structure-only knob rides the conversion surface, and no
/// conversion-only knob (a password, an element exclusion) rides this
/// one. `Default` is the measured-safe posture: the 32 MiB input ceiling
/// and the 32,768-scalar-value per-field XLSX text cap.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct StructureOptions {
    /// The engine-lane input ceiling in bytes; `None` keeps the 32 MiB
    /// [`DEFAULT_ANYDOC_INPUT_LIMIT`] default. Same contract as
    /// [`ConvertOptions::max_bytes`].
    pub max_bytes: Option<usize>,
    /// The per-field cap on emitted XLSX text, in Unicode scalar values;
    /// `None` applies [`DEFAULT_XLSX_CELL_CHARS`]. Applies to all
    /// file-controlled variable-length text fields: worksheet names,
    /// declared dimensions, worksheet damage notices (`XlsxSheet::damage`),
    /// merged-cell range strings, chartsheet,
    /// unreadable-sheet, and unreadable-part names, defined
    /// name/value/sheet-name fields, hyperlink
    /// cell_ref/href/anchor/tooltip fields, comment cell_ref/author/text
    /// fields, cell string/error values, and cell formulas. Serves the
    /// xlsx row only: a `Some` value on the docx, html, or msg rows is a
    /// `Convert` refusal, never a silently-ignored knob. Decoded ISO-8601
    /// temporal values are bounded by construction and are never cut (they
    /// still charge [`MAX_XLSX_STRUCTURE_TEXT_BYTES`]); number-format codes
    /// have their own 255-scalar-value cap ([`MAX_XLSX_NUMBER_FORMAT_CHARS`]).
    pub max_cell_chars: Option<usize>,
}

impl StructureOptions {
    /// Set the engine-lane input ceiling, in bytes.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = Some(max_bytes);
        self
    }

    /// Set the per-field XLSX text cap, in Unicode scalar values.
    #[must_use]
    pub fn with_max_cell_chars(mut self, max_cell_chars: usize) -> Self {
        self.max_cell_chars = Some(max_cell_chars);
        self
    }
}

/// Validate the cell cap after format capability resolution and before any
/// engine work. The binding uses an already-probed kind to apply the same
/// refusal before its metered read; unresolved probes defer to the core's
/// authoritative kind.
pub fn validate_structure_cell_cap(
    kind: Kind,
    max_cell_chars: Option<usize>,
) -> Result<(), DocumentError> {
    if max_cell_chars == Some(0) {
        return Err(DocumentError::Convert(
            "max_cell_chars must be positive".into(),
        ));
    }
    if max_cell_chars.is_some() && kind != Kind::Excel {
        return Err(DocumentError::Convert(format!(
            "max_cell_chars serves xlsx only: the resolved format is {}",
            kind.name()
        )));
    }
    Ok(())
}

/// Which engine lane a structure surface runs on. Derived, never stored:
/// the third routing table's one served answer per row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StructureLane {
    Docx,
    Xlsx,
    Html,
    Msg,
}

/// The structure surface's format-level refusal template: "document_structure
/// cannot serve {format}: {why}" — fired for
/// every kind refused on ALL backends, before the backend check, so a
/// `(pdf, anydoc)` call answers the pdf refusal, never an anydoc-template
/// message whose "use backend='auto' or 'oxide'" tail would be a lie here
/// (every backend refuses these rows). A capability refusal carried by
/// [`DocumentError::Convert`] (the geometry refusals' own vehicle), never
/// a new error kind.
fn structure_refusal(format: &str, why: &str) -> DocumentError {
    DocumentError::Convert(format!("document_structure cannot serve {format}: {why}"))
}

/// The pdf row's doctrine text: PDF's structure answer is already two
/// surfaces (page_layout's spans/lines/images, page_tables' per-cell
/// boxes), and this one serves the office/html/msg families' containers.
const PDF_STRUCTURE_WHY: &str = "pdf has no structure surface here — page_layout and \
     page_tables serve PDF pages (spans, lines, images, per-cell table boxes); \
     document_structure serves the office/html/msg families' containers";

/// The legacy trio's row: office_oxide parses doc/xls/ppt into its
/// converter-internal IR only (no `as_doc()`/`as_xls()`/`as_ppt()` raw
/// layer), and the IR's structure is the converter's rendering choice —
/// the thing the issues explicitly reject.
const LEGACY_STRUCTURE_WHY: &str = "office_oxide reads {format} only through its \
     converter-internal IR (no raw layer) — the converter's structure is a rendering \
     choice, not the document's";

/// The pptx row: the raw layer IS reachable (`as_pptx()`), so the message
/// must never claim impossibility — the surface is simply not built yet
/// (refused with an honest message until it ships; the single `payload`
/// getter makes a fourth variant additive later).
const PPTX_STRUCTURE_WHY: &str = "pptx's raw layer is reachable but its structure \
     surface is not built yet (slides/shapes/notes)";

/// The ODF/rtf/epub/csv row: these formats convert fine (anydoc's
/// whole-document markdown), but nothing exposes a parse tree: no raw
/// layer anywhere, and "the format converts fine" is stated so the
/// refusal is never misread as "unreadable".
fn no_structure_surface_why(format: &str) -> String {
    format!(
        "no structure surface exists for {format}: the conversion lane's anydoc engine is \
         whole-document markdown with no parse-tree exposure; office_oxide (the raw-layer \
         engine) reads the six MS formats only. The format converts fine (to_markdown/to_text); \
         it has no parse tree to serve"
    )
}

/// The Excel kind's OLE-container refusal: an OLE compound file
/// under the Excel kind is EITHER a legacy xls workbook OR an encrypted
/// xlsx package — both are CFB, and anydoc's detector answers `None` for
/// `EncryptedPackage`, so the seam cannot tell them apart without a full
/// legacy parse (bespoke CFB stream-name sniffing for one message: not
/// worth it). One union message naming both possibilities, container-aware
/// (`resolved_name`'s "xls"), never the wrong single diagnosis a
/// "legacy xls, no raw layer" message would give a password-protected
/// workbook.
fn structure_ole_refusal() -> DocumentError {
    structure_refusal(
        "xls",
        "the OLE container is a legacy xls workbook or an encrypted xlsx package (both are \
         CFB, and telling them apart needs a full legacy parse this surface does not run); \
         the xlsx raw layer is unreachable through it",
    )
}

/// The anydoc capability refusal on the SERVED office rows: the same shape
/// [`anydoc_capability_refusal`] carries, with
/// this surface's own lack named. Deliberately NOT [`DocumentError::UnsupportedBackend`]:
/// anydoc READS docx/xlsx (it is the conversion lane's engine for them),
/// so the format-level answer would be false; this refusal answers "can
/// this backend serve THIS call" — it cannot, its office lane is
/// whole-document markdown with no raw layer to walk. html's forced
/// backends stay [`DocumentError::UnsupportedBackend`] (byte-identical to
/// [`engine_for`]'s own html row): there the pair cannot convert at all.
fn structure_anydoc_refusal(format: &str) -> DocumentError {
    DocumentError::Convert(format!(
        "backend \"anydoc\" cannot serve document_structure for {format}: no structure \
         surface for that backend (its office lane is whole-document markdown; the raw \
         layers are office_oxide's); use backend='auto' or 'oxide' here"
    ))
}

/// The structure capability table: the THIRD routing table, documented
/// next to (never as a comment on) [`geometry_engine`]. Conversion routing
/// answers "who converts best"; geometry "who can declare geometry at
/// all"; this one answers "who can serve structure at all" — who has a
/// parse tree to report. The served rows are exactly the formats whose
/// engine hands over a raw layer (or, for html, whose collector IS the
/// parse path):
///
/// - docx, xlsx (ZIP): office_oxide's raw layers (`as_docx`/`as_xlsx`).
/// - html: html-to-markdown-rs's structure collector (a runtime option on
///   the conversion lane's own parse — no second parser, no second
///   opinion).
/// - msg: the crate's own MS-OXMSG reader ([`msg_impl::structure`]).
///
/// Every other kind is a format-level refusal ([`structure_refusal`]),
/// fired for EVERY backend (anydoc included, before the backend check —
/// the `(pdf, anydoc)` precedence pin): pdf (its answer is geometry +
/// tables, already two surfaces), the legacy trio (no raw layer; the IR
/// is converter-internal), pptx (raw layer reachable, surface not built),
/// and the anydoc-only families (no structure surface; the format
/// converts fine). html's forced backends keep conversion's own
/// [`DocumentError::UnsupportedBackend`] row byte-identical. The served
/// office rows refuse `backend="anydoc"` with the capability refusal
/// ([`structure_anydoc_refusal`]).
///
/// `bytes` is the (prefix of the) document, so the Excel kind's one
/// container-aware case can decide: an OLE signature under the Excel kind
/// is a legacy xls workbook OR an encrypted xlsx package — refused with
/// the union message ([`structure_ole_refusal`]) for every backend,
/// before the backend match (both possibilities refuse, so the container
/// decision precedes it like the other format-level rows).
///
/// The table is total: every `Kind` is one arm — no format falls out of a
/// default arm unasked.
fn structure_engine(
    kind: Kind,
    backend: Backend,
    bytes: &[u8],
) -> Result<StructureLane, DocumentError> {
    if kind == Kind::Excel && is_ole_container(bytes) {
        return Err(structure_ole_refusal());
    }
    let format_name = resolved_name(kind, bytes);
    match (kind, backend) {
        (Kind::Pdf, _) => Err(structure_refusal(Kind::Pdf.name(), PDF_STRUCTURE_WHY)),
        (Kind::Doc | Kind::Ppt, _) => {
            let why = LEGACY_STRUCTURE_WHY.replace("{format}", format_name);
            Err(structure_refusal(format_name, &why))
        }
        (Kind::Pptx, _) => Err(structure_refusal(format_name, PPTX_STRUCTURE_WHY)),
        (Kind::Rtf | Kind::Odt | Kind::Ods | Kind::Odp | Kind::Epub | Kind::Csv, _) => {
            let why = no_structure_surface_why(format_name);
            Err(structure_refusal(format_name, &why))
        }
        // conversion's own html row, byte-identical: the pair cannot
        // convert, so the structure lane — the same parse — cannot run.
        (Kind::Html, Backend::Auto) => Ok(StructureLane::Html),
        (Kind::Html, _) => Err(DocumentError::UnsupportedBackend {
            format: "html",
            backend: backend_name(backend),
        }),
        // The .msg lane is this crate's own, exactly as conversion routes
        // it: no third-party engine reads MS-OXMSG, so a forced backend is
        // the same capability refusal conversion raises.
        (Kind::Msg, Backend::Auto) => Ok(StructureLane::Msg),
        (Kind::Msg, _) => Err(DocumentError::UnsupportedBackend {
            format: "msg",
            backend: backend_name(backend),
        }),
        (Kind::Docx | Kind::Excel, Backend::Anydoc) => Err(structure_anydoc_refusal(format_name)),
        (Kind::Docx, _) => Ok(StructureLane::Docx),
        (Kind::Excel, _) => Ok(StructureLane::Xlsx),
    }
}

/// The structure surface's pre-read capability probe: the
/// [`structure_engine`] refusal the call will raise, resolved as far as
/// the format resolves WITHOUT the authoritative (whole-document) read —
/// an explicit `format=` decides alone, then the content markers in
/// `bytes` (the `data=` lane's own bytes; the `path=` lane's bounded
/// 64 KiB sniff prefix), then the name hint's extension. Same contract as
/// [`probe_geometry_capability`], keyed on the structure table, and — the
/// divergence the sibling surfaces don't have — fired for EVERY backend:
/// the format-level refusal family precedes the backend check, so a
/// `format="pdf"` refusal needs no bytes at all and fires under the GIL
/// from the name alone.
///
/// - `Err(refusal)`: the probed format is on a refused row (naming the
///   container: an OLE workbook says `xls`). The binding raises it after the
///   capability probe and before the authoritative read: a
///   positive content-resolve to a refused kind stops at the 64 KiB
///   prefix (or at the container's own directory) and refuses, never
///   reading the 32 MiB default first.
/// - `Ok(None)`: the probe could not resolve the format, or has only an
///   extension answer for a ZIP whose directory lies beyond the prefix and
///   could not be read either. The core's authoritative `resolve` — on the
///   real bytes, post-read — stays the only truth; whatever refusal fires
///   there fires then.
/// - `Ok(Some(kind))`: resolved, and the row serves this backend.
///
pub fn probe_structure_capability(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
) -> Result<Option<Kind>, DocumentError> {
    probe_structure_capability_with_container(bytes, name_hint, format, backend, None)
}

/// Container-aware twin of [`probe_structure_capability`] for the payload's
/// retained-file probe. `container` is the kind a ZIP container's own
/// directory named when that directory lay past the prefix
/// ([`sniff_late_zip_container`]), the same authority
/// [`probe_geometry_capability_with_container`] consults.
#[doc(hidden)]
pub fn probe_structure_capability_with_container(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    container: Option<Kind>,
) -> Result<Option<Kind>, DocumentError> {
    match probe_resolved_kind(bytes, name_hint, format, container) {
        Some(kind) => structure_engine(kind, backend, bytes).map(|_| Some(kind)),
        None => Ok(None),
    }
}

/// One `document_structure` report: the resolved format's vocabulary name
/// (the [`resolved_name`] spelling — the Excel kind's container-aware
/// `xls`/`xlsx` case included, `PageLayout.format`'s provenance precedent)
/// and exactly one per-format payload ([`StructurePayload`], the
/// compile-time one-of).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct StructureReport {
    /// The resolved format's vocabulary name. Provenance only (constant
    /// per served payload type), but the same spelling the refusals use.
    pub format: &'static str,
    /// The payload: exactly one variant by construction.
    pub payload: StructurePayload,
}

/// The one-of payload: a core enum, compile-time total — separate
/// optional getters would make the invariant untypable and `format`
/// un-narrowable for every static checker. The core owns plain
/// `#[derive(Clone, Debug, PartialEq)]` structs (office_oxide's own types
/// are `Debug, Clone` only — `CellValue` has no `PartialEq` — so
/// structural `==` is only cheap on the seam's own types), and the
/// binding layer wraps them in thin getter pyclasses the
/// `PageGeometry` way. `isinstance(report.payload, DocxStructure)` is the
/// Python narrowing.
///
/// Synced mirrors (keep variants in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum StructurePayload {
    Docx(DocxStructure),
    Xlsx(XlsxStructure),
    Html(HtmlStructure),
    /// Shared: the msg payload carries seventeen fields (eight optional
    /// strings) and is the enum's largest variant by far. The indirection
    /// keeps every `StructurePayload` small and lets the Python payload
    /// getter share the immutable value instead of copying its body strings.
    Msg(Arc<msg_impl::MsgStructure>),
}

/// The DOCX structure payload: the body's blocks in document
/// order, the section partition they hang from, and the note counts. The
/// tree is derivable by consumers (sections by the
/// [`DocxStructure::section_breaks`] counts; tables are nested payloads);
/// the list is the anchor surface. Entries carry container anchors, never
/// boxes — no coordinates anywhere.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct DocxStructure {
    /// The body's blocks, body order, one entry per
    /// `BlockElement` (paragraph or table). Headers/footers and note
    /// BODIES are not body blocks and are not here (the parity claim's
    /// documented exclusions); their counts ride alongside.
    pub blocks: Vec<DocxBlock>,
    /// PINNED: `body.section_breaks.len() + 1` — the body partition law
    /// `DocxBlock.section` derives from. NOT `doc.sections.len()`: a
    /// document with no body-level sectPr declares zero
    /// `SectionProperties` yet is one section. Declared sizes belong to
    /// `page_geometry`, not here.
    pub sections: usize,
    /// `body.section_breaks` verbatim: section i covers body elements
    /// `[prev_break, section_breaks[i])`; the final section runs to the
    /// end. Anchor math for `DocxBlock.section`.
    pub section_breaks: Vec<usize>,
    /// Footnote/endnote/comment BODY counts (v1 keeps note bodies out;
    /// the counts are the cheap part of the answer).
    pub footnotes: usize,
    /// Endnote body count.
    pub endnotes: usize,
    /// Comment body count.
    pub comments: usize,
    /// The raw layer's `unreadable_parts` verbatim (header/footer/note
    /// parts that exist but could not be read or parsed): mirrors
    /// [`XlsxStructure::unreadable_parts`] so partial-read loss is always on
    /// record rather than skipped silently.
    pub unreadable_parts: Vec<String>,
    /// True when the budget stopped the build at
    /// [`MAX_STRUCTURE_ENTRIES`] — blocks OR the table cells inside a
    /// table block (a cell is an entry object; the pre-fix
    /// truncate-after-build let 1M cells ride inside one block) — the
    /// marshalling bound; sheet/section metadata above stays complete —
    /// never a refusal.
    pub entries_truncated: bool,
}

/// One DOCX body block. `kind` discriminates; `level`/`outline_level`
/// exist for headings, `num_*`/`list_*` for list state (a numbered
/// heading carries BOTH — kind alone is the discriminator), `table` for
/// tables.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct DocxBlock {
    /// Position in `body.elements` — the stable container anchor.
    pub index: usize,
    /// Which section covers this block: the count of
    /// `section_breaks <= index` (section i owns elements
    /// `[prev_break, section_breaks[i])`).
    pub section: usize,
    /// `"heading" | "list_item" | "paragraph" | "table"`. Heading wins
    /// over list (Word's multilevel-list "Heading" gallery attaches numPr
    /// to heading styles: a numbered heading is the normal shape of
    /// headings), the converter's own rule.
    pub kind: &'static str,
    /// The block's visible text: runs joined with hidden-run resolution
    /// through the style chain, `w:br` → newline, `w:tab` → tab,
    /// text-box prose recursed, form-field display text surfaced,
    /// note-ref marks skipped, hyperlink runs included inline — the
    /// markdown lane's own block-text rules, re-derived. Pinned `""` for
    /// table blocks (the cells carry the text; a table block's own text
    /// would double it).
    pub text: String,
    /// Headings only: the markdown depth, `clamp(outline + 1, 1..=6)` —
    /// a depth-7..9 outline renders `######` on every markdown lane, so
    /// `level` clamps and `outline_level` carries the true depth.
    /// `None` for everything else.
    pub level: Option<u8>,
    /// Headings only: the heading ladder's raw 0-based outline level
    /// (0..8), the value `level` clamps away. The ladder: direct
    /// `w:outlineLvl` → the stylesheet's `basedOn` chain
    /// (`resolve_outline_level`) → the `Heading1..9` style-ID convention →
    /// the `heading N` style-NAME convention — the converter's ladder,
    /// re-derived in the seam (upstream keeps it crate-private).
    /// `None` for everything else.
    pub outline_level: Option<u8>,
    /// The raw `w:pStyle` string ("Heading1", "Caption", …) — the
    /// document's own name. `None` when the paragraph declares none.
    pub style_id: Option<String>,
    /// Numbering instance id, whenever the EFFECTIVE paragraph
    /// properties carry `numPr` with `numId != 0` — including a numbered
    /// heading's (that numPr is information, never suppressed) and
    /// including style-carried numPr (Word's "List Bullet"/"List Number"
    /// styles hold it in the style, and the markdown renders those
    /// lists). `numId=0` is ECMA-376's "no numbering" and reports `None`.
    pub num_id: Option<u32>,
    /// The numbering level (0-based), alongside `num_id`.
    pub ilvl: Option<u8>,
    /// The resolved number format's own name ("decimal", "bullet",
    /// "lower_letter", …) from `numbering.resolve_level` — the file's
    /// own vocabulary, never a rendered marker.
    pub list_format: Option<String>,
    /// The level's effective start (`startOverride`-aware, from
    /// `numbering.resolve_start`) — the level's own start, NOT a
    /// rendered ordinal (the markdown lane renumbers sequentially).
    pub start_number: Option<u32>,
    /// `kind == "table"` only: the grid.
    pub table: Option<DocxTable>,
    /// The block's hyperlinks, in order (hyperlink runs included).
    pub links: Vec<DocxLink>,
    /// The block's real pictures (drawings with a relationship id), in
    /// order. A DrawingML `shape` (no rid) is not a picture and is
    /// filtered; text-box drawings are not collected (the text walk
    /// recurses, the image list does not — v1 keeps the list anchored to
    /// the block's own runs).
    pub images: Vec<DocxImage>,
}

/// One DOCX table's grid. `cells` are present cells in row-major order;
/// every grid position is either a cell's origin or covered by a span.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct DocxTable {
    /// The grid's row count (`rows.len()`).
    pub rows: usize,
    /// The grid's column count (`grid.len()`).
    pub cols: usize,
    /// The `w:tblGrid` column widths, twips, verbatim (the raw layer's
    /// own numbers).
    pub col_widths_twips: Vec<i32>,
    /// The cells, row-major, origin cells AND `vMerge`-continue cells
    /// (a continue cell is emitted as its own cell at its own position,
    /// disclosed as inside the Restart span — the raw layer parses it as
    /// a real `w:tc`, and hiding it would misalign the row-major order).
    pub cells: Vec<DocxCell>,
    /// The `w:tblCaption` accessibility caption — the raw layer's only
    /// caption field (there is no "style convention's caption" in the
    /// raw layer to fall back to).
    pub caption: Option<String>,
}

/// One DOCX table cell. `row`/`col` are 0-based grid positions (col
/// accumulated through the row's `gridSpan`s, the raw layer's own
/// `grid_starts` walk re-derived); spans are 1 unless a merge covers.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct DocxCell {
    /// 0-based row.
    pub row: usize,
    /// 0-based starting column (gridSpan accumulation).
    pub col: usize,
    /// The cell's text (the same block walk as body blocks, trimmed).
    pub text: String,
    /// The row span: a `vMerge Restart` plus the count of same-column
    /// `Continue` cells below it; 1 otherwise (a hostile/absent value
    /// stays 1).
    pub row_span: usize,
    /// The column span (`w:gridSpan`, clamped to 1..=1000 — the raw
    /// layer's own `MAX_GRID_SPAN` clamp, re-derived).
    pub col_span: usize,
}

/// One DOCX hyperlink. `href`/`anchor` split the two target kinds
/// (rels-resolved External URL vs `w:anchor` internal bookmark name); a
/// target that carries BOTH a URL and a fragment keeps the fragment
/// alongside (`externalURL#fragment` is one target's two halves, never
/// an internal link).
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct DocxLink {
    /// The hyperlink's runs' text.
    pub text: String,
    /// The external URL (already resolved through the rels). `None` for
    /// an internal link.
    pub href: Option<String>,
    /// The internal bookmark name. `None` for an external link.
    pub anchor: Option<String>,
    /// The URI fragment when an external link also declares `w:anchor`.
    pub fragment: Option<String>,
    /// The screen-tip tooltip, when declared.
    pub tooltip: Option<String>,
}

/// One DOCX picture (a drawing with a relationship id). Bytes never cross
/// this surface; the rid joins to the package's image parts (the raw
/// layer keys its image map by rid and does not retain the target path,
/// so an image reports rid + extension, never `media/image5.png`).
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct DocxImage {
    /// The relationship id (`a:blip/@r:embed`, or a linked picture's
    /// `a:blip/@r:link`).
    pub relationship_id: String,
    /// The image part's file extension from the package's image map
    /// ("png", "jpeg", …), `None` when the part is not in the map (a
    /// linked image the package did not embed).
    pub file_ext: Option<String>,
    /// The alt text (`wp:docPr/@descr`).
    pub description: Option<String>,
    /// The declared width, points (EMU ÷ 12700.0, the pptx leg's own
    /// rule). `None` when the declared extent is 0 or negative — an
    /// undeclared extent is 0, and a non-positive one is no extent.
    pub width_pt: Option<f32>,
    /// The declared height, points (the same law).
    pub height_pt: Option<f32>,
    /// True for an inline drawing, false for a floating anchor.
    pub inline: bool,
    /// The `adec:decorative` flag: the picture carries no meaning
    /// (alt-less placeholder), assistive technology skips it. Carried,
    /// never dropped: it is the honest "why is there no alt text".
    pub decorative: bool,
}

/// The XLSX structure payload.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct XlsxStructure {
    /// The worksheets, sheet order, hidden included — built from the raw
    /// layer's `worksheets` filtered to worksheet/macro kinds, each
    /// carrying its own name and state (never zip'd against
    /// `workbook.sheets`: that list also names chartsheets and partless
    /// sheets, and a positional zip mislabels on any workbook with one).
    /// Macro sheets are served (their cells are the worksheet cell
    /// model).
    pub sheets: Vec<XlsxSheet>,
    /// The workbook's chart/dialog sheet names — kind-tagged worksheet
    /// entries with no cells in the raw layer's own list, named here so
    /// the tab list stays complete, capped at `max_cell_chars`.
    pub chartsheets: Vec<String>,
    /// The workbook-level defined names, capped at `max_cell_chars`, plus
    /// the sheet name a sheet-scoped `local_sheet_id` resolves to (it
    /// indexes `workbook.sheets`, not `sheets`).
    pub defined_names: Vec<XlsxDefinedName>,
    /// The 1904 date system flag, verbatim.
    pub date1904: bool,
    /// Names of sheets whose part could not be parsed — the raw layer's
    /// own (name, error) pairs' names, capped at `max_cell_chars`. Content
    /// IS partial here; the law is report-the-loss, the intact sheets
    /// served.
    pub unreadable_sheets: Vec<String>,
    /// Names of non-sheet package parts that could not be read or parsed
    /// (such as a malformed `xl/styles.xml` or a damaged relationship part),
    /// capped at `max_cell_chars`. When `xl/styles.xml` fails to parse,
    /// numeric date serials cannot be decoded and stay ordinary `"number"`
    /// cells; surfacing the failed part here ensures the degradation is on
    /// record, mirroring [`DocxStructure::unreadable_parts`].
    pub unreadable_parts: Vec<String>,
    /// True when emission stopped at [`MAX_STRUCTURE_ENTRIES`] (shared
    /// across metadata entries and cells), when upstream omitted unreadable
    /// sheets or parts past its own report cap, or when
    /// [`MAX_XLSX_STRUCTURE_TEXT_BYTES`] omitted any sheets, chartsheets,
    /// unreadable-sheet or unreadable-part names, merged ranges, cells,
    /// defined names, hyperlinks, or comments. Never set merely because a
    /// field was shortened by `max_cell_chars`.
    pub entries_truncated: bool,
    /// True when any file-controlled variable-length text field (sheet
    /// name, declared dimension, worksheet damage notice, merged-cell range,
    /// chartsheet, unreadable-sheet, or unreadable-part name, defined
    /// name/value/sheet name, hyperlink cell_ref/href/anchor/tooltip, comment
    /// cell_ref/author/text, cell value, or cell formula) was capped at
    /// `max_cell_chars`, or when the cumulative text budget omitted an
    /// entry.
    pub text_truncated: bool,
    /// True when any compiled number format's code exceeded
    /// [`MAX_XLSX_NUMBER_FORMAT_CHARS`]. Such a code is omitted (never
    /// truncated mid-token): the cells that named it stay non-temporal
    /// with `number_format: None`.
    pub number_format_omitted: bool,
}

/// One XLSX worksheet.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct XlsxSheet {
    /// The sheet's display name, capped at `max_cell_chars`.
    pub name: String,
    /// The visibility state spelled out: `"visible" | "hidden" |
    /// "veryHidden"`.
    pub state: &'static str,
    /// PINNED DEFINITION: the used range computed from the PARSED cells
    /// — min/max over every present cell (styled-but-empty cells count
    /// as present: Excel's own used-range notion) — rendered
    /// `"A1:D10"`. NOT the declared `<dimension>` (attacker-controlled,
    /// frequently absent; a sparse sheet whose dimension lies keeps its
    /// computed range and the declared string rides beside it).
    /// `None` for a sheet with no cells at all.
    pub used_range: Option<String>,
    /// The declared `<dimension>` string, capped at `max_cell_chars`, for
    /// provenance — never the used range's source.
    pub declared_dimension: Option<String>,
    /// The used range's max row index, 0-based. `None` for an empty
    /// sheet (no cells → no bounds — `used_range` is `Option` and these
    /// are too).
    pub max_row: Option<usize>,
    /// The used range's max column index, 0-based (the same law).
    pub max_col: Option<usize>,
    /// The sheet's present cells, row-major, sparse.
    pub cells: Vec<XlsxCell>,
    /// The merged ranges as ref strings ("B2:C3"), capped at
    /// `max_cell_chars`. Emission stops when [`MAX_STRUCTURE_ENTRIES`] or
    /// [`MAX_XLSX_STRUCTURE_TEXT_BYTES`] is exhausted, setting
    /// [`XlsxStructure::entries_truncated`].
    pub merged_cells: Vec<String>,
    /// The sheet's hyperlinks, part order. Emission stops when
    /// [`MAX_STRUCTURE_ENTRIES`] or [`MAX_XLSX_STRUCTURE_TEXT_BYTES`] is
    /// exhausted, setting [`XlsxStructure::entries_truncated`].
    pub hyperlinks: Vec<XlsxHyperlink>,
    /// The sheet's cell comments, document order.
    pub comments: Vec<XlsxComment>,
    /// Number of formulas dropped upstream by the parser (for example, a
    /// shared-formula master longer than Excel's 8,192-character limit, its
    /// followers, or followers past the parser's text budget). Never
    /// incremented for local `max_cell_chars` formula capping.
    pub formulas_dropped: usize,
    /// True when comments were omitted from this sheet — either upstream by
    /// the parser or locally because [`MAX_STRUCTURE_ENTRIES`] or the
    /// cumulative 64 MiB text budget stopped emitting this sheet's comment
    /// list. Not set merely because an individual comment's text or author
    /// was shortened by `max_cell_chars`.
    pub comments_truncated: bool,
    /// Set when the worksheet's XML is malformed or truncated and only rows
    /// before the damage were salvaged: describes what was kept and where
    /// parsing stopped. Capped at `max_cell_chars` and charged against
    /// [`MAX_XLSX_STRUCTURE_TEXT_BYTES`]; `None` for intact worksheets.
    pub damage: Option<String>,
}

/// One XLSX cell: the reference, value and formula, with the original serial
/// and number-format provenance preserved when a temporal value is decoded.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct XlsxCell {
    /// The cell reference ("B3"): the 0-based `row`/`col` coordinate rendered
    /// as an Excel A1 reference.
    pub reference: String,
    /// 0-based row.
    pub row: usize,
    /// 0-based column.
    pub col: usize,
    /// The value's own type, spelled out: `"number" | "string" |
    /// "boolean" | "error" | "date" | "datetime" | "time" |
    /// "duration" | "empty"`. A numeric cell whose cell-level number format
    /// (`<c s="...">`, including one-level `cellStyleXfs` fallback) is a
    /// date, datetime, time or elapsed-duration format is decoded:
    /// `date`/`datetime`/`time`/`duration` with a strict ISO-8601 value.
    /// Formats carried only on `<row s="...">` or `<col style="...">`
    /// without a cell `s` attribute are not inherited (the cell stays
    /// `"number"` with `number_format_id: None`). A calendar serial that is
    /// out of range (the phantom 1900-02-29, a negative date/time, a date
    /// past 9999-12-31, or a non-finite serial) keeps its declared kind
    /// with `value: None` and `raw_serial: Some(n)`; a time-only format
    /// decodes the fractional time of day even on a full datetime serial.
    /// `value_truncated` never applies to these bounded strings.
    pub kind: &'static str,
    /// The value by `kind`: number → float, boolean → bool,
    /// string/error → the string, a decoded temporal cell → the ISO-8601
    /// string, empty → `None`. Text is bounded at the caller's per-field
    /// cap ([`StructureOptions::max_cell_chars`],
    /// [`DEFAULT_XLSX_CELL_CHARS`] when unset): UTF-8 codepoint-boundary
    /// safe, no ellipsis, and `value_truncated` says whether this cell's
    /// text was cut. ISO-8601 temporal values are bounded by construction
    /// and are never cut. A missing shared-string index reports `""` (the
    /// renderer's own `unwrap_or("")`).
    pub value: Option<XlsxScalar>,
    /// The resolved `<f>` formula text (including shared-formula follower
    /// expansion), capped at `max_cell_chars`, when present.
    pub formula: Option<String>,
    /// Formula cells: whether a cached value rode the file (`formula` is
    /// Some AND the value is not Empty). A formula whose cached `<v>` is
    /// absent reports False; a `t="e"` cell with no `<v>` parses to the
    /// empty error string and reports True (the file stated an error). Note
    /// that if the parser dropped a shared formula (`XlsxSheet::formulas_dropped`),
    /// `formula` is `None` and `has_cached_value` is `false` even when the
    /// cell still holds its cached value.
    pub has_cached_value: bool,
    /// The numeric value exactly as the file stores it, on a numeric cell
    /// whose number format decoded as temporal — an invalid or non-finite
    /// serial included (`value: None`, the file's own number kept, so a
    /// hostile `<v>NaN</v>` surfaces as NaN rather than being invented
    /// away). `None` everywhere else: a `t="d"` cell carries its ISO
    /// text, not a serial.
    pub raw_serial: Option<f64>,
    /// The effective number-format id from the cell's stylesheet entry
    /// (`<c s="...">`, one-level `cellStyleXfs` fallback included; row- and
    /// column-carried styles on `<row s="...">` / `<col style="...">` are
    /// not inherited). `None` when unstyled, or when the effective format
    /// is the unoverridden General (id 0).
    pub number_format_id: Option<u32>,
    /// The effective format code, canonical built-in or workbook-declared,
    /// at or under [`MAX_XLSX_NUMBER_FORMAT_CHARS`]. `None` when unstyled,
    /// General, omitted for size (reported on
    /// [`XlsxStructure::number_format_omitted`]), or a built-in id whose
    /// canonical code text the engine does not carry (the locale 27–36 and
    /// 50–58 formats, where `number_format_id` is still reported).
    pub number_format: Option<Arc<str>>,
    /// True when this cell's value text was capped at `max_cell_chars`.
    /// Numeric, boolean, empty and temporal cells are never truncated.
    pub value_truncated: bool,
    /// True when this cell's formula text was capped at `max_cell_chars`.
    pub formula_truncated: bool,
}

/// The Python-side value a cell's `value` getter returns: bool | float |
/// str | None, discriminated by [`XlsxCell::kind`]. The core's own enum
/// so the payload struct stays a plain `PartialEq` struct.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum XlsxScalar {
    /// A boolean cell.
    Bool(bool),
    /// An ordinary numeric cell; temporal serials decode to `Text` and keep
    /// the original number in `XlsxCell::raw_serial`.
    Number(f64),
    /// A string, error, temporal value, or dereferenced shared string.
    /// Shared strings are interned once per SST index, so a string repeated
    /// across many cells shares one allocation.
    Text(Arc<str>),
}

/// One sheet-scoped or workbook-level defined name.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct XlsxDefinedName {
    /// The name, capped at `max_cell_chars`.
    pub name: String,
    /// The formula/reference value, capped at `max_cell_chars`.
    pub value: String,
    /// The sheet the name is scoped to, 0-based into `workbook.sheets`
    /// (the workbook's OWN sheet list — chartsheets included — never
    /// this payload's `sheets`), verbatim; `None` for a workbook-level
    /// name.
    pub local_sheet_id: Option<u32>,
    /// That sheet's display name resolved from `workbook.sheets`, when
    /// `local_sheet_id` is in range, capped at `max_cell_chars`.
    pub local_sheet_name: Option<String>,
    /// The name's hidden flag, verbatim.
    pub hidden: bool,
    /// True when `name`, `value`, or `local_sheet_name` was capped at
    /// `max_cell_chars`.
    pub text_truncated: bool,
}

/// One XLSX sheet hyperlink: `href`/`anchor` split exactly like
/// [`DocxLink`] (a sheet-internal location is not a URL string).
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct XlsxHyperlink {
    /// The cell the link sits on ("A1"), capped at `max_cell_chars`.
    pub cell_ref: String,
    /// The external URL, capped at `max_cell_chars`. `None` for an internal
    /// location.
    pub href: Option<String>,
    /// The internal location (sheet/cell), capped at `max_cell_chars`.
    /// `None` for a URL.
    pub anchor: Option<String>,
    /// The tooltip, capped at `max_cell_chars`, when declared.
    pub tooltip: Option<String>,
    /// True when `cell_ref`, `href`, `anchor`, or `tooltip` was capped at
    /// `max_cell_chars`.
    pub text_truncated: bool,
}

/// One XLSX cell comment.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct XlsxComment {
    /// The cell the comment is attached to, capped at `max_cell_chars`.
    pub cell_ref: String,
    /// The comment's author, capped at `max_cell_chars`, when the part
    /// names one.
    pub author: Option<String>,
    /// The comment's text, capped at `max_cell_chars`.
    pub text: String,
    /// True when `cell_ref`, `author`, or `text` was capped at
    /// `max_cell_chars`.
    pub text_truncated: bool,
}

/// The HTML structure payload: the collector's flat node
/// array. No second tables list — the Table nodes carry the grids (the
/// collector clones each grid into the node AND into
/// `ConversionResult.tables`, whose `TableData` also carries the markdown
/// rendering this surface discards; exposing both would double the table
/// payload for zero information).
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct HtmlStructure {
    /// The nodes, reading order, parents before children (a parent index
    /// is always earlier: the collector pushes the container before its
    /// child). The auto-built `Group` tree IS the heading tree; the flat
    /// `Heading` nodes are the entries.
    pub nodes: Vec<HtmlNode>,
    /// True when the budget stopped the build at
    /// [`MAX_STRUCTURE_ENTRIES`] — nodes OR the grid cells inside a
    /// table node (a cell is an entry object; the pre-fix
    /// truncate-after-build let 300k cells ride inside one node): the
    /// kept prefix stays index-sound (parents are always earlier) and
    /// every kept node's `children` is filtered to kept indices; cells
    /// inside a stopped table drop with the table.
    pub entries_truncated: bool,
}

/// One HTML node. `kind` is one of the NINE reachable kinds
/// ("heading", "paragraph", "list", "list_item", "table", "image",
/// "code", "quote", "group"); the crate enum's other variants
/// (definition lists, raw blocks, metadata blocks) are produced only by
/// a builder nothing in the convert path calls, and a future/unreachable
/// variant mapping here is a typed `Convert` error, never a silent
/// `kind=None`.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct HtmlNode {
    /// The crate's deterministic node id.
    pub id: String,
    /// The parent node's index (`None` for roots). Always earlier than
    /// this node.
    pub parent: Option<u32>,
    /// The children's indices, reading order.
    pub children: Vec<u32>,
    /// The crate's per-node attribute map — headings carry `{"id": …}`
    /// when the source heading had one (the anchor work's handle);
    /// image nodes carry `None` (the collector drops img attributes:
    /// declared dimensions are NOT served — the spec's own disclosure,
    /// with the visitor-feature path as the v1.x completion).
    pub attributes: Option<std::collections::HashMap<String, String>>,
    /// The node kind (the nine reachable ones, above).
    pub kind: &'static str,
    /// The node's text (heading/paragraph/list_item/code).
    pub text: Option<String>,
    /// Heading level 1-6 (a Group: the level that created it).
    pub level: Option<u8>,
    /// List: whether ordered.
    pub ordered: Option<bool>,
    /// Code: the language, when declared.
    pub language: Option<String>,
    /// Group: the section label — the creating heading's text (the
    /// crate's `label` and `heading_text` are the same string; one
    /// field is carried).
    pub label: Option<String>,
    /// Image: the src URL.
    pub src: Option<String>,
    /// Image: the alt text.
    pub alt: Option<String>,
    /// Table: the grid (rows/cols + sparse origin cells with
    /// row/col/row_span/col_span/is_header). Nested tables: the inner
    /// grid is ALSO collected (its own Table node, the inner table
    /// closing first) while the outer cell carries the flattened text —
    /// the observed collector behavior, disclosed.
    pub grid: Option<HtmlGrid>,
    /// Inline annotations, byte offsets into `text` — links carry
    /// url+title. The link-context rule: a link's enclosing section is
    /// the nearest GROUP ancestor (walk `parent`); headings have no
    /// children (a heading CREATEs a Group sibling), and a link on a
    /// heading lives on the Heading node itself.
    pub annotations: Vec<HtmlAnnotation>,
}

/// One HTML table grid (the crate's `TableGrid`, verbatim shape).
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct HtmlGrid {
    /// The grid's row count.
    pub rows: u32,
    /// The grid's column count.
    pub cols: u32,
    /// The origin cells, ordered by (row, col), sparse: positions
    /// covered by a span have no entry.
    pub cells: Vec<HtmlGridCell>,
}

/// One HTML grid cell (the crate's `GridCell`, verbatim shape).
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct HtmlGridCell {
    /// The cell's text.
    pub content: String,
    /// 0-based row.
    pub row: u32,
    /// 0-based column.
    pub col: u32,
    /// The row span (1 unless a merge covers).
    pub row_span: u32,
    /// The column span (1 unless a merge covers).
    pub col_span: u32,
    /// Whether this is a header cell (`<th>`).
    pub is_header: bool,
}

/// One inline annotation on an HTML node's text: a byte range plus its
/// kind — url+title for links.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct HtmlAnnotation {
    /// The annotation kind ("link", "bold", "italic", "underline",
    /// "strikethrough", "code", "subscript", "superscript",
    /// "highlight").
    pub kind: &'static str,
    /// Start byte offset into the node's text (inclusive).
    pub start: u32,
    /// End byte offset (exclusive).
    pub end: u32,
    /// Link: the href, verbatim (no decoding, no resolution).
    pub url: Option<String>,
    /// Link: the `title` attribute, when declared.
    pub title: Option<String>,
}

/// The multi-format `document_structure` probe: one report whose resolved `format` discriminates and whose
/// `payload` is exactly one of the four per-format structures — the
/// docx heading/list/table/link surface from the office_oxide RAW layer,
/// the xlsx sheets/cells/types surface from the same, the html
/// heading/link/image/table surface from the conversion lane's own
/// structure collector (one parse, no second opinion), and the msg
/// MAPI metadata surface (sender, recipients, attachments, raw body parts)
/// from the crate's own MS-OXMSG reader.
///
/// The spine mirrors [`page_geometry`]'s exactly (resolve → capability
/// table → option validation → engine doors), with the surface's own
/// refusal order (pinned):
///
/// 1. `resolve` — the explicit `format=` is trusted and NEVER re-sniffed
///    (the conversion lane's own precedence): `format="html"` on docx
///    bytes is the html lane's own binary-input refusal, `format="docx"`
///    on pdf bytes the office leg's typed parse error; the fix-it is
///    `sniff()`. The one container-dependent name is the Excel OLE case
///    (`resolved_name`).
/// 2. `structure_engine` — the format-level refusals (every refused kind
///    on every backend: pdf, the legacy trio, pptx, the anydoc-only
///    families, the Excel-OLE union), then html's forced-backend
///    `UnsupportedBackend`, then the served office rows' anydoc
///    capability refusal.
/// 3. `max_bytes == 0` → `"max_bytes must be positive"`.
/// 4. `max_cell_chars == 0` → `"max_cell_chars must be positive"`, and a
///    `Some` cell cap on the docx, html, or msg rows → a refusal naming the
///    xlsx-only knob (never silently ignored).
/// 5. the engine doors — the office legs' audit + input ceiling (the
///    same 32 MiB default, the same message shape, as
///    [`page_geometry`]'s office leg) and the html leg's input ceiling
///    (the conversion lane's ~23× figure is a LOWER bound for the
///    structure lane, which also holds the node array; 32 MiB kept, so
///    labeled).
///
/// There is no `password` on [`StructureOptions`]: no served format
/// accepts one, so the Rust seam cannot be handed one at all.
///
/// Per-format payload laws live on the payload structs
/// ([`DocxStructure`]/[`XlsxStructure`]/[`HtmlStructure`]/[`msg_impl::MsgStructure`])
/// and their entries; the surface-wide laws: entries carry container anchors,
/// never boxes (no coordinates anywhere); loss is reported
/// (`unreadable_parts`/`unreadable_sheets`), never skipped silently; and
/// the marshalling caps ([`MAX_STRUCTURE_ENTRIES`],
/// [`MAX_XLSX_STRUCTURE_TEXT_BYTES`], and msg's per-list caps) truncate
/// with a marker rather than refusing.
pub fn document_structure(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    options: &StructureOptions,
) -> Result<StructureReport, DocumentError> {
    document_structure_cow(Cow::Owned(bytes), name_hint, format, backend, options)
}

/// [`document_structure`], borrowing the caller's buffer: the structure
/// surface's binding entry, with [`to_markdown_with_cow`]'s copy contract.
/// Only the office leg (`Docx`/`Xlsx`) needs an owned container; the HTML
/// and `.msg` legs read the caller's bytes in place.
#[doc(hidden)]
pub fn document_structure_cow(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    options: &StructureOptions,
) -> Result<StructureReport, DocumentError> {
    let kind = resolve(&bytes, name_hint, format)?;
    let lane = structure_engine(kind, backend, &bytes)?;
    if options.max_bytes.is_some_and(|limit| limit == 0) {
        return Err(DocumentError::Convert("max_bytes must be positive".into()));
    }
    validate_structure_cell_cap(kind, options.max_cell_chars)?;
    // The provenance name, resolved while the bytes are still borrowed
    // (the parse below moves them): the Excel kind's container-aware
    // xls/xlsx spelling included.
    let format_name = resolved_name(kind, &bytes);
    let payload = match lane {
        StructureLane::Docx | StructureLane::Xlsx => {
            // The office leg parses the container into resident memory
            // (the same amplification class the conversion lane meters):
            // the same input ceiling, explicit budget over the 32 MiB
            // default, the same message shape as page_geometry's office
            // leg.
            let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
            if bytes.len() > limit {
                return Err(input_ceiling_refusal(
                    Engine::OfficeOxide,
                    bytes.len(),
                    limit,
                ));
            }
            audit_oxide_container(&bytes)?;
            let format = match kind {
                Kind::Docx => office_oxide::DocumentFormat::Docx,
                // The Excel kind's OLE container was refused in
                // structure_engine; a ZIP package is xlsx.
                Kind::Excel => office_oxide::DocumentFormat::Xlsx,
                _ => {
                    return Err(DocumentError::Convert(
                        "office_oxide: unreachable kind".into(),
                    ));
                }
            };
            let doc = office_oxide::Document::from_reader(Cursor::new(bytes.into_owned()), format)
                .map_err(|e| Convert(format!("office_oxide: {e}")))?;
            match kind {
                Kind::Docx => {
                    let raw = doc.as_docx().ok_or_else(|| {
                        Convert("office_oxide: the docx parse lost its raw layer".into())
                    })?;
                    StructurePayload::Docx(structure_docx(raw))
                }
                Kind::Excel => {
                    let raw = doc.as_xlsx().ok_or_else(|| {
                        Convert("office_oxide: the xlsx parse lost its raw layer".into())
                    })?;
                    StructurePayload::Xlsx(structure_xlsx(raw, options.max_cell_chars))
                }
                // structure_engine's table is total: nothing else routes here.
                _ => {
                    return Err(DocumentError::Convert(
                        "office_oxide: unreachable kind".into(),
                    ));
                }
            }
        }
        StructureLane::Html => {
            // The html leg's input ceiling: the conversion lane's ~23x
            // measured amplification is the figure for the lane WITHOUT
            // the structure collector — this lane also holds the node
            // array (node text duplicates body text, group labels
            // duplicate heading text, annotations and ids), so 23x is a
            // LOWER bound here. The data is already resident in the
            // collector's tree, so the marginal factor is bounded; the
            // 32 MiB default stands, labeled as the lower bound it is.
            let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
            if bytes.len() > limit {
                return Err(input_ceiling_refusal(Engine::Html2Md, bytes.len(), limit));
            }
            StructurePayload::Html(structure_html(&bytes)?)
        }
        StructureLane::Msg => {
            // The msg leg holds the container plus its bounded
            // property/body streams: the conversion lane's own 32 MiB
            // default and message shape.
            let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
            if bytes.len() > limit {
                return Err(input_ceiling_refusal(Engine::Msg, bytes.len(), limit));
            }
            StructurePayload::Msg(Arc::new(
                msg_impl::structure(&bytes).map_err(|err| Convert(format!("msg: {err}")))?,
            ))
        }
    };
    Ok(StructureReport {
        format: format_name,
        payload,
    })
}

/// The HTML structure leg: the conversion lane's own parse, run once with
/// the structure collector on (`include_document_structure: true` routes
/// it to tier-2; the conversion output is IGNORED — the surface returns
/// structure only). `result.document` being `None` is a refusal, never an
/// empty structure; `result.content` is deliberately NOT required (the
/// html_markdown lane's `.content.ok_or("no content")` is the wrong copy
/// here: an all-style document can have structure and no markdown).
fn structure_html(bytes: &[u8]) -> Result<HtmlStructure, DocumentError> {
    let html = html_prepared(bytes);
    let options = html_to_markdown_rs::ConversionOptions {
        extract_metadata: false,
        include_document_structure: true,
        ..Default::default()
    };
    let result = html_to_markdown_rs::convert(&html, options)
        .map_err(|e| Convert(format!("html-to-markdown-rs: {e}")))?;
    let depth_truncated = result.warnings.iter().any(|warning| {
        matches!(
            warning.kind,
            html_to_markdown_rs::WarningKind::DepthLimitExceeded
                | html_to_markdown_rs::WarningKind::TruncatedInput
        )
    });
    let document = result.document.ok_or_else(|| {
        Convert("html-to-markdown-rs: the structure collector returned no document".into())
    })?;
    // The entry budget ([`MAX_STRUCTURE_ENTRIES`]): nodes AND the grid
    // cells inside a table node both spend it (a cell is an entry
    // object), the mapping stops building at zero remaining, `truncated`
    // flips once anything was dropped. The kept prefix is the reading
    // order's prefix — parents are always earlier, so it stays closed
    // under `parent`; children are filtered to kept indices; cells inside
    // a stopped table drop with the table.
    let mut budget = MAX_STRUCTURE_ENTRIES;
    let mut truncated = false;
    let mut nodes = Vec::with_capacity(document.nodes.len().min(MAX_STRUCTURE_ENTRIES));
    for node in &document.nodes {
        if budget == 0 {
            truncated = true;
            break;
        }
        budget -= 1;
        nodes.push(html_node(node, &mut budget, &mut truncated)?);
    }
    // The kept prefix stays index-sound: children indices are always
    // LATER than the parent's, so a kept node's children beyond the cut
    // are filtered away (no kept node points past the array).
    let kept = nodes.len() as u32;
    if truncated {
        for node in &mut nodes {
            node.children.retain(|&child| child < kept);
        }
    }
    Ok(HtmlStructure {
        nodes,
        entries_truncated: truncated || depth_truncated,
    })
}

/// One collector node into the payload's own type. `budget` is the
/// structure payload's shared entry budget (the node itself was already
/// spent by the caller); the node's grid cells spend it (a cell is an
/// entry object), `truncated` flips once anything was dropped. An
/// unreachable node kind (the `tl`-based builder's variants: definition
/// lists, raw blocks, metadata blocks — nothing in the convert path
/// pushes them) is a typed `Convert` error, never a silent `kind=None`.
fn html_node(
    node: &html_to_markdown_rs::DocumentNode,
    budget: &mut usize,
    truncated: &mut bool,
) -> Result<HtmlNode, DocumentError> {
    let (kind, text, level, ordered, language, label, src, alt, grid) = match &node.content {
        html_to_markdown_rs::NodeContent::Heading { level, text } => (
            "heading",
            Some(text.clone()),
            Some(*level),
            None,
            None,
            None,
            None,
            None,
            None,
        ),
        html_to_markdown_rs::NodeContent::Paragraph { text } => (
            "paragraph",
            Some(text.clone()),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        ),
        html_to_markdown_rs::NodeContent::List { ordered } => {
            ("list", None, None, Some(*ordered), None, None, None, None, None)
        }
        html_to_markdown_rs::NodeContent::ListItem { text } => (
            "list_item",
            Some(text.clone()),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        ),
        html_to_markdown_rs::NodeContent::Table { grid } => (
            "table",
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(html_grid(grid, budget, truncated)),
        ),
        html_to_markdown_rs::NodeContent::Image {
            description,
            src,
            ..
            // image_index is always None here: the inline-images feature
            // is off (default-features = false), so no index is ever
            // assigned — carried as absent, disclosed.
        } => (
            "image",
            None,
            None,
            None,
            None,
            None,
            src.clone(),
            description.clone(),
            None,
        ),
        html_to_markdown_rs::NodeContent::Code { text, language } => (
            "code",
            Some(text.clone()),
            None,
            None,
            language.clone(),
            None,
            None,
            None,
            None,
        ),
        html_to_markdown_rs::NodeContent::Quote => {
            ("quote", None, None, None, None, None, None, None, None)
        }
        html_to_markdown_rs::NodeContent::Group {
            label,
            heading_level,
            ..
            // heading_text duplicates `label` (the collector sets both
            // to the creating heading's text): one field carried.
        } => (
            "group",
            None,
            *heading_level,
            None,
            None,
            label.clone(),
            None,
            None,
            None,
        ),
        // Nothing in the convert path pushes these four (the `tl`-based
        // builder that does is dead); a variant that ever appears is a
        // typed refusal naming it, never a silent kind=None.
        other @ (html_to_markdown_rs::NodeContent::DefinitionList
        | html_to_markdown_rs::NodeContent::DefinitionItem { .. }
        | html_to_markdown_rs::NodeContent::RawBlock { .. }
        | html_to_markdown_rs::NodeContent::MetadataBlock { .. }) => {
            return Err(Convert(format!(
                "html-to-markdown-rs: the structure collector reported the node kind {other:?}, which this surface does not model"
            )));
        }
    };
    let annotations = node
        .annotations
        .iter()
        .map(|a| {
            let (kind, url, title) = match &a.kind {
                html_to_markdown_rs::AnnotationKind::Bold => ("bold", None, None),
                html_to_markdown_rs::AnnotationKind::Italic => ("italic", None, None),
                html_to_markdown_rs::AnnotationKind::Underline => ("underline", None, None),
                html_to_markdown_rs::AnnotationKind::Strikethrough => ("strikethrough", None, None),
                html_to_markdown_rs::AnnotationKind::Code => ("code", None, None),
                html_to_markdown_rs::AnnotationKind::Subscript => ("subscript", None, None),
                html_to_markdown_rs::AnnotationKind::Superscript => ("superscript", None, None),
                html_to_markdown_rs::AnnotationKind::Highlight => ("highlight", None, None),
                html_to_markdown_rs::AnnotationKind::Link { url, title } => {
                    ("link", Some(url.clone()), title.clone())
                }
            };
            HtmlAnnotation {
                kind,
                start: a.start,
                end: a.end,
                url,
                title,
            }
        })
        .collect();
    Ok(HtmlNode {
        id: node.id.clone(),
        parent: node.parent,
        children: node.children.clone(),
        attributes: node.attributes.clone(),
        kind,
        text,
        level,
        ordered,
        language,
        label,
        src,
        alt,
        grid,
        annotations,
    })
}

/// The crate's grid, verbatim shape, under the shared entry budget:
/// each materialized cell spends 1, the walk stops at zero remaining
/// (a stopped table keeps rows/cols, its kept cells (row, col)-ordered),
/// `truncated` flips once cells were dropped.
fn html_grid(
    grid: &html_to_markdown_rs::TableGrid,
    budget: &mut usize,
    truncated: &mut bool,
) -> HtmlGrid {
    let mut cells = Vec::new();
    for cell in &grid.cells {
        if *budget == 0 {
            *truncated = true;
            break;
        }
        *budget -= 1;
        cells.push(HtmlGridCell {
            content: cell.content.clone(),
            row: cell.row,
            col: cell.col,
            row_span: cell.row_span,
            col_span: cell.col_span,
            is_header: cell.is_header,
        });
    }
    HtmlGrid {
        rows: grid.rows,
        cols: grid.cols,
        cells,
    }
}

/// The DOCX structure builder: the raw layer's body walked once — the
/// heading ladder re-derived (F1's two-rung markdown lane + the
/// converter's convention rung), list membership on the EFFECTIVE
/// properties, the block-text walk, and the table grids. `budget` is the
/// shared entry budget ([`MAX_STRUCTURE_ENTRIES`]): blocks AND the table
/// cells inside a table block both spend it (a cell is an entry object),
/// the walk stops building at zero remaining, and `truncated` flips once
/// anything was dropped.
fn structure_docx(raw: &office_oxide::docx::DocxDocument) -> DocxStructure {
    let styles = raw.styles.as_ref();
    let mut blocks = Vec::with_capacity(raw.body.elements.len().min(MAX_STRUCTURE_ENTRIES));
    let mut budget = MAX_STRUCTURE_ENTRIES;
    let mut truncated = false;
    // `section_breaks` is monotonically non-decreasing in document order;
    // advance one cursor so assigning every block's section is O(blocks + breaks).
    let sorted_breaks: Cow<'_, [usize]> = if raw.body.section_breaks.is_sorted() {
        Cow::Borrowed(&raw.body.section_breaks)
    } else {
        let mut copy = raw.body.section_breaks.clone();
        copy.sort_unstable();
        Cow::Owned(copy)
    };
    let mut section = 0usize;
    for (index, element) in raw.body.elements.iter().enumerate() {
        // Stop building at zero remaining: the kept prefix is in document
        // order, the marker set.
        if budget == 0 {
            truncated = true;
            break;
        }
        budget -= 1;
        while sorted_breaks
            .get(section)
            .is_some_and(|&count| count <= index)
        {
            section += 1;
        }
        let block = match element {
            office_oxide::docx::BlockElement::Paragraph(p) => {
                let outline = docx_prose::outline_level(p, styles);
                // List membership is on the EFFECTIVE properties (the
                // markdown lane's own rule): Word's "List Bullet"/"List
                // Number" styles carry `w:numPr` in the STYLE, and a
                // direct-`w:pPr` read reports None for exactly the lists
                // the markdown renders.
                let effective = match styles {
                    Some(sheet) => sheet.effective_paragraph_properties(p.properties.as_ref()),
                    None => p.properties.clone().unwrap_or_default(),
                };
                let numbering = effective
                    .numbering_ref
                    .as_ref()
                    .filter(|nr| nr.num_id != 0)
                    .map(|nr| (nr.num_id, nr.ilvl));
                let (num_id, ilvl, list_format, start_number) = match numbering {
                    Some((num_id, ilvl)) => {
                        let format = raw
                            .numbering
                            .as_ref()
                            .and_then(|n| n.resolve_level(num_id, ilvl))
                            .map(|level| number_format_name(&level.format));
                        let start = raw
                            .numbering
                            .as_ref()
                            .and_then(|n| n.resolve_start(num_id, ilvl));
                        (Some(num_id), Some(ilvl), format, start)
                    }
                    None => (None, None, None, None),
                };
                let kind = if outline.is_some() {
                    "heading"
                } else if numbering.is_some() {
                    "list_item"
                } else {
                    "paragraph"
                };
                DocxBlock {
                    index,
                    section,
                    kind,
                    text: docx_prose::paragraph_text(p, styles),
                    level: outline.map(|o| (o as usize + 1).clamp(1, 6) as u8),
                    outline_level: outline,
                    style_id: p.properties.as_ref().and_then(|pp| pp.style_id.clone()),
                    num_id,
                    ilvl,
                    list_format,
                    start_number,
                    table: None,
                    links: docx_prose::paragraph_links(p),
                    images: docx_prose::paragraph_images(p, raw),
                }
            }
            office_oxide::docx::BlockElement::Table(table) => DocxBlock {
                index,
                section,
                kind: "table",
                // PINNED: a table block's own text is "" — the cells
                // carry the text (a table block's text would double it).
                text: String::new(),
                level: None,
                outline_level: None,
                style_id: None,
                num_id: None,
                ilvl: None,
                list_format: None,
                start_number: None,
                // The cells spend the SAME budget (a cell is an entry
                // object): a table cut mid-cells keeps its grid metadata
                // and its kept cells row-major.
                table: Some(docx_prose::table_structure_budgeted(
                    table,
                    styles,
                    &mut budget,
                    &mut truncated,
                )),
                links: Vec::new(),
                images: Vec::new(),
            },
        };
        blocks.push(block);
    }
    DocxStructure {
        blocks,
        // The partition law `block.section` derives from: a document with
        // no body-level sectPr is ONE section.
        sections: raw.body.section_breaks.len() + 1,
        section_breaks: raw.body.section_breaks.clone(),
        footnotes: raw.footnotes.len(),
        endnotes: raw.endnotes.len(),
        comments: raw.comments.len(),
        unreadable_parts: raw.unreadable_parts.clone(),
        entries_truncated: truncated,
    }
}

/// The numbering format's own name (the file's vocabulary, snake_case:
/// "decimal", "bullet", "lower_letter", …; an unrecognized `w:numFmt`
/// value rides verbatim).
fn number_format_name(format: &office_oxide::docx::NumberFormat) -> String {
    use office_oxide::docx::NumberFormat;
    match format {
        NumberFormat::Decimal => "decimal".to_string(),
        NumberFormat::Bullet => "bullet".to_string(),
        NumberFormat::LowerLetter => "lower_letter".to_string(),
        NumberFormat::UpperLetter => "upper_letter".to_string(),
        NumberFormat::LowerRoman => "lower_roman".to_string(),
        NumberFormat::UpperRoman => "upper_roman".to_string(),
        NumberFormat::None => "none".to_string(),
        NumberFormat::Other(other) => other.clone(),
    }
}

/// The XLSX structure builder: sheets from the raw layer's OWN worksheet
/// list filtered by kind (chartsheets/dialogs are kind-tagged entries
/// INSIDE `worksheets` in the pinned office_oxide — `Worksheet::without_cells` — so the
/// filter is on `Worksheet.kind`, never a zip against `workbook.sheets`),
/// the used range computed from the parsed cells, and the cells' values
/// as the file states them.
fn structure_xlsx(
    raw: &office_oxide::xlsx::XlsxDocument,
    max_cell_chars: Option<usize>,
) -> XlsxStructure {
    use office_oxide::ir::SheetKind;
    let mut walk = XlsxTextWalk::new(raw, max_cell_chars.unwrap_or(DEFAULT_XLSX_CELL_CHARS));

    // Phase 1: marshal and charge all file-controlled workbook and worksheet
    // metadata first (defined names, chartsheet names, unreadable-sheet and
    // unreadable-part names, then worksheet headers/merges/hyperlinks/comments)
    // against both the unified 200,000-entry cap and the 64 MiB cumulative
    // text budget so normal metadata survives cell fan-out while hostile
    // metadata stays bounded.
    let mut defined_names = Vec::new();
    for name in &raw.workbook.defined_names {
        let (capped_name, name_cut) = walk.cap_owned(&name.name);
        let (capped_value, value_cut) = walk.cap_owned(&name.value);
        let raw_sheet_name = name
            .local_sheet_id
            .and_then(|id| raw.workbook.sheets.get(id as usize))
            .map(|sheet| sheet.name.as_str());
        let (capped_sheet_name, sheet_cut) = walk.cap_opt(raw_sheet_name);
        let entry_bytes = capped_name
            .len()
            .saturating_add(capped_value.len())
            .saturating_add(capped_sheet_name.as_deref().map_or(0, str::len));
        let text_truncated = name_cut || value_cut || sheet_cut;
        if !walk.admit_metadata_entry(entry_bytes, text_truncated) {
            break;
        }
        defined_names.push(XlsxDefinedName {
            name: capped_name,
            value: capped_value,
            local_sheet_id: name.local_sheet_id,
            local_sheet_name: capped_sheet_name,
            hidden: name.hidden,
            text_truncated,
        });
    }

    let mut chartsheets = Vec::new();
    for ws in raw
        .worksheets
        .iter()
        .filter(|ws| matches!(ws.kind, SheetKind::Chart | SheetKind::Dialog))
    {
        let (capped_name, cut) = walk.cap_owned(&ws.name);
        if !walk.admit_metadata_entry(capped_name.len(), cut) {
            break;
        }
        chartsheets.push(capped_name);
    }

    let mut unreadable_sheets = Vec::new();
    for (name, _) in &raw.unreadable_sheets {
        let (capped_name, cut) = walk.cap_owned(name);
        if !walk.admit_metadata_entry(capped_name.len(), cut) {
            break;
        }
        unreadable_sheets.push(capped_name);
    }
    if raw.unreadable_sheets_omitted > 0 {
        walk.entries_truncated = true;
    }

    let mut unreadable_parts = Vec::new();
    for (name, _) in &raw.unreadable_parts {
        let (capped_name, cut) = walk.cap_owned(name);
        if !walk.admit_metadata_entry(capped_name.len(), cut) {
            break;
        }
        unreadable_parts.push(capped_name);
    }
    if raw.unreadable_parts_omitted > 0 {
        walk.entries_truncated = true;
    }

    let mut worksheets: Vec<(&office_oxide::xlsx::Worksheet, XlsxSheet)> = Vec::new();
    for ws in raw
        .worksheets
        .iter()
        .filter(|ws| matches!(ws.kind, SheetKind::Worksheet | SheetKind::Macro))
    {
        let Some(sheet) = structure_sheet_metadata(ws, &mut walk) else {
            break;
        };
        worksheets.push((ws, sheet));
    }

    // Phase 2: marshal cells afterward in document order against the
    // remaining entry and cumulative text budgets.
    let mut sheets = Vec::with_capacity(worksheets.len());
    for (ws, mut sheet) in worksheets {
        structure_sheet_cells(ws, &mut sheet.cells, &mut walk);
        sheets.push(sheet);
    }

    XlsxStructure {
        sheets,
        chartsheets,
        defined_names,
        date1904: raw.workbook.date1904,
        unreadable_sheets,
        unreadable_parts,
        entries_truncated: walk.entries_truncated,
        text_truncated: walk.text_truncated,
        number_format_omitted: walk.styles.number_format_omitted,
    }
}

/// The xlsx walk's budget and text state, shared across every sheet: the
/// per-field character cap, the unified entry cap, the shared-string memo,
/// the cumulative emitted-text budget, and the payload-level truncation
/// flags.
///
/// The memo is the fan-out bound: a string repeated across thousands of
/// cells is capped ONCE per SST index and the resulting `Arc<str>` is
/// cloned into every cell, so the payload holds one allocation per unique
/// string, never one per cell. All other file-controlled variable-length
/// text fields (inline/error/formula/comment/defined-name/hyperlink/sheet/
/// chartsheet/unreadable-sheet/unreadable-part/merged-cell strings) are
/// capped per field without interning. Temporal ISO values are bounded by
/// construction and exempt from `max_cell_chars`, and number-format codes
/// keep their own 255-scalar-value cap while charging their emitted UTF-8
/// bytes per cell.
struct XlsxTextWalk<'a> {
    raw: &'a office_oxide::xlsx::XlsxDocument,
    max_cell_chars: usize,
    /// Unified remaining entry budget ([`MAX_STRUCTURE_ENTRIES`]), charged by
    /// every admitted metadata entry (defined name, chartsheet, unreadable
    /// sheet, unreadable part, worksheet header, merged cell, hyperlink,
    /// comment) and every admitted cell.
    remaining_entries: usize,
    remaining_text_bytes: usize,
    shared: HashMap<u32, (Arc<str>, bool)>,
    /// The workbook style table, compiled at most once per distinct
    /// `cellXfs` index (format strings are bounded per style and shared via
    /// `Arc<str>`, while each emitted cell charges its `number_format` UTF-8
    /// bytes against `remaining_text_bytes`).
    styles: xlsx_temporal::StyleCompiler<'a>,
    /// True once the cumulative text budget stopped cell emission.
    budget_exhausted: bool,
    /// True when emission stopped at [`MAX_STRUCTURE_ENTRIES`] or when
    /// [`MAX_XLSX_STRUCTURE_TEXT_BYTES`] omitted any entry.
    entries_truncated: bool,
    /// True when any covered text field was capped, or the cumulative budget
    /// omitted an entry (`XlsxStructure::text_truncated`).
    text_truncated: bool,
}

/// Result of attempting to admit one XLSX structure entry against the unified
/// entry cap and cumulative text budget.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdmissionOutcome {
    Admitted,
    EntryCapReached,
    TextBudgetReached,
}

impl<'a> XlsxTextWalk<'a> {
    fn new(raw: &'a office_oxide::xlsx::XlsxDocument, max_cell_chars: usize) -> Self {
        Self {
            raw,
            max_cell_chars,
            remaining_entries: MAX_STRUCTURE_ENTRIES,
            remaining_text_bytes: MAX_XLSX_STRUCTURE_TEXT_BYTES,
            shared: HashMap::new(),
            styles: xlsx_temporal::StyleCompiler::new(raw.styles.as_ref()),
            budget_exhausted: false,
            entries_truncated: false,
            text_truncated: false,
        }
    }

    /// The compiled number format for one cell's style index, `None` for an
    /// unstyled cell (or a workbook with no stylesheet part).
    fn compiled_style(&mut self, style_index: Option<u32>) -> Option<xlsx_temporal::CompiledStyle> {
        self.styles.compiled(style_index)
    }

    /// One shared string, capped once at the per-field limit and memoized
    /// by SST index. A missing index is the renderer's own empty string.
    fn shared_string(&mut self, index: u32) -> (Arc<str>, bool) {
        if let Some(hit) = self.shared.get(&index) {
            return hit.clone();
        }
        let text = self.raw.shared_strings.get(index).unwrap_or("");
        let (bounded, truncated) = cap_cell_text(text, self.max_cell_chars);
        let interned = (Arc::<str>::from(bounded), truncated);
        self.shared.insert(index, interned.clone());
        interned
    }

    /// An inline or error string the raw layer owns: capped at the per-field
    /// limit and copied into the cell's own `Arc` (the raw layer keeps
    /// ownership, so the payload cannot share it).
    fn borrowed_text(&self, text: &str) -> (Arc<str>, bool) {
        let (bounded, truncated) = cap_cell_text(text, self.max_cell_chars);
        (Arc::<str>::from(bounded), truncated)
    }

    /// Cap an owned string field at the per-field character limit.
    fn cap_owned(&self, text: &str) -> (String, bool) {
        let (bounded, truncated) = cap_cell_text(text, self.max_cell_chars);
        (bounded.to_string(), truncated)
    }

    /// Cap an optional string field at the per-field character limit.
    fn cap_opt(&self, text: Option<&str>) -> (Option<String>, bool) {
        match text {
            Some(s) => {
                let (bounded, truncated) = cap_cell_text(s, self.max_cell_chars);
                (Some(bounded.to_string()), truncated)
            }
            None => (None, false),
        }
    }

    /// Admit one XLSX entry against the unified entry cap and cumulative text
    /// budget, propagating shared truncation flags centrally. Entry-cap refusal
    /// sets only `entries_truncated`; text-budget refusal sets both
    /// `entries_truncated` and `text_truncated`.
    fn admit_entry(&mut self, bytes: usize, item_truncated: bool) -> AdmissionOutcome {
        if self.remaining_entries == 0 {
            self.entries_truncated = true;
            return AdmissionOutcome::EntryCapReached;
        }
        if bytes > self.remaining_text_bytes {
            self.entries_truncated = true;
            self.text_truncated = true;
            return AdmissionOutcome::TextBudgetReached;
        }
        self.remaining_entries -= 1;
        self.remaining_text_bytes -= bytes;
        self.text_truncated |= item_truncated;
        AdmissionOutcome::Admitted
    }

    /// Admit one metadata entry (or worksheet header) against the unified
    /// entry cap and cumulative text budget.
    fn admit_metadata_entry(&mut self, bytes: usize, item_truncated: bool) -> bool {
        matches!(
            self.admit_entry(bytes, item_truncated),
            AdmissionOutcome::Admitted
        )
    }

    /// Check whether another cell may be considered before inspecting it:
    /// refuses once either the entry cap or the cumulative text budget has
    /// already stopped cell emission.
    fn has_cell_capacity(&mut self) -> bool {
        if self.remaining_entries == 0 || self.budget_exhausted {
            self.entries_truncated = true;
            return false;
        }
        true
    }

    /// Admit one cell against the unified entry cap and cumulative text
    /// budget, latching `budget_exhausted` on text-budget exhaustion so later
    /// cells short-circuit before formatting.
    fn admit_cell_entry(&mut self, bytes: usize, item_truncated: bool) -> bool {
        match self.admit_entry(bytes, item_truncated) {
            AdmissionOutcome::Admitted => true,
            AdmissionOutcome::EntryCapReached => false,
            AdmissionOutcome::TextBudgetReached => {
                self.budget_exhausted = true;
                false
            }
        }
    }
}

/// Bound `text` to `limit` Unicode scalar values: the borrowed prefix and
/// whether anything was cut. UTF-8 codepoint-boundary safe and no
/// ellipsis. The `len() <= limit` fast path is O(1) and exact (a byte
/// count is never below the scalar count), so short strings are never
/// scanned.
fn cap_cell_text(text: &str, limit: usize) -> (&str, bool) {
    if text.len() <= limit {
        return (text, false);
    }
    match text.char_indices().nth(limit) {
        Some((cut, _)) => (&text[..cut], true),
        None => (text, false),
    }
}

/// The cell coordinate to report, with office_oxide 0.1.17's implicit-row
/// fallback corrected: its `xlsx/worksheet.rs` stores a `<c>` without `r`
/// with the enclosing row element's own 1-based `Row::index` in the 0-based
/// `CellRef::row` slot, while an explicit `c/@r` parses to `row - 1`. A
/// well-formed explicit reference inside `<row r="N">` is `N - 1`, so a cell
/// that sits at `N` came from the row default or from a malformed explicit
/// reference the parser placed there. A no-op for every well-formed sheet
/// once office_oxide defaults implicit cells to `row_index - 1`.
#[inline]
fn effective_xlsx_cell_ref(
    row_index: u32,
    cell_ref: &office_oxide::xlsx::CellRef,
) -> office_oxide::xlsx::CellRef {
    let row = if row_index > 0 && cell_ref.row == row_index {
        row_index - 1
    } else {
        cell_ref.row
    };
    office_oxide::xlsx::CellRef {
        col: cell_ref.col,
        row,
    }
}

/// Phase 1 for one worksheet: sheet header (`name`, `declared_dimension`,
/// and `damage`), computed used range, bounded merged ranges, hyperlinks and
/// comments, and upstream loss propagation. Returns `None` if the sheet's
/// header itself does not fit the remaining entry or cumulative text budget
/// (omitting the sheet whole).
fn structure_sheet_metadata(
    ws: &office_oxide::xlsx::Worksheet,
    walk: &mut XlsxTextWalk<'_>,
) -> Option<XlsxSheet> {
    let (name, name_cut) = walk.cap_owned(&ws.name);
    let (declared_dimension, dim_cut) = walk.cap_opt(ws.dimension.as_deref());
    let (damage, damage_cut) = walk.cap_opt(ws.damage.as_deref());
    let header_bytes = name
        .len()
        .saturating_add(declared_dimension.as_deref().map_or(0, str::len))
        .saturating_add(damage.as_deref().map_or(0, str::len));
    let header_cut = name_cut || dim_cut || damage_cut;
    if !walk.admit_metadata_entry(header_bytes, header_cut) {
        return None;
    }

    let state = match ws.state {
        office_oxide::xlsx::SheetState::Visible => "visible",
        office_oxide::xlsx::SheetState::Hidden => "hidden",
        office_oxide::xlsx::SheetState::VeryHidden => "veryHidden",
    };
    // The used range: computed from the parsed cells — min/max over
    // every present cell, styled-but-empty included (Excel's own
    // used-range notion). The declared <dimension> rides beside it for
    // provenance, never as the source.
    let mut min_row = u32::MAX;
    let mut min_col = u32::MAX;
    let mut max_row = 0u32;
    let mut max_col = 0u32;
    let mut any = false;
    for row in &ws.rows {
        for cell in &row.cells {
            let cell_ref = effective_xlsx_cell_ref(row.index, &cell.reference);
            any = true;
            min_row = min_row.min(cell_ref.row);
            min_col = min_col.min(cell_ref.col);
            max_row = max_row.max(cell_ref.row);
            max_col = max_col.max(cell_ref.col);
        }
    }
    let used_range = any.then(|| {
        format!(
            "{mincol}{minr}:{maxcol}{maxr}",
            mincol = office_oxide::xlsx::CellRef::col_name(min_col),
            minr = min_row + 1,
            maxcol = office_oxide::xlsx::CellRef::col_name(max_col),
            maxr = max_row + 1,
        )
    });

    let mut merged_cells = Vec::new();
    for range in &ws.merged_cells {
        let (capped_range, range_cut) = walk.cap_owned(range);
        if !walk.admit_metadata_entry(capped_range.len(), range_cut) {
            break;
        }
        merged_cells.push(capped_range);
    }

    let mut hyperlinks = Vec::new();
    for link in &ws.hyperlinks {
        let (cell_ref, ref_cut) = walk.cap_owned(&link.cell_ref);
        let (raw_href, raw_anchor) = match &link.target {
            office_oxide::xlsx::HyperlinkTarget::External(url) => (Some(url.as_ref()), None),
            office_oxide::xlsx::HyperlinkTarget::Internal(anchor) => (None, Some(anchor.as_str())),
        };
        let (href, href_cut) = walk.cap_opt(raw_href);
        let (anchor, anchor_cut) = walk.cap_opt(raw_anchor);
        let (tooltip, tooltip_cut) = walk.cap_opt(link.tooltip.as_deref());
        let entry_bytes = cell_ref
            .len()
            .saturating_add(href.as_deref().map_or(0, str::len))
            .saturating_add(anchor.as_deref().map_or(0, str::len))
            .saturating_add(tooltip.as_deref().map_or(0, str::len));
        let text_truncated = ref_cut || href_cut || anchor_cut || tooltip_cut;
        if !walk.admit_metadata_entry(entry_bytes, text_truncated) {
            break;
        }
        hyperlinks.push(XlsxHyperlink {
            cell_ref,
            href,
            anchor,
            tooltip,
            text_truncated,
        });
    }

    let mut comments = Vec::new();
    let mut local_comments_omitted = false;
    for comment in ws.comments.iter() {
        let (cell_ref, ref_cut) = walk.cap_owned(&comment.cell_ref);
        let (author, author_cut) = walk.cap_opt(comment.author.as_deref());
        let (text, text_cut) = walk.cap_owned(&comment.text);
        let entry_bytes = cell_ref
            .len()
            .saturating_add(author.as_deref().map_or(0, str::len))
            .saturating_add(text.len());
        let text_truncated = ref_cut || author_cut || text_cut;
        if !walk.admit_metadata_entry(entry_bytes, text_truncated) {
            local_comments_omitted = true;
            break;
        }
        comments.push(XlsxComment {
            cell_ref,
            author,
            text,
            text_truncated,
        });
    }

    Some(XlsxSheet {
        name,
        state,
        used_range,
        declared_dimension,
        max_row: any.then_some(max_row as usize),
        max_col: any.then_some(max_col as usize),
        cells: Vec::new(),
        merged_cells,
        hyperlinks,
        comments,
        formulas_dropped: ws.formulas_dropped,
        comments_truncated: ws.comments_truncated || local_comments_omitted,
        damage,
    })
}

/// Phase 2 for one worksheet: marshal cells in document order against the
/// unified entry cap and remaining cumulative text budget.
fn structure_sheet_cells(
    ws: &office_oxide::xlsx::Worksheet,
    cells: &mut Vec<XlsxCell>,
    walk: &mut XlsxTextWalk<'_>,
) {
    let date1904 = walk.raw.workbook.date1904;
    'outer: for row in &ws.rows {
        for cell in &row.cells {
            if !walk.has_cell_capacity() {
                break 'outer;
            }
            let style = walk.compiled_style(cell.style_index);
            let (kind, value, value_truncated, raw_serial) = match &cell.value {
                office_oxide::xlsx::CellValue::Empty => ("empty", None, false, None),
                office_oxide::xlsx::CellValue::Number(n) => {
                    // A numeric cell's number format decides whether the serial
                    // is a calendar/duration value or an ordinary number. The
                    // section is picked by the value's sign in O(1); the format
                    // itself was classified once, at style-compile time.
                    match style
                        .as_ref()
                        .and_then(|style| style.sections.for_value(*n))
                    {
                        Some(declared) => {
                            let (kind, value) =
                                match xlsx_temporal::decode_serial(*n, date1904, declared) {
                                    Some((decoded, text)) => {
                                        (decoded.as_str(), Some(XlsxScalar::Text(text.into())))
                                    }
                                    // The value is not representable: report the
                                    // declared kind and keep the serial.
                                    None => (declared.as_str(), None),
                                };
                            (kind, value, false, Some(*n))
                        }
                        None => ("number", Some(XlsxScalar::Number(*n)), false, None),
                    }
                }
                office_oxide::xlsx::CellValue::String(s) => {
                    let (text, capped) = walk.borrowed_text(s);
                    ("string", Some(XlsxScalar::Text(text)), capped, None)
                }
                // The shared-string dereference is the structure leg's own
                // job (the cell keeps the index at rest): capped once per
                // SST index and shared by every referencing cell.
                office_oxide::xlsx::CellValue::SharedString(idx) => {
                    let (text, capped) = walk.shared_string(*idx);
                    ("string", Some(XlsxScalar::Text(text)), capped, None)
                }
                office_oxide::xlsx::CellValue::Boolean(b) => {
                    ("boolean", Some(XlsxScalar::Bool(*b)), false, None)
                }
                office_oxide::xlsx::CellValue::Error(e) => {
                    let (text, capped) = walk.borrowed_text(e.as_str());
                    ("error", Some(XlsxScalar::Text(text)), capped, None)
                }
                // `t="d"` cells are re-normalized through jiff: strict
                // ISO-8601 with the `T` separator and fractional seconds kept.
                office_oxide::xlsx::CellValue::Date(date) => {
                    match xlsx_temporal::normalise_iso(date) {
                        Some((decoded, text)) => (
                            decoded.as_str(),
                            Some(XlsxScalar::Text(text.into())),
                            false,
                            None,
                        ),
                        None => {
                            let declared = if date.hour == 0
                                && date.minute == 0
                                && date.second == 0
                                && date.millisecond == 0
                            {
                                "date"
                            } else {
                                "datetime"
                            };
                            (declared, None, false, None)
                        }
                    }
                }
            };
            let (formula, formula_truncated) = walk.cap_opt(cell.formula());
            let number_format_id = style.as_ref().and_then(|style| style.number_format_id);
            let number_format = style.as_ref().and_then(|style| style.number_format.clone());
            let value_bytes = match &value {
                Some(XlsxScalar::Text(text)) => text.len(),
                Some(XlsxScalar::Bool(_) | XlsxScalar::Number(_)) | None => 0,
            };
            let formula_bytes = formula.as_deref().map_or(0, str::len);
            let number_format_bytes = number_format.as_deref().map_or(0, str::len);
            let emitted_text_bytes = value_bytes
                .saturating_add(formula_bytes)
                .saturating_add(number_format_bytes);
            if !walk.admit_cell_entry(emitted_text_bytes, value_truncated || formula_truncated) {
                break 'outer;
            }
            let cell_ref = effective_xlsx_cell_ref(row.index, &cell.reference);
            cells.push(XlsxCell {
                reference: cell_ref.to_string(),
                row: cell_ref.row as usize,
                col: cell_ref.col as usize,
                kind,
                value,
                has_cached_value: formula.is_some()
                    && !matches!(cell.value, office_oxide::xlsx::CellValue::Empty),
                formula,
                raw_serial,
                number_format_id,
                number_format,
                value_truncated,
                formula_truncated,
            });
        }
    }
}

/// The seam's own re-derivation of the office_oxide block-text/heading
/// helpers it needs for the structure payload (the crate keeps them
/// private; the upstream ask is the bundle — `resolve_heading_level` +
/// per-paragraph effective props + per-block text + the grid walks — not
/// one hook). Each helper is pinned against the markdown lane's own
/// behavior by fixture.
mod docx_prose {
    use office_oxide::docx::document::BlockElement;
    use office_oxide::docx::hyperlink::HyperlinkTarget;
    use office_oxide::docx::image::DrawingInfo;
    use office_oxide::docx::paragraph::{Paragraph, ParagraphContent, Run, RunContent};
    use office_oxide::docx::styles::StyleSheet;
    use office_oxide::docx::table::{MergeType, Table};

    /// The single gridSpan clamp, mirroring the raw layer's own
    /// `MAX_GRID_SPAN` (crate-private): Word's table limit is 63
    /// columns; 1000 leaves headroom and keeps a hostile `w:gridSpan`
    /// from sizing anything unboundedly.
    const MAX_GRID_SPAN: u32 = 1_000;

    /// The heading ladder's 0-based outline level for one paragraph:
    /// direct `w:outlineLvl` → the stylesheet's `basedOn` chain
    /// (`resolve_outline_level`) → the `Heading1..9` style-ID convention
    /// → the `heading 1..9` style-NAME convention. The first two rungs
    /// are the markdown lane's own two-rung ladder (docx/text.rs); the
    /// convention rung is the converter's (convert_docx.rs), a disclosed
    /// SUPERSET: a paragraph only the convention rung names a heading is
    /// reported here but renders as plain text on `backend="oxide"`.
    pub fn outline_level(p: &Paragraph, styles: Option<&StyleSheet>) -> Option<u8> {
        let props = p.properties.as_ref()?;
        if let Some(level) = props.outline_level {
            return Some(level);
        }
        let style_id = props.style_id.as_ref()?;
        let sheet = styles?;
        if let Some(level) = sheet.resolve_outline_level(style_id) {
            return Some(level);
        }
        if let Some(level) = heading_level_from_style_name(style_id) {
            return Some(level);
        }
        sheet
            .styles
            .get(style_id)
            .and_then(|style| style.name.as_deref())
            .and_then(heading_level_from_style_name)
    }

    /// The converter's naming-convention rung: `Heading1..9` (style id or
    /// style name, trimmed, case-insensitive) → 0-based level.
    fn heading_level_from_style_name(name: &str) -> Option<u8> {
        let lower = name.trim().to_ascii_lowercase();
        let digits: u8 = lower.strip_prefix("heading")?.trim().parse().ok()?;
        ((1..=9).contains(&digits)).then(|| digits - 1)
    }

    /// One block's visible text: paragraphs join their runs (hidden runs
    /// resolved through the style chain), tables walk their cells.
    /// Whitespace-trimmed at the BLOCK edges (block boundaries carry the
    /// separation; interior breaks and tabs ride verbatim).
    pub fn block_text(elements: &[BlockElement], styles: Option<&StyleSheet>) -> String {
        let mut out = String::new();
        blocks_text(elements, styles, &mut out);
        out.trim().to_string()
    }

    /// One paragraph's text.
    pub fn paragraph_text(p: &Paragraph, styles: Option<&StyleSheet>) -> String {
        let style_id = p.properties.as_ref().and_then(|pp| pp.style_id.as_deref());
        let mut out = String::new();
        for content in &p.content {
            match content {
                ParagraphContent::Run(run) => run_text(run, style_id, styles, &mut out),
                ParagraphContent::Hyperlink(hyperlink) => {
                    for run in &hyperlink.runs {
                        run_text(run, style_id, styles, &mut out);
                    }
                }
            }
        }
        out.trim().to_string()
    }

    fn blocks_text(elements: &[BlockElement], styles: Option<&StyleSheet>, out: &mut String) {
        for element in elements {
            match element {
                BlockElement::Paragraph(p) => {
                    let text = paragraph_text_inner(p, styles);
                    if !text.is_empty() {
                        if !out.is_empty() && !out.ends_with(['\n', ' ', '\t']) {
                            out.push('\n');
                        }
                        out.push_str(&text);
                    }
                    out.push('\n');
                }
                // A cell can hold a table; the walk recurses (the same
                // shape the markdown lane's own walker has).
                BlockElement::Table(table) => {
                    for row in &table.rows {
                        for cell in &row.cells {
                            blocks_text(&cell.content, styles, out);
                        }
                    }
                }
            }
        }
    }

    /// The paragraph walk WITHOUT the trim (the text-box recursion needs
    /// the raw shape the markdown lane's own walker produces).
    fn paragraph_text_inner(p: &Paragraph, styles: Option<&StyleSheet>) -> String {
        let style_id = p.properties.as_ref().and_then(|pp| pp.style_id.as_deref());
        let mut out = String::new();
        for content in &p.content {
            match content {
                ParagraphContent::Run(run) => run_text(run, style_id, styles, &mut out),
                ParagraphContent::Hyperlink(hyperlink) => {
                    for run in &hyperlink.runs {
                        run_text(run, style_id, styles, &mut out);
                    }
                }
            }
        }
        out
    }

    /// One run's text, the markdown lane's own `plain_text_run` rules:
    /// hidden runs (`w:vanish`, resolved through the style chain —
    /// `effective_hidden` is public; the table-style layer it also folds
    /// is `pub(crate)`, so a cell's table-style-hidden run is NOT caught:
    /// disclosed), text, breaks, tabs, chart/diagram text, text-box
    /// prose (recursed, separated), form-field display text, note-ref
    /// marks skipped, unresolvable deferred parts dropped.
    fn run_text(
        run: &Run,
        paragraph_style_id: Option<&str>,
        styles: Option<&StyleSheet>,
        out: &mut String,
    ) {
        if styles.is_some_and(|sheet| {
            sheet.effective_hidden(paragraph_style_id, run.properties.as_ref())
        }) {
            return;
        }
        for content in &run.content {
            match content {
                RunContent::Text(text) => out.push_str(text),
                // Every break kind separates: a line break is a newline,
                // and page/column breaks separate text the same way on
                // the plain-text lane.
                RunContent::Break(_) => out.push('\n'),
                RunContent::Tab => out.push('\t'),
                // A drawing has no text of its own — except a native
                // chart or SmartArt diagram, whose text was resolved
                // from the referenced part at open time.
                RunContent::Drawing(drawing) => {
                    let lines: Vec<&str> = drawing
                        .chart_text
                        .iter()
                        .chain(drawing.dgm_text.iter())
                        .map(String::as_str)
                        .collect();
                    if !lines.is_empty() {
                        if !out.is_empty() && !out.ends_with(['\n', ' ', '\t']) {
                            out.push('\n');
                        }
                        out.push_str(&lines.join("\n"));
                        out.push('\n');
                    }
                }
                // Text-box prose is block content: separated from the
                // surrounding run, recursed (a text box is not formatted
                // by the table it sits in — the markdown lane's own
                // rule).
                RunContent::TextBox(blocks) => {
                    let mut inner = String::new();
                    blocks_text(blocks, styles, &mut inner);
                    let inner = inner.trim();
                    if !inner.is_empty() {
                        if !out.is_empty() && !out.ends_with(['\n', ' ', '\t']) {
                            out.push('\n');
                        }
                        out.push_str(inner);
                        out.push('\n');
                    }
                }
                // The citation point carries no text; the note body is
                // not part of the block.
                RunContent::FootnoteRef(..)
                | RunContent::EndnoteRef(..)
                | RunContent::CommentRef(_)
                | RunContent::CommentRangeStart(_) => {}
                // The field's display text is surfaced when the field
                // carries no cached result runs of its own (the plain
                // text lane's exact rule).
                RunContent::FormField(field) => {
                    if let Some(text) = &field.display_text {
                        out.push_str(text);
                    }
                }
                // Resolved into a TextBox during open when the reference
                // could be followed; an unresolvable one is dropped.
                RunContent::DeferredPart(_) => {}
            }
        }
    }

    /// One paragraph's hyperlinks, in order: target kind split into
    /// href/anchor, the runs' text joined.
    pub fn paragraph_links(p: &Paragraph) -> Vec<super::DocxLink> {
        let mut out = Vec::new();
        for content in &p.content {
            let ParagraphContent::Hyperlink(hyperlink) = content else {
                continue;
            };
            let mut text = String::new();
            for run in &hyperlink.runs {
                for content in &run.content {
                    if let RunContent::Text(text_piece) = content {
                        text.push_str(text_piece);
                    }
                }
            }
            let (href, anchor) = match &hyperlink.target {
                HyperlinkTarget::External(url) => (Some(url.to_string()), None),
                HyperlinkTarget::Internal(anchor) => (None, Some(anchor.clone())),
            };
            out.push(super::DocxLink {
                text: text.trim().to_string(),
                href,
                anchor,
                fragment: hyperlink.fragment.clone(),
                tooltip: hyperlink.tooltip.clone(),
            });
        }
        out
    }

    /// One paragraph's real pictures, in order: drawings with a
    /// relationship id (embedded `r:embed` or linked `r:link`) — a
    /// DrawingML shape (empty rid) is not a picture and is filtered.
    /// Extents are EMU ÷ 12700.0, `None` when the declared extent is
    /// not positive (an undeclared extent is 0). Text-box drawings are
    /// not collected here (the text walk recurses; the image list stays
    /// anchored to the block's own runs).
    pub fn paragraph_images(
        p: &Paragraph,
        doc: &office_oxide::docx::DocxDocument,
    ) -> Vec<super::DocxImage> {
        let mut out = Vec::new();
        for content in &p.content {
            let runs: &[Run] = match content {
                ParagraphContent::Run(run) => std::slice::from_ref(run),
                ParagraphContent::Hyperlink(hyperlink) => &hyperlink.runs,
            };
            for run in runs {
                for content in &run.content {
                    let RunContent::Drawing(drawing) = content else {
                        continue;
                    };
                    push_image(drawing, doc, &mut out);
                }
            }
        }
        out
    }

    fn push_image(
        drawing: &DrawingInfo,
        doc: &office_oxide::docx::DocxDocument,
        out: &mut Vec<super::DocxImage>,
    ) {
        let rid = if drawing.relationship_id.is_empty() {
            drawing.linked_image_rid.as_deref()
        } else {
            Some(drawing.relationship_id.as_str())
        };
        let Some(rid) = rid else {
            return;
        };
        let width_pt = (drawing.width.0 > 0).then(|| drawing.width.0 as f32 / 12700.0);
        let height_pt = (drawing.height.0 > 0).then(|| drawing.height.0 as f32 / 12700.0);
        out.push(super::DocxImage {
            relationship_id: rid.to_string(),
            file_ext: doc
                .picture(rid)
                .and_then(|(_, ext)| ext.map(str::to_string)),
            description: drawing.description.clone(),
            width_pt,
            height_pt,
            inline: drawing.inline,
            decorative: drawing.decorative,
        });
    }

    /// One table's grid: rows/columns from the raw layer's own numbers,
    /// cells in row-major order with gridSpan-accumulated columns and
    /// vMerge-walked row spans. `budget` is the structure payload's
    /// shared entry budget — each materialized cell spends 1 (a cell is
    /// an entry object), the walk stops at zero remaining, and `truncated`
    /// flips once cells were dropped. The grid metadata (rows/cols/
    /// widths/caption) stays complete; the KEPT cells stay row-major.
    pub fn table_structure_budgeted(
        table: &Table,
        styles: Option<&StyleSheet>,
        budget: &mut usize,
        truncated: &mut bool,
    ) -> super::DocxTable {
        // Each row's cells' starting columns, derived on demand: a row's
        // index is materialized only when the walk visits it or looks
        // below it (see [`ensure_starts`]), so a budget exhausted early
        // never pays for the rows it never reaches.
        let mut starts: Vec<Option<Vec<usize>>> = vec![None; table.rows.len()];
        let mut cells = Vec::new();
        'outer: for (row_index, row) in table.rows.iter().enumerate() {
            for (cell_index, cell) in row.cells.iter().enumerate() {
                if *budget == 0 {
                    *truncated = true;
                    break 'outer;
                }
                *budget -= 1;
                let col = ensure_starts(table, &mut starts, row_index)[cell_index];
                // A vMerge Restart spans the same-column Continue cells
                // below it; a Continue cell is emitted as its own cell
                // (disclosed as inside the Restart span), row span 1.
                let row_span = match cell
                    .properties
                    .as_ref()
                    .and_then(|props| props.vertical_merge)
                {
                    Some(MergeType::Restart) => {
                        let mut span = 1usize;
                        let mut below = row_index + 1;
                        while below < table.rows.len() {
                            // The row's starts are non-decreasing (each
                            // cell spends at least one column), so the
                            // binary search lands on the FIRST match
                            // `position` would find — exact parity even
                            // if saturating sums ever made them repeat.
                            let below_starts = ensure_starts(table, &mut starts, below);
                            let index = below_starts.partition_point(|&start| start < col);
                            if below_starts.get(index) != Some(&col) {
                                break;
                            }
                            let merged = &table.rows[below].cells[index];
                            match merged
                                .properties
                                .as_ref()
                                .and_then(|props| props.vertical_merge)
                            {
                                Some(MergeType::Continue) => {
                                    span += 1;
                                    below += 1;
                                }
                                _ => break,
                            }
                        }
                        span
                    }
                    _ => 1,
                };
                cells.push(super::DocxCell {
                    row: row_index,
                    col,
                    text: block_text(&cell.content, styles),
                    row_span,
                    col_span: grid_span(cell) as usize,
                });
            }
        }
        super::DocxTable {
            rows: table.rows.len(),
            cols: table.grid.len(),
            col_widths_twips: table.grid.iter().map(|width| width.0).collect(),
            cells,
            caption: table
                .properties
                .as_ref()
                .and_then(|properties| properties.caption.clone()),
        }
    }

    /// Row `row_index`'s cell starting columns (the raw layer's
    /// `grid_starts` walk, re-derived with the same clamp), materializing
    /// the row's slot on first use and returning the cached slice after.
    fn ensure_starts<'a>(
        table: &Table,
        starts: &'a mut [Option<Vec<usize>>],
        row_index: usize,
    ) -> &'a [usize] {
        starts[row_index]
            .get_or_insert_with(|| {
                let mut col = 0usize;
                table.rows[row_index]
                    .cells
                    .iter()
                    .map(|cell| {
                        let start = col;
                        col = col.saturating_add(grid_span(cell) as usize);
                        start
                    })
                    .collect()
            })
            .as_slice()
    }

    /// The cell's `w:gridSpan`, clamped to `1..=MAX_GRID_SPAN` (the raw
    /// layer's own clamp; the value is untrusted).
    fn grid_span(cell: &office_oxide::docx::table::TableCell) -> u32 {
        cell.properties
            .as_ref()
            .and_then(|props| props.grid_span)
            .unwrap_or(1)
            .clamp(1, MAX_GRID_SPAN)
    }
}

/// The HTML conversion: html-to-markdown-rs under the options the lane
/// measured with. `extract_metadata: false` suppresses the YAML frontmatter
/// its default configuration emits for `<title>`/`<meta>`: the body is the
/// IR, and the title is not body content (a document's own `<h1>` carries
/// the identity). [`html_text`] decodes bytes at the door (BOM sniffing for
/// UTF-8/UTF-16LE/UTF-16BE with BOM stripping, 1,024-byte WHATWG `<meta>`
/// prescan, valid UTF-8 fast path, and bounded `chardetng` fallback): a BOM
/// is an encoding signature, not content, and left in place it would ride
/// into the markdown as an invisible U+FEFF.
///
/// `exclude_tags` are the caller's element exclusions (validated bare tag
/// names), handed to the engine as `exclude_selectors`: its DOM-walk pass
/// drops every matching element together with its nested descendants, and
/// `TierStrategy::Auto` routes a non-empty list to that pass by itself
/// (the Tier-1 byte scanner cannot evaluate selectors). The engine treats
/// an unparseable selector as matching nothing, which is why the names are
/// validated at the boundary rather than passed through.
fn html_markdown(bytes: &[u8], exclude_tags: &[String]) -> Result<String, DocumentError> {
    let html = html_text(bytes);
    html_markdown_from_str(&html, exclude_tags)
}

fn html_markdown_from_str(html: &str, exclude_tags: &[String]) -> Result<String, DocumentError> {
    let prepared = close_unterminated_script_or_style(html);
    let options = html_to_markdown_rs::ConversionOptions {
        extract_metadata: false,
        exclude_selectors: exclude_tags.to_vec(),
        ..Default::default()
    };
    html_to_markdown_rs::convert(&prepared, options)
        .map_err(|e| Convert(format!("html-to-markdown-rs: {e}")))
        .and_then(|result| {
            result
                .content
                .ok_or_else(|| Convert("html-to-markdown-rs: no content".into()))
        })
}

/// The HTML lane's decoded text, with any unterminated HTML-namespace
/// `<script>` or `<style>` raw-text block closed at EOF so the converter
/// drops its body under WHATWG raw-text rules instead of leaking raw JS/CSS
/// source as document text.
fn html_prepared(bytes: &[u8]) -> Cow<'_, str> {
    match html_text(bytes) {
        Cow::Borrowed(text) => close_unterminated_script_or_style(text),
        Cow::Owned(text) => match close_unterminated_script_or_style(&text) {
            Cow::Borrowed(_) => Cow::Owned(text),
            Cow::Owned(closed) => Cow::Owned(closed),
        },
    }
}

/// Fast pre-filter: skip HTML5 tokenization altogether on pages that contain
/// no `<script` or `<style` tag prefix.
fn may_contain_script_or_style(html: &str) -> bool {
    let bytes = html.as_bytes();
    let mut at = 0;
    while let Some(offset) = memchr(b'<', &bytes[at..]) {
        let start = at + offset + 1;
        if let Some(rest) = bytes.get(start..)
            && ((rest.len() >= 6 && rest[..6].eq_ignore_ascii_case(b"script"))
                || (rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"style")))
        {
            return true;
        }
        at = start;
    }
    false
}

#[derive(Default)]
struct UnclosedScriptStyleState {
    context: HtmlContextStack,
    in_rawtext: bool,
    open_rawtext: Option<&'static str>,
}

#[derive(Default)]
struct UnclosedScriptStyleSink {
    state: RefCell<UnclosedScriptStyleState>,
}

impl TokenSink for UnclosedScriptStyleSink {
    type Handle = ();

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.state.borrow().context.in_foreign_namespace()
    }

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        let mut state = self.state.borrow_mut();
        if state.in_rawtext {
            if matches!(
                token,
                Token::TagToken(Tag {
                    kind: TagKind::EndTag,
                    ..
                })
            ) {
                state.in_rawtext = false;
                state.open_rawtext = None;
            }
            return TokenSinkResult::Continue;
        }
        let foreign = state.context.is_foreign_token(&token);
        let Token::TagToken(tag) = token else {
            return TokenSinkResult::Continue;
        };
        let html_tag = if foreign {
            state.context.process_foreign_tag(tag)
        } else {
            Some(tag)
        };
        let Some(tag) = html_tag else {
            return TokenSinkResult::Continue;
        };
        if tag.kind == TagKind::EndTag {
            state.context.process_html_end_tag(&tag.name);
            return TokenSinkResult::Continue;
        }
        match &*tag.name {
            "template" => {
                state.context.push_template();
                TokenSinkResult::Continue
            }
            "svg" | "math" => {
                if !tag.self_closing {
                    let ns = if &*tag.name == "svg" {
                        ForeignNs::Svg
                    } else {
                        ForeignNs::MathMl
                    };
                    state.context.push_foreign_root(ns, tag.name);
                }
                TokenSinkResult::Continue
            }
            "script" => {
                state.in_rawtext = true;
                state.open_rawtext = Some("script");
                TokenSinkResult::RawData(RawKind::ScriptData)
            }
            "style" => {
                state.in_rawtext = true;
                state.open_rawtext = Some("style");
                TokenSinkResult::RawData(RawKind::Rawtext)
            }
            "title" | "textarea" => {
                state.in_rawtext = true;
                TokenSinkResult::RawData(RawKind::Rcdata)
            }
            "xmp" | "iframe" | "noembed" | "noframes" => {
                state.in_rawtext = true;
                TokenSinkResult::RawData(RawKind::Rawtext)
            }
            "plaintext" => TokenSinkResult::Plaintext,
            _ => {
                state.context.push_html_element_if_in_foreign(tag.name);
                TokenSinkResult::Continue
            }
        }
    }
}

/// If `html` reaches EOF inside an HTML-namespace `<script>` or `<style>`
/// raw-text element (according to WHATWG HTML5 tokenization), close that
/// element at EOF so downstream conversion strips its body instead of
/// emitting raw script/stylesheet text. Runs the zero-DOM `html5ever`
/// tokenizer (strictly linear in input length, immune to nesting depth) over
/// bounded [`FEED_CHUNK`] slices, so peak memory is one feed window rather
/// than a second copy of the document's tendril.
fn close_unterminated_script_or_style(html: &str) -> Cow<'_, str> {
    if !may_contain_script_or_style(html) {
        return Cow::Borrowed(html);
    }
    let tokenizer = Tokenizer::new(
        UnclosedScriptStyleSink::default(),
        TokenizerOpts {
            discard_bom: false,
            ..Default::default()
        },
    );
    let mut rest = html;
    while !rest.is_empty() {
        let end = feed_end(rest);
        let (chunk, tail) = rest.split_at(end);
        feed_chunk(&tokenizer, chunk);
        rest = tail;
    }
    tokenizer.end();
    match tokenizer.sink.state.into_inner().open_rawtext {
        Some(tag) => {
            let mut closed = String::with_capacity(html.len() + tag.len() + 3);
            closed.push_str(html);
            closed.push_str("</");
            closed.push_str(tag);
            closed.push('>');
            Cow::Owned(closed)
        }
        None => Cow::Borrowed(html),
    }
}

/// The lane's stream window: the tokenizer is fed — and a document the lane
/// must transcode is decoded — in slices of this size, so the parser's working
/// set and the decode buffer each stay at one 8 KiB window.
const FEED_CHUNK: usize = 8 * 1024;

/// The end of the next bounded feed into a stream tokenizer: at most
/// [`FEED_CHUNK`] bytes, extended to the next character boundary so a feed is
/// always a whole `&str` slice (the tokenizer reads characters, not bytes).
fn feed_end(rest: &str) -> usize {
    let mut end = FEED_CHUNK.min(rest.len());
    while !rest.is_char_boundary(end) {
        end += 1;
    }
    end
}

/// Drive `tokenizer` to `Done` over one fresh [`BufferQueue`], so the queue
/// (and the tendril it owns) is released before the next feed.
fn feed_chunk<S: TokenSink>(tokenizer: &Tokenizer<S>, chunk: &str) {
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from(chunk));
    loop {
        match tokenizer.feed(&queue) {
            TokenizerResult::Done => return,
            // A script end tag suspends tokenization for the sink's handle;
            // this lane's sinks ignore the handle, so resume immediately.
            TokenizerResult::Script(..) | TokenizerResult::EncodingIndicator(..) => continue,
        }
    }
}

/// WHATWG HTML §13.2.3.2 prescan window: only the first 1,024 bytes are
/// scanned for `<meta charset>` / `<meta http-equiv="content-type">`.
const HTML_META_PRESCAN_BYTES: usize = 1024;

/// Bounded `chardetng` fallback sample window when an HTML document has no
/// BOM, no recognized `<meta>` charset, and fails UTF-8 validation.
const HTML_CHARDET_SAMPLE_BYTES: usize = 64 * 1024;

fn is_html_whitespace(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

/// WHATWG HTML §13.2.3.2 "get an attribute" over a bounded prescan slice.
/// Zero-alloc: returns raw `(name, value)` byte slices and strictly advances
/// `pos` whenever `Some` is returned.
fn next_meta_attribute<'a>(head: &'a [u8], pos: &mut usize) -> Option<(&'a [u8], &'a [u8])> {
    while *pos < head.len() && (is_html_whitespace(head[*pos]) || head[*pos] == b'/') {
        *pos += 1;
    }
    if *pos >= head.len() || head[*pos] == b'>' {
        return None;
    }
    let name_start = *pos;
    let name_end;
    let mut has_equals = false;
    loop {
        if *pos >= head.len() {
            return None;
        }
        let b = head[*pos];
        if b == b'=' && *pos > name_start {
            name_end = *pos;
            *pos += 1;
            has_equals = true;
            break;
        }
        if is_html_whitespace(b) {
            name_end = *pos;
            break;
        }
        if b == b'/' || b == b'>' {
            return Some((&head[name_start..*pos], b""));
        }
        *pos += 1;
    }
    let name = &head[name_start..name_end];
    if !has_equals {
        while *pos < head.len() && is_html_whitespace(head[*pos]) {
            *pos += 1;
        }
        if *pos >= head.len() {
            return None;
        }
        if head[*pos] != b'=' {
            return Some((name, b""));
        }
        *pos += 1;
    }
    while *pos < head.len() && is_html_whitespace(head[*pos]) {
        *pos += 1;
    }
    if *pos >= head.len() {
        return None;
    }
    match head[*pos] {
        b'"' | b'\'' => {
            let quote = head[*pos];
            *pos += 1;
            let val_start = *pos;
            let Some(rel_end) = memchr(quote, &head[val_start..]) else {
                *pos = head.len();
                return None;
            };
            let val = &head[val_start..val_start + rel_end];
            *pos = val_start + rel_end + 1;
            Some((name, val))
        }
        b'>' => Some((name, b"")),
        _ => {
            let val_start = *pos;
            while *pos < head.len() && !is_html_whitespace(head[*pos]) && head[*pos] != b'>' {
                *pos += 1;
            }
            if *pos >= head.len() {
                // Truncated at the 1,024-byte cap (or EOF without '>'):
                // ignore an incomplete unquoted value.
                return None;
            }
            Some((name, &head[val_start..*pos]))
        }
    }
}

/// WHATWG HTML §2.5.4 "extract an encoding from a meta element" `content`
/// attribute value (supporting double-quoted, single-quoted, and unquoted
/// `charset=`), ignoring `REPLACEMENT` encodings via
/// `Encoding::for_label_no_replacement`.
fn extract_charset_from_content(value: &[u8]) -> Option<&'static Encoding> {
    const NEEDLE: &[u8; 7] = b"charset";
    let mut pos = 0;
    while pos + NEEDLE.len() <= value.len() {
        let rel = value[pos..]
            .windows(NEEDLE.len())
            .position(|w| w.eq_ignore_ascii_case(NEEDLE))?;
        pos += rel + NEEDLE.len();
        while pos < value.len() && is_html_whitespace(value[pos]) {
            pos += 1;
        }
        if pos >= value.len() || value[pos] != b'=' {
            continue;
        }
        pos += 1;
        while pos < value.len() && is_html_whitespace(value[pos]) {
            pos += 1;
        }
        if pos >= value.len() {
            return None;
        }
        let label = match value[pos] {
            b'"' | b'\'' => {
                let quote = value[pos];
                let start = pos + 1;
                let rel_end = memchr(quote, &value[start..])?;
                &value[start..start + rel_end]
            }
            _ => {
                let start = pos;
                while pos < value.len() && !is_html_whitespace(value[pos]) && value[pos] != b';' {
                    pos += 1;
                }
                &value[start..pos]
            }
        };
        return Encoding::for_label_no_replacement(label);
    }
    None
}

/// WHATWG HTML §13.2.3.2 remapping for `<meta>`-declared encodings:
/// ASCII-compatible `<meta>` bytes declaring UTF-16 map to UTF-8, and
/// `x-user-defined` maps to Windows-1252.
fn remap_meta_encoding(enc: &'static Encoding) -> &'static Encoding {
    if enc == encoding_rs::UTF_16LE || enc == encoding_rs::UTF_16BE {
        encoding_rs::UTF_8
    } else if enc == encoding_rs::X_USER_DEFINED {
        encoding_rs::WINDOWS_1252
    } else {
        enc
    }
}

/// Bounded WHATWG `<meta>` charset prescan over the first 1,024 bytes.
/// Linear and zero-allocation; stops at the first `<meta>` yielding a
/// non-replacement encoding.
fn prescan_meta_charset(bytes: &[u8]) -> Option<&'static Encoding> {
    let head = &bytes[..bytes.len().min(HTML_META_PRESCAN_BYTES)];
    let mut pos = 0;
    while let Some(rel) = memchr(b'<', &head[pos..]) {
        pos += rel;
        if head[pos..].starts_with(b"<!--") {
            // Advance to the first '>' preceded by '--', which also closes
            // the short forms `<!-->` and `<!--->`.
            if let Some(end) = head[pos + 2..].windows(3).position(|w| w == b"-->") {
                pos += 2 + end + 3;
                continue;
            }
            break;
        }
        if head
            .get(pos + 1..pos + 5)
            .is_some_and(|tag| tag.eq_ignore_ascii_case(b"meta"))
            && head
                .get(pos + 5)
                .is_some_and(|&b| is_html_whitespace(b) || b == b'/')
        {
            pos += 5;
            let mut got_pragma = false;
            let mut need_pragma: Option<bool> = None;
            let mut charset: Option<&'static Encoding> = None;
            let mut seen_http_equiv = false;
            let mut seen_content = false;
            let mut seen_charset = false;

            while let Some((name, value)) = next_meta_attribute(head, &mut pos) {
                if name.eq_ignore_ascii_case(b"http-equiv") {
                    if !seen_http_equiv {
                        seen_http_equiv = true;
                        if value.eq_ignore_ascii_case(b"content-type") {
                            got_pragma = true;
                        }
                    }
                } else if name.eq_ignore_ascii_case(b"content") {
                    if !seen_content {
                        seen_content = true;
                        if charset.is_none()
                            && let Some(enc) = extract_charset_from_content(value)
                        {
                            charset = Some(enc);
                            need_pragma = Some(true);
                        }
                    }
                } else if name.eq_ignore_ascii_case(b"charset") && !seen_charset {
                    seen_charset = true;
                    charset = Encoding::for_label_no_replacement(value);
                    need_pragma = Some(false);
                }
            }
            if pos < head.len() && head[pos] == b'>' {
                pos += 1;
            }
            if let (Some(requires_pragma), Some(enc)) = (need_pragma, charset)
                && (!requires_pragma || got_pragma)
            {
                return Some(remap_meta_encoding(enc));
            }
            continue;
        }
        match head.get(pos + 1) {
            Some(&b) if b.is_ascii_alphabetic() => {
                pos += 2;
                while pos < head.len()
                    && !is_html_whitespace(head[pos])
                    && head[pos] != b'/'
                    && head[pos] != b'>'
                {
                    pos += 1;
                }
                while next_meta_attribute(head, &mut pos).is_some() {}
                if pos < head.len() && head[pos] == b'>' {
                    pos += 1;
                }
            }
            Some(b'/') if head.get(pos + 2).is_some_and(u8::is_ascii_alphabetic) => {
                pos += 3;
                while pos < head.len()
                    && !is_html_whitespace(head[pos])
                    && head[pos] != b'/'
                    && head[pos] != b'>'
                {
                    pos += 1;
                }
                while next_meta_attribute(head, &mut pos).is_some() {}
                if pos < head.len() && head[pos] == b'>' {
                    pos += 1;
                }
            }
            Some(b'!' | b'/' | b'?') => {
                if let Some(rel_gt) = memchr(b'>', &head[pos + 2..]) {
                    pos += 2 + rel_gt + 1;
                } else {
                    break;
                }
            }
            _ => {
                pos += 1;
            }
        }
    }
    None
}

/// The whole document as text, for the lanes that render it (see
/// [`html_decoding`] for the tier ordering).
pub(crate) fn html_text(bytes: &[u8]) -> Cow<'_, str> {
    match html_decoding(bytes) {
        HtmlDecoding::Borrowed(text) => Cow::Borrowed(text),
        HtmlDecoding::Transcoded(encoding, body) => encoding.decode_without_bom_handling(body).0,
    }
}

/// The HTML lane's single-source-of-truth encoding decision (also shared by
/// `msg_impl` for absent-codepage `PR_HTML` bodies via [`html_text`]),
/// separated from decoding so [`html_title`] can stop as soon as the title
/// scan has its answer instead of transcoding a body it never reads:
///
/// 1. **BOM sniffing** (`Encoding::for_bom` for UTF-8, UTF-16LE, UTF-16BE):
///    strips the BOM and overrides any conflicting `<meta>` declaration.
/// 2. **Bounded WHATWG `<meta>` prescan** (first 1,024 bytes): recognizes
///    `<meta charset>` and `<meta http-equiv="content-type" content="...; charset=...">`,
///    ignores `REPLACEMENT` encodings, and applies WHATWG remapping
///    (UTF-16 → UTF-8, `x-user-defined` → Windows-1252).
/// 3. **Full-input valid UTF-8 fast path**: zero-copy `Cow::Borrowed` when
///    the bytes are already valid UTF-8.
/// 4. **Bounded `chardetng` fallback** (only when UTF-8 validation failed):
///    feeds up to 64 KiB starting two bytes before the first non-ASCII byte
///    with `Utf8Detection::Allow` and `Iso2022JpDetection::Deny`. The selected
///    encoding decodes lossily (`U+FFFD`), either whole or streamed by the caller.
enum HtmlDecoding<'a> {
    /// The bytes already are the document text: valid UTF-8 after any BOM the
    /// lane strips.
    Borrowed(&'a str),
    /// The bytes are in `encoding`, which the caller decodes (all at once, or
    /// in bounded slices) from `body` (the bytes after any BOM).
    Transcoded(&'static Encoding, &'a [u8]),
}

fn html_decoding(bytes: &[u8]) -> HtmlDecoding<'_> {
    if let Some((encoding, bom_len)) = Encoding::for_bom(bytes) {
        return decoding_for(encoding, &bytes[bom_len..]);
    }
    if let Some(encoding) = prescan_meta_charset(bytes) {
        return decoding_for(encoding, bytes);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return HtmlDecoding::Borrowed(text);
    }
    let first_non_ascii = bytes.iter().position(|&b| b >= 0x80).unwrap_or(0);
    let start = first_non_ascii.saturating_sub(2);
    let end = bytes
        .len()
        .min(start.saturating_add(HTML_CHARDET_SAMPLE_BYTES));
    // WHATWG browser-oriented policy: deny ISO-2022-JP so ESC sequences in
    // HTML never trigger stateful shift decoding (unlike `encoding_impl::detect`,
    // which uses `Allow` for general-purpose text files).
    let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
    detector.feed(&bytes[start..end], true);
    let guessed = detector.guess(None, Utf8Detection::Allow);
    decoding_for(guessed, bytes)
}

/// `body` under the selected `encoding`: borrowed when it is UTF-8 the lane can
/// scan directly, otherwise transcoded (invalid UTF-8 included: the selected
/// encoding replaces it with U+FFFD, as it always has).
fn decoding_for<'a>(encoding: &'static Encoding, body: &'a [u8]) -> HtmlDecoding<'a> {
    if encoding == encoding_rs::UTF_8
        && let Ok(text) = std::str::from_utf8(body)
    {
        return HtmlDecoding::Borrowed(text);
    }
    HtmlDecoding::Transcoded(encoding, body)
}

/// One fused HTML pass: the document's own title and its
/// boilerplate-stripped GFM markdown from the same bytes.
///
/// The caller hands the bytes of an HTML document, no resolution step:
/// the function is the HTML lane's forced-format contract, exactly
/// `format="html"` on the conversion pair. The title is scanned from the
/// RAW input before `exclude_tags` reaches the converter, so excluding
/// `head`/`title` can never erase the very title the caller asked for.
/// The markdown is the HTML lane's conversion under
/// `ConvertOptions::exclude_tags` (validated names; `None` or empty is
/// the identity) with no YAML frontmatter: the page's `<title>` is `.title`,
/// not body content, and a body that legitimately opens with `---` keeps
/// its own rule.
///
/// One read, one decode, and one render: [`route`] enforces the lane's input
/// ceiling and the exclusion contract before either output is built,
/// [`html_text`] decodes the bytes once, and both the title scan and markdown
/// render borrow that decoded string.
/// `max_title_chars` bounds the title's codepoints (the binding validates
/// it as a positive int; `Some(0)` degenerates to `None`).
pub fn html_extract(
    bytes: Vec<u8>,
    max_title_chars: Option<usize>,
    options: ConvertOptions<'_>,
) -> Result<HtmlExtracted, DocumentError> {
    html_extract_cow(Cow::Owned(bytes), max_title_chars, options)
}

/// [`html_extract`], borrowing the caller's buffer: the fused HTML pass's
/// binding entry. The HTML lane reads the caller's bytes in place (the
/// decoded text may borrow them), so a `data=` call copies nothing.
#[doc(hidden)]
pub fn html_extract_cow(
    bytes: Cow<'_, [u8]>,
    max_title_chars: Option<usize>,
    options: ConvertOptions<'_>,
) -> Result<HtmlExtracted, DocumentError> {
    let (_kind, engine, _resolved) =
        route(&bytes, None, Some("html"), Backend::Auto, None, &options)?;
    debug_assert_eq!(engine, Engine::Html2Md);
    let html = html_text(&bytes);
    let title = html_title_from_str(&html, max_title_chars);
    let markdown = html_markdown_from_str(&html, options.exclude_tags.unwrap_or_default())?;
    Ok(HtmlExtracted { title, markdown })
}

/// The first real HTML `<title>` element's text, or `None` when the
/// document has no title (or only an empty/whitespace/control one).
///
/// `max_chars` bounds the returned title's codepoints (the binding layer
/// validates it as a positive int before this runs; `Some(0)` degenerates
/// to `None`, the only answer zero codepoints admit).
///
/// Markup structure decides what is a title, driven directly on
/// [`html5ever::tokenizer::Tokenizer`] via a zero-DOM [`TitleTokenSink`].
/// A `<title>` spelling is the document's title only as an HTML-namespace
/// `<title>` element in the document tree — never from a comment, a raw-text
/// element, a `<template>` fragment, a frameset document, or an
/// SVG/MathML-namespace `<title>` element. An HTML integration point's
/// children are HTML again, so a `<title>` under `<foreignObject>` (SVG) or
/// `<mtext>`/`text/html` `annotation-xml` (MathML) IS an HTML title, and
/// being first, the answer. Because ordinary HTML elements outside foreign
/// subtrees are never pushed onto a tree-builder stack and all foreign /
/// template stack lookups are indexed in O(1), scanning runs in strictly
/// O(n) time regardless of nesting depth, stopping immediately at the chunk
/// that closes the first `<title>` (or enters a frameset / `<plaintext>`).
///
/// A document the lane must transcode is decoded in bounded slices and the
/// scan stops as soon as it is done, so a title in the head never transcodes
/// the body; valid UTF-8 is scanned in place.
pub fn html_title(bytes: &[u8], max_chars: Option<usize>) -> Option<String> {
    let mut scanner = TitleScanner::new();
    match html_decoding(bytes) {
        HtmlDecoding::Borrowed(text) => scanner.push_str(text),
        HtmlDecoding::Transcoded(encoding, body) => scanner.push_decoded(encoding, body),
    }
    finalize_title(&scanner.finish()?, max_chars)
}

fn html_title_from_str(html: &str, max_chars: Option<usize>) -> Option<String> {
    let mut scanner = TitleScanner::new();
    scanner.push_str(html);
    finalize_title(&scanner.finish()?, max_chars)
}

/// The caller's title from the scan's source-spelled RCDATA: strip its literal
/// markup first, then decode character references once.
/// [`TitleScanner`] returns the title element's text as the SOURCE spells it:
/// html5ever's own decode is neutralized at the feed, so stripping here cannot
/// see an entity-encoded `<` (`&lt;b&gt;` is character data, not license to
/// delete the text around it after decoding).
fn finalize_title(raw: &str, max_chars: Option<usize>) -> Option<String> {
    normalize_title(&crate::html_impl::unescape(&strip_markup(raw)), max_chars)
}

/// The first HTML-namespace `<title>` element's text, captured by
/// [`TitleTokenSink`] through [`html5ever::tokenizer::Tokenizer`] — spelled as
/// the source spells it. A pre-capture feed ends at the next `>`, committing
/// any title start token before its RCDATA; once captured, every `&` in a
/// title-text feed is escaped to `&amp;`, so html5ever's character-reference
/// decode runs on only the injected references and hands the sink the raw
/// RCDATA back verbatim. Attribute references keep their normal parser
/// semantics because pre-capture feeds are not rewritten. Decoding to the
/// caller's semantics (Python's `html.unescape`, legacy no-semicolon
/// references included) happens once, in [`finalize_title`], after markup
/// stripping.
///
/// Text is fed in bounded [`FEED_CHUNK`] slices and stops immediately once the
/// captured title closes (or a frameset / `<plaintext>` rules out any title),
/// so a multi-MiB document with the title in its head never reads the body.
struct TitleScanner {
    tokenizer: Tokenizer<TitleTokenSink>,
}

impl TitleScanner {
    fn new() -> Self {
        Self {
            tokenizer: Tokenizer::new(
                TitleTokenSink::default(),
                // `discard_bom` is a stream-once rule the tokenizer re-applies
                // at the head of every `BufferQueue` it is handed, and each
                // bounded feed is a fresh queue: left on, it would silently drop
                // a U+FEFF that happens to land at a feed boundary — out of the
                // captured title, and out of the token stream that decides
                // `frameset-ok`. The lane already stripped the document's one
                // BOM at the door, so this is the only BOM policy the parse
                // needs.
                TokenizerOpts {
                    discard_bom: false,
                    ..Default::default()
                },
            ),
        }
    }

    /// Scan `text`: any chunking is equivalent, because the tokenizer resumes
    /// its state across feeds.
    fn push_str(&mut self, mut rest: &str) {
        while !rest.is_empty() {
            let capturing = self.tokenizer.sink.capturing.get();
            let mut end = feed_end(rest);
            if !capturing && let Some(gt) = memchr(b'>', &rest.as_bytes()[..end]) {
                // Commit every possible title start tag before feeding its
                // text. A `>` inside a quoted value merely adds one harmless
                // feed boundary; the real tag-closing `>` gets one too.
                end = gt + 1;
            }
            let (chunk, tail) = rest.split_at(end);
            // Only captured RCDATA needs its source spelling protected. The
            // replacement is a single-byte decision (`&` -> `&amp;`), so
            // chunks may split anywhere — even mid-reference; the escaped
            // source reference (`&amp;nbsp;` for `&nbsp;`) arrives intact and
            // decodes back to its own spelling. The escaped chunk is at most
            // five times the FEED_CHUNK slice, never the document.
            let chunk = if capturing {
                Cow::Owned(chunk.replace('&', "&amp;"))
            } else {
                Cow::Borrowed(chunk)
            };
            feed_chunk(&self.tokenizer, &chunk);
            if self.is_done() {
                return;
            }
            rest = tail;
        }
    }

    /// Stream a document the lane must transcode: decode it in bounded slices,
    /// feeding each to the scan and stopping as soon as the scan is done, so a
    /// title in the head never transcodes the body.
    fn push_decoded(&mut self, encoding: &'static Encoding, body: &[u8]) {
        let mut decoder = encoding.new_decoder_without_bom_handling();
        // `decode_to_string` fills the string's spare capacity, so clearing
        // (not reallocating) each round keeps the decoded window at one
        // [`FEED_CHUNK`] while the scan consumes it.
        let mut decoded = String::with_capacity(FEED_CHUNK);
        let mut tail = body;
        'stream: loop {
            let end = tail.len().min(FEED_CHUNK);
            let is_last = end == tail.len();
            let (slice, rest) = tail.split_at(end);
            let mut src = slice;
            loop {
                decoded.clear();
                let (result, read, _replaced) =
                    decoder.decode_to_string(src, &mut decoded, is_last);
                src = &src[read..];
                self.push_str(&decoded);
                if self.is_done() {
                    break 'stream;
                }
                if result == CoderResult::InputEmpty {
                    break;
                }
            }
            if is_last {
                break;
            }
            tail = rest;
        }
    }

    /// Whether the scan already has its answer, so a streaming caller can stop
    /// decoding the rest of the document.
    fn is_done(&self) -> bool {
        self.tokenizer.sink.done.get()
    }

    /// The captured title, spelled as the source spells it. Ends the token
    /// stream unless the scan already stopped at the title's end tag; `None`
    /// when the scan saw no such element.
    fn finish(self) -> Option<String> {
        if !self.is_done() {
            self.tokenizer.end();
        }
        self.tokenizer.sink.state.into_inner().title
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ForeignNs {
    Svg,
    MathMl,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IntegrationPoint {
    None,
    SvgHtml,
    MathMlText,
    MathMlHtmlXml,
    MathMlOtherXml,
}

enum HtmlContextFrame {
    HtmlTemplate,
    Foreign {
        ns: ForeignNs,
        name: LocalName,
        integration: IntegrationPoint,
    },
    HtmlInForeign(LocalName),
}

/// Shared O(1)-indexed HTML5 foreign-content, integration-point, and
/// `<template>` context stack used by both [`TitleTokenSink`] and
/// [`UnclosedScriptStyleSink`] so their namespace/integration tracking cannot
/// diverge.
#[derive(Default)]
struct HtmlContextStack {
    stack: Vec<HtmlContextFrame>,
    template_indices: Vec<usize>,
    html_indices: Vec<usize>,
    foreign_indices: Vec<usize>,
    foreign_positions: HashMap<LocalName, Vec<usize>>,
    html_in_foreign_positions: HashMap<LocalName, Vec<usize>>,
}

struct TitleScanState {
    context: HtmlContextStack,
    in_rawtext: bool,
    in_body: bool,
    frameset_ok: bool,
    title: Option<String>,
}

impl Default for TitleScanState {
    fn default() -> Self {
        Self {
            context: HtmlContextStack::default(),
            in_rawtext: false,
            in_body: false,
            frameset_ok: true,
            title: None,
        }
    }
}

/// A streaming [`TokenSink`] that captures the first HTML-namespace `<title>`
/// element's text in strictly O(n) time without building a DOM tree.
#[derive(Default)]
struct TitleTokenSink {
    state: RefCell<TitleScanState>,
    capturing: Cell<bool>,
    done: Cell<bool>,
}

fn any_not_html_whitespace(text: &str) -> bool {
    text.bytes().any(|b| !is_html_whitespace(b))
}

fn is_hidden_input(tag: &Tag) -> bool {
    tag.attrs
        .iter()
        .find(|attr| attr.name.ns.is_empty() && &*attr.name.local == "type")
        .is_some_and(|attr| attr.value.eq_ignore_ascii_case("hidden"))
}

fn is_mathml_html_annotation_xml(tag: &Tag) -> bool {
    tag.attrs
        .iter()
        .find(|attr| attr.name.ns.is_empty() && &*attr.name.local == "encoding")
        .is_some_and(|attr| {
            attr.value.eq_ignore_ascii_case("text/html")
                || attr.value.eq_ignore_ascii_case("application/xhtml+xml")
        })
}

fn foreign_integration_point(ns: ForeignNs, tag: &Tag) -> IntegrationPoint {
    match ns {
        ForeignNs::Svg => match &*tag.name {
            "foreignobject" | "desc" | "title" => IntegrationPoint::SvgHtml,
            _ => IntegrationPoint::None,
        },
        ForeignNs::MathMl => match &*tag.name {
            "mi" | "mo" | "mn" | "ms" | "mtext" => IntegrationPoint::MathMlText,
            "annotation-xml" => {
                if is_mathml_html_annotation_xml(tag) {
                    IntegrationPoint::MathMlHtmlXml
                } else {
                    IntegrationPoint::MathMlOtherXml
                }
            }
            _ => IntegrationPoint::None,
        },
    }
}

fn is_foreign_breakout_start_tag(tag: &Tag) -> bool {
    matches!(
        &*tag.name,
        "b" | "big"
            | "blockquote"
            | "body"
            | "br"
            | "center"
            | "code"
            | "dd"
            | "div"
            | "dl"
            | "dt"
            | "em"
            | "embed"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "head"
            | "hr"
            | "i"
            | "img"
            | "li"
            | "listing"
            | "menu"
            | "meta"
            | "nobr"
            | "ol"
            | "p"
            | "pre"
            | "ruby"
            | "s"
            | "small"
            | "span"
            | "strong"
            | "strike"
            | "sub"
            | "sup"
            | "table"
            | "tt"
            | "u"
            | "ul"
            | "var"
    ) || (&*tag.name == "font"
        && tag.attrs.iter().any(|attr| {
            attr.name.ns.is_empty() && matches!(&*attr.name.local, "color" | "face" | "size")
        }))
}

fn is_html_void_tag(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "basefont"
            | "bgsound"
            | "br"
            | "col"
            | "embed"
            | "frame"
            | "hr"
            | "img"
            | "input"
            | "keygen"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn clears_frameset_ok(name: &str) -> bool {
    matches!(
        name,
        "applet"
            | "area"
            | "body"
            | "br"
            | "button"
            | "dd"
            | "dt"
            | "embed"
            | "hr"
            | "iframe"
            | "image"
            | "img"
            | "keygen"
            | "li"
            | "listing"
            | "marquee"
            | "object"
            | "pre"
            | "select"
            | "table"
            | "textarea"
            | "wbr"
            | "xmp"
    )
}

impl HtmlContextStack {
    fn in_foreign_namespace(&self) -> bool {
        matches!(self.stack.last(), Some(HtmlContextFrame::Foreign { .. }))
    }

    fn in_template(&self) -> bool {
        !self.template_indices.is_empty()
    }

    fn push_frame(&mut self, frame: HtmlContextFrame) {
        let idx = self.stack.len();
        match &frame {
            HtmlContextFrame::HtmlTemplate => {
                self.template_indices.push(idx);
                self.html_indices.push(idx);
            }
            HtmlContextFrame::Foreign { name, .. } => {
                self.foreign_indices.push(idx);
                self.foreign_positions
                    .entry(name.clone())
                    .or_default()
                    .push(idx);
            }
            HtmlContextFrame::HtmlInForeign(name) => {
                self.html_indices.push(idx);
                self.html_in_foreign_positions
                    .entry(name.clone())
                    .or_default()
                    .push(idx);
            }
        }
        self.stack.push(frame);
    }

    fn pop_frame(&mut self) {
        let Some(frame) = self.stack.pop() else {
            return;
        };
        match frame {
            HtmlContextFrame::HtmlTemplate => {
                self.template_indices.pop();
                self.html_indices.pop();
            }
            HtmlContextFrame::Foreign { name, .. } => {
                self.foreign_indices.pop();
                if let Some(positions) = self.foreign_positions.get_mut(&name) {
                    positions.pop();
                    if positions.is_empty() {
                        self.foreign_positions.remove(&name);
                    }
                }
            }
            HtmlContextFrame::HtmlInForeign(name) => {
                self.html_indices.pop();
                if let Some(positions) = self.html_in_foreign_positions.get_mut(&name) {
                    positions.pop();
                    if positions.is_empty() {
                        self.html_in_foreign_positions.remove(&name);
                    }
                }
            }
        }
    }

    fn pop_to(&mut self, len: usize) {
        while self.stack.len() > len {
            self.pop_frame();
        }
    }

    fn push_template(&mut self) {
        self.push_frame(HtmlContextFrame::HtmlTemplate);
    }

    fn push_foreign_root(&mut self, ns: ForeignNs, name: LocalName) {
        self.push_frame(HtmlContextFrame::Foreign {
            ns,
            name,
            integration: IntegrationPoint::None,
        });
    }

    fn push_html_element_if_in_foreign(&mut self, name: LocalName) {
        if !self.foreign_indices.is_empty() && !is_html_void_tag(&name) {
            self.push_frame(HtmlContextFrame::HtmlInForeign(name));
        }
    }

    fn is_foreign_token(&self, token: &Token) -> bool {
        let Some(HtmlContextFrame::Foreign { integration, .. }) = self.stack.last() else {
            return false;
        };
        match integration {
            IntegrationPoint::None => true,
            IntegrationPoint::SvgHtml | IntegrationPoint::MathMlHtmlXml => !matches!(
                token,
                Token::CharacterTokens(_)
                    | Token::NullCharacterToken
                    | Token::TagToken(Tag {
                        kind: TagKind::StartTag,
                        ..
                    })
            ),
            IntegrationPoint::MathMlText => match token {
                Token::CharacterTokens(_) | Token::NullCharacterToken => false,
                Token::TagToken(Tag {
                    kind: TagKind::StartTag,
                    name,
                    ..
                }) => matches!(&**name, "mglyph" | "malignmark"),
                _ => true,
            },
            IntegrationPoint::MathMlOtherXml => !matches!(
                token,
                Token::TagToken(Tag {
                    kind: TagKind::StartTag,
                    name,
                    ..
                }) if &**name == "svg"
            ),
        }
    }

    fn breakout_foreign(&mut self) {
        while matches!(
            self.stack.last(),
            Some(HtmlContextFrame::Foreign {
                integration: IntegrationPoint::None
                    | IntegrationPoint::MathMlHtmlXml
                    | IntegrationPoint::MathMlOtherXml,
                ..
            })
        ) {
            self.pop_frame();
        }
    }

    /// Process a tag when [`Self::is_foreign_token`] returned `true`.
    /// Returns `None` if consumed in foreign content, or `Some(tag)` when HTML5
    /// rules break out of foreign content or reprocess the tag in HTML.
    fn process_foreign_tag(&mut self, tag: Tag) -> Option<Tag> {
        if tag.kind == TagKind::StartTag {
            if is_foreign_breakout_start_tag(&tag) {
                self.breakout_foreign();
                return Some(tag);
            }
            if !tag.self_closing
                && let Some(&HtmlContextFrame::Foreign { ns, .. }) = self.stack.last()
            {
                let integration = foreign_integration_point(ns, &tag);
                self.push_frame(HtmlContextFrame::Foreign {
                    ns,
                    name: tag.name,
                    integration,
                });
            }
            return None;
        }

        if matches!(&*tag.name, "br" | "p") {
            self.breakout_foreign();
            return Some(tag);
        }

        let top_html = self.html_indices.last().copied();
        if let Some(idx) = self
            .foreign_positions
            .get(&tag.name)
            .and_then(|v| v.last())
            .copied()
            && top_html.is_none_or(|h| idx > h)
        {
            self.pop_to(idx);
            return None;
        }
        // Unmatched foreign end tag: walk reached an HTML element (either an
        // explicit frame or the implicit document `body`), so reprocess in HTML.
        Some(tag)
    }

    fn process_html_end_tag(&mut self, name: &LocalName) {
        if &**name == "template" {
            if let Some(&idx) = self.template_indices.last() {
                self.pop_to(idx);
            }
            return;
        }
        if !self.foreign_indices.is_empty() {
            let barrier = self
                .foreign_indices
                .last()
                .copied()
                .into_iter()
                .chain(self.template_indices.last().copied())
                .max();
            if let Some(idx) = self
                .html_in_foreign_positions
                .get(name)
                .and_then(|v| v.last())
                .copied()
                && barrier.is_none_or(|b| idx > b)
            {
                self.pop_to(idx);
            }
        }
    }
}

impl TitleScanState {
    fn process_html_tag(
        &mut self,
        tag: Tag,
        capturing: &Cell<bool>,
        done: &Cell<bool>,
    ) -> TokenSinkResult<()> {
        if tag.kind == TagKind::EndTag {
            match &*tag.name {
                "br" => {
                    if !self.context.in_template() {
                        self.in_body = true;
                        self.frameset_ok = false;
                    }
                }
                "head" => {}
                _ => self.context.process_html_end_tag(&tag.name),
            }
            return TokenSinkResult::Continue;
        }

        let in_template = self.context.in_template();
        let name = &*tag.name;
        match name {
            "frameset" => {
                if !in_template && (!self.in_body || self.frameset_ok) {
                    done.set(true);
                }
                return TokenSinkResult::Continue;
            }
            "template" => {
                self.frameset_ok = false;
                self.context.push_template();
                return TokenSinkResult::Continue;
            }
            "title" => {
                if !in_template && self.title.is_none() {
                    self.title = Some(String::new());
                    capturing.set(true);
                }
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::Rcdata);
            }
            "script" => {
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::ScriptData);
            }
            "style" | "noscript" | "noframes" => {
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::Rawtext);
            }
            "noembed" => {
                if !in_template {
                    self.in_body = true;
                }
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::Rawtext);
            }
            "iframe" | "xmp" => {
                if !in_template {
                    self.in_body = true;
                    self.frameset_ok = false;
                }
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::Rawtext);
            }
            "textarea" => {
                if !in_template {
                    self.in_body = true;
                    self.frameset_ok = false;
                }
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::Rcdata);
            }
            "plaintext" => {
                done.set(true);
                return TokenSinkResult::Plaintext;
            }
            "svg" | "math" => {
                if !in_template {
                    self.in_body = true;
                }
                if !tag.self_closing {
                    let ns = if name == "svg" {
                        ForeignNs::Svg
                    } else {
                        ForeignNs::MathMl
                    };
                    self.context.push_foreign_root(ns, tag.name);
                }
                return TokenSinkResult::Continue;
            }
            _ => {}
        }

        if !in_template
            && !matches!(
                name,
                "html" | "head" | "base" | "basefont" | "bgsound" | "link" | "meta"
            )
        {
            self.in_body = true;
            if name == "input" {
                if !is_hidden_input(&tag) {
                    self.frameset_ok = false;
                }
            } else if clears_frameset_ok(name) {
                self.frameset_ok = false;
            }
        }

        self.context.push_html_element_if_in_foreign(tag.name);

        TokenSinkResult::Continue
    }
}

impl TokenSink for TitleTokenSink {
    type Handle = ();

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.state.borrow().context.in_foreign_namespace()
    }

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        if self.done.get() {
            return TokenSinkResult::Continue;
        }
        let mut state = self.state.borrow_mut();
        if state.in_rawtext {
            match token {
                Token::CharacterTokens(text) => {
                    if self.capturing.get()
                        && let Some(buf) = state.title.as_mut()
                    {
                        buf.push_str(&text);
                    }
                }
                Token::NullCharacterToken => {
                    if self.capturing.get()
                        && let Some(buf) = state.title.as_mut()
                    {
                        buf.push('\u{fffd}');
                    }
                }
                Token::TagToken(Tag {
                    kind: TagKind::EndTag,
                    ..
                }) => {
                    state.in_rawtext = false;
                    if self.capturing.get() {
                        self.capturing.set(false);
                        self.done.set(true);
                    }
                }
                _ => {}
            }
            return TokenSinkResult::Continue;
        }

        let foreign = state.context.is_foreign_token(&token);
        match token {
            Token::CharacterTokens(text) => {
                if !state.context.in_template() && any_not_html_whitespace(&text) {
                    if !foreign {
                        state.in_body = true;
                    }
                    state.frameset_ok = false;
                }
                TokenSinkResult::Continue
            }
            Token::TagToken(tag) => {
                let html_tag = if foreign {
                    state.context.process_foreign_tag(tag)
                } else {
                    Some(tag)
                };
                match html_tag {
                    Some(tag) => state.process_html_tag(tag, &self.capturing, &self.done),
                    None => TokenSinkResult::Continue,
                }
            }
            Token::CommentToken(_)
            | Token::DoctypeToken(_)
            | Token::NullCharacterToken
            | Token::EOFToken
            | Token::ParseError(_) => TokenSinkResult::Continue,
        }
    }
}

fn skip_tag(bytes: &[u8], lt: usize) -> Option<usize> {
    crate::html_impl::scan_tag(bytes, lt).map(|tag| tag.end)
}

/// A title's raw text with any inline markup dropped: browsers keep tags
/// as RCDATA text, but a title carrying nested markup (`Q3 <b>Results</b>`)
/// reads as its text content. A `<` that starts no tag (`2 < 3`) stays
/// text.
fn strip_markup(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    if memchr(b'<', bytes).is_none() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut i = 0;
    while let Some(offset) = memchr(b'<', &bytes[i..]) {
        let at = i + offset;
        let starts_tag =
            matches!(bytes.get(at + 1), Some(byte) if byte.is_ascii_alphabetic() || *byte == b'/');
        let close = if starts_tag {
            skip_tag(bytes, at)
        } else {
            None
        };
        let Some(close) = close else {
            if starts_tag {
                // EOF in a tag drops the whole unterminated tag. It also
                // proves no later `>` exists, so rescanning each remaining
                // `<` would be both wrong and quadratic.
                out.push_str(&text[last..at]);
                return Cow::Owned(out);
            }
            i = at + 1;
            continue;
        };
        out.push_str(&text[last..at]);
        last = close;
        i = close;
    }
    out.push_str(&text[last..]);
    Cow::Owned(out)
}

/// The title's text content, sanitized for a database column: C0 controls
/// and DEL replaced with spaces (PostgreSQL cannot store a NUL, and a
/// control character in a title is noise, not identity), Unicode
/// whitespace collapsed to single spaces and trimmed, then truncated at
/// `max_chars` codepoints. `None` when nothing but whitespace/controls
/// was left.
///
/// The text arrives entity-decoded exactly once (`html_title` decoded it
/// after markup stripping): a second decode would turn the literal title
/// `&amp;amp;` into `&`, and stripping before the decode is what keeps an
/// entity-encoded `<` (`&lt;b&gt;`) from being read as markup.
fn normalize_title(text: &str, max_chars: Option<usize>) -> Option<String> {
    let limit = max_chars.unwrap_or(usize::MAX);
    // A codepoint is at most four UTF-8 bytes, so this reserves the whole
    // output without ever allocating past the caller's budget.
    let mut out = String::with_capacity(text.len().min(limit.saturating_mul(4)));
    let mut emitted = 0usize;
    let mut pending_space = false;
    for ch in text.chars() {
        let ch = if ch.is_ascii_control() { ' ' } else { ch };
        if ch.is_whitespace() {
            pending_space = emitted > 0;
            continue;
        }
        let needed = usize::from(pending_space) + 1;
        if emitted + needed > limit {
            break;
        }
        if pending_space {
            out.push(' ');
            emitted += 1;
            pending_space = false;
        }
        out.push(ch);
        emitted += 1;
    }
    (!out.is_empty()).then_some(out)
}

fn pages_error(err: pdf_impl::PagesError) -> DocumentError {
    match err {
        pdf_impl::PagesError::Pages(what) => DocumentError::Pages(what),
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

#[cfg(all(test, feature = "documents"))]
mod tests {

    use super::*;

    /// `DocumentError::Io` carries the underlying read failure as its
    /// `Error::source()` (a Rust caller's anyhow/downcast chain sees the
    /// real I/O error); the refusal variants are the failure themselves,
    /// with nothing underneath.
    #[test]
    fn io_error_forwards_the_underlying_io_error_as_source() {
        use std::error::Error as _;

        let io_err = DocumentError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "not-there.docx",
        ));
        let source = io_err
            .source()
            .expect("DocumentError::Io must expose the wrapped std::io::Error as source()");
        assert!(
            matches!(source.downcast_ref::<std::io::Error>(), Some(err) if err.kind() == std::io::ErrorKind::NotFound),
            "source() must forward the wrapped std::io::Error"
        );

        let refusal = DocumentError::Pages("empty selection".into());
        assert!(
            refusal.source().is_none(),
            "a selection refusal is the leaf error, with no underlying source"
        );
    }

    /// The polluted-head HTML fixture: title, style, and script all noise a
    /// web-page converter must not let into the body markdown, around a
    /// structure-bearing body.
    const POLLUTED_HTML: &str = "<!DOCTYPE html>\
<html><head><title>Page Title</title>\
<style>body { color: red; }</style>\
<script>console.log(\"tracking junk\")</script></head>\
<body><h1>Real Heading</h1>\
<p>See the <a href=\"https://handbook.example.com/torque\">field handbook</a> for caf&#233; tables.</p>\
<ul><li>first checkpoint</li><li><ul><li>nested detail</li></ul></li></ul>\
<table><tr><th>Unit</th><th>Status</th></tr><tr><td>T-101</td><td>healthy</td></tr></table>\
</body></html>";

    /// A hand-built [MS-CFB] (OLE) compound file with one named stream:
    /// the minimal container: 512-byte header, one FAT sector, one
    /// directory sector (Root Entry + the stream), then 8 sectors of junk
    /// stream data (exactly the mini-stream cutoff, so the stream lives in
    /// regular sectors and no mini FAT is needed). The byte layout was
    /// verified parseable by cfb (anydoc's OLE reader) through the
    /// installed wheel before being pinned here; the stream's content is
    /// junk on purpose: these pins are about container identity, not about
    /// any parser's success on fake BIFF bytes.
    fn ole_with_stream(name: &str) -> Vec<u8> {
        const SECTOR: usize = 512;
        const FREE: u32 = 0xFFFF_FFFF;
        const END_OF_CHAIN: u32 = 0xFFFF_FFFE;
        const FAT_SECT: u32 = 0xFFFF_FFFD;
        const STREAM_SECTORS: usize = 8;

        fn dirent(name: &str, kind: u8, child: u32, start: u32, size: u64) -> [u8; 128] {
            let mut entry = [0u8; 128];
            let mut encoded: Vec<u16> = name.encode_utf16().collect();
            encoded.push(0);
            for (i, unit) in encoded.iter().enumerate() {
                entry[2 * i..2 * i + 2].copy_from_slice(&unit.to_le_bytes());
            }
            entry[64..66].copy_from_slice(&((encoded.len() * 2) as u16).to_le_bytes());
            entry[66] = kind;
            entry[67] = 1; // black
            entry[68..72].copy_from_slice(&FREE.to_le_bytes()); // left sibling
            entry[72..76].copy_from_slice(&FREE.to_le_bytes()); // right sibling
            entry[76..80].copy_from_slice(&child.to_le_bytes());
            entry[116..120].copy_from_slice(&start.to_le_bytes());
            entry[120..128].copy_from_slice(&size.to_le_bytes());
            entry
        }

        let data = [b'J'; STREAM_SECTORS * SECTOR];
        let mut fat = [FREE; 128];
        fat[0] = FAT_SECT;
        fat[1] = END_OF_CHAIN; // the directory sector's chain
        for i in 0..STREAM_SECTORS {
            fat[2 + i] = if i == STREAM_SECTORS - 1 {
                END_OF_CHAIN
            } else {
                (3 + i) as u32
            };
        }
        let mut header = vec![0u8; SECTOR];
        header[0..8].copy_from_slice(&OLE_MAGIC);
        header[24..26].copy_from_slice(&0x003Eu16.to_le_bytes()); // minor version
        header[26..28].copy_from_slice(&3u16.to_le_bytes()); // version 3
        header[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes()); // little-endian
        header[30..32].copy_from_slice(&9u16.to_le_bytes()); // 512-byte sectors
        header[32..34].copy_from_slice(&6u16.to_le_bytes()); // 64-byte mini sectors
        header[44..48].copy_from_slice(&1u32.to_le_bytes()); // one FAT sector
        header[48..52].copy_from_slice(&1u32.to_le_bytes()); // directory at sector 1
        header[56..60].copy_from_slice(&0x1000u32.to_le_bytes()); // mini-stream cutoff
        header[60..64].copy_from_slice(&END_OF_CHAIN.to_le_bytes()); // no mini FAT
        header[68..72].copy_from_slice(&END_OF_CHAIN.to_le_bytes()); // no DIFAT chain
        header[76..80].copy_from_slice(&0u32.to_le_bytes()); // DIFAT[0]: the FAT is sector 0
        for slot in 1..109 {
            header[76 + 4 * slot..80 + 4 * slot].copy_from_slice(&FREE.to_le_bytes());
        }
        let mut out = header;
        for entry in fat {
            out.extend(entry.to_le_bytes());
        }
        out.extend(dirent("Root Entry", 5, 1, END_OF_CHAIN, 0));
        out.extend(dirent(name, 2, FREE, 2, data.len() as u64));
        out.extend([0u8; 128]); // the sector's two unallocated entries
        out.extend([0u8; 128]);
        out.extend(data);
        out
    }

    /// A stored (method 0, no compression) zip of the given parts: the
    /// container identity without any deflate dependency. CRC-32 is
    /// computed bitwise for implementation independence from the crate's
    /// production checksum dependency; correctness matters only so the
    /// archive reads as well-formed to anydoc's package reader, which keys
    /// on part names, never on file content.
    fn zip_of(parts: &[(&str, &[u8])]) -> Vec<u8> {
        fn crc32(data: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for &byte in data {
                crc ^= byte as u32;
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ 0xEDB8_8320
                    } else {
                        crc >> 1
                    };
                }
            }
            !crc
        }
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in parts {
            let offset = out.len() as u32;
            let crc = crc32(data);
            let name = name.as_bytes();
            // local file header: stored, no flags, no timestamps
            out.extend(b"PK\x03\x04");
            out.extend(20u16.to_le_bytes()); // version needed
            out.extend(0u16.to_le_bytes()); // flags
            out.extend(0u16.to_le_bytes()); // method: stored
            out.extend(0u16.to_le_bytes()); // time
            out.extend(0u16.to_le_bytes()); // date
            out.extend(crc.to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes()); // compressed
            out.extend((data.len() as u32).to_le_bytes()); // uncompressed
            out.extend((name.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes()); // extra length
            out.extend(name);
            out.extend(*data);
            central.extend(b"PK\x01\x02");
            central.extend(20u16.to_le_bytes()); // version made by
            central.extend(20u16.to_le_bytes()); // version needed
            central.extend(0u16.to_le_bytes()); // flags
            central.extend(0u16.to_le_bytes()); // method: stored
            central.extend(0u16.to_le_bytes()); // time
            central.extend(0u16.to_le_bytes()); // date
            central.extend(crc.to_le_bytes());
            central.extend((data.len() as u32).to_le_bytes()); // compressed
            central.extend((data.len() as u32).to_le_bytes()); // uncompressed
            central.extend((name.len() as u16).to_le_bytes());
            central.extend(0u16.to_le_bytes()); // extra length
            central.extend(0u16.to_le_bytes()); // comment length
            central.extend(0u16.to_le_bytes()); // disk start
            central.extend(0u16.to_le_bytes()); // internal attributes
            central.extend(0u32.to_le_bytes()); // external attributes
            central.extend(offset.to_le_bytes()); // local header offset
            central.extend(name);
        }
        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend(&central);
        out.extend(b"PK\x05\x06");
        out.extend(0u16.to_le_bytes()); // this disk
        out.extend(0u16.to_le_bytes()); // central-directory disk
        out.extend((parts.len() as u16).to_le_bytes()); // entries on this disk
        out.extend((parts.len() as u16).to_le_bytes()); // total entries
        out.extend(cd_size.to_le_bytes());
        out.extend(cd_offset.to_le_bytes());
        out.extend(0u16.to_le_bytes()); // comment length
        out
    }

    /// A minimal readable docx (the committed-corpus generator's shape):
    /// [Content_Types].xml + word/document.xml with one paragraph.
    fn write_docx_bytes() -> Vec<u8> {
        let document = b"<?xml version=\"1.0\"?>\n<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>Torque figures</w:t></w:r></w:p></w:body></w:document>";
        let content_types = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
        zip_of(&[
            ("[Content_Types].xml", content_types),
            ("word/document.xml", document),
        ])
    }

    /// Wrap an object graph in the hand-built xref/trailer layout
    /// (`pdf_impl`'s test module pins that layout; this one only needs a
    /// document the pdf lane can actually convert).
    fn pdf_objects(objects: &[&[u8]]) -> Vec<u8> {
        let mut out = b"%PDF-1.4\n".to_vec();
        let mut offsets = vec![0usize];
        for (number, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", number + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref_at = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets[1..] {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    /// A content-stream object around `content`.
    fn content_stream(content: &str) -> Vec<u8> {
        let mut v = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        v.extend_from_slice(content.as_bytes());
        v.extend(b"\nendstream");
        v
    }

    /// A minimal readable two-page PDF (one Helvetica line per page).
    fn two_page_pdf(first: &str, second: &str) -> Vec<u8> {
        let s1 = content_stream(&format!("BT /F1 12 Tf 50 700 Td ({first}) Tj ET"));
        let s2 = content_stream(&format!("BT /F1 12 Tf 50 700 Td ({second}) Tj ET"));
        pdf_objects(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &s1,
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 7 0 R >>",
            &s2,
        ])
    }

    /// A minimal readable one-page PDF around `content`.
    fn one_page_pdf(content: &str) -> Vec<u8> {
        let stream = content_stream(content);
        pdf_objects(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &stream,
        ])
    }

    /// The must-fail probe: a conversion that succeeds is a test bug, not
    /// an engine property. The name rides along so the extension fallback
    /// and the error's named input both behave as in the payload.
    fn convert_err(name: &str, bytes: &[u8]) -> DocumentError {
        match to_markdown(bytes.to_vec(), Some(name), None, Backend::Auto, None) {
            Err(err) => err,
            Ok(_) => panic!("{name} converted, expected an error"),
        }
    }

    #[test]
    fn html_conversion_is_the_clean_body_only() {
        let converted = to_markdown(
            POLLUTED_HTML.as_bytes().to_vec(),
            Some("no-leak.html"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(converted.format, "html");
        for noise in [
            "Page Title",
            "color: red",
            "console.log",
            "tracking junk",
            "title:",
        ] {
            assert!(
                !converted.output.contains(noise),
                "HTML noise leaked into the body markdown: {noise:?}"
            );
        }
        assert!(converted.output.contains("# Real Heading"));
        assert!(
            converted
                .output
                .contains("[field handbook](https://handbook.example.com/torque)")
        );
        // entities fully decoded: &#233; -> é
        assert!(converted.output.contains("café"));
        // GFM table with a delimiter row: the bar the chunker keys on.
        // Cell padding is the engine's choice, so the header row is matched
        // structurally (a pipe row carrying the cell texts) and the
        // delimiter row by its character class.
        let header_row = converted
            .output
            .lines()
            .any(|l| l.starts_with('|') && l.contains("Unit") && l.contains("Status"));
        let delimiter_row = converted.output.lines().any(|l| {
            l.starts_with('|')
                && l.contains("--")
                && l.chars().all(|c| matches!(c, '|' | '-' | ':' | ' '))
        });
        assert!(
            header_row,
            "no GFM table header row in: {:?}",
            converted.output
        );
        assert!(
            delimiter_row,
            "no GFM table delimiter row in: {:?}",
            converted.output
        );
    }

    /// A page with every boilerplate family around one article: the
    /// `exclude_tags` pins' fixture. Each excluded element carries nested
    /// markup of its own (links, a list, a div wrapper), so a caller
    /// relying on the exclusion can see whether the whole subtree goes or
    /// only the wrapper tag was unwrapped.
    const BOILERPLATE_HTML: &str = "<!DOCTYPE html>\
<html><head><title>Quarterly report</title><style>.nav { display: block; }</style></head>\
<body><nav><ul><li><a href=\"/\">Home</a></li><li><a href=\"/q3\">Q3</a></li></ul></nav>\
<aside><p>Related: <em>torque specs</em></p></aside>\
<main><h1>Pump overhaul</h1><p>The bushing torque spec is 42 Nm.</p></main>\
<footer><div><p>&copy; 2026 &mdash; legal boilerplate</p></div></footer>\
<script>window.tracker = \"noise\";</script>\
<noscript><p>Enable JavaScript to see navigation</p></noscript>\
</body></html>";

    fn html_with_exclusions(tags: &[&str]) -> Converted {
        let owned: Vec<String> = tags.iter().map(|tag| (*tag).to_string()).collect();
        to_markdown_with(
            BOILERPLATE_HTML.as_bytes().to_vec(),
            Some("report.html"),
            None,
            Backend::Auto,
            None,
            ConvertOptions {
                exclude_tags: Some(&owned),
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn html_exclude_tags_drop_the_whole_subtree_and_keep_sibling_content() {
        // Exclusion drops the elements AND every nested descendant (the em
        // inside aside, the p inside footer's div), never merely unwrapping
        // the tag and keeping the text. The baseline conversion comes first
        // for the tags this engine renders by default: a tag it already
        // drops would prove nothing.
        let default_output = to_markdown(
            BOILERPLATE_HTML.as_bytes().to_vec(),
            Some("report.html"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert!(default_output.output.contains("torque specs"));
        assert!(default_output.output.contains("legal boilerplate"));

        let converted =
            html_with_exclusions(&["nav", "aside", "footer", "script", "style", "noscript"]);
        assert_eq!(converted.format, "html");
        for noise in [
            "Home",
            "Q3",
            "Related",
            "torque specs",
            "legal boilerplate",
            "noise",
            "Enable JavaScript",
            "display: block",
        ] {
            assert!(
                !converted.output.contains(noise),
                "an excluded subtree leaked into the output: {noise:?}"
            );
        }
        assert!(converted.output.contains("# Pump overhaul"));
        assert!(
            converted
                .output
                .contains("The bushing torque spec is 42 Nm.")
        );
        // The page carries a <title>; metadata extraction stays off, so the
        // exclusion path emits no YAML frontmatter either.
        assert!(!converted.output.starts_with("---"));
        assert!(!converted.output.contains("title:"));
    }

    #[test]
    fn html_exclude_tags_of_nothing_is_the_identity() {
        // An empty exclusion list is the same call as none at all (the
        // binding layer normalizes it to `None`, but the core's own
        // contract must hold too).
        let plain = to_markdown(
            BOILERPLATE_HTML.as_bytes().to_vec(),
            Some("report.html"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(html_with_exclusions(&[]).output, plain.output);
    }

    #[test]
    fn html_exclude_tags_apply_to_the_text_lane_too() {
        // to_text normalizes the same conversion's markdown, so the
        // exclusion is already in force; a boilerplate line leaking into
        // the plain text is the same bug the markdown pin catches.
        let owned = vec!["nav".to_string(), "footer".to_string()];
        let text = to_text_with(
            BOILERPLATE_HTML.as_bytes().to_vec(),
            Some("report.html"),
            None,
            Backend::Auto,
            None,
            ConvertOptions {
                exclude_tags: Some(&owned),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!text.output.contains("Home"));
        assert!(!text.output.contains("legal boilerplate"));
        assert!(text.output.contains("Pump overhaul"));
    }

    #[test]
    fn html_exclude_tags_refuse_non_html_formats() {
        // An exclusion on a format with no element tree could only be
        // ignored, so it is refused, naming the argument and the resolved
        // format.
        let tags = vec!["nav".to_string()];
        let err = to_markdown_with(
            b"unit,status\nT-101,healthy\n".to_vec(),
            Some("table.csv"),
            None,
            Backend::Auto,
            None,
            ConvertOptions {
                exclude_tags: Some(&tags),
                ..Default::default()
            },
        );
        let Err(DocumentError::ExcludeTags(what)) = err else {
            panic!("a non-HTML exclusion must be refused");
        };
        assert!(what.contains("exclude_tags"), "{what}");
        assert!(what.contains("csv"), "{what}");
        // The empty list stays the identity on every format: nothing was
        // asked for, so nothing is refused.
        let none = to_markdown_with(
            b"unit,status\nT-101,healthy\n".to_vec(),
            Some("table.csv"),
            None,
            Backend::Auto,
            None,
            ConvertOptions {
                exclude_tags: Some(&[]),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(none.format, "csv");
    }

    /// The title of an HTML document's bytes, no char budget: the pins'
    /// one-liner.
    fn title_of(html: &str) -> Option<String> {
        html_title(html.as_bytes(), None)
    }

    #[test]
    fn html_title_finds_the_document_title_from_a_path_like_document() {
        // The whole-document shape: the real `<title>` is the one in the
        // head, entities and nested markup and all.
        assert_eq!(
            title_of(
                "<!DOCTYPE html><html><head><title>Q3 <b>Results</b> &amp; \
                 &#x2014; caf&eacute;</title></head><body><p>body</p></body></html>"
            ),
            Some("Q3 Results & — café".to_string())
        );
        // Implicit head (`<title>` with no `<html>`/`<head>`), mixed-case
        // tags, and a title attribute carrying a quoted `>`.
        assert_eq!(title_of("<TITLE>Real</TITLE>"), Some("Real".to_string()));
        assert_eq!(
            title_of("<title lang=\"en\" data-x=\"a>b\">Real</title>"),
            Some("Real".to_string())
        );
    }

    #[test]
    fn html_title_skips_every_embedded_fake_title_context() {
        // Each trap spells a fake `<title>` first; the document's own title
        // must still win. Each is a real parsing context, not a string-only
        // spelling.
        let traps = [
            "<!-- <title>fake</title> --><title>Real</title>",
            "<script>var s = \"<title>fake</title>\";</script><title>Real</title>",
            "<script><!--<script></script><title>fake</title>--></script><title>Real</title>",
            "<style>/* <title>fake</title> */</style><title>Real</title>",
            "<noscript><title>fake</title></noscript><title>Real</title>",
            "<template><title>fake</title></template><title>Real</title>",
            "<svg><title>Logo</title></svg><title>Real</title>",
            // the depth cases: a nested template / SVG fragment must not
            // end the subtree early, so the inner fake stays skipped
            "<template><template><title>fake</title></template><title>fake</title></template>\
             <title>Real</title>",
            "<svg><svg><title>Logo</title></svg><title>Logo</title></svg><title>Real</title>",
            "<svg><![CDATA[><svg>]]></svg><title>Real</title>",
            // CDATA is still text when the SVG sits inside a template:
            // its `</template>` and `<title>` spellings cannot escape it.
            "<template><svg><![CDATA[></template><title>fake</title>]]></svg></template>\
             <title>Real</title>",
            // A template nested in SVG is foreign too: its self-closing
            // spelling closes there, unlike a template in HTML content.
            "<template><svg><template/><title>fake</title></svg></template><title>Real</title>",
            // an empty self-closing `<svg/>` closes (foreign content
            // honours the spelling), so the real title after it is found
            "<svg/><title>Real</title>",
            "<svg><svg/></svg><title>Real</title>",
            // No whitespace before `/>`: the slash belongs to the unquoted
            // value, so this SVG stays open and its own title stays foreign.
            "<svg x=y/><title>Logo</title></svg><title>Real</title>",
            // the raw-text class beyond script/style/noscript: sample HTML
            // shown in a textarea (or a legacy xmp/iframe/noembed/noframes
            // block) is text, not markup
            "<textarea><title>fake</title></textarea><title>Real</title>",
            "<xmp><title>fake</title></xmp><title>Real</title>",
            // Raw text inside a template cannot close it or open a nested
            // one, even when a script string spells those tags.
            "<template><script>var s = \"</template><title>fake</title>\";</script></template>\
             <title>Real</title>",
            "<template><script>var s = \"<template>\";</script></template><title>Real</title>",
            // a fake title inside a start tag's quoted attribute value
            "<div data-x=\"<title>fake</title>\"><title>Real</title></div>",
            // Quotes in an attribute name or unquoted value do not open a
            // quoted value; nor does one after `=` in before-attribute-name.
            "<div \"><title>Real</title>",
            "<div =\"><title>Real</title>",
            "<div x=a\"><title>Real</title>",
            "</div=\"><title>Real</title>",
            "</ =x=\"><title>Real</title>",
            "<!DOCTYPE \"><title>Real</title>",
            "<div data-y='<title>x</title>'><title>Real</title></div>",
        ];
        for trap in traps {
            assert_eq!(title_of(trap), Some("Real".to_string()), "trap: {trap}");
        }
        // A doctype's quoted public identifier is NOT quote-aware at the
        // tokenizer: the spec ends the DOCTYPE token at its first `>`,
        // even inside the quotes, so the title that follows is the
        // document's.
        assert_eq!(
            title_of("<!DOCTYPE html PUBLIC '><title>fake</title>'><title>Real</title>"),
            Some("fake".to_string())
        );
        // A comment and a bogus comment are skipped whole; a title inside
        // an unterminated comment is not a title at all.
        assert_eq!(
            title_of("<!DOCTYPE html><title>Real</title>"),
            Some("Real".to_string())
        );
        assert_eq!(
            title_of("<?xml version=\"1.0\"?><title>Real</title>"),
            Some("Real".to_string())
        );
        assert_eq!(title_of("<!-- <title>fake</title>"), None);
        // The parser's abrupt close of an empty comment ends it too: a
        // `--`-only search would run `<!-->` to EOF and lose the real title.
        assert_eq!(
            title_of("<!--><title>Real</title>"),
            Some("Real".to_string())
        );
        assert_eq!(
            title_of("<!----><title>Real</title>"),
            Some("Real".to_string())
        );
        // The parse-error `--!>` spelling closes a comment too, while a
        // bogus comment ends at its first `>` even after a quote.
        assert_eq!(
            title_of("<!-- <title>fake</title> --!><title>Real</title>"),
            Some("Real".to_string())
        );
        assert_eq!(
            title_of("<!bogus \"><title>Real</title>"),
            Some("Real".to_string())
        );
        // ...and the asymmetry the parser has: a self-closing `<template/>`
        // is still an open template (HTML content ignores the spelling),
        // so the title after it is inert content, not the document's.
        assert_eq!(title_of("<template/><title>fake</title>"), None);
        // `<plaintext>` is raw text to EOF: every later title is text too,
        // including one after a literal `</plaintext>` spelling.
        assert_eq!(title_of("<plaintext><title>fake</title>"), None);
        assert_eq!(title_of("<plaintext></plaintext><title>fake</title>"), None);
    }

    #[test]
    fn html_title_follows_foreign_context_to_where_the_document_title_is() {
        // MathML is foreign content: `<math><title>` is that element's own
        // title, not the document's, so the HTML title after it wins.
        assert_eq!(
            title_of("<math><title>math</title></math><title>Real</title>"),
            Some("Real".to_string())
        );
        // Foreign content honours a self-closing `<title/>`, so it opens no
        // RCDATA: the SVG closes, the template closes, and the title after
        // it is the document's.
        assert_eq!(
            title_of("<template><svg><title/></svg></template><title>Real</title>"),
            Some("Real".to_string())
        );
        // A `</template>` in foreign content closes its HTML template
        // ancestor (it pops through the open SVG), so the HTML title that
        // follows the breakout is the document's, not the `Real` after it.
        assert_eq!(
            title_of(
                "<template><svg><script></template><title>foreign-close</title>\
                 </script></svg></template><title>Real</title>"
            ),
            Some("foreign-close".to_string())
        );
    }

    #[test]
    fn html_title_keeps_html_rules_under_a_foreign_integration_point() {
        // `foreignObject` is an SVG HTML integration point: `<script/>`
        // there is an open HTML script (the slash is ignored), so its text
        // runs to EOF and no title is left. This is the control that keeps
        // the foreign self-closing rule from applying too widely.
        assert_eq!(
            title_of(
                "<template><svg><foreignObject><script/></foreignObject></svg></template>\
                 <title>Real</title>"
            ),
            None
        );
        // The same spelling in SVG content proper closes the element, so
        // the template's end tag is markup again.
        assert_eq!(
            title_of("<template><svg><script/></template><title>Real</title>"),
            Some("Real".to_string())
        );
        // MathML's text integration points are HTML content too: a `<title>`
        // there is an HTML title element in the document tree, so being
        // first, it IS the document's title.
        assert_eq!(
            title_of("<math><mtext><title>fake</title></mtext></math><title>Real</title>"),
            Some("fake".to_string())
        );
        // ...and the same reading under MathML's own annotation-xml HTML
        // integration point, selected by its `encoding` attribute.
        assert_eq!(
            title_of(
                "<math><mtext><annotation-xml encoding=text/html>\
                 <title>fake</title></annotation-xml></mtext></math>\
                 <title>Real</title>"
            ),
            Some("fake".to_string())
        );
    }

    #[test]
    fn html_title_reads_mglyph_and_malignmark_as_foreign_under_a_mathml_text_point() {
        // `mglyph`/`malignmark` are the one exception to a MathML text
        // integration point: as a direct child they are foreign elements,
        // so a self-closing `<title/>` under one closes instead of opening
        // HTML RCDATA, and the document title after it is reachable.
        for name in ["mglyph", "malignmark"] {
            let page = format!("<math><mtext><{name}><title/></mtext></math><title>Real</title>");
            assert_eq!(
                title_of(&page),
                Some("Real".to_string()),
                "exception: {name}"
            );
        }
        // Any MathML text integration point carries the exception, and a
        // non-self-closing exception's own `<title>` is a foreign element,
        // not the document's.
        assert_eq!(
            title_of("<math><mi><mglyph><title/></mi></math><title>Real</title>"),
            Some("Real".to_string())
        );
        assert_eq!(
            title_of(
                "<math><mtext><mglyph><title>fake</title></mglyph></mtext></math>\
                 <title>Real</title>"
            ),
            Some("Real".to_string())
        );
        // The control: the exception belongs to a DIRECT child. Under an
        // HTML `span` the tag is an HTML element, so its title's slash is
        // ignored and RCDATA runs to EOF: that unterminated title IS the
        // document's first title element, and its text (tags stripped)
        // reaches the real title's spelling.
        assert_eq!(
            title_of(
                "<math><mtext><span><mglyph><title/></span></mtext></math>\
                 <title>Real</title>"
            ),
            Some("Real".to_string())
        );
        // ...and once the element that took over the adjusted current node
        // is closed, the direct-child reading is back.
        assert_eq!(
            title_of(
                "<math><mtext><span>x</span><mglyph><title/></mtext></math>\
                 <title>Real</title>"
            ),
            Some("Real".to_string())
        );
        assert_eq!(
            title_of("<math><mtext><br><mglyph><title/></mtext></math><title>Real</title>"),
            Some("Real".to_string())
        );
    }

    #[test]
    fn html_title_selects_title_elements_inside_a_select() {
        // `TitleScanState` is a streaming zero-DOM tokenizer sink and
        // tracks no "in select" insertion mode, so a `<title>` start tag
        // inside a `<select>` is captured whenever `!in_template` and no
        // title has been captured yet (the known limitation documented in
        // `docs/documents.md` and `docs/api.md`).
        assert_eq!(
            title_of("<select><title>fake</title></select><title>Real</title>"),
            Some("fake".to_string())
        );
        assert_eq!(
            title_of("<select><div><title>fake</title></div></select><title>Real</title>"),
            Some("fake".to_string())
        );
        // A self-closing title spelling is still HTML RCDATA: it runs to
        // EOF over the rest of the document, and the tags in its text are
        // stripped, leaving the real title's own text.
        assert_eq!(
            title_of("<select><title/></select><title>Real</title>"),
            Some("Real".to_string())
        );
        // A raw-text element inside the select swallows the rest of the
        // document (the `</select>` included) into its text, so no title
        // element is left at all.
        for dropped in ["style", "noscript", "iframe", "xmp", "plaintext"] {
            let page = format!("<select><{dropped}></select><title>Real</title>");
            assert_eq!(title_of(&page), None, "dropped: {dropped}");
        }
        // A script keeps its own raw text, so the `<title>` token after it
        // is captured normally; a `<title>` inside a `<template>` is
        // ignored by the template-depth check, so the title after it wins.
        assert_eq!(
            title_of("<select><script>x</script><title>fake</title></select><title>Real</title>"),
            Some("fake".to_string())
        );
        assert_eq!(
            title_of(
                "<select><template><title>fake</title></template></select>\
                 <title>Real</title>"
            ),
            Some("Real".to_string())
        );
        // The tags that would close a select are parsed as ordinary
        // elements, so a title after one is still the select's child.
        for closer in ["input", "keygen", "textarea></textarea"] {
            let page = format!("<select><{closer}><title>fake</title></select><title>Real</title>");
            assert_eq!(
                title_of(&page),
                Some("fake".to_string()),
                "closer: {closer}"
            );
        }
        assert_eq!(
            title_of("<select><select><title>fake</title></select><title>Real</title>"),
            Some("fake".to_string())
        );
    }

    #[test]
    fn html_title_names_no_title_in_a_frameset_document() {
        // A frameset start tag that the parser accepts makes this a
        // frameset document, which can hold no title element at all --
        // not inside the frameset and not after it.
        assert_eq!(title_of("<frameset><title>fake</title></frameset>"), None);
        assert_eq!(title_of("<frameset></frameset><title>Real</title>"), None);
        assert_eq!(
            title_of("<div><frameset><title>fake</title></frameset></div><title>Real</title>"),
            None
        );
        // A template's inert content does not clear `frameset-ok`, and an
        // `<input type=hidden>` (whose insertion is the one hidden-input
        // exception that keeps the flag) does not either: both leave the
        // following `frameset` accepted, a frameset document, no title.
        assert_eq!(
            title_of("<template></template><frameset><title>fake</title></frameset>"),
            None
        );
        assert_eq!(
            title_of("<head><input type=hidden></head><frameset><title>fake</title></frameset>"),
            None
        );
        // The control: body content keeps the parser's `frameset-ok` flag
        // false, so the token is ignored whole and the title inside it is
        // an ordinary HTML title element.
        assert_eq!(
            title_of("<p>x</p><frameset><title>fake</title></frameset>"),
            Some("fake".to_string())
        );
        assert_eq!(
            title_of("<pre><frameset><title>fake</title></frameset>"),
            Some("fake".to_string())
        );
        // ...as does any start tag whose own insertion clears the flag:
        // every member of the spec's "in body" class that clears
        // `frameset-ok`, honoured by the tree builder.
        const BLOCKING: [&str; 24] = [
            "applet", "area", "body", "br", "button", "dd", "dt", "embed", "hr", "iframe", "image",
            "img", "input", "keygen", "li", "listing", "marquee", "object", "pre", "select",
            "table", "textarea", "wbr", "xmp",
        ];
        for blocking in BLOCKING {
            let page = format!("<{blocking}></{blocking}><frameset><title>fake</title></frameset>");
            assert_eq!(
                title_of(&page),
                Some("fake".to_string()),
                "blocking: {blocking}"
            );
        }
        assert_eq!(
            title_of("<svg>x</svg><frameset><title>fake</title></frameset>"),
            Some("fake".to_string())
        );
        // A foreign element is not HTML insertion and leaves the flag
        // alone. A breakout start tag is different: it is reprocessed as
        // HTML, so `img` clears the flag on that second pass.
        assert_eq!(
            title_of("<svg><input></input></svg><frameset><title>fake</title></frameset>"),
            None
        );
        assert_eq!(
            title_of("<svg><img><frameset><title>fake</title></frameset>"),
            Some("fake".to_string())
        );
        // A raw-text element's characters are inserted in the parser's
        // "text" mode, which leaves `frameset-ok` alone: `script` blocks
        // nothing, and the frameset it precedes is still accepted.
        assert_eq!(
            title_of("<head></head><script>x</script><frameset><title>fake</title></frameset>"),
            None
        );
    }

    #[test]
    fn html_title_leaves_foreign_content_on_a_breakout_tag() {
        // `br`, `p`, and the rest of the breakout class close foreign
        // content and are reprocessed as HTML, so a document title can
        // follow one even with the foreign root still unclosed.
        assert_eq!(
            title_of("<svg><br><title>Real</title>"),
            Some("Real".to_string())
        );
        assert_eq!(
            title_of("<svg><p><title>Real</title>"),
            Some("Real".to_string())
        );
        assert_eq!(
            title_of("<svg></p><title>Real</title>"),
            Some("Real".to_string())
        );
        // An ordinary foreign child is not a breakout: its end tag keeps
        // the scan in foreign content, so the foreign title stays skipped.
        assert_eq!(
            title_of("<svg><g><title>Logo</title></g><title>Logo</title>"),
            None
        );
    }

    #[test]
    fn html_title_end_tags_respect_html_template_barriers_and_foreign_names() {
        // An HTML template below the integration point is a barrier.
        assert_eq!(
            title_of(
                "<svg><foreignObject><template></svg><title>fake</title>\
                 </template></foreignObject></svg><title>Real</title>"
            ),
            Some("Real".to_string())
        );
        // A foreign template's own end tag closes that element, not the
        // HTML template ancestor with the same name.
        assert_eq!(
            title_of(
                "<template><svg><template></template><title>fake</title>\
                 </svg></template><title>Real</title>"
            ),
            Some("Real".to_string())
        );
        // The same collision rule applies to integration-point names:
        // MathML's title is foreign, and after its end tag the outer SVG
        // title is still HTML content, where <script/> stays raw text.
        assert_eq!(
            title_of(
                "<svg><title><math><title></title></math><script/>\
                 </title></svg><title>Real</title>"
            ),
            None
        );
        // A select's title token is an element under html5ever (no "in
        // select" insertion mode, see the select test above), so the
        // outer `</svg>` end tag does not expose a dropped token here —
        // the select's own title is simply the first one.
        assert_eq!(
            title_of(
                "<svg><foreignObject><select></svg><title>fake</title>\
                 </select></foreignObject></svg><title>Real</title>"
            ),
            Some("fake".to_string())
        );
    }

    #[test]
    fn html_title_tracks_nested_templates_exactly() {
        // The tree builder models template nesting exactly: a title after
        // all 64 nested templates closed is the document's title...
        let closed = format!(
            "{}<title>Real</title>",
            "<template>".repeat(64) + &"</template>".repeat(64)
        );
        assert_eq!(title_of(&closed), Some("Real".to_string()));
        // ...while a title inside the one still-open template is that
        // template's inert content, never the document's.
        let open = format!(
            "{}<title>fake</title>",
            "<template>".repeat(65) + &"</template>".repeat(64)
        );
        assert_eq!(title_of(&open), None);
    }

    #[test]
    fn html_title_skips_only_whole_elements_named_like_the_skipped_ones() {
        // `<titlex>`/`<title:x>` are different tags, not the title; a bare
        // `<` in body text is text, not a tag, so scanning continues past
        // it to the real title.
        assert_eq!(
            title_of("<titlex>no</titlex><title>Real</title>"),
            Some("Real".to_string())
        );
        assert_eq!(
            title_of("<p>2 <3 and 4</p><title>Real</title>"),
            Some("Real".to_string())
        );
        assert_eq!(
            title_of("<p>2 < 3</p><title>Real</title>"),
            Some("Real".to_string())
        );
    }

    #[test]
    fn html_title_normalizes_nul_controls_markup_and_whitespace() {
        // C0/DEL controls become spaces, nested markup is stripped, and
        // runs of Unicode whitespace collapse to one space with the ends
        // trimmed. A raw NUL never arrives as one: a title's RCDATA state
        // (and every `&#0;` spelling) turns it into U+FFFD, so a NUL can
        // never reach the output — the replacement character is a real
        // (storable) character and is kept.
        let title = title_of("<title>  Q3\u{0}\u{1}\u{7f}\r\n\t  Results  </title>")
            .expect("the control-bearing title still has text");
        assert_eq!(title, "Q3\u{fffd} Results");
        assert!(!title.contains('\u{0}'));
        // A numeric CR reference decodes to a control character too, so the
        // sanitization runs after the entity decode.
        assert_eq!(title_of("<title>a&#13;b</title>"), Some("a b".to_string()));
        // Raw lone CR and CRLF are whitespace too, not only an entity-decoded CR.
        assert_eq!(
            title_of("<title>a\rb\r\nc</title>"),
            Some("a b c".to_string())
        );
        // A non-breaking space is Unicode whitespace: collapsed, not kept.
        assert_eq!(title_of("<title>a&nbsp;b</title>"), Some("a b".to_string()));
    }

    #[test]
    fn html_title_returns_none_for_empty_and_titleless_documents() {
        for empty in [
            "<title></title>",
            "<title/>",
            "<title>   </title>",
            "<html><head></head><body>no title</body></html>",
            "",
            // an unterminated start tag is not an element (the parser
            // drops it), so it yields no title
            "<title",
        ] {
            assert_eq!(title_of(empty), None, "document: {empty:?}");
        }
        // A title of nothing but a NUL and a control is not empty: the NUL
        // arrives as a replacement character, a real character.
        assert_eq!(
            title_of("<title>\u{0}\u{1}</title>"),
            Some("\u{fffd}".to_string())
        );
    }

    #[test]
    fn html_title_takes_the_first_element_and_runs_to_eof_when_unclosed() {
        assert_eq!(
            title_of("<title>First</title><title>Second</title>"),
            Some("First".to_string())
        );
        assert_eq!(title_of("<title>Open"), Some("Open".to_string()));
        // EOF inside nested markup drops that unterminated tag rather than
        // leaking its spelling into the normalized title.
        assert_eq!(title_of("<title>before <b"), Some("before".to_string()));
        // An RCDATA end tag needs a name boundary: `</titlex>` does not
        // close the element, so the text runs on to `</title>` (with the
        // tag syntax stripped, like any other nested markup).
        assert_eq!(
            title_of("<title>Open</titlex>still</title>"),
            Some("Openstill".to_string())
        );
        assert_eq!(
            title_of("<title>a</title ><title>b</title>"),
            Some("a".to_string())
        );
    }

    #[test]
    fn html_title_truncates_at_a_codepoint_budget() {
        let html = "<title>Quarterly Results</title>";
        assert_eq!(
            html_title(html.as_bytes(), Some(9)),
            Some("Quarterly".to_string())
        );
        // a cut that would leave a trailing space trims it
        assert_eq!(
            html_title(html.as_bytes(), Some(10)),
            Some("Quarterly".to_string())
        );
        // multibyte codepoints truncate on their own boundary, never
        // splitting a character
        let japanese = "<title>日本語のテキスト</title>";
        assert_eq!(
            html_title(japanese.as_bytes(), Some(3)),
            Some("日本語".to_string())
        );
        // Markup stripping and entity decoding precede the budget.
        assert_eq!(
            html_title("<title>Q3 <b>Results</b></title>".as_bytes(), Some(10)),
            Some("Q3 Results".to_string())
        );
        assert_eq!(
            html_title("<title>&amp;x</title>".as_bytes(), Some(1)),
            Some("&".to_string())
        );
        // a budget past the title changes nothing; zero admits nothing
        assert_eq!(
            html_title(html.as_bytes(), Some(99)),
            Some("Quarterly Results".to_string())
        );
        assert_eq!(html_title(html.as_bytes(), Some(0)), None);
    }

    #[test]
    fn html_title_decodes_unlabeled_and_explicit_utf8_and_strips_bom() {
        // Unlabeled non-UTF-8 bytes fall back to chardetng (Windows-1252 here).
        let mut unlabeled = b"<title>caf\xe9".to_vec();
        unlabeled.extend_from_slice(b"</title>");
        assert_eq!(html_title(&unlabeled, None), Some("café".to_string()));
        // An explicit UTF-8 BOM or `<meta charset=utf-8>` pins UTF-8 so invalid
        // byte sequences decode lossily to U+FFFD rather than guessing a legacy
        // encoding.
        let mut bom_invalid = b"\xef\xbb\xbf".to_vec();
        bom_invalid.extend_from_slice(&unlabeled);
        assert_eq!(
            html_title(&bom_invalid, None),
            Some("caf\u{fffd}".to_string())
        );
        let mut meta_invalid = b"<meta charset=utf-8>".to_vec();
        meta_invalid.extend_from_slice(&unlabeled);
        assert_eq!(
            html_title(&meta_invalid, None),
            Some("caf\u{fffd}".to_string())
        );
        // A BOM is an encoding signature, not title text.
        let mut bom = b"\xef\xbb\xbf".to_vec();
        bom.extend_from_slice(b"<title>Real</title>");
        assert_eq!(html_title(&bom, None), Some("Real".to_string()));
    }

    fn encode_utf16_with_bom(text: &str, little_endian: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + text.len() * 2);
        out.extend_from_slice(if little_endian {
            &[0xFF, 0xFE]
        } else {
            &[0xFE, 0xFF]
        });
        for unit in text.encode_utf16() {
            let pair = if little_endian {
                unit.to_le_bytes()
            } else {
                unit.to_be_bytes()
            };
            out.extend_from_slice(&pair);
        }
        out
    }

    #[test]
    fn html_auto_encoding_bom_tiers_and_utf16_sniffing() {
        let page = "<!DOCTYPE html><html><head><title>Café 日本語</title></head>\
                    <body><h1>Résumé</h1><p>Naïve façade</p></body></html>";
        for (label, bytes) in [
            ("utf8-bom", {
                let mut v = vec![0xEF, 0xBB, 0xBF];
                v.extend_from_slice(page.as_bytes());
                v
            }),
            ("utf16le-bom", encode_utf16_with_bom(page, true)),
            ("utf16be-bom", encode_utf16_with_bom(page, false)),
        ] {
            assert_eq!(sniff(&bytes), Some("html"), "{label}: sniff");
            // Extensionless and `.txt` routing both resolve via content marker.
            let md = to_markdown(bytes.clone(), None, None, Backend::Auto, None).unwrap();
            assert_eq!(md.format, "html", "{label}: extensionless format");
            assert!(md.output.contains("Résumé"), "{label}: md heading");
            assert!(md.output.contains("Naïve façade"), "{label}: md body");
            let txt = to_text(bytes.clone(), Some("notes.txt"), None, Backend::Auto, None).unwrap();
            assert_eq!(txt.format, "html", "{label}: .txt format");
            assert!(txt.output.contains("Naïve façade"), "{label}: text body");
            assert_eq!(
                html_title(&bytes, None).as_deref(),
                Some("Café 日本語"),
                "{label}: html_title"
            );
            let extracted = html_extract(bytes.clone(), None, ConvertOptions::default()).unwrap();
            assert_eq!(
                extracted.title.as_deref(),
                Some("Café 日本語"),
                "{label}: html_extract title"
            );
            assert!(
                extracted.markdown.contains("Naïve façade"),
                "{label}: html_extract md"
            );
            let report = document_structure(
                bytes,
                None,
                None,
                Backend::Auto,
                &StructureOptions::default(),
            )
            .unwrap();
            assert_eq!(report.format, "html", "{label}: structure format");
            let StructurePayload::Html(structure) = report.payload else {
                panic!("{label}: expected HtmlStructure");
            };
            assert!(
                structure
                    .nodes
                    .iter()
                    .any(|n| n.text.as_deref().is_some_and(|t| t.contains("Résumé"))),
                "{label}: structure heading"
            );
        }

        // UTF-16 XHTML with <?xml ...?> prologue sniffs as HTML.
        let xhtml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<!DOCTYPE html><html><body>hi</body></html>";
        assert_eq!(sniff(&encode_utf16_with_bom(xhtml, true)), Some("html"));
        assert_eq!(sniff(&encode_utf16_with_bom(xhtml, false)), Some("html"));

        // UTF-16 fragment without doctype/<html> preserves the no-fragment rule.
        assert_eq!(
            sniff(&encode_utf16_with_bom("<div>fragment</div>", true)),
            None
        );
        assert_eq!(
            sniff(&encode_utf16_with_bom("<div>fragment</div>", false)),
            None
        );

        // BOM overrides a conflicting <meta charset>.
        let mut bom_vs_meta = vec![0xEF, 0xBB, 0xBF];
        bom_vs_meta.extend_from_slice(
            "<html><head><meta charset=\"windows-1252\"><title>Café</title></head><body><p>Café</p></body></html>"
                .as_bytes(),
        );
        assert_eq!(html_title(&bom_vs_meta, None).as_deref(), Some("Café"));
        let extracted = html_extract(bom_vs_meta, None, ConvertOptions::default()).unwrap();
        assert_eq!(extracted.title.as_deref(), Some("Café"));
        assert!(extracted.markdown.contains("Café"));
    }

    #[test]
    fn html_auto_encoding_meta_prescan_and_whatwg_rules() {
        // 1. Double-quoted windows-1252.
        let win1252 = b"<html><head><meta charset=\"windows-1252\"><title>Caf\xe9 \x80</title></head><body><p>Caf\xe9 \x80</p></body></html>";
        let ext = html_extract(win1252.to_vec(), None, ConvertOptions::default()).unwrap();
        assert_eq!(ext.title.as_deref(), Some("Café €"));
        assert!(ext.markdown.contains("Café €"));

        // 2. Single-quoted shift_jis.
        let (sjis_word, _, _) = encoding_rs::SHIFT_JIS.encode("日本語テスト");
        let mut sjis = b"<html><head><meta charset='shift_jis'><title>".to_vec();
        sjis.extend_from_slice(&sjis_word);
        sjis.extend_from_slice(b"</title></head><body><p>");
        sjis.extend_from_slice(&sjis_word);
        sjis.extend_from_slice(b"</p></body></html>");
        let ext = html_extract(sjis, None, ConvertOptions::default()).unwrap();
        assert_eq!(ext.title.as_deref(), Some("日本語テスト"));
        assert!(ext.markdown.contains("日本語テスト"));

        // 3. http-equiv="Content-Type" with GBK.
        let (gbk_word, _, _) = encoding_rs::GBK.encode("简体中文");
        let mut gbk = b"<html><head><meta http-equiv=\"Content-Type\" content=\"text/html; charset=gbk\"><title>".to_vec();
        gbk.extend_from_slice(&gbk_word);
        gbk.extend_from_slice(b"</title></head><body><p>");
        gbk.extend_from_slice(&gbk_word);
        gbk.extend_from_slice(b"</p></body></html>");
        let ext = html_extract(gbk, None, ConvertOptions::default()).unwrap();
        assert_eq!(ext.title.as_deref(), Some("简体中文"));
        assert!(ext.markdown.contains("简体中文"));

        // 4. Unquoted EUC-KR.
        let (euckr_word, _, _) = encoding_rs::EUC_KR.encode("한국어");
        let mut euckr = b"<html><head><meta charset=euc-kr><title>".to_vec();
        euckr.extend_from_slice(&euckr_word);
        euckr.extend_from_slice(b"</title></head><body><p>");
        euckr.extend_from_slice(&euckr_word);
        euckr.extend_from_slice(b"</p></body></html>");
        let ext = html_extract(euckr, None, ConvertOptions::default()).unwrap();
        assert_eq!(ext.title.as_deref(), Some("한국어"));
        assert!(ext.markdown.contains("한국어"));

        // 5. Commented-out <meta> (plus short forms <!--> and <!--->) is ignored.
        let commented = "<!--><!---><!-- <meta charset=\"shift_jis\"> --><title>Café</title>";
        assert_eq!(
            html_title(commented.as_bytes(), None).as_deref(),
            Some("Café")
        );

        // 6. <meta> inside an attribute value of an earlier tag is ignored.
        let in_attr =
            "<html data-x=\"<meta charset='shift_jis'>\"><head><title>Café</title></head></html>";
        assert_eq!(
            html_title(in_attr.as_bytes(), None).as_deref(),
            Some("Café")
        );

        // 7. Duplicate attributes follow WHATWG (first wins).
        let dup_charset =
            b"<meta charset=\"windows-1252\" charset=\"shift_jis\"><title>Caf\xe9</title>";
        assert_eq!(html_title(dup_charset, None).as_deref(), Some("Café"));
        let dup_pragma = b"<meta http-equiv=\"refresh\" http-equiv=\"content-type\" content=\"text/html; charset=shift_jis\"><title>Caf\xc3\xa9</title>";
        assert_eq!(html_title(dup_pragma, None).as_deref(), Some("Café"));

        // 8. <meta> past the 1,024-byte prescan boundary is ignored, both after
        // a comment and at the exact comment-free unquoted-value truncation
        // boundary (`>` at offset 1,023 honored vs offset 1,024 ignored).
        let mut late_meta = b"<html><head><!-- ".to_vec();
        late_meta.resize(1030, b'x');
        late_meta.extend_from_slice(b" --><meta charset=\"windows-1252\"><title>");
        late_meta.extend_from_slice("Café".as_bytes());
        late_meta.extend_from_slice(b"</title></head></html>");
        assert_eq!(html_title(&late_meta, None).as_deref(), Some("Café"));

        let meta_tag = b"<meta charset=windows-1252>";
        let lead = b"<html><head>";
        let tail = "<title>Café</title></head><body><p>Café</p></body></html>".as_bytes();

        let mut at_1023 = lead.to_vec();
        at_1023.resize(HTML_META_PRESCAN_BYTES - meta_tag.len(), b' ');
        at_1023.extend_from_slice(meta_tag);
        assert_eq!(at_1023[HTML_META_PRESCAN_BYTES - 1], b'>');
        at_1023.extend_from_slice(tail);
        assert_eq!(html_title(&at_1023, None).as_deref(), Some("CafÃ©"));

        let mut at_1024 = lead.to_vec();
        at_1024.resize(HTML_META_PRESCAN_BYTES + 1 - meta_tag.len(), b' ');
        at_1024.extend_from_slice(meta_tag);
        assert_eq!(at_1024[HTML_META_PRESCAN_BYTES], b'>');
        at_1024.extend_from_slice(tail);
        assert_eq!(html_title(&at_1024, None).as_deref(), Some("Café"));

        // 8b. Tier 2 (<meta>) outranks tier 3 (valid UTF-8): valid UTF-8 `Café`
        // declaring windows-1252 decodes as `CafÃ©`, while a UTF-8 BOM (tier 1)
        // overrides it back to `Café`.
        let mislabeled_utf8 = "<html><head><meta charset=\"windows-1252\"><title>Café</title></head><body><p>Café</p></body></html>";
        let ext = html_extract(
            mislabeled_utf8.as_bytes().to_vec(),
            None,
            ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(ext.title.as_deref(), Some("CafÃ©"));
        assert!(ext.markdown.contains("CafÃ©"));

        let mut mislabeled_with_bom = vec![0xEF, 0xBB, 0xBF];
        mislabeled_with_bom.extend_from_slice(mislabeled_utf8.as_bytes());
        let ext_bom = html_extract(mislabeled_with_bom, None, ConvertOptions::default()).unwrap();
        assert_eq!(ext_bom.title.as_deref(), Some("Café"));
        assert!(ext_bom.markdown.contains("Café"));

        // 9. WHATWG remapping: <meta charset="utf-16"> on ASCII-compatible UTF-8 -> UTF-8.
        let meta_utf16 = "<html><head><meta charset=\"utf-16\"><title>Café</title></head></html>";
        assert_eq!(
            html_title(meta_utf16.as_bytes(), None).as_deref(),
            Some("Café")
        );

        // 10. WHATWG remapping: <meta charset="x-user-defined"> -> Windows-1252.
        let x_user_defined = b"<meta charset=\"x-user-defined\"><title>Caf\xe9 \x80</title>";
        assert_eq!(html_title(x_user_defined, None).as_deref(), Some("Café €"));

        // 11. REPLACEMENT encoding (<meta charset="hz-gb-2312">) is ignored instead
        // of erasing the entire document into U+FFFD.
        let replacement_meta = "<html><head><meta charset=\"hz-gb-2312\"><title>Readable Title</title></head><body><p>Body text</p></body></html>";
        let ext = html_extract(
            replacement_meta.as_bytes().to_vec(),
            None,
            ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(ext.title.as_deref(), Some("Readable Title"));
        assert!(ext.markdown.contains("Body text"));
    }

    #[test]
    fn html_auto_encoding_utf8_fast_path_and_bounded_chardetng_fallback() {
        // Valid UTF-8 (unlabeled, with BOM, or with `<meta charset="utf-8">`)
        // borrows zero-copy.
        let utf8 = "<html><head><title>Café 日本語</title></head></html>";
        assert!(matches!(html_text(utf8.as_bytes()), Cow::Borrowed(_)));
        let mut utf8_bom = vec![0xEF, 0xBB, 0xBF];
        utf8_bom.extend_from_slice(utf8.as_bytes());
        assert!(matches!(html_text(&utf8_bom), Cow::Borrowed(_)));
        let utf8_meta =
            "<html><head><meta charset=\"utf-8\"><title>Café 日本語</title></head></html>";
        assert!(matches!(html_text(utf8_meta.as_bytes()), Cow::Borrowed(_)));

        // Valid ASCII/UTF-8 containing ESC (\x1b) stays untouched as UTF-8.
        let with_esc = b"<html><body><p>Before \x1b$B test</p></body></html>";
        let decoded = html_text(with_esc);
        assert!(matches!(decoded, Cow::Borrowed(_)));
        assert!(decoded.contains("\x1b$B"));

        // Unlabeled Shift_JIS after >64 KiB of ASCII <head> padding is still
        // detected via the non-ASCII-anchored sample window.
        let (sjis_body, _, _) =
            encoding_rs::SHIFT_JIS.encode("日本語の文章と漢字かな交じり文のテストです。");
        let mut padded_sjis = b"<!DOCTYPE html><html><head><style>".to_vec();
        padded_sjis.resize(70 * 1024, b' ');
        padded_sjis.extend_from_slice(b"</style><title>");
        padded_sjis.extend_from_slice(&sjis_body);
        padded_sjis.extend_from_slice(b"</title></head><body><p>");
        padded_sjis.extend_from_slice(&sjis_body);
        padded_sjis.extend_from_slice(b"</p></body></html>");
        let ext = html_extract(padded_sjis, None, ConvertOptions::default()).unwrap();
        assert_eq!(
            ext.title.as_deref(),
            Some("日本語の文章と漢字かな交じり文のテストです。")
        );
        assert!(
            ext.markdown
                .contains("日本語の文章と漢字かな交じり文のテストです。")
        );

        // Unlabeled Windows-1252 after >64 KiB of ASCII <head> padding.
        let mut padded_win1252 = b"<!DOCTYPE html><html><head><style>".to_vec();
        padded_win1252.resize(70 * 1024, b' ');
        padded_win1252.extend_from_slice(
            b"</style><title>R\xe9sum\xe9</title></head><body><p>Caf\xe9 na\xefve</p></body></html>",
        );
        let ext = html_extract(padded_win1252, None, ConvertOptions::default()).unwrap();
        assert_eq!(ext.title.as_deref(), Some("Résumé"));
        assert!(ext.markdown.contains("Café naïve"));
    }

    #[test]
    fn html_auto_encoding_preserves_binary_refusal_and_max_bytes() {
        // Binary DOCX bytes forced as HTML still hit the binary-input refusal.
        let docx = write_docx_bytes();
        let err = to_markdown(docx.clone(), None, Some("html"), Backend::Auto, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("binary data"), "unexpected error: {err}");
        let err = html_extract(docx, None, ConvertOptions::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("binary data"), "unexpected error: {err}");

        // max_bytes is enforced before decoding runs.
        let sjis =
            b"<html><head><meta charset='shift_jis'></head><body><p>abcdef</p></body></html>";
        let err = html_extract(
            sjis.to_vec(),
            None,
            ConvertOptions {
                max_bytes: Some(16),
                ..Default::default()
            },
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("ceiling"), "unexpected error: {err}");
    }

    #[test]
    fn html_title_feeds_in_bounded_chunks_and_survives_an_adversarial_title() {
        // A title spanning many feed chunks is captured whole: the
        // tokenizer suspends and resumes across the chunk boundaries.
        let tail = "x".repeat(FEED_CHUNK * 2);
        let page = format!("<html><head><title>head-part {tail}</title></head></html>");
        assert_eq!(
            html_title(page.as_bytes(), None),
            Some(format!("head-part {tail}"))
        );
        // An adversarial multi-megabyte unclosed title is linear and
        // bounded: the parse accumulates only the title's own text (the
        // answer's size), never the rest of the document, and the codepoint
        // budget truncates it.
        let mut big = String::from("<title>");
        big.push_str(&"more text ".repeat(200_000));
        assert_eq!(
            html_title(big.as_bytes(), Some(4)),
            Some("more".to_string())
        );
    }

    #[test]
    fn html_title_resumes_rcdata_tokens_at_chunk_boundaries() {
        // Put the first byte of each sensitive sequence in the last byte of
        // the first feed. The tokenizer must resume the sequence rather than
        // dropping it or treating a partial spelling as literal text.
        let prefix = "<title>";
        let padding = "x".repeat(FEED_CHUNK - prefix.len() - 1);
        for (suffix, expected_suffix) in [
            ("", ""),
            ("&amp;tail", "&tail"),
            ("\r\nnext", " next"),
            ("étail", "étail"),
            ("</titlex>still", "still"),
        ] {
            let page = format!("<title>{padding}{suffix}</title>");
            assert_eq!(
                html_title(page.as_bytes(), None),
                Some(format!("{padding}{expected_suffix}")),
                "suffix: {suffix:?}"
            );
        }
    }

    #[test]
    fn html_title_resumes_a_script_suspension_at_a_chunk_boundary() {
        // A script end tag returns TokenizerResult::Script, not Done. Split
        // that tag across feeds to pin both resumptions on the real path.
        let prefix = "<script>";
        let padding = "x".repeat(FEED_CHUNK - prefix.len() - 1);
        let page = format!("<script>{padding}</script><title>Real</title>");
        assert_eq!(html_title(page.as_bytes(), None), Some("Real".to_string()));
    }

    #[test]
    fn html_title_keeps_a_zwnbsp_at_a_feed_chunk_boundary() {
        // Each bounded feed is its own `BufferQueue`, and the tokenizer's
        // BOM discard is a stream-once rule it re-applies at the head of
        // EVERY queue it is handed. So a U+FEFF is title text wherever it
        // sits: the BOM policy already ran, once, in `html_text`.
        let padding = "x".repeat(FEED_CHUNK);
        for shift in [0usize, 1, 2] {
            let pad = &padding[..padding.len() - shift];
            let page = format!("<title>{pad}\u{feff}tail</title>");
            assert_eq!(
                html_title(page.as_bytes(), None),
                Some(format!("{pad}\u{feff}tail")),
                "shift: {shift}"
            );
        }
        // A dropped U+FEFF also moves tree construction: as a body
        // character token it clears `frameset-ok`, so losing the one at a
        // pre-capture feed's head would accept the frameset and erase the
        // title that follows it.
        assert_eq!(
            title_of("<x>\u{feff}<frameset><title>fake</title></frameset>"),
            Some("fake".to_string())
        );
    }

    /// The eager pipeline [`html_title`]'s streaming scan must agree with:
    /// decode the whole document, then scan the decoded text.
    fn eager_title(bytes: &[u8], max_chars: Option<usize>) -> Option<String> {
        let html = html_text(bytes);
        html_title_from_str(&html, max_chars)
    }

    /// Title parity without dumping a document-sized title into the failure
    /// message: report both lengths and where they first diverge.
    fn assert_title_parity(bytes: &[u8], max_chars: Option<usize>, label: &str) {
        let streamed = html_title(bytes, max_chars);
        let eager = eager_title(bytes, max_chars);
        if streamed == eager {
            return;
        }
        let length = |title: &Option<String>| title.as_ref().map_or(0, String::len);
        let at = streamed
            .as_deref()
            .unwrap_or_default()
            .bytes()
            .zip(eager.as_deref().unwrap_or_default().bytes())
            .position(|(streamed, eager)| streamed != eager)
            .unwrap_or_else(|| length(&streamed).min(length(&eager)));
        panic!(
            "{label}: the streaming scan ({} bytes) disagreed with a whole-document \
             decode ({} bytes) at byte {at}",
            length(&streamed),
            length(&eager)
        );
    }

    #[test]
    fn streaming_title_scan_agrees_with_a_whole_document_decode() {
        // A transcoded document is decoded in bounded slices and scanned as it
        // arrives, so the answer must be exactly the whole-document answer: no
        // decode-slice boundary may change it, and the title must be complete
        // even when it refills the decoder's output buffer many times.
        fn encode(encoding: &'static Encoding, text: &str, bom: &[u8]) -> Vec<u8> {
            let (body, _, _) = encoding.encode(text);
            let mut out = bom.to_vec();
            out.extend_from_slice(&body);
            out
        }
        fn page(head_prefix: &str, title: &str, tail: &str) -> String {
            format!("<html><head>{head_prefix}<title>{title}</title></head>{tail}")
        }

        // A one-word title pins the exact answer; the longer repeats drive the
        // same title across many decode slices and output-buffer refills.
        let utf8_word = "Quarterly &amp; <i>annual</i> café 日本語 ";
        let utf8_one_word = encode_utf16_with_bom(&page("", utf8_word, ""), true);
        assert_title_parity(&utf8_one_word, None, "utf16 one word");
        assert_eq!(
            html_title(&utf8_one_word, None).as_deref(),
            Some("Quarterly & annual café 日本語")
        );

        for count in [0usize, 3, 900, 3_000] {
            let title = utf8_word.repeat(1 + count / utf8_word.len());
            let utf8_page = page("", &title, "<body><p>body text</p></body></html>");
            assert_title_parity(utf8_page.as_bytes(), None, &format!("utf8 count={count}"));

            for little_endian in [true, false] {
                let utf16 = encode_utf16_with_bom(&utf8_page, little_endian);
                let label = format!("utf16 little_endian={little_endian} count={count}");
                assert_title_parity(&utf16, None, &label);
                assert_title_parity(&utf16, Some(9), &format!("{label} budget=9"));
            }

            // A legacy encoding declared by <meta>: its non-ASCII bytes decode
            // threefold, so a long title refills the bounded output buffer with
            // a partial character run each round.
            let legacy_word = "Résumé &amp; café “naïve” façade ";
            let legacy_title = legacy_word.repeat(1 + count / legacy_word.len());
            for (label, encoding, head_prefix) in [
                (
                    "windows-1252",
                    encoding_rs::WINDOWS_1252,
                    "<meta charset=\"windows-1252\">",
                ),
                (
                    "shift_jis",
                    encoding_rs::SHIFT_JIS,
                    "<meta charset='shift_jis'>",
                ),
            ] {
                let legacy = encode(
                    encoding,
                    &page(
                        head_prefix,
                        &legacy_title,
                        "<body><p>body text</p></body></html>",
                    ),
                    b"",
                );
                assert_title_parity(&legacy, None, &format!("{label} count={count}"));
            }
        }

        // The unlabeled fallback tiers: `chardetng` guessing a legacy encoding,
        // and malformed bytes the selected UTF-8 decoder must replace.
        let guessed = encode(
            encoding_rs::WINDOWS_1252,
            &page("", "Résumé café", "<body><p>naïve façade</p></body></html>"),
            b"",
        );
        assert_title_parity(&guessed, None, "chardetng fallback");
        assert_eq!(html_title(&guessed, None).as_deref(), Some("Résumé café"));

        let malformed = b"<meta charset=utf-8><title>caf\xe9 tail</title>".to_vec();
        assert_title_parity(&malformed, None, "malformed utf-8");
        assert_eq!(
            html_title(&malformed, None).as_deref(),
            Some("caf\u{fffd} tail")
        );

        // A title that never closes streams to EOF: the answer is the whole run
        // of title text, so nothing may be dropped at a slice boundary.
        let unclosed_text = "続きの文章です。".repeat(8_000);
        let unclosed = encode(
            encoding_rs::SHIFT_JIS,
            &format!("<meta charset=shift_jis><title>{unclosed_text}"),
            b"",
        );
        assert_title_parity(&unclosed, None, "unclosed shift_jis title");
    }

    #[test]
    fn streaming_title_decode_resumes_split_codepoints_and_flushes_malformed_eof() {
        // The high surrogate is the final code unit in the first input slice;
        // its low surrogate arrives in the next. Both UTF-16 endiannesses must
        // resume the pair rather than emitting two replacement characters.
        let prefix = "<title>";
        let padding = "x".repeat((FEED_CHUNK - 2) / 2 - prefix.len());
        let expected = format!("{padding}😀tail");
        let page = format!("{prefix}{expected}</title>");
        for little_endian in [true, false] {
            let bytes = encode_utf16_with_bom(&page, little_endian);
            assert_title_parity(
                &bytes,
                None,
                &format!("split utf16 surrogate, little_endian={little_endian}"),
            );
            assert_eq!(html_title(&bytes, None).as_deref(), Some(expected.as_str()));
        }

        // A Shift_JIS lead byte at the end of one input slice likewise resumes
        // with its trail byte in the next, after an explicit meta declaration.
        let head = b"<meta charset=shift_jis><title>";
        let (japanese, _, _) = encoding_rs::SHIFT_JIS.encode("日本tail");
        let mut split_sjis = head.to_vec();
        split_sjis.resize(FEED_CHUNK - 1, b'x');
        split_sjis.extend_from_slice(&japanese);
        split_sjis.extend_from_slice(b"</title>");
        let expected = format!("{}日本tail", "x".repeat(FEED_CHUNK - 1 - head.len()));
        assert_title_parity(&split_sjis, None, "split shift_jis lead");
        assert_eq!(
            html_title(&split_sjis, None).as_deref(),
            Some(expected.as_str())
        );

        // The final `last = true` call must flush an incomplete code unit at
        // EOF, including when the title itself remains open.
        let mut odd_utf16 = encode_utf16_with_bom("<title>café", true);
        odd_utf16.pop();
        assert_title_parity(&odd_utf16, None, "odd utf16 byte at eof");
        assert_eq!(html_title(&odd_utf16, None).as_deref(), Some("caf\u{fffd}"));
    }

    /// `exclude_tags` as the owned vector a `ConvertOptions` borrows.
    fn owned_tags(tags: &[&str]) -> Vec<String> {
        tags.iter().map(|tag| (*tag).to_string()).collect()
    }

    #[test]
    fn html_extract_fuses_the_title_and_the_exclusion_markdown() {
        // The fused pass answers exactly the pair its two constituents would
        // answer separately: the standalone scanner's title and the
        // conversion pair's exclusion markdown, from one byte vector.
        let excluded = owned_tags(&["nav", "aside", "footer", "script", "style", "noscript"]);
        let extracted = html_extract(
            BOILERPLATE_HTML.as_bytes().to_vec(),
            None,
            ConvertOptions {
                exclude_tags: Some(&excluded),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(
            extracted.title,
            html_title(BOILERPLATE_HTML.as_bytes(), None)
        );
        assert_eq!(extracted.title.as_deref(), Some("Quarterly report"));
        assert_eq!(
            extracted.markdown,
            html_with_exclusions(&["nav", "aside", "footer", "script", "style", "noscript"]).output
        );
        assert!(extracted.markdown.contains("# Pump overhaul"));
        assert!(!extracted.markdown.contains("legal boilerplate"));
    }

    #[test]
    fn html_extract_takes_the_title_before_the_exclusions_run() {
        // Excluding `head`/`title` drops the whole head from the markdown,
        // so a title read after the exclusion would come back None. The
        // raw-HTML scan runs first, so the title survives while its element
        // is gone from the body.
        let excluded = owned_tags(&["head", "title", "style"]);
        let extracted = html_extract(
            BOILERPLATE_HTML.as_bytes().to_vec(),
            None,
            ConvertOptions {
                exclude_tags: Some(&excluded),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(extracted.title.as_deref(), Some("Quarterly report"));
        assert!(
            !extracted.markdown.contains("Quarterly report"),
            "the excluded head leaked into the body: {:?}",
            extracted.markdown
        );
    }

    #[test]
    fn html_extract_emits_no_frontmatter_and_keeps_a_body_horizontal_rule() {
        // `extract_metadata: false` keeps the page's `<title>` out of the
        // output (it is `.title`, not body content), so no YAML block opens;
        // and a body that legitimately OPENS with a rule keeps it: the
        // leading `---` is the `<hr>`'s own markdown, not frontmatter to
        // strip.
        let page = "<html><head><title>Quarterly report</title></head>\
                    <body><hr><p>Body text</p></body></html>";
        let extracted =
            html_extract(page.as_bytes().to_vec(), None, ConvertOptions::default()).unwrap();

        assert_eq!(extracted.title.as_deref(), Some("Quarterly report"));
        assert!(
            extracted.markdown.starts_with("---"),
            "the body's own rule was lost: {:?}",
            extracted.markdown
        );
        assert!(
            !extracted.markdown.contains("title:"),
            "YAML frontmatter leaked into the body: {:?}",
            extracted.markdown
        );
        assert!(extracted.markdown.contains("Body text"));
    }

    #[test]
    fn html_extract_bounds_the_title_and_enforces_the_lane_ceiling() {
        let page = BOILERPLATE_HTML.as_bytes().to_vec();
        let extracted = html_extract(page.clone(), Some(9), ConvertOptions::default()).unwrap();
        assert_eq!(extracted.title.as_deref(), Some("Quarterly"));
        assert!(extracted.markdown.contains("# Pump overhaul"));

        // The HTML lane's input ceiling is the conversion pair's, enforced
        // before either output is built.
        let what = html_extract(
            page,
            None,
            ConvertOptions {
                max_bytes: Some(16),
                ..Default::default()
            },
        )
        .unwrap_err()
        .to_string();
        assert!(what.contains("ceiling"), "{what}");
    }

    #[test]
    fn html_sniffing_takes_the_markers_and_rejects_lookalikes() {
        assert_eq!(sniff(POLLUTED_HTML.as_bytes()), Some("html"));
        // case-insensitive and whitespace-tolerant: the docstring's
        // claims, each pinned: uppercase element, uppercase doctype, a
        // BOM plus blank lines before the marker, mixed case
        assert_eq!(sniff(b"\n  <HTML lang=\"en\">"), Some("html"));
        assert_eq!(
            sniff(b"<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\">"),
            Some("html")
        );
        assert_eq!(
            sniff(b"\xef\xbb\xbf\n\n<html><body></body></html>"),
            Some("html")
        );
        assert_eq!(sniff(b"<HtMl lang='en'><body></body></html>"), Some("html"));
        // text that merely mentions markup is not HTML
        assert_eq!(sniff(b"we discuss <html> tags in chapter 3"), None);
    }

    #[test]
    fn signature_less_csv_resolves_from_content_alone() {
        // The no-extension routing doctrine: consistent delimitation across
        // lines is the only witness a signature-less format has.
        assert_eq!(sniff(b"unit,status\nT-101,healthy\n"), Some("csv"));
        assert_eq!(sniff(b"unit;status\nT-101;healthy\n"), Some("csv"));
        assert_eq!(sniff(b"unit\tstatus\nT-101\thealthy\n"), Some("csv"));
        // two lines minimum: one line of comma-separated words is prose
        assert_eq!(sniff(b"one, line only"), None);
        // and the counts must agree and be non-zero on every line: prose
        // whose comma counts vary is not a table. (Prose whose counts never
        // vary is the documented false positive (the accepted price of
        // content-only resolution) and is deliberately not asserted
        // against: the contract is the delimiter agreement, not prose
        // immunity.)
        assert_eq!(sniff(b"one, line\nand another here\n"), None);
        assert_eq!(sniff(b"one, line\ntwo commas, here, too\n"), None);
        // non-UTF-8 is not CSV text
        assert_eq!(sniff(b"\xff\xfe,\x00\n\x01,\x02\n"), None);
    }

    #[test]
    fn json_lines_is_not_csv_no_matter_how_the_commas_agree() {
        // The one structured format whose delimiter counts agree across
        // lines (every record serializes the same keys): the witness
        // alone would claim it, and anydoc's csv parser would mangle the
        // records. The record-open guard ({ or [) declines it; the fix is
        // the caller's: json-lines is deliberately not a documents
        // format (name it and parse it as what it is).
        assert_eq!(sniff(b"{\"a\":1,\"b\":2}\n{\"a\":3,\"b\":4}\n"), None);
        assert_eq!(sniff(b"[{\"a\":1},{\"a\":2}]\n[{\"a\":3}]\n"), None);
        // ...and the escape hatch stands: a real csv named as one converts
        let named = to_markdown(
            b"{\"a\":1,\"b\":2}\n".to_vec(),
            None,
            Some("csv"),
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(named.format, "csv");
    }

    #[test]
    fn the_anydoc_lane_ceiling_is_a_clean_error_and_an_override() {
        // A tiny explicit ceiling (the same guard the 32 MiB default
        // runs, at fixture scale): over -> Convert naming both sizes and
        // the override; under -> converts. The default's value is pinned
        // separately (the constant is the policy). At this tiny scale the
        // sizes print as raw bytes (the sub-0.1-MiB regime, where the old
        // MiB rounding read "0.0 MiB … 0.0 MiB": two sizes, neither
        // legible) and must be two distinct legible numbers.
        let rows = b"unit,status\nT-101,healthy\n".repeat(20);
        let over = to_markdown_with(
            rows.clone(),
            Some("rows.csv"),
            None,
            Backend::Auto,
            None,
            ConvertOptions {
                max_bytes: Some(64),
                ..Default::default()
            },
        );
        let Err(DocumentError::Convert(what)) = over else {
            panic!("the ceiling must be a Convert error");
        };
        assert!(
            what.contains("ceiling") && what.contains("max_bytes"),
            "must name the ceiling and the override: {what:?}"
        );
        assert!(
            what.contains("520 bytes") && what.contains("64 bytes"),
            "tiny-scale sizes must be raw, distinct, legible: {what:?}"
        );
        assert!(
            !what.contains("max_bytes="),
            "no dangling '=' on the override: {what:?}"
        );
        let under = to_markdown_with(
            rows,
            Some("rows.csv"),
            None,
            Backend::Auto,
            None,
            ConvertOptions {
                max_bytes: Some(1024),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(under.format, "csv");
        assert_eq!(DEFAULT_ANYDOC_INPUT_LIMIT, 32 * 1024 * 1024);
    }

    #[test]
    fn the_oxide_lane_shares_the_input_ceiling() {
        // office_oxide had no input bound of its own (measured,
        // against 0.1.9, which had no decompression caps at all: a 333
        // KiB zip-bombed docx peaked at 1.7 GiB RSS on that lane, before
        // the ceiling was extended to it), so the opt-in lane gets the
        // same input-side guard as the default one: named for its
        // engine lane. The input guard complements office_oxide 0.1.17's
        // per-part, package-wide, inflate-ratio, and text budgets, plus the
        // seam's stricter total-across-parts audit.
        let docx = write_docx_bytes();
        let over = to_markdown_with(
            docx.clone(),
            Some("tiny.docx"),
            None,
            Backend::Oxide,
            None,
            ConvertOptions {
                max_bytes: Some(64),
                ..Default::default()
            },
        );
        let Err(DocumentError::Convert(what)) = over else {
            panic!("the oxide lane must refuse an over-limit input");
        };
        assert!(
            what.contains("office_oxide engine lane's input ceiling"),
            "the refusal must name the engine lane generically: {what:?}"
        );
        // under the same ceiling, the lane converts as before
        let under = to_markdown_with(
            docx,
            Some("tiny.docx"),
            None,
            Backend::Oxide,
            None,
            ConvertOptions {
                max_bytes: Some(1024 * 1024),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(under.format, "docx");
    }

    #[test]
    fn a_zero_max_bytes_is_refused_as_nonsense() {
        // Some(0) is not a policy ("nothing may exceed nothing"): it would
        // either refuse every input with "0.0 vs 0.0" arithmetic or, on
        // empty input, convert nothing while pretending to be a limit. The
        // binding layer already refuses it under the GIL; the core is
        // self-sufficient about it too.
        let rows = b"unit,status\nT-101,healthy\n".to_vec();
        let err = to_markdown_with(
            rows,
            Some("rows.csv"),
            None,
            Backend::Auto,
            None,
            ConvertOptions {
                max_bytes: Some(0),
                ..Default::default()
            },
        );
        let Err(DocumentError::Convert(what)) = err else {
            panic!("a zero max_bytes must be a Convert error");
        };
        assert_eq!(what, "max_bytes must be positive");
    }

    #[test]
    fn a_password_on_a_non_pdf_kind_is_an_error_not_a_silent_ignore() {
        // The caller believes the document is protected; silently
        // ignoring their password would leave them sure of a property
        // the lane never checked.
        let docx = write_docx_bytes();
        let err = to_markdown_with(
            docx,
            Some("locked.docx"),
            None,
            Backend::Auto,
            None,
            ConvertOptions {
                password: Some("torque"),
                ..Default::default()
            },
        );
        assert!(matches!(err, Err(DocumentError::Convert(_))));
    }

    #[test]
    fn a_password_on_the_anydoc_pdf_lane_is_refused_up_front() {
        // The anydoc PDF lane's reader takes no password at all: a correct
        // password would fail Convert("document is encrypted") exactly
        // like a wrong one: indistinguishable from having been ignored.
        // The guard fires before any parsing semantics (an unencrypted
        // fixture is enough to pin it: the refusal, not the parse, is the
        // behavior), mirroring the pages= lane guard.
        let pdf = two_page_pdf("Alpha page text", "Beta page text");
        let err = to_markdown_with(
            pdf,
            None,
            Some("pdf"),
            Backend::Anydoc,
            None,
            ConvertOptions {
                password: Some("whatever-it-says"),
                ..Default::default()
            },
        );
        let Err(DocumentError::Convert(what)) = err else {
            panic!("the anydoc PDF lane must refuse a password up front");
        };
        assert_eq!(
            what,
            "password= requires the pdf_oxide lane (backend='auto' or 'oxide'); \
             anydoc's PDF reader takes no password"
        );
        // and the pdf_oxide lanes take it as before: same bytes, same
        // password, auto routing: an unencrypted document ignores the
        // password and converts
        let pdf = two_page_pdf("Alpha page text", "Beta page text");
        let converted = to_markdown_with(
            pdf,
            None,
            Some("pdf"),
            Backend::Auto,
            None,
            ConvertOptions {
                password: Some("whatever-it-says"),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(converted.format, "pdf");
        assert!(converted.output.contains("Alpha page text"));
    }

    #[test]
    fn the_excel_kind_reports_its_container_honestly() {
        const OLE: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        assert_eq!(resolved_name(Kind::Excel, OLE), "xls");
        assert_eq!(resolved_name(Kind::Excel, b"PK\x03\x04anything"), "xlsx");
        // every other kind is its own name
        assert_eq!(resolved_name(Kind::Pdf, OLE), "pdf");
    }

    #[test]
    fn explicit_names_cover_the_vocabulary() {
        for (name, kind) in [
            ("pdf", Kind::Pdf),
            ("html", Kind::Html),
            ("htm", Kind::Html),
            ("xhtml", Kind::Html),
            ("XHTML", Kind::Html),
            (".docx", Kind::Docx),
            ("DOCX", Kind::Docx),
            ("xlsx", Kind::Excel),
            ("xls", Kind::Excel),
            ("xlsm", Kind::Excel),
            ("ppt", Kind::Ppt),
            ("pptx", Kind::Pptx),
            ("rtf", Kind::Rtf),
            ("odt", Kind::Odt),
            ("epub", Kind::Epub),
            ("csv", Kind::Csv),
            ("tsv", Kind::Csv),
            ("TSV", Kind::Csv),
            ("msg", Kind::Msg),
            ("MSG", Kind::Msg),
        ] {
            assert_eq!(Kind::from_name(name), Some(kind), "name {name:?}");
        }
        assert_eq!(Kind::from_name("bogus"), None);
    }

    #[test]
    fn the_routing_table_is_exactly_the_measured_one() {
        // `.ok()`: DocumentError carries io::Error and cannot derive
        // PartialEq; the Ok arms are what this table pins, and the Err arms
        // assert through matches! below.
        assert_eq!(
            engine_for(Kind::Pdf, Backend::Auto).ok(),
            Some(Engine::PdfOxide)
        );
        assert_eq!(
            engine_for(Kind::Pdf, Backend::Oxide).ok(),
            Some(Engine::PdfOxide)
        );
        assert_eq!(
            engine_for(Kind::Pdf, Backend::Anydoc).ok(),
            Some(Engine::Anydoc)
        );
        assert_eq!(
            engine_for(Kind::Html, Backend::Auto).ok(),
            Some(Engine::Html2Md)
        );
        assert!(matches!(
            engine_for(Kind::Html, Backend::Oxide),
            Err(DocumentError::UnsupportedBackend { format: "html", .. })
        ));
        assert!(matches!(
            engine_for(Kind::Html, Backend::Anydoc),
            Err(DocumentError::UnsupportedBackend { format: "html", .. })
        ));
        assert_eq!(engine_for(Kind::Msg, Backend::Auto).ok(), Some(Engine::Msg));
        for backend in [Backend::Oxide, Backend::Anydoc] {
            assert!(matches!(
                engine_for(Kind::Msg, backend),
                Err(DocumentError::UnsupportedBackend { format: "msg", .. })
            ));
        }
        for kind in [Kind::Docx, Kind::Excel, Kind::Ppt, Kind::Pptx, Kind::Doc] {
            assert_eq!(
                engine_for(kind, Backend::Oxide).ok(),
                Some(Engine::OfficeOxide)
            );
        }
        for kind in [
            Kind::Odt,
            Kind::Ods,
            Kind::Odp,
            Kind::Epub,
            Kind::Rtf,
            Kind::Csv,
        ] {
            assert!(matches!(
                engine_for(kind, Backend::Oxide),
                Err(DocumentError::UnsupportedBackend { .. })
            ));
        }
        for kind in [Kind::Docx, Kind::Excel, Kind::Rtf, Kind::Odt, Kind::Csv] {
            assert_eq!(engine_for(kind, Backend::Auto).ok(), Some(Engine::Anydoc));
            assert_eq!(engine_for(kind, Backend::Anydoc).ok(), Some(Engine::Anydoc));
        }
    }

    #[test]
    fn pages_are_a_pdf_oxide_lane_parameter() {
        // non-PDF format: a Pages error, not a silent whole-document run
        assert!(matches!(
            to_markdown(
                POLLUTED_HTML.as_bytes().to_vec(),
                Some("pages.html"),
                None,
                Backend::Auto,
                Some(vec![0])
            ),
            Err(DocumentError::Pages(_))
        ));
    }

    #[test]
    fn unknown_format_names_and_undetectable_files_fail_loudly() {
        const MYSTERY: &[u8] = b"just some bytes, no markers at all";
        // and the errors name their input: the bogus format string, the
        // name, so the caller can tell which one to fix; the data= shape
        // (no name at all) names its fix instead
        let Err(DocumentError::UnknownFormat(what)) = to_markdown(
            MYSTERY.to_vec(),
            Some("mystery.bin"),
            Some("bogus"),
            Backend::Auto,
            None,
        ) else {
            panic!("an unknown format name must be UnknownFormat");
        };
        assert!(
            what.contains("bogus"),
            "must name the format string: {what:?}"
        );
        let Err(DocumentError::UnknownFormat(what)) = to_markdown(
            MYSTERY.to_vec(),
            Some("mystery.bin"),
            None,
            Backend::Auto,
            None,
        ) else {
            panic!("an undetectable file must be UnknownFormat");
        };
        assert!(what.contains("mystery.bin"), "must name the file: {what:?}");
        let Err(DocumentError::UnknownFormat(what)) =
            to_markdown(MYSTERY.to_vec(), None, None, Backend::Auto, None)
        else {
            panic!("nameless undetectable bytes must be UnknownFormat");
        };
        assert!(
            what.contains("format="),
            "the no-name error must name its fix: {what:?}"
        );
    }

    #[test]
    fn xhtml_prologues_resolve_as_html() {
        // The XML declaration precedes the doctype, so a prefix-anchored
        // marker check has to skip exactly one to see XHTML content at all
        // (anydoc's Format vocabulary knows neither the name nor the
        // bytes: this lane owns both).
        const WITH_DOCTYPE: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\
<html xmlns=\"http://www.w3.org/1999/xhtml\"><body><h1>Prologue Heading</h1></body></html>";
        const BARE_MARKER: &str =
            "<?xml version=\"1.0\"?>\n<html><body><p>marker only</p></body></html>";
        assert_eq!(sniff(WITH_DOCTYPE.as_bytes()), Some("html"));
        assert_eq!(sniff(BARE_MARKER.as_bytes()), Some("html"));
        // every tolerance at once: BOM, blank lines, declaration, doctype
        let bommed = format!("\u{feff}\n  {WITH_DOCTYPE}");
        assert_eq!(sniff(bommed.as_bytes()), Some("html"));
        // the name spells it too, and only the real extension: "xhtm" is
        // not a thing
        for name in ["xhtml", "XHTML", ".xhtml"] {
            assert_eq!(Kind::from_name(name), Some(Kind::Html), "name {name:?}");
        }
        assert_eq!(Kind::from_name("xhtm"), None);
        // end-to-end on the no-extension doctrine: content markers alone
        // convert the extensionless file, and the .xhtml extension carries
        // one too
        let converted = to_markdown(
            WITH_DOCTYPE.as_bytes().to_vec(),
            Some("xhtmlless"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(converted.format, "html");
        assert!(converted.output.contains("# Prologue Heading"));
        let converted = to_markdown(
            WITH_DOCTYPE.as_bytes().to_vec(),
            Some("page.xhtml"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(converted.format, "html");
        assert!(converted.output.contains("# Prologue Heading"));
    }

    /// The reference the HTML marker's prefix scan must agree with: lossy
    /// decoding turns every invalid sequence into U+FFFD (not whitespace), and
    /// `trim_start` is the definition of leading whitespace. Leading whitespace
    /// is always valid UTF-8, so the consumed prefix has the same byte length in
    /// the decoded string as in the input.
    fn trim_start_lossy(bytes: &[u8]) -> &[u8] {
        let text = String::from_utf8_lossy(bytes);
        let trimmed = text.trim_start();
        &bytes[text.len() - trimmed.len()..]
    }

    #[test]
    fn html_document_marker_skip_matches_trim_start_on_every_leading_shape() {
        // The prefix scan decides whether an extensionless file is HTML, so its
        // notion of "leading whitespace" has to BE `char::is_whitespace`, not a
        // byte approximation of it: `0x0B` is whitespace to `char` but not to
        // `u8::is_ascii_whitespace`, and every non-ASCII whitespace codepoint
        // must be recognised from its own bytes alone.
        let cases: &[&[u8]] = &[
            b"",
            b" ",
            b"\t\n\x0c\r ",
            // vertical tab: ASCII, but not `u8::is_ascii_whitespace`
            b"\x0b",
            b"\x0b \x0b<html>",
            // the rest of `char::is_whitespace`
            "\u{0085}<html>".as_bytes(),
            "\u{00a0}<html>".as_bytes(),
            "\u{1680}<html>".as_bytes(),
            "\u{2000}<html>".as_bytes(),
            "\u{200a}<html>".as_bytes(),
            "\u{2028}<html>".as_bytes(),
            "\u{2029}<html>".as_bytes(),
            "\u{202f}<html>".as_bytes(),
            "\u{205f}<html>".as_bytes(),
            "\u{3000}<html>".as_bytes(),
            "\u{3000}\u{00a0}\t<html>".as_bytes(),
            // U+FEFF is a zero-width no-break space, not White_Space
            "\u{feff}<html>".as_bytes(),
            // a four-byte codepoint is not whitespace and must survive the window
            "😀<html>".as_bytes(),
            // invalid, truncated, overlong, and surrogate leads stop the scan
            b"\xff<html>",
            b"\x80<html>",
            b"\xc2",
            b"\xe3\x80",
            b"\xf0\x9f\x98",
            b"\xc0\x80<html>",
            b"\xe0\x80\x80<html>",
            b"\xed\xa0\x80<html>",
            // whitespace up to an invalid byte, then stop
            b"\xc2\xa0\xff",
            b"x<html>",
        ];
        for bytes in cases {
            assert_eq!(
                skip_leading_utf8_whitespace(bytes),
                trim_start_lossy(bytes),
                "leading-whitespace skip disagreed on {bytes:?}"
            );
        }
        // The whole U+2000..=U+200A family, each ahead of the marker.
        for code in 0x2000u32..=0x200a {
            let space = char::from_u32(code).expect("U+2000..=U+200A are scalar values");
            let leading = format!("{space}<html>");
            assert_eq!(
                skip_leading_utf8_whitespace(leading.as_bytes()),
                trim_start_lossy(leading.as_bytes()),
                "U+{code:04X}"
            );
        }
    }

    #[test]
    fn one_xml_declaration_is_skipped_but_the_marker_stays_strict() {
        // The skip is one optional declaration, not "any leading XML":
        // every XML vocabulary opens with a declaration-then-tag, and the
        // full-document markers must not claim the tag ones.
        for not_html in [
            "<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"/>",
            "<?xml version=\"1.0\"?><book xmlns=\"http://docbook.org/ns/docbook\"/>",
            // a second declaration is not skipped: malformed by any spec
            "<?xml?><?xml?><html><body></body></html>",
            // an unterminated declaration is malformed markup, not a marker
            "<?xml version=\"1.0\"<html>",
        ] {
            assert_eq!(sniff(not_html.as_bytes()), None, "sniffed {not_html:?}");
        }
    }

    #[test]
    fn html_fragments_need_a_name_or_an_extension() {
        // The fragment doctrine (see looks_like_html): markers are
        // full-document only, because a leading `<tag` would claim every
        // XML vocabulary. An extensionless fragment is UnknownFormat; the
        // escape hatches (format="html" and the .html-family extension)
        // both convert it.
        const FRAGMENT: &str = "<div><p>fragment body</p></div>";
        assert_eq!(sniff(FRAGMENT.as_bytes()), None);
        let err = convert_err("fragment", FRAGMENT.as_bytes());
        assert!(
            matches!(err, DocumentError::UnknownFormat(_)),
            "got {err:?}"
        );
        let converted = to_markdown(
            FRAGMENT.as_bytes().to_vec(),
            Some("fragment.html"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(converted.format, "html");
        assert!(converted.output.contains("fragment body"));
        let explicit = to_markdown(
            FRAGMENT.as_bytes().to_vec(),
            None,
            Some("html"),
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(explicit.format, "html");
        assert!(explicit.output.contains("fragment body"));
    }

    #[test]
    fn degenerate_extensionless_files_fail_loudly_not_weirdly() {
        // Zero bytes, whitespace only, BOM only: no marker, no extension:
        // a clean UnknownFormat (the error, never a panic or a hang, and
        // each degenerate byte set runs its own full conversion).
        for (label, bytes) in [
            ("empty", b"".as_slice()),
            ("whitespace-only", b"  \n\t \n".as_slice()),
            ("bom-only", b"\xef\xbb\xbf".as_slice()),
        ] {
            let err = convert_err("degenerate", bytes);
            match err {
                DocumentError::UnknownFormat(what) => assert!(
                    what.contains("degenerate"),
                    "must name the input, got {what:?} ({label})"
                ),
                other => panic!("{label}: degenerate file surfaced {other:?}"),
            }
        }
    }

    #[test]
    fn empty_files_with_extensions_pin_each_engine_honestly() {
        // Empty-by-extension reaches the named engine, and each engine's
        // own empty-input surface is the pinned behavior: anydoc's csv
        // parser yields an empty document (empty output: a zero-record
        // table is a valid empty file, not an error), the HTML engine
        // converts "" to "", and pdf_oxide names its header failure.
        let converted =
            to_markdown(Vec::new(), Some("empty.csv"), None, Backend::Auto, None).unwrap();
        assert_eq!((converted.format, converted.output.as_str()), ("csv", ""));
        let converted =
            to_markdown(Vec::new(), Some("empty.html"), None, Backend::Auto, None).unwrap();
        assert_eq!((converted.format, converted.output.as_str()), ("html", ""));
        let err = convert_err("empty.pdf", b"");
        match err {
            DocumentError::Convert(what) => assert!(
                what.contains("%PDF-"),
                "the empty-PDF error should name the missing header, got {what:?}"
            ),
            other => panic!("empty .pdf surfaced {other:?}"),
        }
    }

    #[test]
    fn a_utf8_bom_never_leaks_into_html_output() {
        // The BOM is an encoding signature, not content: before the strip
        // it rode into the markdown as an invisible U+FEFF (measured on a
        // BOM-prefixed page: the output opened with one). Stripped at the
        // engine door, also for a BOM-only file whose whole output is "".
        let bommed = [b"\xef\xbb\xbf".as_slice(), POLLUTED_HTML.as_bytes()].concat();
        let converted = to_markdown(
            bommed.clone(),
            Some("bommed.html"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert!(
            !converted.output.contains('\u{feff}'),
            "the BOM leaked into: {:?}",
            converted.output
        );
        assert!(converted.output.contains("# Real Heading"));
        let converted = to_markdown(
            b"\xef\xbb\xbf".to_vec(),
            Some("bom-only.html"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!((converted.format, converted.output.as_str()), ("html", ""));
    }

    #[test]
    fn csv_heuristic_edges_are_pinned() {
        // BOM rides the first field (not a delimiter); lines() strips the
        // \r of a \r\n ending so CRLF counts stay clean; quoted commas that
        // agree route to the csv kind (anydoc's quote-aware parser does the
        // real reading: routing, not parsing, is the heuristic's job)
        // while differing counts are prose-shaped and rejected.
        assert_eq!(
            sniff(b"\xef\xbb\xbfunit,status\nT-101,healthy\n"),
            Some("csv")
        );
        assert_eq!(sniff(b"unit,status\r\nT-101,healthy\r\n"), Some("csv"));
        assert_eq!(sniff(b"\"x,y\",z\n\"1,2\",3\n"), Some("csv"));
        assert_eq!(sniff(b"name,note\n\"a,b\",c\n"), None);
        // single-column text carries 0 delimiters on every line: not a
        // table without format=
        assert_eq!(sniff(b"unit\nT-101\n"), None);
        // a lone \r is not a line ending for lines(): classic-Mac files
        // are not heuristically CSV
        assert_eq!(sniff(b"unit,status\rT-101,healthy\r"), None);
        // UTF-16 text fails the UTF-8 gate, but the format= escape hatch
        // reaches anydoc's BOM-aware csv decoder (probed through the wheel
        // before being pinned here)
        let mut utf16 = vec![0xFF, 0xFE];
        utf16.extend(
            "unit,status\nT-101,ok\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        assert_eq!(sniff(&utf16), None);
        let converted = to_markdown(utf16.clone(), None, Some("csv"), Backend::Auto, None).unwrap();
        assert_eq!(converted.format, "csv");
        assert!(converted.output.contains("T-101"));
    }

    #[test]
    fn the_extension_fallback_shares_the_name_vocabulary() {
        // One vocabulary table: the extension resolves through the same
        // from_name the explicit format= name uses, so the name-only
        // spellings work from the file name too. A one-line .tsv (the
        // content heuristic demands two lines) and an .xhtml fragment (no
        // full-document marker) both convert by extension, where a second
        // spelling table would have dropped them on the floor.
        let converted = to_markdown(
            b"unit\tstatus".to_vec(),
            Some("one-line.tsv"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(converted.format, "csv");
        assert!(converted.output.contains("unit"));
        let converted = to_markdown(
            b"<div><p>xhtml fragment</p></div>".to_vec(),
            Some("fragment.xhtml"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(converted.format, "html");
        assert!(converted.output.contains("xhtml fragment"));
    }

    #[test]
    fn the_name_hint_extension_fallback_handles_the_edge_spellings() {
        // Probed (all four through the wheel before being
        // pinned here): the extension is the text after the last dot of
        // the whole hint, which handles the hidden file (`.html`'s last
        // dot is its first), the uppercase spelling (case-insensitive
        // vocabulary), and declines the pseudo-extensions: a dot inside a
        // directory component (`dir.d/file`: "d/file" names nothing) and
        // a real-but-unknown one (`archive.tar.gz`: "gz" names nothing),
        // where resolution falls to the content markers, never a bogus
        // claim.
        let fragment = b"<div><p>fragment body</p></div>".to_vec();
        for hint in [".html", "FILE.HTML"] {
            let converted =
                to_markdown(fragment.clone(), Some(hint), None, Backend::Auto, None).unwrap();
            assert_eq!(converted.format, "html", "hint {hint:?}");
            assert!(converted.output.contains("fragment body"));
        }
        // the pseudo-extension shapes: no marker in the bytes -> the
        // honest UnknownFormat naming the input; an HTML marker -> the
        // marker decides (the extension never overclaims)
        const PLAIN: &[u8] = b"just text, no markers at all";
        for hint in ["dir.d/file", "archive.tar.gz"] {
            let err = convert_err(hint, PLAIN);
            assert!(
                matches!(err, DocumentError::UnknownFormat(ref what) if what.contains(hint)),
                "hint {hint:?} surfaced {err:?}"
            );
            let converted = to_markdown(
                b"<html><body><p>marker wins</p></body></html>".to_vec(),
                Some(hint),
                None,
                Backend::Auto,
                None,
            )
            .unwrap();
            assert_eq!(converted.format, "html", "hint {hint:?}");
        }
    }

    #[test]
    fn to_text_entity_policy_follows_the_engine_lane() {
        // The wiring pin for the per-engine entity flag (probed
        // through the wheel): anydoc escapes entity-shaped `&` in its
        // markdown (`a &amp; b` cell -> `a &amp;amp; b`), so the anydoc
        // lane's strip un-escapes once: the document's own text comes
        // back. pdf_oxide emits text literally, so its lane never
        // un-escapes: a PDF whose text layer contains `&amp;`
        // keeps it (un-escaping would corrupt text that is not an escape).
        let csv = b"unit,note\nT-101,a &amp; b\n".to_vec();
        let markdown = to_markdown(csv.clone(), None, Some("csv"), Backend::Auto, None).unwrap();
        assert!(
            markdown.output.contains("&amp;amp;"),
            "anydoc must have escaped the entity-shaped &: {:?}",
            markdown.output
        );
        let text = to_text(csv, None, Some("csv"), Backend::Auto, None).unwrap();
        assert!(
            text.output.contains("a &amp; b"),
            "the anydoc lane un-escapes exactly once: {:?}",
            text.output
        );
        // the pdf lane: same characters, emitted literally, left alone
        let pdf = two_page_pdf("a &amp; b", "second page");
        let markdown = to_markdown(pdf.clone(), None, Some("pdf"), Backend::Auto, None).unwrap();
        assert!(
            markdown.output.contains("&amp;") && !markdown.output.contains("&amp;amp;"),
            "pdf_oxide emits the text literally: {:?}",
            markdown.output
        );
        let text = to_text(pdf, None, Some("pdf"), Backend::Auto, None).unwrap();
        assert!(
            text.output.contains("a &amp; b"),
            "the pdf lane must NOT un-escape: {:?}",
            text.output
        );
    }

    #[test]
    fn the_error_types_display_the_strings_the_payload_raises() {
        // Display + std::error::Error make the cores `?`-able into
        // Box<dyn Error>/anyhow; the strings are pinned byte-equal to the
        // binding layer's, so a Rust caller reads exactly what the Python
        // side raises (the payload's mapping arms carry these same
        // literals).
        let err = DocumentError::UnsupportedBackend {
            format: "html",
            backend: "oxide",
        };
        assert_eq!(
            err.to_string(),
            "backend \"oxide\" cannot read format \"html\": use backend='auto'"
        );
        let err = DocumentError::NeedsOcr {
            pages: vec![2, 5, 1],
            page_count: 9,
        };
        assert_eq!(
            err.to_string(),
            "pages 2, 5, 1 of 9 need OCR (indices are 0-based, like pages=): \
             route this document to an OCR stage"
        );
        // the `?`-into-Box<dyn Error> seam itself: both error types
        let boxed: Box<dyn std::error::Error> = DocumentError::Convert("nope".into()).into();
        assert_eq!(boxed.to_string(), "nope");
        let boxed: Box<dyn std::error::Error> =
            pdf_impl::PagesError::Pages("out of range".into()).into();
        assert_eq!(boxed.to_string(), "out of range");
    }

    #[test]
    fn the_anydoc_capability_refusal_names_the_lack_and_the_alternative() {
        // The PDF-family payload calls' shared doctrine, pinned byte-equal
        // (UnsupportedBackend's message shape (backend and value, the
        // lack, the fix) with the capability named per call and the
        // anydoc PDF surface pointed at): the binding layer raises this
        // exact text, under the GIL, for all eight functions, so the
        // string is the contract and lives with the routing table.
        let err = anydoc_capability_refusal(
            "the per-page text probe (the OCR-routing signal)",
            Kind::Pdf.name(),
        );
        assert_eq!(
            err.to_string(),
            "backend \"anydoc\" cannot serve the per-page text probe (the OCR-routing signal): \
             anydoc's PDF surface is whole-document conversion only — to_markdown/to_text \
             with backend=\"anydoc\" (NeedsOcrError is that lane's scanned-page signal); \
             use backend='auto' or 'oxide' here"
        );
        // the other three capabilities ride the same doctrine text
        for capability in [
            "the page tree (a count its reader never returns on success)",
            "per-page classification (its only per-page knowledge is the binary needs-OCR refusal)",
            "the /Annots link walk (it has no annotation surface)",
        ] {
            let text = anydoc_capability_refusal(capability, Kind::Pdf.name()).to_string();
            assert!(
                text.contains(capability),
                "must name the capability: {text:?}"
            );
            assert!(
                text.contains("to_markdown/to_text with backend=\"anydoc\""),
                "must point at the anydoc PDF surface: {text:?}"
            );
        }
        // the office-family refusal (the geometry surface's second
        // message, the spec's own string): same shape, the format named,
        // the lack restated — byte-pinned per format.
        for format in ["docx", "pptx", "xlsx", "doc", "xls", "ppt"] {
            let err = anydoc_capability_refusal("page geometry", format);
            assert_eq!(
                err.to_string(),
                format!(
                    "backend \"anydoc\" cannot serve page geometry for {format}: anydoc has \
                     no geometry surface; use backend='auto' or 'oxide' here"
                )
            );
        }
        // and the geometry probe's own PDF capability rides the historical
        // message unchanged (the format parameter selects the doctrine
        // text, never a second PDF wording)
        let geometry_pdf = anydoc_capability_refusal(PDF_GEOMETRY_CAPABILITY, "pdf").to_string();
        assert!(geometry_pdf.contains("cannot serve the declared page-box geometry"));
        assert!(geometry_pdf.contains("to_markdown/to_text with backend=\"anydoc\""));
    }

    #[test]
    fn the_geometry_capability_table_is_total() {
        // Every kind × every backend: the §6 matrix, asserted as the
        // function's own totality. `Ok(None)` is the no-geometry row (no
        // engine runs, the backend-independent [None]); the office and
        // pdf rows route to their engines for auto/oxide and refuse
        // anydoc; and — the deliberate divergence from conversion
        // routing — NO no-geometry pair raises UnsupportedBackend here
        // (html+oxide/anydoc and the ODF family+oxide convert-refuse, but
        // geometry runs no engine on that row, so there is nothing to
        // refuse).
        for backend in [Backend::Auto, Backend::Oxide, Backend::Anydoc] {
            match geometry_engine(Kind::Pdf, backend, b"") {
                Ok(Some(Engine::PdfOxide)) => assert!(backend != Backend::Anydoc),
                Err(DocumentError::Convert(what)) => {
                    assert_eq!(backend, Backend::Anydoc, "pdf");
                    assert!(
                        what.contains("cannot serve the declared page-box geometry"),
                        "{what}"
                    );
                }
                other => panic!("pdf x {backend:?}: {other:?}"),
            }
            for kind in [Kind::Docx, Kind::Pptx, Kind::Excel, Kind::Doc, Kind::Ppt] {
                match geometry_engine(kind, backend, b"") {
                    Ok(Some(Engine::OfficeOxide)) => assert!(backend != Backend::Anydoc),
                    Err(DocumentError::Convert(what)) => {
                        assert_eq!(backend, Backend::Anydoc, "{kind:?}");
                        assert!(what.contains("no geometry surface"), "{what}");
                    }
                    other => panic!("{kind:?} x {backend:?}: {other:?}"),
                }
            }
            for kind in [
                Kind::Html,
                Kind::Rtf,
                Kind::Odt,
                Kind::Ods,
                Kind::Odp,
                Kind::Epub,
                Kind::Csv,
                Kind::Msg,
            ] {
                assert_eq!(
                    geometry_engine(kind, backend, b"").ok(),
                    Some(None),
                    "the no-geometry row must be backend-independent: {kind:?} x {backend:?}"
                );
            }
        }
    }

    // --- the page-geometry spine and its office legs (the §9 pins) ---------

    /// A minimal readable docx whose body XML is the fixture's to write
    /// (the sectPr/pgSz shapes the DOCX leg's pins need). The container is
    /// `write_docx_bytes`'s shape: content types + document part.
    fn docx_with_body(body: &str) -> Vec<u8> {
        let document = format!(
            "<?xml version=\"1.0\"?>\n<w:document xmlns:w=\"http://schemas.openxmlformats.org/\
             wordprocessingml/2006/main\"><w:body>{body}</w:body></w:document>"
        );
        let content_types = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
        let rels = b"<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>";
        zip_of(&[
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", rels),
            ("word/document.xml", document.as_bytes()),
        ])
    }

    /// A minimal readable pptx: `slide_size` (the raw sldSz fragment, or
    /// `None` to omit the element) and the slide parts (an empty deck for
    /// `&[]`).
    fn pptx_with(slide_size: Option<&str>, slides: &[&str]) -> Vec<u8> {
        let sld_id_list = slides
            .iter()
            .enumerate()
            .map(|(index, _)| {
                format!(
                    "<p:sldId id=\"{}\" r:id=\"rId{}\"/>",
                    256 + index,
                    index + 1
                )
            })
            .collect::<String>();
        let sld_sz = slide_size.unwrap_or("");
        let presentation = format!(
            "<?xml version=\"1.0\"?>\n<p:presentation xmlns:p=\"http://schemas.openxmlformats.org/\
             presentationml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/\
             officeDocument/2006/relationships\"><p:sldIdLst>{sld_id_list}</p:sldIdLst>\
             {sld_sz}</p:presentation>"
        );
        let mut entries: Vec<(&str, Vec<u8>)> = vec![
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0"?><?xml version="1.0"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#
                    .to_vec(),
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#
                    .to_vec(),
            ),
            ("ppt/presentation.xml", presentation.into_bytes()),
        ];
        let mut slide_rels = String::from(
            "<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
        );
        for (index, body) in slides.iter().enumerate() {
            let name = format!("ppt/slides/slide{}.xml", index + 1);
            let slide = format!(
                "<?xml version=\"1.0\"?>\n<p:sld xmlns:p=\"http://schemas.openxmlformats.org/\
                 presentationml/2006/main\" xmlns:a=\"http://schemas.openxmlformats.org/\
                 drawingml/2006/main\"><p:cSld><p:spTree><p:nvGrpSpPr/><p:grpSpPr/>{body}\
                 </p:spTree></p:cSld></p:sld>"
            );
            entries.push((Box::leak(name.into_boxed_str()), slide.into_bytes()));
            slide_rels.push_str(&format!(
                "<Relationship Id=\"rId{}\" Type=\"http://schemas.openxmlformats.org/\
                 officeDocument/2006/relationships/slide\" Target=\"slides/slide{}.xml\"/>",
                index + 1,
                index + 1
            ));
        }
        slide_rels.push_str("</Relationships>");
        entries.push(("ppt/_rels/presentation.xml.rels", slide_rels.into_bytes()));
        let owned: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (*name, data.as_slice()))
            .collect();
        zip_of(&owned)
    }

    /// A minimal readable xlsx: `sheet_states` carries one sheet name per
    /// entry (`Some("hidden")` for a hidden one); `sheet_extras` rides
    /// into every sheet's XML (the pageSetup fragment the doctrine pin
    /// needs).
    fn xlsx_with(sheets: &[(&str, Option<&str>)], sheet_extras: &str) -> Vec<u8> {
        let main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let sheet_list = sheets
            .iter()
            .enumerate()
            .map(|(index, (name, state))| {
                let hidden = match state {
                    Some("hidden") => " state=\"hidden\"",
                    _ => "",
                };
                format!(
                    "<sheet name=\"{name}\" sheetId=\"{}\" r:id=\"rId{}\"{hidden}/>",
                    index + 1,
                    index + 1
                )
            })
            .collect::<String>();
        let workbook = format!(
            "<?xml version=\"1.0\"?>\n<workbook xmlns=\"{main_ns}\" xmlns:r=\"{rel_ns}\">\
             <sheets>{sheet_list}</sheets></workbook>"
        );
        let mut rels = String::from(
            "<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
        );
        for index in 0..sheets.len() {
            rels.push_str(&format!(
                "<Relationship Id=\"rId{}\" Type=\"{rel_ns}/worksheet\" \
                 Target=\"worksheets/sheet{}.xml\"/>",
                index + 1,
                index + 1
            ));
        }
        rels.push_str("</Relationships>");
        let mut content_types = String::from(
            "<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>",
        );
        for index in 0..sheets.len() {
            content_types.push_str(&format!(
                "<Override PartName=\"/xl/worksheets/sheet{}.xml\" ContentType=\
                 \"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>",
                index + 1
            ));
        }
        content_types.push_str("</Types>");
        let mut entries: Vec<(&str, Vec<u8>)> = vec![
            ("[Content_Types].xml", content_types.into_bytes()),
            (
                "_rels/.rels",
                format!(
                    "<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"{rel_ns}/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>"
                )
                .into_bytes(),
            ),
            ("xl/workbook.xml", workbook.into_bytes()),
            ("xl/_rels/workbook.xml.rels", rels.into_bytes()),
        ];
        for index in 0..sheets.len() {
            let name = format!("xl/worksheets/sheet{}.xml", index + 1);
            let sheet = format!(
                "<?xml version=\"1.0\"?>\n<worksheet xmlns=\"{main_ns}\">\
                 <sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>cell</t></is></c>\
                 </row></sheetData>{sheet_extras}</worksheet>"
            );
            entries.push((Box::leak(name.into_boxed_str()), sheet.into_bytes()));
        }
        let owned: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(name, data)| (*name, data.as_slice()))
            .collect();
        zip_of(&owned)
    }

    /// The geometry answers for bytes named by extension: the spine's
    /// entry as the binding calls it (no explicit format; the extension
    /// resolves).
    fn geometry_named(name: &str, bytes: &[u8]) -> Vec<Option<PageGeometry>> {
        page_geometry(
            bytes.to_vec(),
            Some(name),
            None,
            Backend::Auto,
            &ConvertOptions::default(),
        )
        .unwrap()
    }

    fn geometry_err(name: &str, bytes: &[u8], backend: Backend) -> DocumentError {
        page_geometry(
            bytes.to_vec(),
            Some(name),
            None,
            backend,
            &ConvertOptions::default(),
        )
        .expect_err("the call must refuse")
    }

    /// §9 item 8, the DOCX leg: pgSz-bearing → Some(612, 792) exact;
    /// margins-only → None (the raw-layer amendment's own pinning test —
    /// this FAILS under the to_ir()-only path, which fabricates Letter);
    /// no sectPr → the single None; `<w:pgSz>` without attributes → the
    /// engine's Letter default (the named engine limitation); a section
    /// index reaching past the raw sections → None, the converter's own
    /// `sections.get(idx)` rule; office entries always rotation 0, no
    /// crop.
    #[test]
    fn the_docx_geometry_is_the_raw_layers_declared_size() {
        let pgsz = geometry_named(
            "a.docx",
            &docx_with_body(
                "<w:p><w:r><w:t>body</w:t></w:r></w:p>\
                 <w:sectPr><w:headerReference w:type=\"default\" r:id=\"rId6\"/><w:pgSz w:w=\"12240\" w:h=\"15840\"/></w:sectPr>",
            ),
        );
        assert_eq!(pgsz.len(), 1);
        assert_eq!(
            pgsz[0],
            Some(PageGeometry {
                width_pt: 612.0,
                height_pt: 792.0,
                rotation: 0,
                crop: None,
            })
        );
        // margins-only: page_size is None in the RAW layer → None entry.
        // Under to_ir() this same sectPr yields a fabricated Letter — the
        // hole the raw read closes.
        let margins_only = geometry_named(
            "m.docx",
            &docx_with_body(
                "<w:p><w:r><w:t>body</w:t></w:r></w:p>\
                 <w:sectPr><w:pgMar w:top=\"1440\" w:bottom=\"1440\" \
                 w:left=\"1800\" w:right=\"1800\"/></w:sectPr>",
            ),
        );
        assert_eq!(margins_only, vec![None]);
        // no sectPr at all: one section by construction, no declared size
        let no_sectpr = geometry_named("n.docx", &write_docx_bytes());
        assert_eq!(no_sectpr, vec![None]);
        // `<w:pgSz>` without attributes: the RAW layer's Letter default —
        // the named engine limitation, pinned as the documented behavior.
        let bare = geometry_named(
            "b.docx",
            &docx_with_body("<w:p><w:r><w:t>body</w:t></w:r></w:p><w:sectPr><w:pgSz/></w:sectPr>"),
        );
        assert_eq!(
            bare[0],
            Some(PageGeometry {
                width_pt: 612.0,
                height_pt: 792.0,
                rotation: 0,
                crop: None,
            })
        );
        // a mid-document section break + a body-level sectPr: two IR
        // sections, each aligned to its raw section IN ORDER (the
        // converter's own `sections.get(idx)` rule) — different declared
        // sizes per section, both Some.
        let two_sections = geometry_named(
            "two.docx",
            &docx_with_body(
                "<w:p><w:pPr><w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/></w:sectPr>\
                 </w:pPr><w:r><w:t>first</w:t></w:r></w:p>\
                 <w:p><w:r><w:t>second</w:t></w:r></w:p>\
                 <w:sectPr><w:headerReference w:type=\"default\" r:id=\"rId6\"/><w:pgSz w:w=\"12240\" w:h=\"15840\"/></w:sectPr>",
            ),
        );
        assert_eq!(two_sections.len(), 2);
        assert_eq!(two_sections[0].unwrap().width_pt, 595.3); // 11906 twips ÷ 20
        assert_eq!(two_sections[1].unwrap().width_pt, 612.0); // 12240 twips ÷ 20
        let beyond = geometry_named(
            "beyond.docx",
            &docx_with_body(
                "<w:p><w:pPr><w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/></w:sectPr>\
                 </w:pPr><w:r><w:t>first</w:t></w:r></w:p>\
                 <w:p><w:r><w:t>second</w:t></w:r></w:p>\
                 <w:p><w:r><w:t>third</w:t></w:r></w:p>",
            ),
        );
        assert_eq!(beyond.len(), 2);
        assert!(beyond[0].is_some());
        assert_eq!(
            beyond[1], None,
            "the trailing window beyond the raw sections"
        );
    }

    /// §9 item 8/9: the PPTX leg reads the RAW slide size (EMU ÷ 12700.0
    /// in float — 12192000×6858000 EMU is exactly 960×540 points), one
    /// entry per slide; undeclared → None everywhere; a 0-slide deck →
    /// `[]` (zero units); and the XLSX leg is all-None at the RAW
    /// worksheet count — a pageSetup-bearing sheet included, hidden
    /// sheets included.
    #[test]
    fn the_pptx_geometry_is_the_raw_emu_layer_and_xlsx_is_all_none() {
        let sized = geometry_named(
            "deck.pptx",
            &pptx_with(
                Some("<p:sldSz cx=\"12192000\" cy=\"6858000\"/>"),
                &["<p:sp/>", "<p:sp/>"],
            ),
        );
        assert_eq!(sized.len(), 2);
        for entry in &sized {
            assert_eq!(
                entry,
                &Some(PageGeometry {
                    width_pt: 960.0,
                    height_pt: 540.0,
                    rotation: 0,
                    crop: None,
                })
            );
        }
        // undeclared slide size: None everywhere, slides still counted
        let undeclared = geometry_named(
            "plain.pptx",
            &pptx_with(None, &["<p:sp/>", "<p:sp/>", "<p:sp/>"]),
        );
        assert_eq!(undeclared, vec![None, None, None]);
        // the 0-slide deck: [] is a count (zero units), reachable here
        let empty_deck = geometry_named("none.pptx", &pptx_with(None, &[]));
        assert_eq!(empty_deck, Vec::<Option<PageGeometry>>::new());
        // XLSX: a pageSetup-bearing sheet is None anyway (the doctrine
        // pin: the IR would fabricate Letter for it); the count is the
        // raw worksheet count, hidden sheets included.
        let paged = geometry_named(
            "book.xlsx",
            &xlsx_with(
                &[("Samples", None)],
                "<pageMargins left=\"0.7\" right=\"0.7\"/><pageSetup paperSize=\"1\"/>",
            ),
        );
        assert_eq!(paged, vec![None]);
        let hidden = geometry_named(
            "two.xlsx",
            &xlsx_with(&[("Samples", None), ("Secret", Some("hidden"))], ""),
        );
        assert_eq!(hidden, vec![None, None]);
    }

    /// §9 item 9/10: the single-flow row is exactly `[None]` — by
    /// content-marker sniff and by explicit name (the same answer), on
    /// every backend; and the length law over a mini-corpus of every
    /// family: PDF pages, docx sections, pptx slides, xlsx worksheets,
    /// legacy IR sections, single-flow one.
    #[test]
    fn single_flow_formats_are_one_none_entry_and_lengths_follow_the_matrix() {
        for (name, bytes) in [
            ("a.html", POLLUTED_HTML.as_bytes().to_vec()),
            ("b.csv", b"unit,status\nT-101,healthy\n".to_vec()),
            ("c.rtf", b"{\\rtf1\\ansi\\pard x\\par\n}\n".to_vec()),
            ("d.msg", message_with_plain_body("body")),
        ] {
            for backend in [Backend::Auto, Backend::Oxide, Backend::Anydoc] {
                let entries = page_geometry(
                    bytes.clone(),
                    Some(name),
                    None,
                    backend,
                    &ConvertOptions::default(),
                )
                .unwrap();
                assert_eq!(entries, vec![None], "{name} x {backend:?}");
            }
            // the explicit name is the same answer as the sniff
            let named = page_geometry(
                bytes.clone(),
                None,
                Some(name.split('.').next_back().unwrap()),
                Backend::Auto,
                &ConvertOptions::default(),
            )
            .unwrap();
            assert_eq!(named, vec![None], "{name} by format=");
        }
        // the length law, every family (the mini-corpus):
        let pdf = geometry_named("a.pdf", &two_page_pdf("one", "two"));
        assert_eq!(pdf.len(), 2);
        assert!(pdf.iter().all(|entry| entry.is_some()));
        let docx = geometry_named(
            "a.docx",
            &docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>"),
        );
        assert_eq!(docx.len(), 1);
        let pptx = geometry_named("a.pptx", &pptx_with(None, &["<p:sp/>"]));
        assert_eq!(pptx.len(), 1);
        let xlsx = geometry_named("a.xlsx", &xlsx_with(&[("S", None), ("T", None)], ""));
        assert_eq!(xlsx.len(), 2);
        // the legacy trio, end to end (the committed soffice-generated
        // fixtures under tests/legacy_corpus/ — OLE bytes no in-test
        // builder can fake): all-None at the IR section count — doc: the
        // one document section; xls: one Section per worksheet (three);
        // ppt: one per slide (three). §4's legacy row, pinned on real
        // bytes.
        let doc_fixture = page_geometry(
            include_bytes!("../tests/legacy_corpus/t.doc").to_vec(),
            Some("t.doc"),
            None,
            Backend::Auto,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(doc_fixture, vec![None]);
        let xls_fixture = page_geometry(
            include_bytes!("../tests/legacy_corpus/book3.xls").to_vec(),
            Some("book3.xls"),
            None,
            Backend::Auto,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(xls_fixture, vec![None, None, None]);
        let ppt_fixture = page_geometry(
            include_bytes!("../tests/legacy_corpus/deck3.ppt").to_vec(),
            Some("deck3.ppt"),
            None,
            Backend::Auto,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(ppt_fixture, vec![None, None, None]);
        // the container decision rides the BYTES, not the name: the same
        // workbook named .xlsx still routes the legacy parser (all-None,
        // three) — and sniff reports the container's own name.
        let by_xlsx_name = page_geometry(
            include_bytes!("../tests/legacy_corpus/book3.xls").to_vec(),
            Some("book3.xlsx"),
            None,
            Backend::Auto,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(by_xlsx_name, vec![None, None, None]);
        assert_eq!(
            sniff(include_bytes!("../tests/legacy_corpus/book3.xls")),
            Some("xls")
        );
    }

    /// The refusal order on the geometry spine (§6, pinned): the
    /// capability refusal (format-aware) precedes the password-kind
    /// refusal, which precedes the zero-max_bytes refusal, which precedes
    /// the encrypted door; the pdf lane's own refusals keep their texts.
    #[test]
    fn the_geometry_refusals_precede_each_other_in_the_pinned_order() {
        let docx = docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>");
        // anydoc on an office format: the office message, byte-pinned
        let err = geometry_err("a.docx", &docx, Backend::Anydoc);
        assert_eq!(
            err.to_string(),
            "backend \"anydoc\" cannot serve page geometry for docx: anydoc has no \
             geometry surface; use backend='auto' or 'oxide' here"
        );
        // the refusal names the CONTAINER the bytes are (resolved_name's
        // one container-aware case): a legacy OLE workbook under anydoc
        // says xls, never the Excel kind's default xlsx spelling.
        let err = geometry_err("a.xls", &ole_with_stream("Workbook"), Backend::Anydoc);
        assert_eq!(
            err.to_string(),
            "backend \"anydoc\" cannot serve page geometry for xls: anydoc has no \
             geometry surface; use backend='auto' or 'oxide' here"
        );
        // capability refusal BEFORE the password-kind refusal: a password
        // on a docx under anydoc surfaces the capability refusal
        let err = page_geometry(
            docx.clone(),
            Some("a.docx"),
            None,
            Backend::Anydoc,
            &ConvertOptions {
                password: Some("torque"),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("cannot serve page geometry"),
            "{err:?}"
        );
        // the password-kind refusal precedes the zero-max_bytes refusal
        let err = page_geometry(
            docx.clone(),
            Some("a.docx"),
            None,
            Backend::Auto,
            &ConvertOptions {
                password: Some("torque"),
                max_bytes: Some(0),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("password= applies to PDF documents only"),
            "{err:?}"
        );
        // zero max_bytes refused (the binding refuses it under the GIL;
        // the core is self-sufficient about it too)
        let err = page_geometry(
            docx,
            Some("a.docx"),
            None,
            Backend::Auto,
            &ConvertOptions {
                max_bytes: Some(0),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "max_bytes must be positive");
        // anydoc on a pdf: the historical PDF message shape, with this
        // probe's capability named
        let err = geometry_err("a.pdf", &two_page_pdf("one", "two"), Backend::Anydoc);
        assert!(
            err.to_string().starts_with(
                "backend \"anydoc\" cannot serve the declared page-box geometry \
                 (no per-page box surface): anydoc's PDF surface is whole-document \
                 conversion only"
            ),
            "{err:?}"
        );
    }

    /// §9 item 11, the office leg's input ceiling: an explicit budget
    /// binds (the same refusal the conversion lane raises, naming the
    /// office_oxide lane), `None` keeps the 32 MiB default, and the
    /// garbage container is a typed parse error — never None/[].
    #[test]
    fn the_office_geometry_leg_carries_the_input_ceiling_and_typed_parse_errors() {
        let docx = docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>");
        let err = page_geometry(
            docx.clone(),
            Some("a.docx"),
            None,
            Backend::Auto,
            &ConvertOptions {
                max_bytes: Some(64),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("office_oxide engine lane's input ceiling"),
            "{err:?}"
        );
        // under the explicit ceiling: the geometry comes through
        let entries = page_geometry(
            docx.clone(),
            Some("a.docx"),
            None,
            Backend::Auto,
            &ConvertOptions {
                max_bytes: Some(1024 * 1024),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(entries, vec![None]);
        // garbage named docx: the container parse's typed Convert error
        let err = geometry_err(
            "junk.docx",
            b"PK\x03\x04 not a package at all",
            Backend::Auto,
        );
        assert!(matches!(err, DocumentError::Convert(_)), "{err:?}");
        // the encrypted-OOXML door (§7): an OLE/CFB container standing
        // where a docx belongs — the encrypted-package shape's container —
        // is the typed "encrypted" refusal, never None/[], never a
        // password prompt.
        let err = geometry_err(
            "locked.docx",
            &ole_with_stream("EncryptedPackage"),
            Backend::Auto,
        );
        assert!(err.to_string().contains("encrypted"), "{err:?}");
        // an OLE container standing where an XLSX is named: the container
        // decision routes it to the LEGACY parser (the same check the
        // conversion lane's engine choice makes), whose zero-worksheet
        // answer for these junk-stream bytes is the zero-unit [] — never an
        // xlsx raw-layer error for an OLE workbook. The real workbook is
        // pinned all-None at three by the committed fixture, below.
        let entries = page_geometry(
            ole_with_stream("Workbook"),
            Some("locked.xlsx"),
            None,
            Backend::Auto,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(entries, Vec::<Option<PageGeometry>>::new());
        // garbage named pdf: the pdf lane's own typed refusal
        let err = geometry_err("junk.pdf", b"garbage", Backend::Auto);
        assert!(matches!(err, DocumentError::Convert(_)), "{err:?}");
        // the no-geometry row never parses: undetectable bytes named csv
        // still answer [None] (validation = format resolution)
        let entries = geometry_named("x.csv", b"single line only");
        assert_eq!(entries, vec![None]);
    }

    // --- the page_layout spine (spec §8 commit 4's routing half) -----------

    /// The spine's routes on the layout surface: the pdf leg carries the
    /// real content (spans/lines/images in render space, pages= honored);
    /// the office rows serve their geometry with EMPTY layout lists (no
    /// office engine exposes text/image boxes — PDF-only for layout); the
    /// no-geometry row is the single geometry-None entry; and the refusal
    /// order is page_geometry's (the capability refusal is format-aware
    /// and names the same messages).
    #[test]
    fn the_layout_spine_routes_and_refuses_like_the_geometry_spine() {
        let layout = |name: &str, bytes: &[u8], pages: Option<Vec<usize>>| {
            page_layout(
                bytes.to_vec(),
                Some(name),
                None,
                Backend::Auto,
                pages,
                &ConvertOptions::default(),
            )
        };
        // pdf: one entry per page with real content; page_index carried.
        let entries = layout("a.pdf", &two_page_pdf("alpha", "beta"), None).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries.iter().map(|e| e.page_index).collect::<Vec<_>>(),
            vec![0, 1]
        );
        assert!(entries[0].geometry.is_some());
        assert_eq!(entries[0].spans[0].text, "alpha");
        assert!(!entries[0].spans[0].is_bold);
        assert!(!entries[0].lines.is_empty() && entries[0].images.is_empty());
        // the format marker: every entry of one call carries the resolved
        // format's vocabulary name — on the pdf lane always "pdf"
        assert!(
            entries.iter().all(|e| e.format == "pdf"),
            "the pdf lane's entries carry format=pdf"
        );
        // pages= subset: parallel to the normalized selection
        let entries = layout("a.pdf", &two_page_pdf("alpha", "beta"), Some(vec![1])).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].page_index, 1);
        assert_eq!(entries[0].spans[0].text, "beta");
        // the byte-pinned pages= refusals (markdown_pages' strings)
        let err = layout("a.pdf", &two_page_pdf("alpha", "beta"), Some(vec![])).unwrap_err();
        assert_eq!(
            err.to_string(),
            "pages= selected no pages: pass None for the whole document"
        );
        let err = layout("a.pdf", &two_page_pdf("alpha", "beta"), Some(vec![2])).unwrap_err();
        assert_eq!(
            err.to_string(),
            "page index 2 is out of range for a 2-page document (pages= is 0-based)"
        );
        // pages= is PDF-only (F1): a non-None selection on every non-PDF
        // row — office and no-geometry alike — is convert()'s own typed
        // refusal, byte-identical wording, never the silent
        // whole-document answer the phase-2 diff shipped (probed:
        // pages=[0] and pages=[7] on a two-section docx both returned
        // BOTH sections).
        let html = b"<!DOCTYPE html>\n<html><body>hi</body></html>".to_vec();
        for (name, bytes, resolved) in [
            (
                "a.docx",
                docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>"),
                "docx",
            ),
            ("a.pptx", pptx_with(Some(""), &[""]), "pptx"),
            ("a.xlsx", xlsx_with(&[("Sheet1", None)], ""), "xlsx"),
            ("x.html", html, "html"),
        ] {
            let err = layout(name, &bytes, Some(vec![0])).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("pages= applies to PDF documents only, not {resolved:?}"),
                "{name}: pages= must be refused off the PDF lane"
            );
        }
        // office: geometry + empty layout lists (PDF-only for layout), the
        // format marker naming the resolved kind
        let docx = docx_with_body(
            "<w:p><w:r><w:t>body</w:t></w:r></w:p>\
             <w:sectPr><w:headerReference w:type=\"default\" r:id=\"rId6\"/><w:pgSz w:w=\"12240\" w:h=\"15840\"/></w:sectPr>",
        );
        let entries = layout("a.docx", &docx, None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].page_index, 0);
        assert_eq!(entries[0].format, "docx", "the office arm's format marker");
        assert_eq!(
            entries[0]
                .geometry
                .map(|g| (g.width_pt, g.height_pt, g.rotation, g.crop)),
            Some((612.0, 792.0, 0, None))
        );
        assert!(
            entries[0].spans.is_empty()
                && entries[0].lines.is_empty()
                && entries[0].images.is_empty()
        );
        // the no-geometry row: the single geometry-None entry, format named
        let entries = layout("x.csv", b"single line only", None).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].geometry.is_none());
        assert!(entries[0].spans.is_empty());
        assert_eq!(entries[0].format, "csv");
        // the legacy trio on the committed OLE fixtures: all-None geometry,
        // IR section counts, and the format marker naming the RESOLVED
        // kind — the Excel kind's one container-aware case included (the
        // OLE workbook reports "xls", never the kind's default "xlsx"
        // spelling — the same name to_markdown reports).
        let doc_fixture = page_layout(
            include_bytes!("../tests/legacy_corpus/t.doc").to_vec(),
            Some("t.doc"),
            None,
            Backend::Auto,
            None,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(doc_fixture.len(), 1);
        assert_eq!(doc_fixture[0].format, "doc");
        assert!(doc_fixture[0].geometry.is_none());
        let xls_fixture = page_layout(
            include_bytes!("../tests/legacy_corpus/book3.xls").to_vec(),
            Some("book3.xls"),
            None,
            Backend::Auto,
            None,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(xls_fixture.len(), 3);
        assert!(
            xls_fixture.iter().all(|e| e.format == "xls"),
            "{xls_fixture:?}"
        );
        let ppt_fixture = page_layout(
            include_bytes!("../tests/legacy_corpus/deck3.ppt").to_vec(),
            Some("deck3.ppt"),
            None,
            Backend::Auto,
            None,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(ppt_fixture.len(), 3);
        assert!(ppt_fixture.iter().all(|e| e.format == "ppt"));
        // refusal order, page_geometry's: anydoc capability refusal on the
        // office row — THE TABLE'S ONE REFUSAL, byte-identical on both
        // surfaces (the geometry capability table applies to page_layout
        // identically, refusal text included)
        let err = page_layout(
            docx.clone(),
            Some("a.docx"),
            None,
            Backend::Anydoc,
            None,
            &ConvertOptions::default(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "backend \"anydoc\" cannot serve page geometry for docx: anydoc has no \
             geometry surface; use backend='auto' or 'oxide' here"
        );
        // password-kind refusal precedes zero-max_bytes
        let err = page_layout(
            docx,
            Some("a.docx"),
            None,
            Backend::Auto,
            None,
            &ConvertOptions {
                password: Some("torque"),
                max_bytes: Some(0),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("password= applies to PDF documents only"),
            "{err:?}"
        );
        // the pdf lane's malformed document is the typed whole-call
        // refusal (the encrypted DOOR is pdf_impl::open's, shared by every
        // probe, pinned on the geometry probe in pdf_impl's tests and on
        // page_layout at the binding layer's encrypted-entries tuple)
        let err = page_layout(
            b"%PDF-1.4 garbage".to_vec(),
            Some("a.pdf"),
            None,
            Backend::Auto,
            None,
            &ConvertOptions::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("cross-reference"), "{err:?}");
    }

    /// The two-column fixture the analyzed-layout pins measure on: a title band
    /// over six rows of two columns.
    fn two_column_content() -> String {
        let body = "quarterly engineering report";
        let mut content = String::from(
            "BT /F1 10 Tf 50 720 Td (annual review of the quarterly) Tj ET\n\
             BT /F1 10 Tf 187 720 Td (engineering program across both printed columns and \
             the appendix) Tj ET\n",
        );
        for row in 0..6 {
            let y = 700 - 12 * row;
            content.push_str(&format!("BT /F1 10 Tf 50 {y} Td ({body}) Tj ET\n"));
            content.push_str(&format!("BT /F1 10 Tf 320 {y} Td ({body}) Tj ET\n"));
        }
        content
    }

    /// The analyzed spine on the PDF lane carries the real column analysis and
    /// answers the very layout entry `page_layout` does; every non-PDF row
    /// answers no analysis at all.
    #[test]
    fn the_analyzed_layout_spine_carries_pdf_columns_and_nothing_elsewhere() {
        let analyzed = page_layout_with_analysis(
            one_page_pdf(&two_column_content()),
            Some("a.pdf"),
            None,
            Backend::Auto,
            None,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(analyzed.len(), 1);
        let entry = &analyzed[0];
        let columns = entry.columns.expect("the fixture is a two-column page");
        assert_eq!(columns.column_count, 2);
        assert_eq!(columns.left_line_count, 6);
        assert_eq!(columns.right_line_count, 6);
        assert!(columns.gutter.is_some());
        let order = entry
            .visual_order
            .as_ref()
            .expect("a verified layout has an order");
        assert_eq!(order.len(), entry.layout.spans.len());
        let mut sorted = order.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted,
            (0..entry.layout.spans.len()).collect::<Vec<_>>(),
            "visual_order is a full permutation of the entry's spans"
        );

        // The plain surface answers the same layout entry, untouched.
        let plain = page_layout(
            one_page_pdf(&two_column_content()),
            Some("a.pdf"),
            None,
            Backend::Auto,
            None,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(
            entry.layout, plain[0],
            "the analysis rides beside the layout entry, never inside it"
        );

        // No text surface means no analysis: an office row, an HTML row, and
        // the no-geometry row all answer geometry with no columns and no order.
        for (name, bytes) in [
            (
                "a.docx",
                docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>"),
            ),
            (
                "a.html",
                b"<!DOCTYPE html>\n<html><body>hi</body></html>".to_vec(),
            ),
            ("x.csv", b"single line only".to_vec()),
        ] {
            let entries = page_layout_with_analysis(
                bytes,
                Some(name),
                None,
                Backend::Auto,
                None,
                &ConvertOptions::default(),
            )
            .unwrap();
            assert!(!entries.is_empty(), "{name}: one entry per unit");
            for entry in &entries {
                assert_eq!(entry.columns, None, "{name}: no text surface, no columns");
                assert_eq!(entry.visual_order, None, "{name}: no order without columns");
                assert!(entry.layout.spans.is_empty(), "{name}");
            }
        }
    }

    /// The analyzed spine is the plain one: same open, same `pages=` rule, same
    /// refusals, byte for byte.
    #[test]
    fn the_analyzed_layout_spine_keeps_the_plain_surfaces_refusals() {
        let err = page_layout_with_analysis(
            one_page_pdf("BT /F1 12 Tf 50 700 Td (alpha) Tj ET"),
            Some("a.pdf"),
            None,
            Backend::Auto,
            Some(vec![1]),
            &ConvertOptions::default(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "page index 1 is out of range for a 1-page document (pages= is 0-based)"
        );
        let err = page_layout_with_analysis(
            docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>"),
            Some("a.docx"),
            None,
            Backend::Auto,
            Some(vec![0]),
            &ConvertOptions::default(),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "pages= applies to PDF documents only, not \"docx\""
        );
    }

    /// The new analysis surface is additive: `page_layout` and
    /// `page_layout_cow` keep their exact signatures.
    #[test]
    fn page_layout_signatures_stay_compatible() {
        type OwnedLayoutFn<T> = fn(
            Vec<u8>,
            Option<&str>,
            Option<&str>,
            Backend,
            Option<Vec<usize>>,
            &ConvertOptions,
        ) -> Result<Vec<T>, DocumentError>;
        type CowLayoutFn<T> = fn(
            Cow<'_, [u8]>,
            Option<&str>,
            Option<&str>,
            Backend,
            Option<Vec<usize>>,
            &ConvertOptions,
        ) -> Result<Vec<T>, DocumentError>;
        let _: OwnedLayoutFn<pdf_impl::PageLayoutData> = page_layout;
        let _: CowLayoutFn<pdf_impl::PageLayoutData> = page_layout_cow;
        let _: OwnedLayoutFn<pdf_impl::AnalyzedPageLayout> = page_layout_with_analysis;
        let _: CowLayoutFn<pdf_impl::AnalyzedPageLayout> = page_layout_with_analysis_cow;
    }

    #[test]
    fn adversarial_containers_sniff_and_fail_honestly() {
        // A truncated header is still a PDF header: sniff says pdf (the
        // marker is honest about what the bytes open with), and the
        // conversion then fails on the real reason downstream (pdf_oxide's
        // parse), not on a misdetected format.
        assert_eq!(sniff(b"%PDF-1.7"), Some("pdf"));
        let err = convert_err("truncated.pdf", b"%PDF-1.7");
        assert!(matches!(err, DocumentError::Convert(_)), "got {err:?}");
        // a zip that is no document at all: no marker says anything...
        let plain = zip_of(&[("readme.txt", b"hello\n"), ("data/file.bin", b"\x00\x01")]);
        assert_eq!(sniff(&plain), None);
        // ...and named .docx it fails naming the missing part, not a lie
        match convert_err("plain.docx", &plain) {
            DocumentError::Convert(what) => assert!(
                what.contains("word/document.xml"),
                "should name the missing part, got {what:?}"
            ),
            other => panic!("plain zip named .docx surfaced {other:?}"),
        }
        // an OLE container that is no office document (the .msg shape:
        // streams no office spec mandates) names nothing either
        let msg_shaped = ole_with_stream("PropertiesOfStorage");
        assert_eq!(sniff(&msg_shaped), None);
        let err = convert_err("message", &msg_shaped);
        assert!(
            matches!(err, DocumentError::UnknownFormat(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn an_ole_workbook_sniffs_as_its_container_true_name() {
        // sniff reports the same name a conversion would (resolved_name's
        // container-aware Excel case): a Workbook stream inside an OLE
        // container is legacy xls, a ZIP-based one is the xlsx family:
        // sniff and to_markdown cannot disagree about what the bytes are.
        let workbook = ole_with_stream("Workbook");
        assert_eq!(sniff(&workbook), Some("xls"));
        let zip_workbook = zip_of(&[("xl/workbook.xml", b"<workbook/>")]);
        assert_eq!(sniff(&zip_workbook), Some("xlsx"));
        // resolution works even when the parse of junk BIFF bytes cannot:
        // named .xlsx, the OLE container still picks the Excel kind, and
        // the failure is anydoc's honest "not a readable workbook": never
        // a misdetected format (the mislabeled-extension doctrine).
        let err = convert_err("workbook.xlsx", &workbook);
        assert!(matches!(err, DocumentError::Convert(_)), "got {err:?}");
    }

    // --- the .msg lane: sniffing, conversion, geometry, refusals ---------

    use crate::msg_impl::fixtures::{
        MS_OXRTFCP_EXAMPLE_1, MsgBuilder, mela_stream, sever_stream_chain,
    };

    fn message_with_plain_body(text: &str) -> Vec<u8> {
        MsgBuilder::new()
            .string(0x0037, "Quarterly & <numbers>")
            .string(0x0C1A, "Alice & Bob")
            .string(0x5D01, "alice@example.com")
            .string(0x0E04, "Bob <bob@example.com>")
            .string(0x0E03, "Carol")
            .time(0x0039, 134_411_343_950_000_000)
            .string(0x1000, text)
            .build()
    }

    #[test]
    fn a_message_sniffs_and_converts_end_to_end() {
        let bytes = message_with_plain_body("Hello, world.");
        assert_eq!(sniff(&bytes), Some("msg"));
        assert_eq!(Kind::from_name("msg"), Some(Kind::Msg));
        assert_eq!(Kind::from_name("MSG"), Some(Kind::Msg));

        let markdown = to_markdown(bytes.clone(), None, None, Backend::Auto, None).unwrap();
        assert_eq!(markdown.format, "msg");
        assert!(
            markdown.output.contains("# Quarterly & <numbers>"),
            "{}",
            markdown.output
        );
        assert!(
            markdown
                .output
                .contains("**From:** Alice & Bob <alice@example.com>"),
            "{}",
            markdown.output
        );
        assert!(markdown.output.contains("**To:** Bob <bob@example.com>"));
        assert!(markdown.output.contains("**Cc:** Carol"));
        assert!(markdown.output.contains("**Date:** 2026-12-07T16:26:35Z"));
        assert!(markdown.output.contains("\n---\n"), "{}", markdown.output);
        assert!(markdown.output.contains("Hello, world."));

        let text = to_text(bytes, Some("message.msg"), None, Backend::Auto, None).unwrap();
        assert_eq!(text.format, "msg");
        assert!(text.output.contains("Quarterly & <numbers>"));
        assert!(text.output.contains("Alice & Bob"));
        assert!(text.output.contains("alice@example.com"));
        assert!(text.output.contains("bob@example.com"));
        assert!(text.output.contains("Hello, world."));
    }

    #[test]
    fn the_message_header_keeps_literals_while_only_the_body_takes_anydoc_unescaping() {
        // The header's `&amp;` and `\` are the message's own text and must
        // survive `to_text`; an anydoc body is entity-escaped and must be
        // unescaped there. One call proves both header/body text policies.
        let rtf = b"{\\rtf1\\ansi Tom & Jerry\\par Line one\\line Line two}";
        let bytes = MsgBuilder::new()
            .string(0x0037, r"Q&amp;A \ path \*literal\*")
            .binary(0x1009, &mela_stream(rtf))
            .build();
        let markdown = to_markdown(bytes.clone(), None, None, Backend::Auto, None).unwrap();
        assert!(
            markdown.output.contains(r"Q&amp;A \ path \*literal\*"),
            "{}",
            markdown.output
        );
        let text = to_text(bytes, None, None, Backend::Auto, None).unwrap();
        assert!(
            text.output.contains(r"Q&amp;A \ path \*literal\*"),
            "{}",
            text.output
        );
        assert!(text.output.contains("Tom & Jerry"), "{}", text.output);
        assert!(
            text.output.contains("Line one\nLine two"),
            "{}",
            text.output
        );
    }

    #[test]
    fn message_bodies_convert_on_all_three_paths() {
        // HTML
        let html = MsgBuilder::new()
            .binary(0x1013, b"<h1>HTML heading</h1><p>from html</p>")
            .build();
        let markdown = to_markdown(html.clone(), None, None, Backend::Auto, None).unwrap();
        assert!(markdown.output.contains("HTML heading"));
        assert!(markdown.output.contains("from html"));
        let text = to_text(html, None, None, Backend::Auto, None).unwrap();
        assert!(text.output.contains("HTML heading"));

        // Compressed RTF, through the published LZFu vector.
        let rtf = MsgBuilder::new()
            .binary(0x1009, MS_OXRTFCP_EXAMPLE_1)
            .build();
        let markdown = to_markdown(rtf.clone(), None, None, Backend::Auto, None).unwrap();
        assert!(
            markdown.output.contains("hello world"),
            "{}",
            markdown.output
        );
        let text = to_text(rtf, None, None, Backend::Auto, None).unwrap();
        assert!(text.output.contains("hello world"), "{}", text.output);

        // Plain text.
        let plain = MsgBuilder::new().string(0x1000, "from plain").build();
        let markdown = to_markdown(plain.clone(), None, None, Backend::Auto, None).unwrap();
        assert!(markdown.output.contains("from plain"));
        let text = to_text(plain, None, None, Backend::Auto, None).unwrap();
        assert!(text.output.contains("from plain"));
    }

    #[test]
    fn html_msg_bodies_with_legacy_meta_charset_decode_once_without_mojibake() {
        let cp1252_html = "<html><head>\
            <meta http-equiv=\"Content-Type\" content=\"text/html; charset=windows-1252\">\
            </head><body><p>café naïve</p></body></html>";
        let (cp1252_bytes, _, had_unmapped) = encoding_rs::WINDOWS_1252.encode(cp1252_html);
        assert!(!had_unmapped);
        let cp1252_msg = MsgBuilder::new()
            .integer(0x3FDE, 1252)
            .binary(0x1013, &cp1252_bytes)
            .build();

        let markdown = to_markdown(cp1252_msg.clone(), None, None, Backend::Auto, None).unwrap();
        assert_eq!(markdown.output.trim(), "café naïve");
        let text = to_text(cp1252_msg.clone(), None, None, Backend::Auto, None).unwrap();
        assert_eq!(text.output.trim(), "café naïve");
        let report = document_structure(
            cp1252_msg,
            None,
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        let StructurePayload::Msg(message) = report.payload else {
            panic!("expected MsgStructure");
        };
        assert_eq!(message.body_html.as_deref(), Some(cp1252_html));

        let sjis_html = "<html><head><meta charset=\"shift_jis\"></head>\
            <body><p>日本語テスト</p></body></html>";
        let (sjis_bytes, _, had_unmapped) = encoding_rs::SHIFT_JIS.encode(sjis_html);
        assert!(!had_unmapped);
        let sjis_msg = MsgBuilder::new()
            .integer(0x3FDE, 932)
            .binary(0x1013, &sjis_bytes)
            .build();

        let markdown = to_markdown(sjis_msg.clone(), None, None, Backend::Auto, None).unwrap();
        assert_eq!(markdown.output.trim(), "日本語テスト");
        let text = to_text(sjis_msg.clone(), None, None, Backend::Auto, None).unwrap();
        assert_eq!(text.output.trim(), "日本語テスト");
        let report = document_structure(
            sjis_msg,
            None,
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        let StructurePayload::Msg(message) = report.payload else {
            panic!("expected MsgStructure");
        };
        assert_eq!(message.body_html.as_deref(), Some(sjis_html));
    }

    #[test]
    fn cp1252_and_shift_jis_bodies_convert_end_to_end() {
        let cp1252 = MsgBuilder::new()
            .integer(0x3FFD, 1252)
            .string8(0x1000, b"caf\xe9")
            .build();
        let markdown = to_markdown(cp1252.clone(), None, None, Backend::Auto, None).unwrap();
        assert!(markdown.output.contains("café"), "{}", markdown.output);
        let text = to_text(cp1252, None, None, Backend::Auto, None).unwrap();
        assert!(text.output.contains("café"));

        let shift_jis = MsgBuilder::new()
            .integer(0x3FFD, 932)
            .string8(0x1000, b"\x93\xfa\x96\x7b")
            .build();
        let markdown = to_markdown(shift_jis.clone(), None, None, Backend::Auto, None).unwrap();
        assert!(markdown.output.contains("日本"), "{}", markdown.output);
        let text = to_text(shift_jis, None, None, Backend::Auto, None).unwrap();
        assert!(text.output.contains("日本"));
    }

    #[test]
    fn a_message_never_misclassifies_an_office_ole_container() {
        for name in [
            "WordDocument",
            "Workbook",
            "PowerPoint Document",
            "EncryptedPackage",
        ] {
            let ole = ole_with_stream(name);
            assert_ne!(sniff(&ole), Some("msg"), "{name}");
            assert!(!crate::msg_impl::is_msg_ole(&ole), "{name}");
        }
    }

    #[test]
    fn ole_directory_guard_refuses_amplified_fat_on_sniff_and_anydoc_conversion() {
        let assert_neutral_ole_guard = |result: Result<Converted, DocumentError>, label: &str| {
            let Err(DocumentError::Convert(msg)) = result else {
                panic!("{label}: expected DocumentError::Convert, got {result:?}");
            };
            assert!(
                msg.starts_with("OLE pre-open guard: "),
                "{label}: expected neutral OLE pre-open guard prefix, got {msg:?}"
            );
            assert!(
                !msg.contains("anydoc:") && !msg.contains("Outlook .msg") && !msg.contains("MAPI"),
                "{label}: guard message must not blame anydoc or .msg/MAPI, got {msg:?}"
            );
        };

        let mut crafted = include_bytes!("../tests/legacy_corpus/t.doc").to_vec();
        // Patch num_fat_sectors (CFB header bytes 44..48) past the file's
        // sector count so the pre-open OLE directory guard rejects it.
        crafted[44..48].copy_from_slice(&10_000u32.to_le_bytes());

        assert_eq!(sniff(&crafted), None);
        assert_neutral_ole_guard(
            to_markdown(crafted.clone(), None, Some("doc"), Backend::Auto, None),
            "amplified FAT explicit format=doc",
        );
        assert_neutral_ole_guard(
            to_markdown(
                crafted.clone(),
                Some("crafted.doc"),
                None,
                Backend::Auto,
                None,
            ),
            "amplified FAT extension fallback",
        );
        assert_neutral_ole_guard(
            to_text(crafted, Some("crafted.doc"), None, Backend::Auto, None),
            "amplified FAT to_text extension fallback",
        );

        let valid_doc = include_bytes!("../tests/legacy_corpus/t.doc");
        for prefix_len in [600usize, 900usize] {
            let truncated = valid_doc[..prefix_len].to_vec();
            assert_eq!(sniff(&truncated), None);
            assert_neutral_ole_guard(
                to_markdown(truncated.clone(), None, Some("doc"), Backend::Auto, None),
                &format!("truncated {prefix_len}-byte .doc explicit format=doc"),
            );
            assert_neutral_ole_guard(
                to_markdown(
                    truncated.clone(),
                    Some("truncated.doc"),
                    None,
                    Backend::Auto,
                    None,
                ),
                &format!("truncated {prefix_len}-byte .doc extension fallback"),
            );
            assert_neutral_ole_guard(
                to_text(truncated, Some("truncated.doc"), None, Backend::Auto, None),
                &format!("truncated {prefix_len}-byte .doc to_text extension fallback"),
            );
        }

        let mut bad_version = valid_doc.to_vec();
        // Patch CFB major version (header bytes 26..28) to unsupported version 5.
        bad_version[26..28].copy_from_slice(&5u16.to_le_bytes());
        assert_eq!(sniff(&bad_version), None);
        assert_neutral_ole_guard(
            to_markdown(bad_version.clone(), None, Some("doc"), Backend::Auto, None),
            "unsupported CFB major version explicit format=doc",
        );
        assert_neutral_ole_guard(
            to_markdown(
                bad_version,
                Some("bad-version.doc"),
                None,
                Backend::Auto,
                None,
            ),
            "unsupported CFB major version extension fallback",
        );
    }

    #[test]
    fn a_message_geometry_is_single_flow_none_and_content_sniffs_meter() {
        let bytes = message_with_plain_body("body");
        let options = ConvertOptions::default();
        assert_eq!(
            page_geometry(bytes.clone(), None, None, Backend::Auto, &options).unwrap(),
            vec![None]
        );
        // The explicit name is the binding's zero-read door: it resolves
        // without the bytes at all.
        assert!(is_no_geometry_format("msg"));
        assert_eq!(
            page_geometry(Vec::new(), None, Some("msg"), Backend::Auto, &options).unwrap(),
            vec![None]
        );
        // The other single-flow surfaces answer their one entry too.
        let layout = page_layout(bytes.clone(), None, None, Backend::Auto, None, &options).unwrap();
        assert_eq!(layout.len(), 1);
        assert!(layout[0].geometry.is_none());
        assert!(
            layout[0].spans.is_empty() && layout[0].lines.is_empty() && layout[0].images.is_empty()
        );
        let tables = page_tables(bytes.clone(), None, None, Backend::Auto, None, &options).unwrap();
        assert_eq!(tables.len(), 1);
        assert!(tables[0].tables.is_empty());
        let images = page_images(
            bytes.clone(),
            None,
            None,
            Backend::Auto,
            None,
            &options,
            pdf_impl::ImageDecode::None,
            None,
        )
        .unwrap();
        assert_eq!(images.len(), 1);
        assert!(images[0].images.is_empty());
        let chars =
            page_text_chars(bytes.clone(), None, None, Backend::Auto, None, &options).unwrap();
        assert_eq!(chars.len(), 1);
        assert!(chars[0].chars.is_empty());

        // A content-resolved .msg (no explicit format=) is metered at the
        // 32 MiB default on the geometry surface: it shares the OLE header
        // with the office containers, so the "no engine runs" row is not a
        // licence to read it at the 512 MiB backstop.
        const BACKSTOP: usize = 512 * 1024 * 1024;
        assert_eq!(
            provisional_geometry_read_ceiling(&bytes, None, None, Backend::Auto, BACKSTOP),
            DEFAULT_ANYDOC_INPUT_LIMIT
        );
        assert_eq!(
            provisional_read_ceiling(&bytes, None, None, Backend::Auto, BACKSTOP),
            DEFAULT_ANYDOC_INPUT_LIMIT
        );
    }

    #[test]
    fn a_message_refuses_forced_backends_and_pdf_lane_parameters() {
        let bytes = b"anything".to_vec();
        for backend in [Backend::Oxide, Backend::Anydoc] {
            let err = to_markdown(bytes.clone(), None, Some("msg"), backend, None).unwrap_err();
            assert!(
                matches!(err, DocumentError::UnsupportedBackend { format: "msg", .. }),
                "{backend:?}: {err:?}"
            );
        }
        assert!(matches!(
            to_markdown(
                bytes.clone(),
                None,
                Some("msg"),
                Backend::Auto,
                Some(vec![0])
            ),
            Err(DocumentError::Pages(_))
        ));
        let password = ConvertOptions {
            password: Some("secret"),
            ..Default::default()
        };
        let err = to_markdown_with(
            bytes.clone(),
            None,
            Some("msg"),
            Backend::Auto,
            None,
            password,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("password= applies to PDF"),
            "{err}"
        );
        let tags = vec!["nav".to_string()];
        let excluded = ConvertOptions {
            exclude_tags: Some(&tags),
            ..Default::default()
        };
        let err =
            to_markdown_with(bytes, None, Some("msg"), Backend::Auto, None, excluded).unwrap_err();
        assert!(
            err.to_string().contains("exclude_tags= applies to HTML"),
            "{err}"
        );
    }

    #[test]
    fn an_over_ceiling_message_is_refused_before_parsing() {
        let oversized = vec![0u8; DEFAULT_ANYDOC_INPUT_LIMIT + 1];
        let err = to_markdown(oversized, None, Some("msg"), Backend::Auto, None).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("msg engine lane's input ceiling"), "{text}");
        assert!(text.contains("32.0 MiB"), "{text}");
    }

    #[test]
    fn a_message_structure_reports_its_metadata_through_every_entry_point() {
        let bytes = message_with_plain_body("body");
        assert_eq!(
            probe_structure_capability(&bytes, None, Some("msg"), Backend::Auto).unwrap(),
            Some(Kind::Msg)
        );
        assert_eq!(
            probe_structure_capability(&bytes, None, None, Backend::Auto).unwrap(),
            Some(Kind::Msg),
            "the content marker resolves the \".msg\" row"
        );
        let report = document_structure(
            bytes.clone(),
            None,
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, "msg");
        let StructurePayload::Msg(message) = report.payload else {
            panic!("the msg row serves MsgStructure");
        };
        assert_eq!(message.subject.as_deref(), Some("Quarterly & <numbers>"));
        assert_eq!(message.body_format, "plain");
        assert_eq!(message.body_text.as_deref(), Some("body"));
        // The explicit name and the path-hint spelling reach the same row.
        for (format, hint) in [(Some("msg"), None), (None, Some("message.msg"))] {
            let report = document_structure(
                bytes.clone(),
                hint,
                format,
                Backend::Auto,
                &StructureOptions::default(),
            )
            .unwrap();
            assert!(matches!(report.payload, StructurePayload::Msg(_)));
        }
        assert!(matches!(
            structure_engine(Kind::Msg, Backend::Auto, b""),
            Ok(StructureLane::Msg)
        ));
    }

    #[test]
    fn a_message_structure_refuses_a_forced_backend_like_conversion() {
        for backend in [Backend::Oxide, Backend::Anydoc] {
            let mine = structure_engine(Kind::Msg, backend, b"").unwrap_err();
            assert_eq!(
                mine.to_string(),
                engine_for(Kind::Msg, backend).unwrap_err().to_string()
            );
            let err = document_structure(
                message_with_plain_body("body"),
                None,
                Some("msg"),
                backend,
                &StructureOptions::default(),
            )
            .unwrap_err();
            assert!(
                matches!(err, DocumentError::UnsupportedBackend { .. }),
                "{err:?}"
            );
        }
    }

    #[test]
    fn the_message_structure_lane_meters_and_refuses_xlsx_only_cell_cap() {
        let bytes = message_with_plain_body("body");
        let limit = bytes.len() - 1;
        let err = document_structure(
            bytes.clone(),
            None,
            Some("msg"),
            Backend::Auto,
            &StructureOptions::default().with_max_bytes(limit),
        )
        .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("input ceiling"), "{text}");
        assert!(
            text.contains(&format!("msg engine lane's input ceiling is {limit} bytes")),
            "{text}"
        );

        // `max_cell_chars` serves xlsx only; on msg it refuses before engine work.
        let err = document_structure(
            bytes,
            None,
            Some("msg"),
            Backend::Auto,
            &StructureOptions::default().with_max_cell_chars(10),
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "max_cell_chars serves xlsx only: the resolved format is msg"
        );
    }

    #[test]
    fn a_message_conversion_never_reads_an_attachment_payload() {
        let marker = b"ATTACHMENT-PAYLOAD-MARKER";
        let mut payload = marker.to_vec();
        payload.resize(8192, 0xAB);
        let mut attachment = MsgBuilder::object();
        attachment.binary(0x3701, &payload);
        let mut bytes = MsgBuilder::new()
            .string(0x1000, "body text")
            .attachment(0, attachment)
            .build();
        assert!(sever_stream_chain(&mut bytes, marker));
        let markdown = to_markdown(bytes.clone(), None, None, Backend::Auto, None).unwrap();
        assert!(markdown.output.contains("body text"));
        let text = to_text(bytes, None, None, Backend::Auto, None).unwrap();
        assert!(text.output.contains("body text"));
        assert!(!text.output.contains("ATTACHMENT-PAYLOAD-MARKER"));
    }

    #[test]
    fn read_bounded_exactly_at_ceiling_is_accepted() {
        use std::io::Cursor;
        let (bytes, over) =
            super::read_bounded_into(Cursor::new(vec![7u8; 200]), Vec::new(), 200).unwrap();
        assert_eq!(bytes.len(), 200);
        assert!(!over);
    }

    #[test]
    fn read_bounded_one_past_ceiling_is_flagged() {
        use std::io::Cursor;
        let (_, over) =
            super::read_bounded_into(Cursor::new(vec![7u8; 201]), Vec::new(), 200).unwrap();
        assert!(over);
    }

    #[test]
    fn read_bounded_infinite_stream_uses_bounded_geometric_growth() {
        use std::io::Read as _;
        // io::repeat is infinite; bounded geometric growth must stop at
        // ceiling + 1 and never allocate past ceiling + 1.
        let r: std::io::Repeat = std::io::repeat(0u8);
        let (bytes, over) =
            super::read_bounded_into(r.take(u64::MAX), Vec::new(), 1_000_000).unwrap();
        assert!(over);
        assert_eq!(bytes.len(), 1_000_001);
        assert!(
            bytes.capacity() <= 1_000_000 + 1,
            "capacity {} overshot ceiling + 1",
            bytes.capacity()
        );
    }

    #[test]
    fn read_bounded_empty_reader_returns_empty() {
        use std::io::Cursor;
        let (bytes, over) =
            super::read_bounded_into(Cursor::new(Vec::<u8>::new()), Vec::new(), 200).unwrap();
        assert!(bytes.is_empty());
        assert!(!over);
    }

    #[test]
    fn read_bounded_continues_from_a_prefix() {
        use std::io::Cursor;
        // buf already holds 3 bytes (a "prefix"); reader adds 2 more; ceiling 10.
        let (bytes, over) =
            super::read_bounded_into(Cursor::new(vec![9u8; 2]), vec![1u8, 2, 3], 10).unwrap();
        assert_eq!(bytes, vec![1, 2, 3, 9, 9]);
        assert!(!over);
    }

    const PROVISIONAL_FALLBACK: usize = 512 * 1024 * 1024;

    #[test]
    fn provisional_csv_prefix_picks_the_metered_ceiling() {
        // Two comma lines: the CSV heuristic routes to the anydoc lane.
        let prefix = b"unit,status\na,ok\nb,ok\n";
        let c = provisional_read_ceiling(
            prefix,
            Some("data.csv"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        );
        assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
    }

    #[test]
    fn provisional_pdf_prefix_stays_unmetered() {
        let c = provisional_read_ceiling(
            b"%PDF-1.4\n...",
            Some("x.pdf"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        );
        assert_eq!(c, PROVISIONAL_FALLBACK);
    }

    #[test]
    fn provisional_html_prefix_meters() {
        // The HTML lane amplifies at a measured ~23x input (a 48 MiB doctype
        // HTML peaked at 1118 MiB): it meters like anydoc/office_oxide, and
        // the fallback is the pdf lane's alone.
        let c = provisional_read_ceiling(
            b"<!doctype html><html><body>\n<h1>t</h1>\n",
            Some("x.html"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        );
        assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
    }

    // --- the geometry surface's own read metering and pre-read probe
    // --- (the conversion table's ceiling metered lanes this surface
    // --- never runs; the §6 law keys the geometry table) ----------------

    #[test]
    fn the_geometry_ceiling_meters_the_office_and_message_rows() {
        // office row: the amplifying lane — the 32 MiB default. Both
        // resolution paths: an explicit format= (the bytes never
        // consulted) and the name-hint fallback (the bytes carry no
        // positive marker).
        assert_eq!(
            provisional_geometry_read_ceiling(
                b"\x00\x01",
                None,
                Some("docx"),
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT
        );
        assert_eq!(
            provisional_geometry_read_ceiling(
                b"\x00\x01",
                Some("a.docx"),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT
        );
        // the pdf row: no default ceiling (pdf_oxide's own limits govern)
        assert_eq!(
            provisional_geometry_read_ceiling(
                b"%PDF-1.4\n...",
                Some("x.pdf"),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            PROVISIONAL_FALLBACK
        );
        // the no-geometry row: no engine runs, no default ceiling — the
        // parity case the conversion table's ceiling broke (a 40 MiB html
        // answered [None] on data= and refused on path=). `.msg` is that
        // row's exception: it shares the OLE header with the office
        // containers, so a content-resolved or name-hinted message meters
        // exactly as the conversion lane does.
        for (bytes, hint) in [
            (&b"<!doctype html><html><body>\n<h1>t</h1>\n"[..], "x.html"),
            (b"unit,status\na,ok\n", "x.csv"),
            (b"{\\rtf1\\ansi x}", "x.rtf"),
        ] {
            assert_eq!(
                provisional_geometry_read_ceiling(
                    bytes,
                    Some(hint),
                    None,
                    Backend::Auto,
                    PROVISIONAL_FALLBACK,
                ),
                PROVISIONAL_FALLBACK,
                "{hint}"
            );
        }
        // ZIP-based no-geometry rows (ODT/ODS/ODP/EPUB) whose central
        // directory lies past the sniff prefix stay unmetered on geometry
        // across every backend (preserving `path=`/`data=` parity), while the
        // conversion spine keeps metering all ZIP containers at 32 MiB and
        // `.pdf`-renamed ZIP containers stay metered on both spines.
        let truncated_zip = b"PK\x03\x04\x14\x00\x00\x00truncated";
        for hint in ["a.odt", "a.ods", "a.odp", "a.epub"] {
            for backend in [Backend::Auto, Backend::Oxide, Backend::Anydoc] {
                assert_eq!(
                    provisional_geometry_read_ceiling(
                        truncated_zip,
                        Some(hint),
                        None,
                        backend,
                        PROVISIONAL_FALLBACK,
                    ),
                    PROVISIONAL_FALLBACK,
                    "geometry ceiling must stay unmetered for truncated ZIP {hint} under {backend:?}"
                );
            }
            assert_eq!(
                provisional_read_ceiling(
                    truncated_zip,
                    Some(hint),
                    None,
                    Backend::Auto,
                    PROVISIONAL_FALLBACK,
                ),
                DEFAULT_ANYDOC_INPUT_LIMIT,
                "conversion ceiling must still meter truncated ZIP {hint}"
            );
            // OLE containers cannot be ODT/ODS/ODP/EPUB and stay metered on
            // geometry even under those extensions.
            assert_eq!(
                provisional_geometry_read_ceiling(
                    b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1truncated",
                    Some(hint),
                    None,
                    Backend::Auto,
                    PROVISIONAL_FALLBACK,
                ),
                DEFAULT_ANYDOC_INPUT_LIMIT,
                "geometry ceiling must meter OLE container named {hint}"
            );
        }
        assert_eq!(
            provisional_read_ceiling(
                truncated_zip,
                Some("a.pdf"),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT,
            "conversion ceiling must meter truncated ZIP named a.pdf"
        );
        assert_eq!(
            provisional_geometry_read_ceiling(
                truncated_zip,
                Some("a.pdf"),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT,
            "geometry ceiling must meter truncated ZIP named a.pdf"
        );
        assert_eq!(
            provisional_geometry_read_ceiling(
                b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
                Some("a.msg"),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT
        );
        // unresolvable: meters — the safe direction (the office leg's
        // post-read default still binds if the full bytes resolve there)
        assert_eq!(
            provisional_geometry_read_ceiling(
                b"\x00\x01\x02",
                Some("blob.bin"),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT
        );
        // and the office row meters under anydoc too (the refusal would
        // fire pre-read at the binding; the ceiling stays consistent)
        assert_eq!(
            provisional_geometry_read_ceiling(
                b"PK\x03\x04",
                Some("a.xlsx"),
                None,
                Backend::Anydoc,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT
        );
    }

    #[test]
    fn the_geometry_probe_refuses_the_served_rows_and_defers_the_unresolvable() {
        // resolved to a served row under anydoc: the refusal, naming the
        // container the bytes are
        let err = probe_geometry_capability(b"%PDF-1.4\n", Some("x.pdf"), None, Backend::Anydoc)
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot serve the declared page-box geometry"),
            "{err:?}"
        );
        let docx = write_docx_bytes();
        let err =
            probe_geometry_capability(&docx, Some("a.docx"), None, Backend::Anydoc).unwrap_err();
        assert!(err.to_string().contains("for docx"), "{err:?}");
        // An extension-only ZIP prefix is not yet a resolved DOCX: its
        // directory may be beyond the probe and change the answer.
        assert_eq!(
            probe_geometry_capability(b"PK\x03\x04", Some("a.docx"), None, Backend::Anydoc)
                .unwrap(),
            None
        );
        // resolved to the no-geometry row under anydoc: no refusal
        assert_eq!(
            probe_geometry_capability(
                b"<!doctype html><html><body>",
                Some("x.html"),
                None,
                Backend::Anydoc,
            )
            .unwrap(),
            Some(Kind::Html)
        );
        // auto/oxide refuse nothing on any row
        assert_eq!(
            probe_geometry_capability(b"%PDF-1.4\n", Some("x.pdf"), None, Backend::Auto).unwrap(),
            Some(Kind::Pdf)
        );
        // unresolvable: Ok(None) — the refusal defers to the core's
        // authoritative resolve (§6's resolve-first clause)
        assert_eq!(
            probe_geometry_capability(b"garbage", None, None, Backend::Anydoc).unwrap(),
            None
        );
        // an explicit format= decides without the bytes at all
        let err =
            probe_geometry_capability(b"garbage", None, Some("pdf"), Backend::Anydoc).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot serve the declared page-box geometry"),
            "{err:?}"
        );
    }

    #[test]
    fn the_no_geometry_door_predicate_is_the_tables_row_not_a_second_spelling() {
        for name in [
            "html", "csv", "tsv", "rtf", "epub", "odt", "ods", "odp", "msg",
        ] {
            assert!(is_no_geometry_format(name), "{name}");
        }
        for name in ["pdf", "docx", "xlsx", "pptx", "doc", "xls", "ppt"] {
            assert!(!is_no_geometry_format(name), "{name}");
        }
        // an unknown name is simply not on the row (resolve rejects it
        // later, its own refusal)
        assert!(!is_no_geometry_format("flib"));
    }

    #[test]
    fn provisional_html_prefix_meters_by_content_not_name() {
        // Content beats name: an html-named csv is metered; a csv-named html
        // is metered too — the lane guess reads the prefix's markers.
        let c = provisional_read_ceiling(
            b"<!doctype html><html><body>\n<h1>t</h1>\n",
            Some("x.csv"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        );
        assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
    }

    #[test]
    fn provisional_pdf_named_csv_is_metered_by_content() {
        // Content beats name: a .pdf-named CSV must still get the metered ceiling.
        let prefix = b"unit,status\na,ok\nb,ok\n";
        let c = provisional_read_ceiling(
            prefix,
            Some("x.pdf"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        );
        assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
    }

    #[test]
    fn provisional_unresolvable_prefix_errs_toward_the_metered_ceiling() {
        // A ZIP local-file header with no central directory cannot be resolved
        // from the prefix, and neither a metered nor an unmetered lane can be
        // told: the read errs SAFE at the metered ceiling, never the fallback.
        // Content that stays unresolvable is refused by resolve() anyway; an
        // extensionless metered file behind a content-blind leader must not
        // buy the fallback (a 64 KiB leader would else defeat read metering).
        let c = provisional_read_ceiling(
            b"PK\x03\x04\x14\x00",
            None,
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        );
        assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
    }

    #[test]
    fn provisional_positively_unmetered_prefix_keeps_the_fallback() {
        // The fallback is reserved for prefixes that POSITIVELY resolve to an
        // unmetered lane (pdf) — here by name hint over pdf content.
        let c = provisional_read_ceiling(
            b"%PDF-1.4\n",
            Some("x.pdf"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        );
        assert_eq!(c, PROVISIONAL_FALLBACK);
    }

    #[test]
    fn provisional_partial_last_line_does_not_skew_csv() {
        // A prefix cut mid-line must not miscount; only complete lines are fed.
        let prefix = b"a,b\nc,d\ne,"; // last line incomplete
        let c = provisional_read_ceiling(
            prefix,
            Some("f.csv"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        );
        assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT); // still CSV from the two complete lines
    }

    #[test]
    fn read_bounded_usize_max_ceiling_does_not_overflow() {
        use std::io::Cursor;
        const CHUNK: usize = 64 * 1024;
        // The pub reader must be sound at extreme ceilings (`ceiling + 1`
        // would overflow) and must not pre-allocate `ceiling` on small reads.
        let (bytes, over) =
            super::read_bounded_into(Cursor::new(vec![0u8; 10]), Vec::new(), usize::MAX).unwrap();
        assert_eq!(bytes.len(), 10);
        assert!(!over);
        assert!(
            bytes.capacity() <= CHUNK,
            "tiny read with usize::MAX ceiling over-allocated: cap={}",
            bytes.capacity()
        );

        let (bytes, over) =
            super::read_bounded_into(Cursor::new(vec![1u8; 32]), Vec::new(), 512 * 1024 * 1024)
                .unwrap();
        assert_eq!(bytes.len(), 32);
        assert!(!over);
        assert!(
            bytes.capacity() <= CHUNK,
            "tiny read with 512 MiB ceiling over-allocated: cap={}",
            bytes.capacity()
        );
    }

    #[test]
    fn read_bounded_reuses_spare_capacity_across_short_reads() {
        const CHUNK: usize = 64 * 1024;
        struct ShortReader {
            remaining: usize,
            step: usize,
        }
        impl std::io::Read for ShortReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.remaining == 0 {
                    return Ok(0);
                }
                let n = self.remaining.min(self.step).min(buf.len());
                buf[..n].fill(0x5A);
                self.remaining -= n;
                Ok(n)
            }
        }
        let (bytes, over) = super::read_bounded_into(
            ShortReader {
                remaining: 500,
                step: 100,
            },
            Vec::new(),
            1_000_000,
        )
        .unwrap();
        assert!(!over);
        assert_eq!(bytes.len(), 500);
        assert!(bytes.iter().all(|&b| b == 0x5A));
        assert_eq!(
            bytes.capacity(),
            CHUNK,
            "short reads must reuse spare capacity without extra reservations"
        );
    }

    #[test]
    fn read_bounded_prefilled_buffer_exact_and_excess_capacity() {
        use std::io::Cursor;
        const PREFIX_LEN: usize = 64 * 1024;

        // Exact-capacity pre-filled prefix grows cleanly and caps at ceiling + 1.
        let mut exact_prefix = vec![b'a'; PREFIX_LEN];
        exact_prefix.shrink_to_fit();
        assert_eq!(exact_prefix.capacity(), PREFIX_LEN);
        let ceiling = 256 * 1024;
        let (bytes, over) =
            super::read_bounded_into(Cursor::new(vec![b'b'; ceiling]), exact_prefix, ceiling)
                .unwrap();
        assert!(over);
        assert_eq!(bytes.len(), ceiling + 1);
        assert!(bytes[..PREFIX_LEN].iter().all(|&b| b == b'a'));
        assert!(bytes[PREFIX_LEN..].iter().all(|&b| b == b'b'));
        assert!(
            bytes.capacity() <= ceiling + 1,
            "power-of-two ceiling snapped capacity {} past ceiling + 1",
            bytes.capacity()
        );

        // Excess-capacity pre-filled prefix consumes existing spare capacity
        // without reallocating.
        let mut excess_prefix = Vec::with_capacity(200_000);
        excess_prefix.resize(PREFIX_LEN, b'c');
        let (bytes, over) =
            super::read_bounded_into(Cursor::new(vec![b'd'; 10_000]), excess_prefix, 1_000_000)
                .unwrap();
        assert!(!over);
        assert_eq!(bytes.len(), PREFIX_LEN + 10_000);
        assert_eq!(bytes.capacity(), 200_000);
    }

    #[test]
    fn read_bounded_zero_and_boundary_ceilings() {
        use std::io::{Cursor, Read as _};

        // ceiling == 0: empty reader accepted, 1-byte reader flagged.
        let (bytes, over) =
            super::read_bounded_into(Cursor::new(Vec::<u8>::new()), Vec::new(), 0).unwrap();
        assert!(!over);
        assert!(bytes.is_empty());

        let (bytes, over) =
            super::read_bounded_into(Cursor::new(vec![42u8]), Vec::new(), 0).unwrap();
        assert!(over);
        assert_eq!(bytes, vec![42u8]);

        // Exact ceiling and one-past-ceiling starting from a non-empty prefix.
        let (bytes, over) =
            super::read_bounded_into(Cursor::new(vec![9u8; 7]), vec![1u8, 2, 3], 10).unwrap();
        assert!(!over);
        assert_eq!(bytes.len(), 10);

        let (bytes, over) =
            super::read_bounded_into(Cursor::new(vec![9u8; 8]), vec![1u8, 2, 3], 10).unwrap();
        assert!(over);
        assert_eq!(bytes.len(), 11);

        // Power-of-two ceiling with infinite stream lands at ceiling + 1 with
        // no overshoot past max_cap.
        let pow2 = 256 * 1024;
        let (bytes, over) =
            super::read_bounded_into(std::io::repeat(0u8).take(u64::MAX), Vec::new(), pow2)
                .unwrap();
        assert!(over);
        assert_eq!(bytes.len(), pow2 + 1);
        assert_eq!(bytes.capacity(), pow2 + 1);
    }

    #[test]
    fn read_bounded_retries_after_interrupted_error() {
        struct InterruptOnceReader {
            interrupted: bool,
            payload: &'static [u8],
            pos: usize,
        }
        impl std::io::Read for InterruptOnceReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "interrupted read",
                    ));
                }
                let rem = &self.payload[self.pos..];
                let n = rem.len().min(buf.len());
                buf[..n].copy_from_slice(&rem[..n]);
                self.pos += n;
                Ok(n)
            }
        }
        let (bytes, over) = super::read_bounded_into(
            InterruptOnceReader {
                interrupted: false,
                payload: b"after-eintr",
                pos: 0,
            },
            b"pre-".to_vec(),
            1024,
        )
        .unwrap();
        assert!(!over);
        assert_eq!(bytes, b"pre-after-eintr");
    }

    #[test]
    fn looks_like_csv_respects_64kib_utf8_prefix_and_truncation_edges() {
        const PREFIX: usize = super::SNIFF_PREFIX_BYTES;

        // 2-, 3-, and 4-byte UTF-8 scalars straddling byte 65,536 at every
        // possible split offset must trim the artificial cut cleanly.
        for ch in ["é", "€", "😀"] {
            let char_bytes = ch.as_bytes();
            assert!(char_bytes.len() >= 2);
            for inside in 1..char_bytes.len() {
                let mut data = b"a,b\nc,d\ne,".to_vec();
                let pad = PREFIX - inside - data.len();
                data.extend(std::iter::repeat_n(b'x', pad));
                data.extend_from_slice(char_bytes);
                data.extend_from_slice(b"\nf,g\n");
                assert!(data.len() > PREFIX);
                assert_eq!(
                    sniff(&data),
                    Some("csv"),
                    "UTF-8 char {ch:?} with {inside} byte(s) before 64 KiB boundary must still sniff as CSV"
                );
            }
        }

        // Invalid UTF-8 immediately before byte 65,536 must be rejected.
        let mut invalid_before_cut = b"a,b\nc,d\ne,".to_vec();
        invalid_before_cut.resize(PREFIX - 1, b'x');
        invalid_before_cut.push(0xFF);
        invalid_before_cut.extend_from_slice(b"tail\nf,g\n");
        assert_eq!(sniff(&invalid_before_cut), None);

        // Truncated multi-byte UTF-8 sequence at true EOF (len == 64 KiB,
        // not truncated) must still be rejected.
        let mut truncated_at_eof = b"a,b\nc,d\ne,".to_vec();
        truncated_at_eof.resize(PREFIX - 1, b'x');
        truncated_at_eof.push(0xC3); // incomplete 2-byte lead at true EOF
        assert_eq!(truncated_at_eof.len(), PREFIX);
        assert_eq!(sniff(&truncated_at_eof), None);

        // Truncated trailing row at the 64 KiB boundary after >= 2 complete
        // rows: complete rows decide, so a partial trailing row missing a
        // delimiter never poisons a valid CSV, while an inconsistent complete
        // prefix still rejects.
        let mut valid_with_truncated_tail = Vec::new();
        for _ in 0..3 {
            valid_with_truncated_tail.extend_from_slice(b"col1,");
            valid_with_truncated_tail.extend(std::iter::repeat_n(b'a', 20 * 1024));
            valid_with_truncated_tail.extend_from_slice(b",col3\n");
        }
        // 4th row crosses 64 KiB before its first comma appears.
        valid_with_truncated_tail.extend(std::iter::repeat_n(b'z', 10 * 1024));
        valid_with_truncated_tail.extend_from_slice(b",mid,end\n");
        assert!(valid_with_truncated_tail.len() > PREFIX);
        assert_eq!(sniff(&valid_with_truncated_tail), Some("csv"));

        let mut inconsistent_complete_prefix = b"a,b\nc,d,e\n".to_vec();
        inconsistent_complete_prefix.extend(std::iter::repeat_n(b'x', PREFIX));
        assert_eq!(sniff(&inconsistent_complete_prefix), None);

        // Multi-MiB valid CSV (accepted) and multi-MiB plain text (rejected).
        let big_csv = b"unit,status,region\nT-101,healthy,us-east\n".repeat(60_000);
        assert!(big_csv.len() > 2 * 1024 * 1024);
        assert_eq!(sniff(&big_csv), Some("csv"));

        let big_prose =
            b"This is plain text without consistent delimiters across lines.\nAnother line with a comma, right here.\n"
                .repeat(25_000);
        assert!(big_prose.len() > 2 * 1024 * 1024);
        assert_eq!(sniff(&big_prose), None);

        // Wide-row CSV (< 2 complete lines in 64 KiB): falls back to the
        // untrimmed 64 KiB prefix and still resolves CSV.
        let mut wide_row = b"unit,status\na,".to_vec();
        wide_row.extend(std::iter::repeat_n(b'x', 80 * 1024));
        assert_eq!(sniff(&wide_row), Some("csv"));

        // Prefix-local delimiter agreement: trailing non-CSV lines past 64 KiB
        // do not overturn an unambiguous >=2-row complete prefix.
        let mut later_non_csv = b"a,b\nc,d\n".to_vec();
        later_non_csv.extend(std::iter::repeat_n(b'x', 70 * 1024));
        later_non_csv.extend_from_slice(b"\nz\n");
        assert!(later_non_csv.len() > PREFIX);
        assert_eq!(sniff(&later_non_csv), Some("csv"));

        // Invalid UTF-8 strictly past byte 65,536 is outside the bounded
        // prefix and is not scanned.
        let mut invalid_after_cut = b"a,b\nc,d\n".to_vec();
        invalid_after_cut.resize(PREFIX, b'x');
        invalid_after_cut.extend_from_slice(&[0xFF, 0xFE, b'\n']);
        assert!(invalid_after_cut.len() > PREFIX);
        assert_eq!(sniff(&invalid_after_cut), Some("csv"));
    }

    #[test]
    fn provisional_trimmed_head_metered_overrides_unmetered_prefix_fallback() {
        // Full prefix has a delimiter-less trailing partial row, so it falls
        // back to `.pdf` (unmetered); the newline-trimmed head (`a,b\nc,d\n`)
        // positively resolves CSV (metered) and must win.
        let prefix = b"a,b\nc,d\ne";
        assert_eq!(sniff(prefix), None);
        assert_eq!(sniff(b"a,b\nc,d\n"), Some("csv"));
        let c = provisional_read_ceiling(
            prefix,
            Some("x.pdf"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        );
        assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
    }

    #[test]
    fn provisional_container_signatures_meter_before_extension_fallback() {
        // ZIP and OLE2 prefixes whose identifying directories lie past 64 KiB
        // cannot be classified by `sniff()` alone, yet must stay on the 32 MiB
        // metered lane across both tables even when named `.pdf` or `.html`.
        for (label, prefix) in [
            ("zip", &b"PK\x03\x04\x14\x00\x00\x00truncated"[..]),
            ("ole", &b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1truncated"[..]),
        ] {
            assert_eq!(
                sniff(prefix),
                None,
                "{label} prefix must leave authoritative sniff() unchanged"
            );
            assert_eq!(
                provisional_read_ceiling(
                    prefix,
                    Some("x.pdf"),
                    None,
                    Backend::Auto,
                    PROVISIONAL_FALLBACK,
                ),
                DEFAULT_ANYDOC_INPUT_LIMIT,
                "conversion ceiling must meter {label} container named .pdf"
            );
            for hint in ["x.pdf", "x.html"] {
                assert_eq!(
                    provisional_geometry_read_ceiling(
                        prefix,
                        Some(hint),
                        None,
                        Backend::Auto,
                        PROVISIONAL_FALLBACK,
                    ),
                    DEFAULT_ANYDOC_INPUT_LIMIT,
                    "geometry ceiling must meter {label} container named {hint}"
                );
            }
            // Explicit `format="pdf"` still overrides content sniffing.
            assert_eq!(
                provisional_read_ceiling(
                    prefix,
                    Some("x.pdf"),
                    Some("pdf"),
                    Backend::Auto,
                    PROVISIONAL_FALLBACK,
                ),
                PROVISIONAL_FALLBACK,
                "explicit format=pdf must still override {label} container signature"
            );
        }
    }

    #[test]
    fn provisional_long_row_csv_is_metered_from_untrimmed_prefix() {
        // A CSV whose second row is wider than the prefix, with no trailing
        // newline: trimming to complete lines leaves one line (not CSV), so the
        // metering must come from the UNTRIMMED prefix, which sees both rows.
        let mut prefix = b"unit,status\na,".to_vec();
        prefix.extend(std::iter::repeat_n(b'x', 80 * 1024));
        let c = provisional_read_ceiling(&prefix, None, None, Backend::Auto, PROVISIONAL_FALLBACK);
        assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
    }

    #[test]
    fn provisional_long_row_csv_named_pdf_stays_metered() {
        // Long-row CSV with a `.pdf` name hint: trimming to the last newline
        // leaves only the header line (not CSV), which falls back to `.pdf`
        // (unmetered), while the full prefix resolves CSV (metered). The
        // metered resolution must win over the unmetered fallback.
        let mut prefix = b"unit,status\na,".to_vec();
        prefix.extend(std::iter::repeat_n(b'x', 80 * 1024));
        let c = provisional_read_ceiling(
            &prefix,
            Some("x.pdf"),
            None,
            Backend::Auto,
            PROVISIONAL_FALLBACK,
        );
        assert_eq!(c, DEFAULT_ANYDOC_INPUT_LIMIT);
    }

    #[test]
    fn provisional_office_zip_with_embedded_newline_stays_metered_across_both_tables() {
        // A valid DOCX ZIP whose stored XML contains `\n` before the central
        // directory: the newline-trimmed `head` loses the EOCD and fails ZIP
        // sniffing (falling back to `.pdf` / `.html`), while the full `prefix`
        // positively resolves DOCX. Both provisional ceiling functions must
        // keep the metered ceiling.
        let docx = zip_of(&[
            (
                "[Content_Types].xml",
                b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>",
            ),
            (
                "_rels/.rels",
                b"<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>",
            ),
            ("word/document.xml", b"<w:document/>"),
        ]);
        let nl = docx
            .iter()
            .rposition(|&b| b == b'\n')
            .expect("fixture must contain a newline before EOCD");
        assert_eq!(sniff(&docx[..=nl]), None);
        assert_eq!(sniff(&docx), Some("docx"));

        assert_eq!(
            provisional_read_ceiling(
                &docx,
                Some("x.pdf"),
                None,
                Backend::Auto,
                PROVISIONAL_FALLBACK,
            ),
            DEFAULT_ANYDOC_INPUT_LIMIT
        );
        for hint in ["x.pdf", "x.html", "x.csv", "x.odt"] {
            assert_eq!(
                provisional_geometry_read_ceiling(
                    &docx,
                    Some(hint),
                    None,
                    Backend::Auto,
                    PROVISIONAL_FALLBACK,
                ),
                DEFAULT_ANYDOC_INPUT_LIMIT,
                "geometry ceiling must stay metered for DOCX named {hint}"
            );
            assert_eq!(
                provisional_geometry_read_ceiling(
                    &docx,
                    Some(hint),
                    None,
                    Backend::Anydoc,
                    PROVISIONAL_FALLBACK,
                ),
                DEFAULT_ANYDOC_INPUT_LIMIT,
                "geometry ceiling under anydoc must stay metered for DOCX named {hint}"
            );
        }
    }

    // --- the oxide lane's decompression audit: the container shapes it
    // must pass and refuse, at fixture scale. The gigabyte bombs are
    // pinned end-to-end through the wheel in
    // tests/test_documents_resource_bounds.py; these pin the parse and
    // refusal logic itself on hand-built containers.

    /// A minimal OPC-shaped zip: local headers, data, central directory,
    /// EOCD, every offset and size honest unless `declare` overrides a
    /// part's declared uncompressed size in the directory (the size-lie
    /// shape). A method-8 part carries its content deflate-compressed (the
    /// reader's method 8), anything else stored.
    fn zip_container(parts: &[(&str, u16, &[u8], Option<u32>)]) -> Vec<u8> {
        use std::io::Write as _;

        let mut out = Vec::new();
        let mut records: Vec<(u32, String, u16, u32, u32)> = Vec::new();
        for (name, method, content, _declare) in parts {
            let (data, csize, actual) = match *method {
                8 => {
                    let mut encoder = flate2::write::DeflateEncoder::new(
                        Vec::new(),
                        flate2::Compression::default(),
                    );
                    encoder.write_all(content).unwrap();
                    let data = encoder.finish().unwrap();
                    let len = data.len() as u32;
                    (data, len, len)
                }
                _ => {
                    let len = content.len() as u32;
                    (content.to_vec(), len, len)
                }
            };
            records.push((out.len() as u32, name.to_string(), *method, csize, actual));
            out.extend_from_slice(&ZIP_LOCAL_HEADER_SIG);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&csize.to_le_bytes());
            out.extend_from_slice(&actual.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&data);
        }
        let cd_offset = out.len() as u32;
        for (offset, name, method, csize, actual) in &records {
            let declared = declare_of(parts, name).unwrap_or(*actual);
            out.extend_from_slice(&ZIP_CENTRAL_SIG);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&csize.to_le_bytes());
            out.extend_from_slice(&declared.to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&offset.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
        }
        let cd_size = out.len() as u32 - cd_offset;
        out.extend_from_slice(&ZIP_EOCD_SIG);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(records.len() as u16).to_le_bytes());
        out.extend_from_slice(&(records.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// The `declare` override of the named part (the builder's own table,
    /// keyed by name so the central-directory loop above can stay a flat
    /// walk).
    fn declare_of(parts: &[(&str, u16, &[u8], Option<u32>)], name: &str) -> Option<u32> {
        parts
            .iter()
            .find(|(part, ..)| *part == name)
            .and_then(|(.., declare)| *declare)
    }

    #[test]
    fn oxide_audit_passes_a_legit_container() {
        // A docx-shaped container at fixture scale: stored meta parts and
        // a deflated document part, every size honest. Both audit stages
        // must clear it (the Python corpus pins the end-to-end convert on
        // the engines' own bytes).
        let mut document = b"<w:document><w:body><w:p><w:r><w:t>Quarterly Review</w:t>".to_vec();
        document.extend(std::iter::repeat_n(b'x', 64 * 1024));
        document.extend_from_slice(b"</w:t></w:r></w:p></w:body></w:document>");
        let container = zip_container(&[
            ("[Content_Types].xml", 0, b"<Types/>".as_slice(), None),
            ("_rels/.rels", 0, b"<Relationships/>".as_slice(), None),
            ("word/document.xml", 8, &document, None),
        ]);
        assert!(audit_oxide_container(&container).is_ok());
    }

    #[test]
    fn oxide_audit_refuses_a_multi_part_bomb_on_declared_sizes() {
        // Two parts declaring 300 MiB each: both are under office_oxide
        // 0.1.17's 512 MiB per-part cap and 2 GiB package-wide account, so
        // tors's stricter 512 MiB total ceiling catches the container. The
        // declared pass refuses without inflating a byte, naming the part
        // that breaches, the sum, and the ceiling's own number.
        let tiny = b"<w:document/>";
        let container = zip_container(&[
            ("word/document.xml", 0, tiny, Some(300 * 1024 * 1024)),
            ("word/header1.xml", 0, tiny, Some(300 * 1024 * 1024)),
        ]);
        let Err(DocumentError::Convert(what)) = audit_oxide_container(&container) else {
            panic!("the multi-part bomb must be refused");
        };
        assert!(what.contains("decompression limit exceeded"), "{what}");
        assert!(what.contains("536870912"), "{what}");
        assert!(what.contains("word/header1.xml"), "{what}");
    }

    #[test]
    fn oxide_audit_counts_the_inflated_bytes_exactly() {
        // The actual pass's number is the inflated count (the reader's own
        // take discipline, mirrored): a deflated part counts its content
        // length, a stored one its span.
        let mut content = Vec::new();
        for _ in 0..6_000 {
            content.extend_from_slice(b"<w:t>quarterly</w:t>");
        }
        let container = zip_container(&[("word/document.xml", 8, &content, None)]);
        let parts = zip_parts(&container).unwrap().unwrap();
        assert_eq!(parts.len(), 1);
        let count = part_inflated_bytes(&container, &parts[0], u64::MAX).unwrap();
        assert_eq!(count, content.len() as u64);
        let stored = zip_container(&[("word/document.xml", 0, &content, None)]);
        let parts = zip_parts(&stored).unwrap().unwrap();
        assert_eq!(
            part_inflated_bytes(&stored, &parts[0], u64::MAX).unwrap(),
            content.len() as u64
        );
    }

    #[test]
    fn oxide_audit_inflates_only_one_byte_past_the_remaining_budget() {
        // The per-part inflate stops at `remaining + 1` bytes: that one byte
        // is what lets the audit refuse, and reading further only burns CPU
        // on a container already known to be over the ceiling. The stored
        // path stays O(1) whatever the budget (`span.len()`), because a
        // stored part's size is its span, not an inflate to perform.
        let mut content = Vec::new();
        for _ in 0..6_000 {
            content.extend_from_slice(b"<w:t>quarterly</w:t>");
        }
        let container = zip_container(&[("word/document.xml", 8, &content, None)]);
        let parts = zip_parts(&container).unwrap().unwrap();
        assert_eq!(
            part_inflated_bytes(&container, &parts[0], 1024).unwrap(),
            1025,
            "a deflated part counts at most `remaining + 1` bytes"
        );
        assert_eq!(
            part_inflated_bytes(&container, &parts[0], 0).unwrap(),
            1,
            "a spent budget still proves the breach with one byte"
        );
        assert_eq!(
            part_inflated_bytes(&container, &parts[0], content.len() as u64 + 7).unwrap(),
            content.len() as u64,
            "a budget the part fits in returns the part's own size"
        );
        let stored = zip_container(&[("word/document.xml", 0, &content, None)]);
        let parts = zip_parts(&stored).unwrap().unwrap();
        assert_eq!(
            part_inflated_bytes(&stored, &parts[0], 0).unwrap(),
            content.len() as u64,
            "a stored part's count is its span, whatever the budget"
        );
    }

    #[test]
    fn oxide_audit_refuses_past_the_ceiling_with_the_remaining_budget_spent() {
        // Fixture-scale ceilings drive the real two-stage audit over real
        // containers: a first part that spends the whole ceiling leaves the
        // second one no budget, and the outer refusal is the same message a
        // part inflating past a healthy budget produces. The empty part case
        // is the boundary: nothing more inflates, so the container is not
        // refused for inflation (the engine's own missing-part error is what
        // such a container meets next).
        const CEILING: u64 = 64 * 1024;
        let filler = b"x".repeat(CEILING as usize);
        let document = b"<w:document/>".as_slice();
        let container = zip_container(&[
            ("word/header1.xml", 8, &filler, Some(4)),
            ("word/document.xml", 8, document, Some(4)),
        ]);
        let Err(DocumentError::Convert(what)) = audit_oxide_container_within(&container, CEILING)
        else {
            panic!("a part past a spent budget must be refused");
        };
        assert!(
            what.contains("the container's parts inflate past"),
            "{what}"
        );
        assert!(what.contains(&format!("{CEILING}-byte ceiling")), "{what}");
        assert!(what.contains("declared sizes sum to only 8"), "{what}");

        let empty_part = zip_container(&[
            ("word/header1.xml", 8, &filler, Some(4)),
            ("word/document.xml", 8, b"".as_slice(), Some(0)),
        ]);
        assert!(audit_oxide_container_within(&empty_part, CEILING).is_ok());
    }

    #[test]
    fn oxide_audit_refuses_a_method_it_cannot_bound() {
        // An entry whose compression method the audit cannot inflate is a
        // reader error today; the audit refuses it up front with the same
        // outcome and the method named, rather than passing an unbounded
        // part on to the engine.
        let container = zip_container(&[("word/document.xml", 99, b"x", None)]);
        let Err(DocumentError::Convert(what)) = audit_oxide_container(&container) else {
            panic!("an unboundable method must be refused");
        };
        assert!(what.contains("compression method 99"), "{what}");
    }

    #[test]
    fn oxide_audit_skips_non_zip_bytes_and_refuses_unresolvable_ones() {
        // No end-of-directory signature anywhere: not a zip, the reader's
        // own error path stands (OLE bytes take the same skip through the
        // container check). An end-of-directory signature that never
        // resolves to a directory is refused, never skipped: the reader's
        // directory search is more tolerant than the audit's parse, and a
        // container the engine can open while the audit cannot is the
        // evasion shape.
        assert!(audit_oxide_container(b"not a zip at all").is_ok());
        let mut empty_directory = b"PK\x05\x06".to_vec();
        empty_directory.extend_from_slice(&0u16.to_le_bytes()); // disk
        empty_directory.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        empty_directory.extend_from_slice(&1u16.to_le_bytes()); // one entry
        empty_directory.extend_from_slice(&1u16.to_le_bytes());
        empty_directory.extend_from_slice(&0u32.to_le_bytes()); // size
        empty_directory.extend_from_slice(&0u32.to_le_bytes()); // offset
        empty_directory.extend_from_slice(&0u16.to_le_bytes()); // comment
        let Err(DocumentError::Convert(what)) = audit_oxide_container(&empty_directory) else {
            panic!("zip signatures that resolve to nothing must be refused");
        };
        assert!(what.contains("zip directory did not parse"), "{what}");
    }

    // --- the document-structure surface ----------------------------------

    /// The structure surface's docx fixture: a body carrying every pin the
    /// payload needs — a style-outline heading, a direct `outlineLvl="7"`
    /// (the clamp case), a style-carried `numPr` list paragraph, a
    /// numbered heading (numPr + heading: heading wins, the numPr rides),
    /// a tab/br/hidden-run walk paragraph, an external hyperlink, a
    /// 3×3 table with a gridSpan cell and a vMerge Restart/Continue pair,
    /// an inline picture with a declared extent, two sections, and an
    /// unreadable header part.
    fn structure_docx_fixture() -> Vec<u8> {
        structure_docx_fixture_with_header(b"<w:hdr")
    }

    fn structure_docx_fixture_with_header(header: &[u8]) -> Vec<u8> {
        const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
        const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        const WP: &str = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing";
        const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
        const PIC: &str = "http://schemas.openxmlformats.org/drawingml/2006/picture";
        let document = format!(
            "<?xml version=\"1.0\"?>\
<w:document xmlns:w=\"{W}\" xmlns:r=\"{R}\"><w:body>\
<w:p><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr><w:r><w:t>Annual Report</w:t></w:r></w:p>\
<w:p><w:pPr><w:outlineLvl w:val=\"7\"/></w:pPr><w:r><w:t>Deep</w:t></w:r></w:p>\
<w:p><w:pPr><w:pStyle w:val=\"ListPx\"/></w:pPr><w:r><w:t>bulleted through the style</w:t></w:r></w:p>\
<w:p><w:pPr><w:pStyle w:val=\"Heading2\"/><w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"1\"/></w:numPr></w:pPr><w:r><w:t>1. Numbered heading</w:t></w:r></w:p>\
<w:p><w:r><w:t>before</w:t></w:r><w:r><w:br/></w:r><w:r><w:tab/></w:r><w:r><w:t>after</w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t>hidden text</w:t></w:r></w:p>\
<w:p><w:hyperlink r:id=\"rId1\"><w:r><w:t>field handbook</w:t></w:r></w:hyperlink></w:p>\
<w:p><w:r><w:drawing><wp:inline xmlns:wp=\"{WP}\"><wp:extent cx=\"1905000\" cy=\"1270000\"/><wp:docPr descr=\"torque chart\"/><a:graphic xmlns:a=\"{A}\"><a:graphicData><pic:pic xmlns:pic=\"{PIC}\"><pic:blipFill><a:blip r:embed=\"rId5\"/></pic:blipFill></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>\
<w:tbl><w:tblPr><w:tblCaption w:val=\"Units\"/></w:tblPr><w:tblGrid><w:gridCol w:w=\"2000\"/><w:gridCol w:w=\"2000\"/><w:gridCol w:w=\"2000\"/></w:tblGrid>\
<w:tr><w:tc><w:tcPr><w:gridSpan w:val=\"2\"/></w:tcPr><w:p><w:r><w:t>wide</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>third</w:t></w:r></w:p></w:tc></w:tr>\
<w:tr><w:tc><w:tcPr><w:vMerge w:val=\"restart\"/></w:tcPr><w:p><w:r><w:t>span</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>b1</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>c1</w:t></w:r></w:p></w:tc></w:tr>\
<w:tr><w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc><w:tc><w:p><w:r><w:t>b2</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>c2</w:t></w:r></w:p></w:tc></w:tr></w:tbl>\
<w:p><w:pPr><w:sectPr><w:headerReference w:type=\"default\" r:id=\"rId6\"/><w:pgSz w:w=\"12240\" w:h=\"15840\"/></w:sectPr></w:pPr><w:r><w:t>section one ends</w:t></w:r></w:p>\
<w:p><w:r><w:t>second section body</w:t></w:r></w:p>\
</w:body></w:document>"
        );
        let styles = format!(
            "<?xml version=\"1.0\"?>\
<w:styles xmlns:w=\"{W}\">\
<w:style w:type=\"paragraph\" w:styleId=\"Heading1\"><w:name w:val=\"heading 1\"/><w:pPr><w:outlineLvl w:val=\"0\"/></w:pPr></w:style>\
<w:style w:type=\"paragraph\" w:styleId=\"Heading2\"><w:name w:val=\"heading 2\"/><w:pPr><w:outlineLvl w:val=\"1\"/></w:pPr></w:style>\
<w:style w:type=\"paragraph\" w:styleId=\"ListPx\"><w:name w:val=\"List Paragraph\"/><w:pPr><w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"1\"/></w:numPr></w:pPr></w:style>\
</w:styles>"
        );
        let numbering = format!(
            "<?xml version=\"1.0\"?>\
<w:numbering xmlns:w=\"{W}\">\
<w:abstractNum w:abstractNumId=\"0\"><w:lvl w:ilvl=\"0\"><w:numFmt w:val=\"bullet\"/><w:start w:val=\"1\"/></w:lvl></w:abstractNum>\
<w:num w:numId=\"1\"><w:abstractNumId w:val=\"0\"/></w:num></w:numbering>"
        );
        let rels = format!(
            "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/hyperlink\" Target=\"https://handbook.example.com/torque\" TargetMode=\"External\"/>\
<Relationship Id=\"rId5\" Type=\"{R}/image\" Target=\"media/image5.png\"/>\
<Relationship Id=\"rId6\" Type=\"{R}/header\" Target=\"header1.xml\"/>\
<Relationship Id=\"rId3\" Type=\"{R}/styles\" Target=\"styles.xml\"/>\
<Relationship Id=\"rId4\" Type=\"{R}/numbering\" Target=\"numbering.xml\"/>\
</Relationships>"
        );
        let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
</Types>"
            .to_string();
        let root_rels = format!(
            "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"word/document.xml\"/>\
</Relationships>"
        );
        zip_of(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("word/document.xml", document.as_bytes()),
            ("word/styles.xml", styles.as_bytes()),
            ("word/numbering.xml", numbering.as_bytes()),
            ("word/_rels/document.xml.rels", rels.as_bytes()),
            // the image part the rid points at (the ext rides the target
            // path's extension)
            ("word/media/image5.png", b"png-bytes"),
            ("word/header1.xml", header),
        ])
    }

    /// The structure surface's xlsx fixture: three worksheets (visible,
    /// hidden, veryHidden) + one chartsheet, typed cells (number,
    /// string/shared, boolean, error, t="d" date, styled-empty), a
    /// formula with and one without a cached value, a lying declared
    /// dimension, a merged range, an external + an internal hyperlink,
    /// and a global + a sheet-scoped defined name.
    fn structure_xlsx_fixture() -> Vec<u8> {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let workbook = format!(
            "<?xml version=\"1.0\"?>\
<workbook xmlns=\"{M}\" xmlns:r=\"{R}\"><sheets>\
<sheet name=\"Visible\" sheetId=\"1\" r:id=\"rId1\"/>\
<sheet name=\"Hidden\" sheetId=\"2\" state=\"hidden\" r:id=\"rId2\"/>\
<sheet name=\"VeryHidden\" sheetId=\"3\" state=\"veryHidden\" r:id=\"rId3\"/>\
<sheet name=\"ChartTab\" sheetId=\"4\" r:id=\"rId4\"/>\
</sheets><definedNames>\
<definedName name=\"GLOB\">Visible!$A$1</definedName>\
<definedName name=\"SCOPED\" localSheetId=\"0\">Visible!$B$1</definedName>\
</definedNames></workbook>"
        );
        let workbook_rels = format!(
            "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
<Relationship Id=\"rId2\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet2.xml\"/>\
<Relationship Id=\"rId3\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet3.xml\"/>\
<Relationship Id=\"rId4\" Type=\"{R}/chartsheet\" Target=\"chartsheets/chart1.xml\"/>\
<Relationship Id=\"rId5\" Type=\"{R}/sharedStrings\" Target=\"sharedStrings.xml\"/>\
</Relationships>"
        );
        let sheet = format!(
            "<?xml version=\"1.0\"?>\
<worksheet xmlns=\"{M}\" xmlns:r=\"{R}\"><dimension ref=\"A1:C4\"/><sheetData>\
<row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c><c r=\"B1\"><v>3.5</v></c><c r=\"C1\" t=\"b\"><v>1</v></c><c r=\"D1\" s=\"1\"/></row>\
<row r=\"2\"><c r=\"A2\"><f>SUM(B1:B1)</f><v>3.5</v></c><c r=\"B2\" t=\"e\"><v>#REF!</v></c><c r=\"C2\" t=\"d\"><v>2026-01-02</v></c></row>\
<row r=\"4\"><c r=\"D4\" t=\"s\"><v>1</v></c></row>\
<row r=\"5\"><c r=\"A5\"><f>1+1</f></c></row>\
</sheetData><mergeCells count=\"1\"><mergeCell ref=\"A3:B3\"/></mergeCells>\
<hyperlinks><hyperlink ref=\"B1\" r:id=\"rId9\" tooltip=\"the guide\"/><hyperlink ref=\"C1\" location=\"Hidden!A1\"/></hyperlinks></worksheet>"
        );
        let hidden = "<?xml version=\"1.0\"?>\
<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData/></worksheet>"
            .to_string();
        let shared = "<?xml version=\"1.0\"?>\
<sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><si><t>unit label</t></si><si><t>second label</t></si></sst>"
            .to_string();
        let sheet_rels = format!(
            "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId9\" Type=\"{R}/hyperlink\" Target=\"https://handbook.example.com/torque\" TargetMode=\"External\"/>\
</Relationships>"
        );
        let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
</Types>"
            .to_string();
        let root_rels = format!(
            "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
</Relationships>"
        );
        zip_of(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
            ("xl/worksheets/sheet2.xml", hidden.as_bytes()),
            ("xl/worksheets/sheet3.xml", hidden.as_bytes()),
            ("xl/sharedStrings.xml", shared.as_bytes()),
            ("xl/worksheets/_rels/sheet1.xml.rels", sheet_rels.as_bytes()),
        ])
    }

    fn structure_of(name: &str, bytes: &[u8]) -> StructureReport {
        document_structure(
            bytes.to_vec(),
            Some(name),
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap()
    }

    #[test]
    fn the_structure_capability_table_is_total() {
        // Every kind × every backend: the third table's totality, asserted
        // as the function's own shape. Served rows: docx/xlsx (office legs)
        // and html (auto only); everything else refuses on every backend.
        for backend in [Backend::Auto, Backend::Oxide, Backend::Anydoc] {
            match structure_engine(Kind::Docx, backend, b"PK") {
                Ok(StructureLane::Docx) => assert!(backend != Backend::Anydoc),
                Err(DocumentError::Convert(what)) => {
                    assert_eq!(backend, Backend::Anydoc, "docx");
                    assert!(
                        what.contains("cannot serve document_structure for docx"),
                        "{what}"
                    );
                    assert!(what.contains("use backend='auto' or 'oxide'"), "{what}");
                }
                other => panic!("docx x {backend:?}: {other:?}"),
            }
            match structure_engine(Kind::Excel, backend, b"PK") {
                Ok(StructureLane::Xlsx) => assert!(backend != Backend::Anydoc),
                Err(DocumentError::Convert(what)) => {
                    assert_eq!(backend, Backend::Anydoc, "xlsx");
                    assert!(
                        what.contains("cannot serve document_structure for xlsx"),
                        "{what}"
                    );
                }
                other => panic!("xlsx(ZIP) x {backend:?}: {other:?}"),
            }
            // The Excel kind's OLE container: the union refusal on EVERY
            // backend (legacy xls or encrypted xlsx — the seam cannot
            // disambiguate without a full legacy parse).
            match structure_engine(Kind::Excel, backend, &ole_with_stream("Workbook")) {
                Err(DocumentError::Convert(what)) => {
                    assert!(what.contains("cannot serve xls"), "{what}");
                    assert!(what.contains("legacy xls workbook"), "{what}");
                    assert!(what.contains("encrypted xlsx package"), "{what}");
                }
                other => panic!("xlsx(OLE) x {backend:?}: {other:?}"),
            }
            match structure_engine(Kind::Html, backend, b"") {
                Ok(StructureLane::Html) => assert_eq!(backend, Backend::Auto),
                Err(DocumentError::UnsupportedBackend {
                    format,
                    backend: refused,
                }) => {
                    assert_eq!((format, refused), ("html", backend_name(backend)));
                }
                other => panic!("html x {backend:?}: {other:?}"),
            }
            for kind in [Kind::Doc, Kind::Ppt] {
                match structure_engine(kind, backend, b"") {
                    Err(DocumentError::Convert(what)) => {
                        assert!(
                            what.contains("converter-internal IR (no raw layer)"),
                            "{what}"
                        );
                    }
                    other => panic!("{kind:?} x {backend:?}: {other:?}"),
                }
            }
            match structure_engine(Kind::Pptx, backend, b"") {
                Err(DocumentError::Convert(what)) => {
                    assert!(what.contains("raw layer is reachable"), "{what}");
                    assert!(what.contains("not built yet"), "{what}");
                }
                other => panic!("pptx x {backend:?}: {other:?}"),
            }
            match structure_engine(Kind::Msg, backend, b"") {
                Ok(StructureLane::Msg) => assert_eq!(backend, Backend::Auto),
                Err(DocumentError::UnsupportedBackend {
                    format,
                    backend: refused,
                }) => {
                    assert_eq!((format, refused), ("msg", backend_name(backend)));
                }
                other => panic!("msg x {backend:?}: {other:?}"),
            }
            for kind in [
                Kind::Rtf,
                Kind::Odt,
                Kind::Ods,
                Kind::Odp,
                Kind::Epub,
                Kind::Csv,
            ] {
                match structure_engine(kind, backend, b"") {
                    Err(DocumentError::Convert(what)) => {
                        assert!(
                            what.contains(&format!(
                                "no structure surface exists for {}",
                                kind.name()
                            )),
                            "{what}"
                        );
                        // never "unreadable": the format converts fine
                        assert!(what.contains("converts fine"), "{what}");
                    }
                    other => panic!("{kind:?} x {backend:?}: {other:?}"),
                }
            }
            match structure_engine(Kind::Pdf, backend, b"") {
                Err(DocumentError::Convert(what)) => {
                    assert_eq!(
                        what,
                        "document_structure cannot serve pdf: pdf has no structure surface \
                         here — page_layout and page_tables serve PDF pages (spans, lines, \
                         images, per-cell table boxes); document_structure serves the \
                         office/html/msg families' containers"
                    );
                }
                other => panic!("pdf x {backend:?}: {other:?}"),
            }
        }
        // html's forced backends are conversion's own row byte-identical
        // (the pair cannot convert; the structure lane is the same parse).
        for backend in [Backend::Oxide, Backend::Anydoc] {
            let mine = structure_engine(Kind::Html, backend, b"").unwrap_err();
            let conversions = engine_for(Kind::Html, backend).unwrap_err();
            assert_eq!(mine.to_string(), conversions.to_string());
        }
    }

    #[test]
    fn the_structure_refusal_order_is_pinned() {
        // resolve → capability → option validation → engine doors: every
        // option refusal is sequenced after the capability refusal, so a
        // refused format answers with its own message even when the
        // options are nonsense.
        for options in [
            StructureOptions::default().with_max_bytes(0),
            StructureOptions::default().with_max_cell_chars(0),
        ] {
            let err =
                document_structure(b"junk".to_vec(), None, Some("pdf"), Backend::Auto, &options)
                    .unwrap_err();
            assert!(err.to_string().contains("cannot serve pdf"), "{err}");
        }
        // max_bytes=0 alone: the probes' exact string
        let err = document_structure(
            POLLUTED_HTML.as_bytes().to_vec(),
            None,
            Some("html"),
            Backend::Auto,
            &StructureOptions::default().with_max_bytes(0),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "max_bytes must be positive");
        // max_cell_chars=0 alone: the positive-value refusal
        let err = document_structure(
            POLLUTED_HTML.as_bytes().to_vec(),
            None,
            Some("html"),
            Backend::Auto,
            &StructureOptions::default().with_max_cell_chars(0),
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "max_cell_chars must be positive");
        // a positive cell cap on a served non-xlsx row: refused, never
        // silently ignored
        let err = document_structure(
            POLLUTED_HTML.as_bytes().to_vec(),
            None,
            Some("html"),
            Backend::Auto,
            &StructureOptions::default().with_max_cell_chars(64),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("max_cell_chars serves xlsx only"),
            "{err}"
        );
        assert!(err.to_string().contains("html"), "{err}");
        let err = document_structure(
            write_docx_bytes(),
            None,
            Some("docx"),
            Backend::Auto,
            &StructureOptions::default().with_max_cell_chars(64),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("max_cell_chars serves xlsx only"),
            "{err}"
        );
        // (pdf, anydoc): the format-level pdf refusal, never an
        // anydoc-template message
        let err = document_structure(
            b"junk".to_vec(),
            None,
            Some("pdf"),
            Backend::Anydoc,
            &StructureOptions::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("cannot serve pdf"), "{err}");
        assert!(!err.to_string().contains("backend \"anydoc\""), "{err}");
        // an OLE workbook under the Excel kind refuses naming xls — from
        // the probe's own 64 KiB prefix too (the container decision needs
        // only the 8 magic bytes)
        let ole = ole_with_stream("Workbook");
        for backend in [Backend::Auto, Backend::Anydoc] {
            let err = document_structure(
                ole.clone(),
                Some("book.xlsx"),
                None,
                backend,
                &StructureOptions::default(),
            )
            .unwrap_err();
            assert!(err.to_string().contains("cannot serve xls"), "{err}");
        }
        assert!(matches!(
            probe_structure_capability(&ole[..8], Some("book.xlsx"), None, Backend::Auto),
            Err(DocumentError::Convert(_))
        ));
    }

    #[test]
    fn the_structure_probe_refuses_from_the_name_alone() {
        // format= is trusted and never re-sniffed: the pdf refusal fires
        // under the GIL from the NAME alone, before any read (the R7
        // observable's core half; the binding half is the Python no-read
        // pin). The refused anydoc-only families answer from the name too.
        for (format, needle) in [
            ("pdf", "cannot serve pdf"),
            ("odt", "no structure surface exists for odt"),
            ("pptx", "not built yet"),
            ("doc", "converter-internal IR"),
        ] {
            let err = probe_structure_capability(b"", None, Some(format), Backend::Auto)
                .unwrap_err()
                .to_string();
            assert!(err.contains(needle), "{format}: {err}");
        }
        // an unresolvable prefix defers (the core's authoritative resolve
        // is the only truth)
        assert_eq!(
            probe_structure_capability(b"", None, None, Backend::Auto).unwrap(),
            None
        );
        // a served row resolves
        assert_eq!(
            probe_structure_capability(
                POLLUTED_HTML.as_bytes(),
                Some("p.html"),
                None,
                Backend::Auto,
            )
            .unwrap(),
            Some(Kind::Html)
        );
    }

    #[test]
    fn the_structure_lanes_serve_their_formats() {
        // html: the collector's nodes, the nine reachable kinds, no
        // script/style junk node, the link annotation's byte range.
        let report = structure_of("page.html", POLLUTED_HTML.as_bytes());
        assert_eq!(report.format, "html");
        let StructurePayload::Html(html) = report.payload else {
            panic!("html payload expected");
        };
        assert!(!html.entries_truncated);
        let kinds: std::collections::HashSet<&str> = html.nodes.iter().map(|n| n.kind).collect();
        // the reachable kinds this fixture reaches (the closed set of
        // nine is pinned by the payload's own vocabulary and the docs;
        // the junk variants cannot be emitted at all)
        for kind in [
            "heading",
            "paragraph",
            "list",
            "list_item",
            "table",
            "group",
        ] {
            assert!(kinds.contains(&kind), "missing {kind}: {kinds:?}");
        }
        // the Group tree: parents precede children, headings are Group
        // children carrying the label (the heading tree IS the Group
        // hierarchy)
        for (index, node) in html.nodes.iter().enumerate() {
            if let Some(parent) = node.parent {
                assert!((parent as usize) < index, "parent {parent} after {index}");
            }
        }
        let heading = html
            .nodes
            .iter()
            .find(|n| n.kind == "heading" && n.text.as_deref() == Some("Real Heading"))
            .expect("the h1");
        assert_eq!(heading.level, Some(1));
        let group_index = html
            .nodes
            .iter()
            .position(|n| n.kind == "group" && n.label.as_deref() == Some("Real Heading"))
            .expect("the h1's Group");
        assert_eq!(heading.parent, Some(group_index as u32));
        let paragraph = html
            .nodes
            .iter()
            .find(|n| n.kind == "paragraph" && n.annotations.iter().any(|a| a.kind == "link"))
            .expect("the link paragraph");
        assert_eq!(paragraph.kind, "paragraph");
        let link = paragraph
            .annotations
            .iter()
            .find(|a| a.kind == "link")
            .expect("the link annotation");
        assert_eq!(
            link.url.as_deref(),
            Some("https://handbook.example.com/torque")
        );
        assert_eq!(
            paragraph.text.as_deref().unwrap_or_default().as_bytes()
                [link.start as usize..link.end as usize],
            *b"field handbook"
        );
        // the table grid, verbatim cells
        let table = html
            .nodes
            .iter()
            .find(|n| n.kind == "table")
            .expect("the table node");
        let grid = table.grid.as_ref().unwrap();
        assert_eq!((grid.rows, grid.cols), (2, 2));
        assert_eq!(grid.cells[0].content, "Unit");
        assert!(grid.cells[0].is_header);
        assert_eq!(grid.cells[2].content, "T-101");
        assert!(!grid.cells[2].is_header);
        // NO node whose text carries the script/style junk (the F13
        // replacement for the tautological MetadataBlock assertion —
        // RawBlock/MetadataBlock nodes cannot be pushed at all; the junk
        // must not leak either way)
        for node in &html.nodes {
            for junk in ["console.log", "tracking junk", "color: red", "Page Title"] {
                assert!(
                    !node.text.as_deref().unwrap_or("").contains(junk),
                    "junk leaked into node {}",
                    node.id
                );
            }
        }
    }

    #[test]
    fn the_html_lane_is_lenient_and_fragment_resolving() {
        // Malformed html parses with the conversion lane's own recovery —
        // the structure IS the conversion lane's parse (F28: one parse,
        // one collector, by construction).
        let malformed = b"<html><body><h1>unclosed heading<p>text</body>";
        let report = structure_of("mess.html", malformed);
        let StructurePayload::Html(html) = report.payload else {
            panic!("html payload expected");
        };
        assert!(
            html.nodes.iter().any(|n| n.kind == "heading"
                && n.text.as_deref().unwrap_or("").contains("unclosed heading"))
        );
        // A fragment without a name is NOT content-resolvable (the pinned
        // looks_like_html policy); with format="html" it is served — and
        // binary bytes named html are html5ever-recovered text (F26's
        // honest consequence).
        let fragment = b"<div><p>just a fragment</p></div>";
        let err = document_structure(
            fragment.to_vec(),
            None,
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, DocumentError::UnknownFormat(_)), "{err}");
        let report = document_structure(
            fragment.to_vec(),
            None,
            Some("html"),
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        let StructurePayload::Html(html) = report.payload else {
            panic!("html payload expected");
        };
        assert!(
            html.nodes
                .iter()
                .any(|n| n.text.as_deref() == Some("just a fragment"))
        );
        // Binary bytes named html: the lane's own binary-input refusal
        // (the structure IS the conversion lane's parse, and the
        // conversion lane detects binary data and refuses — the honest
        // consequence of trusted format=, never a fabricated structure
        // of garbage; html5ever's recovered-garbage premise did not
        // survive contact with the lane's binary gate).
        let err = document_structure(
            write_docx_bytes(),
            None,
            Some("html"),
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("html-to-markdown-rs: Invalid input: binary data"),
            "{err}"
        );
        // Non-markup text named html is the lane's own leniency: bare
        // text parses as text (a no-node structure for tagless text is
        // the collector's own answer — the document is refused there, the
        // one shape where `document: None` is honest)
        let report = document_structure(
            b"<p>just a paragraph, no document marker</p>".to_vec(),
            None,
            Some("html"),
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, "html");
        assert!(matches!(report.payload, StructurePayload::Html(_)));
        // format="docx" on pdf bytes: the office leg's own typed parse
        // error (trusted format=, never a re-sniff)
        let err = document_structure(
            two_page_pdf("a", "b"),
            None,
            Some("docx"),
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("office_oxide"), "{err}");
    }

    #[test]
    fn the_docx_structure_payload_is_pinned() {
        let report = structure_of("report.docx", &structure_docx_fixture());
        assert_eq!(report.format, "docx");
        let StructurePayload::Docx(docx) = report.payload else {
            panic!("docx payload expected");
        };
        assert_eq!(docx.sections, 2);
        assert_eq!(docx.section_breaks, [9]);
        assert_eq!(docx.footnotes, 0);
        assert_eq!(docx.comments, 0);
        // the unreadable header part is reported, never skipped silently
        assert_eq!(docx.unreadable_parts.len(), 1);
        assert!(docx.unreadable_parts[0].contains("header1.xml"));
        assert!(!docx.entries_truncated);
        let blocks = &docx.blocks;
        assert_eq!(blocks.len(), 10);
        assert_eq!(blocks[0].section, 0);
        assert_eq!(blocks[9].section, 1);

        // the heading ladder: style outlineLvl → level 1; direct
        // outlineLvl 7 → level clamps to 6 with the raw 7 carried
        assert_eq!(
            (blocks[0].kind, blocks[0].level, blocks[0].outline_level),
            ("heading", Some(1), Some(0))
        );
        assert_eq!(blocks[0].style_id.as_deref(), Some("Heading1"));
        assert_eq!(
            (blocks[1].kind, blocks[1].level, blocks[1].outline_level),
            ("heading", Some(6), Some(7))
        );
        assert_eq!(blocks[1].style_id, None);

        // list membership on the EFFECTIVE properties: the style carries
        // the numPr ("List Paragraph" style)
        assert_eq!(blocks[2].kind, "list_item");
        assert_eq!(blocks[2].num_id, Some(1));
        assert_eq!(blocks[2].ilvl, Some(0));
        assert_eq!(blocks[2].list_format.as_deref(), Some("bullet"));
        assert_eq!(blocks[2].start_number, Some(1));
        assert_eq!(blocks[2].text, "bulleted through the style");

        // a numbered heading: heading wins, the numPr is information
        assert_eq!(blocks[3].kind, "heading");
        assert_eq!(blocks[3].level, Some(2));
        assert_eq!(blocks[3].num_id, Some(1));
        assert_eq!(blocks[3].list_format.as_deref(), Some("bullet"));

        // the block-text walk: br → newline, tab → tab, the hidden run
        // resolved through the style chain and dropped
        assert_eq!(blocks[4].kind, "paragraph");
        assert_eq!(blocks[4].text, "before\n\tafter");
        assert!(!blocks[4].text.contains("hidden text"));

        // the external hyperlink: runs' text, rels-resolved href
        assert_eq!(blocks[5].links.len(), 1);
        assert_eq!(blocks[5].links[0].text, "field handbook");
        assert_eq!(
            blocks[5].links[0].href.as_deref(),
            Some("https://handbook.example.com/torque")
        );
        assert_eq!(blocks[5].links[0].anchor, None);
        assert_eq!(blocks[5].text, "field handbook");

        // the picture: rid, ext from the package map, declared extent
        // ÷ 12700 (1905000 EMU = 150 pt), alt text, inline
        assert_eq!(blocks[6].images.len(), 1);
        let image = &blocks[6].images[0];
        assert_eq!(image.relationship_id, "rId5");
        assert_eq!(image.file_ext.as_deref(), Some("png"));
        assert_eq!(image.description.as_deref(), Some("torque chart"));
        assert_eq!(image.width_pt, Some(150.0));
        assert_eq!(image.height_pt, Some(100.0));
        assert!(image.inline);
        assert!(!image.decorative);

        // the table: grid verbatim, caption = tblCaption, block text ""
        let table = blocks[7].table.as_ref().unwrap();
        assert_eq!(blocks[7].kind, "table");
        assert_eq!(blocks[7].text, "");
        assert_eq!((table.rows, table.cols), (3, 3));
        assert_eq!(table.col_widths_twips, [2000, 2000, 2000]);
        assert_eq!(table.caption.as_deref(), Some("Units"));
        let cells = &table.cells;
        assert_eq!(cells.len(), 8);
        // the gridSpan cell: col 0, col_span 2; the third cell sits at
        // col 2 (the accumulation, the raw layer's grid_starts walk)
        assert_eq!((cells[0].row, cells[0].col, cells[0].col_span), (0, 0, 2));
        assert_eq!(cells[0].text, "wide");
        assert_eq!((cells[1].row, cells[1].col), (0, 2));
        // the vMerge pair: the Restart carries the walked row span; the
        // Continue cell is emitted as its own cell, inside the span
        assert_eq!((cells[2].row, cells[2].col), (1, 0));
        assert_eq!(cells[2].row_span, 2);
        assert_eq!(cells[2].text, "span");
        assert_eq!((cells[5].row, cells[5].col), (2, 0));
        assert_eq!(cells[5].row_span, 1);
        assert_eq!(cells[5].text, "");
        assert_eq!((cells[6].row, cells[6].col), (2, 1));
        assert_eq!(cells[6].text, "b2");
        assert_eq!((cells[7].row, cells[7].col), (2, 2));
        assert_eq!(cells[7].text, "c2");

        // stable anchors
        for (index, block) in blocks.iter().enumerate() {
            assert_eq!(block.index, index);
        }
    }

    // --- the docx table grid: the lazy column-start index, differential
    // --- pins against the eager scan -------------------------------------

    type GridCell = office_oxide::docx::table::TableCell;

    /// One grid cell: the given untrusted `gridSpan` / `vMerge` and no
    /// content (the grid walk's output never depends on cell text for
    /// position or span, so empty cells isolate the geometry).
    fn grid_cell(
        span: Option<u32>,
        merge: Option<office_oxide::docx::table::MergeType>,
    ) -> GridCell {
        let properties = (span.is_some() || merge.is_some()).then(|| {
            office_oxide::docx::table::TableCellProperties {
                grid_span: span,
                vertical_merge: merge,
                ..Default::default()
            }
        });
        GridCell {
            properties,
            content: Vec::new(),
        }
    }

    /// A grid declaring `cols` columns whose rows are (gridSpan, vMerge)
    /// pairs (ragged rows — fewer cells than the grid declares — are the
    /// "missing columns" shape).
    fn grid_table(
        cols: usize,
        rows: &[Vec<(Option<u32>, Option<office_oxide::docx::table::MergeType>)>],
    ) -> office_oxide::docx::table::Table {
        office_oxide::docx::table::Table {
            grid: vec![office_oxide::core::units::Twip(2000); cols],
            rows: rows
                .iter()
                .map(|cells| office_oxide::docx::table::TableRow {
                    properties: None,
                    cells: cells
                        .iter()
                        .map(|(span, merge)| grid_cell(*span, *merge))
                        .collect(),
                })
                .collect(),
            properties: None,
        }
    }

    /// The oracle's own gridSpan clamp — re-derived here, not called from
    /// the code under test, so the two sides cannot drift together.
    fn oracle_grid_span(cell: &GridCell) -> u32 {
        cell.properties
            .as_ref()
            .and_then(|props| props.grid_span)
            .unwrap_or(1)
            .clamp(1, 1_000)
    }

    /// The pre-change `table_structure_budgeted`, verbatim: eager per-row
    /// start columns for every row (visited or not) and a linear
    /// first-match scan for the continuation lookup. The differential
    /// oracle the lazy index + binary-search version must answer for.
    fn table_structure_eager(
        table: &office_oxide::docx::table::Table,
        budget: &mut usize,
        truncated: &mut bool,
    ) -> DocxTable {
        let starts: Vec<Vec<usize>> = table
            .rows
            .iter()
            .map(|row| {
                let mut col = 0usize;
                row.cells
                    .iter()
                    .map(|cell| {
                        let start = col;
                        col = col.saturating_add(oracle_grid_span(cell) as usize);
                        start
                    })
                    .collect()
            })
            .collect();
        let mut cells = Vec::new();
        'outer: for (row_index, row) in table.rows.iter().enumerate() {
            for (cell_index, cell) in row.cells.iter().enumerate() {
                if *budget == 0 {
                    *truncated = true;
                    break 'outer;
                }
                *budget -= 1;
                let col = starts[row_index][cell_index];
                let row_span = match cell
                    .properties
                    .as_ref()
                    .and_then(|props| props.vertical_merge)
                {
                    Some(office_oxide::docx::table::MergeType::Restart) => {
                        let mut span = 1usize;
                        let mut below = row_index + 1;
                        while below < table.rows.len() {
                            let Some(index) = starts[below].iter().position(|&start| start == col)
                            else {
                                break;
                            };
                            let merged = &table.rows[below].cells[index];
                            match merged
                                .properties
                                .as_ref()
                                .and_then(|props| props.vertical_merge)
                            {
                                Some(office_oxide::docx::table::MergeType::Continue) => {
                                    span += 1;
                                    below += 1;
                                }
                                _ => break,
                            }
                        }
                        span
                    }
                    _ => 1,
                };
                cells.push(DocxCell {
                    row: row_index,
                    col,
                    text: docx_prose::block_text(&cell.content, None),
                    row_span,
                    col_span: oracle_grid_span(cell) as usize,
                });
            }
        }
        DocxTable {
            rows: table.rows.len(),
            cols: table.grid.len(),
            col_widths_twips: table.grid.iter().map(|width| width.0).collect(),
            cells,
            caption: table
                .properties
                .as_ref()
                .and_then(|properties| properties.caption.clone()),
        }
    }

    #[test]
    fn the_lazy_column_start_index_matches_the_eager_scan() {
        use office_oxide::docx::table::MergeType;
        let no_merge: Vec<(Option<u32>, Option<MergeType>)> =
            vec![(None, None), (None, None), (None, None)];
        let tables = vec![
            // the empty degenerates: no rows, and rows with no cells
            grid_table(0, &[]),
            grid_table(1, &[vec![], vec![]]),
            // a plain row, no merges
            grid_table(3, std::slice::from_ref(&no_merge)),
            // gridSpan accumulation: the cell after a wide one lands at
            // the accumulated column
            grid_table(
                5,
                &[vec![
                    (Some(2), None),
                    (None, None),
                    (Some(2), None),
                    (None, None),
                ]],
            ),
            // the clamp ceiling: a hostile gridSpan rides at 1000, and
            // the bisect must land mid-row on the wide columns
            grid_table(
                3001,
                &[
                    vec![(Some(1000), None), (None, Some(MergeType::Restart))],
                    vec![
                        (Some(1000), None),
                        (None, Some(MergeType::Continue)),
                        (None, None),
                    ],
                ],
            ),
            grid_table(
                3000,
                &[
                    vec![(Some(u32::MAX), None), (None, Some(MergeType::Restart))],
                    vec![(Some(u32::MAX), None), (None, Some(MergeType::Continue))],
                ],
            ),
            // ragged rows (missing columns) under a merge: the restart
            // at col 0 finds its continuation; a restart past the below
            // row's columns finds nothing
            grid_table(
                3,
                &[
                    vec![
                        (None, Some(MergeType::Restart)),
                        (None, None),
                        (None, Some(MergeType::Restart)),
                    ],
                    vec![(None, Some(MergeType::Continue)), (None, None)],
                ],
            ),
            // A missing continuation column whose bisect lands BETWEEN
            // two present starts must not accept the next cell as a match.
            grid_table(
                4,
                &[
                    vec![(None, None), (None, Some(MergeType::Restart)), (None, None)],
                    vec![
                        (Some(2), None),
                        (None, Some(MergeType::Continue)),
                        (None, None),
                    ],
                ],
            ),
            // adjacent restarts: a Restart directly below a Restart stops
            // the walk (span 1), and two restarts in ONE row stay
            // independent
            grid_table(
                2,
                &[
                    vec![(None, Some(MergeType::Restart)), (None, None)],
                    vec![(None, Some(MergeType::Restart)), (None, None)],
                    vec![(None, Some(MergeType::Continue)), (None, None)],
                ],
            ),
            // a Continue with no Restart above is its own span-1 cell; a
            // restart whose continuation chain breaks on a non-merge cell
            // stops there
            grid_table(
                2,
                &[
                    vec![(None, Some(MergeType::Restart)), (None, None)],
                    vec![(None, Some(MergeType::Continue)), (None, None)],
                    vec![(None, None), (None, Some(MergeType::Continue))],
                    vec![(None, Some(MergeType::Continue)), (None, None)],
                ],
            ),
        ];
        for table in &tables {
            let cell_count: usize = table.rows.iter().map(|row| row.cells.len()).sum();
            // 0 and 1 are the exhaustion boundaries; exact and exact-1
            // bracket the exact fit; the rest pin the unbounded walk.
            let mut budgets = vec![0usize, 1, cell_count, cell_count + 1, usize::MAX];
            if cell_count > 1 {
                budgets.push(cell_count - 1);
            }
            for budget in budgets {
                let (mut eager_budget, mut lazy_budget) = (budget, budget);
                let (mut eager_truncated, mut lazy_truncated) = (false, false);
                let eager = table_structure_eager(table, &mut eager_budget, &mut eager_truncated);
                let lazy = docx_prose::table_structure_budgeted(
                    table,
                    None,
                    &mut lazy_budget,
                    &mut lazy_truncated,
                );
                // Cells first: on the wide-grid cases a whole-`DocxTable`
                // mismatch buries the differing cell under thousands of
                // identical `col_widths_twips`. The whole-struct assert
                // still follows, so the grid metadata stays compared.
                assert_eq!(eager.cells, lazy.cells, "budget {budget} cells");
                assert_eq!(eager, lazy, "budget {budget} grid metadata");
                assert_eq!(eager_budget, lazy_budget, "budget {budget} remainder");
                assert_eq!(eager_truncated, lazy_truncated, "budget {budget} truncated");
            }
        }
    }

    #[test]
    fn the_budgeted_grid_walk_stops_at_zero_and_spends_one_per_cell() {
        use office_oxide::docx::table::MergeType;
        // a 2×2 with a vertical merge: 4 cells, the restart spanning 2
        let table = grid_table(
            2,
            &[
                vec![(None, Some(MergeType::Restart)), (None, None)],
                vec![(None, Some(MergeType::Continue)), (None, None)],
            ],
        );
        let mut budget = 0;
        let mut truncated = false;
        let grid = docx_prose::table_structure_budgeted(&table, None, &mut budget, &mut truncated);
        assert_eq!(grid.cells, []);
        assert!(
            truncated,
            "a non-empty table stopped at budget 0 is truncated"
        );

        let mut budget = 1;
        let mut truncated = false;
        let grid = docx_prose::table_structure_budgeted(&table, None, &mut budget, &mut truncated);
        assert_eq!(grid.cells.len(), 1);
        assert_eq!(
            grid.cells[0],
            DocxCell {
                row: 0,
                col: 0,
                text: String::new(),
                row_span: 2,
                col_span: 1
            }
        );
        assert!(truncated);

        let mut budget = 4;
        let mut truncated = false;
        let grid = docx_prose::table_structure_budgeted(&table, None, &mut budget, &mut truncated);
        assert_eq!(grid.cells.len(), 4);
        assert_eq!(grid.cells[0].row_span, 2);
        assert_eq!(
            grid.cells[2].row_span, 1,
            "the Continue cell is its own span-1 entry"
        );
        assert_eq!(budget, 0);
        assert!(!truncated, "the exact fit is not truncated");
    }

    #[test]
    fn the_xlsx_structure_payload_is_pinned() {
        let report = structure_of("book.xlsx", &structure_xlsx_fixture());
        assert_eq!(report.format, "xlsx");
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(!xlsx.date1904);
        // sheets from the raw layer's own list, kind-filtered: the
        // chartsheet is a name here, never a mislabeled sheet
        assert_eq!(
            xlsx.sheets
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>(),
            ["Visible", "Hidden", "VeryHidden"]
        );
        assert_eq!(xlsx.chartsheets, ["ChartTab"]);
        assert_eq!(
            xlsx.sheets.iter().map(|s| s.state).collect::<Vec<_>>(),
            ["visible", "hidden", "veryHidden"]
        );
        // defined names: verbatim value, the scoped one's sheet resolved
        assert_eq!(xlsx.defined_names.len(), 2);
        assert_eq!(xlsx.defined_names[0].name, "GLOB");
        assert_eq!(xlsx.defined_names[0].value, "Visible!$A$1");
        assert_eq!(xlsx.defined_names[0].local_sheet_id, None);
        assert_eq!(xlsx.defined_names[0].local_sheet_name, None);
        assert_eq!(xlsx.defined_names[1].local_sheet_id, Some(0));
        assert_eq!(
            xlsx.defined_names[1].local_sheet_name.as_deref(),
            Some("Visible")
        );

        let sheet = &xlsx.sheets[0];
        // the used range is COMPUTED from the parsed cells (styled-empty
        // cells included), never the declared dimension: content sits at
        // D4/D1 past the declared A1:C4
        assert_eq!(sheet.used_range.as_deref(), Some("A1:D5"));
        assert_eq!(sheet.declared_dimension.as_deref(), Some("A1:C4"));
        assert_eq!((sheet.max_row, sheet.max_col), (Some(4), Some(3)));
        let cells = &sheet.cells;
        assert_eq!(cells.len(), 9);

        let by_ref = |reference: &str| {
            cells
                .iter()
                .find(|c| c.reference == reference)
                .unwrap_or_else(|| panic!("{reference}"))
        };
        // shared string: dereferenced (bounded at max_cell_chars)
        let a1 = by_ref("A1");
        assert_eq!(a1.kind, "string");
        assert_eq!(a1.value, Some(XlsxScalar::Text("unit label".into())));
        assert_eq!(a1.row, 0);
        assert_eq!(a1.col, 0);
        // typed cells, as the file states them — no coercion
        assert_eq!(by_ref("B1").kind, "number");
        assert_eq!(by_ref("B1").value, Some(XlsxScalar::Number(3.5)));
        assert_eq!(by_ref("C1").kind, "boolean");
        assert_eq!(by_ref("C1").value, Some(XlsxScalar::Bool(true)));
        assert_eq!(by_ref("B2").kind, "error");
        assert_eq!(by_ref("B2").value, Some(XlsxScalar::Text("#REF!".into())));
        // An ISO date cell keeps its date value.
        assert_eq!(by_ref("C2").kind, "date");
        assert_eq!(
            by_ref("C2").value,
            Some(XlsxScalar::Text("2026-01-02".into()))
        );
        // a styled-but-empty cell is present (type empty, value None)
        let d1 = by_ref("D1");
        assert_eq!(d1.kind, "empty");
        assert_eq!(d1.value, None);
        // no stylesheet part: the style index resolves to no provenance
        assert_eq!(d1.raw_serial, None);
        assert_eq!(
            (d1.number_format_id, d1.number_format.as_deref()),
            (None, None)
        );
        // formulas: text and cached value, both labeled
        let a2 = by_ref("A2");
        assert_eq!(a2.formula.as_deref(), Some("SUM(B1:B1)"));
        assert!(a2.has_cached_value);
        assert_eq!(a2.value, Some(XlsxScalar::Number(3.5)));
        // a formula with no cached value
        let a5 = by_ref("A5");
        assert_eq!(a5.formula.as_deref(), Some("1+1"));
        assert!(!a5.has_cached_value);
        assert_eq!(a5.value, None);

        assert_eq!(sheet.merged_cells, ["A3:B3"]);
        assert_eq!(sheet.hyperlinks.len(), 2);
        assert_eq!(sheet.hyperlinks[0].cell_ref, "B1");
        assert_eq!(
            sheet.hyperlinks[0].href.as_deref(),
            Some("https://handbook.example.com/torque")
        );
        assert_eq!(sheet.hyperlinks[0].anchor, None);
        assert_eq!(sheet.hyperlinks[0].tooltip.as_deref(), Some("the guide"));
        assert_eq!(sheet.hyperlinks[1].cell_ref, "C1");
        assert_eq!(sheet.hyperlinks[1].href, None);
        assert_eq!(sheet.hyperlinks[1].anchor.as_deref(), Some("Hidden!A1"));

        // the hidden sheets are present with their states
        assert_eq!(xlsx.sheets[1].used_range, None);
        assert_eq!(
            (xlsx.sheets[1].max_row, xlsx.sheets[1].max_col),
            (None, None)
        );
    }

    /// One worksheet part over `rows`, in the SML namespace.
    fn xlsx_worksheet(rows: &str) -> String {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{rows}</sheetData></worksheet>"
        )
    }

    /// A one-sheet workbook over one worksheet part, and its xlsx payload.
    fn xlsx_payload_of(worksheet: &str) -> XlsxStructure {
        let report = structure_of("book.xlsx", &structure_xlsx_package(&[worksheet], None));
        match report.payload {
            StructurePayload::Xlsx(xlsx) => xlsx,
            _ => panic!("xlsx payload expected"),
        }
    }

    /// A worksheet whose `<c>` elements all omit `r`, on rows 1, 2 and 10.
    fn xlsx_implicit_row_worksheet() -> String {
        xlsx_worksheet(
            "<row r=\"1\"><c t=\"inlineStr\"><is><t>label</t></is></c><c><v>2.5</v></c></row>\
             <row r=\"2\"><c><v>3</v></c></row>\
             <row r=\"10\"><c><v>4</v></c></row>",
        )
    }

    /// [`xlsx_implicit_row_worksheet`] with every `c/@r` written out.
    fn xlsx_explicit_row_worksheet() -> String {
        xlsx_worksheet(
            "<row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>label</t></is></c>\
             <c r=\"B1\"><v>2.5</v></c></row>\
             <row r=\"2\"><c r=\"A2\"><v>3</v></c></row>\
             <row r=\"10\"><c r=\"A10\"><v>4</v></c></row>",
        )
    }

    #[test]
    fn xlsx_implicit_cell_rows_normalize_to_zero_based_coordinates() {
        // No `c/@r` anywhere: the parser substitutes the row element's own
        // 1-based index, which the payload must report as the 0-based row,
        // with the reference spelling the same coordinate.
        let xlsx = xlsx_payload_of(&xlsx_implicit_row_worksheet());
        let sheet = &xlsx.sheets[0];
        assert_eq!(
            sheet
                .cells
                .iter()
                .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
                .collect::<Vec<_>>(),
            [("A1", 0, 0), ("B1", 0, 1), ("A2", 1, 0), ("A10", 9, 0)]
        );
        assert_eq!(sheet.used_range.as_deref(), Some("A1:B10"));
        assert_eq!((sheet.max_row, sheet.max_col), (Some(9), Some(1)));
    }

    #[test]
    fn xlsx_implicit_and_explicit_cell_references_produce_the_same_structure() {
        // The same sheet with every reference spelled out: the payload must
        // be identical, so the normalization adds nothing of its own and
        // survives a parser release that defaults implicit rows to the
        // 0-based coordinate.
        assert_eq!(
            xlsx_payload_of(&xlsx_implicit_row_worksheet()),
            xlsx_payload_of(&xlsx_explicit_row_worksheet())
        );
    }

    #[test]
    fn xlsx_explicit_cell_references_keep_their_own_coordinates() {
        // Explicit `c/@r` references keep their own coordinates on sparse rows,
        // rows without `r` (implied index 1), row indices far past the cell,
        // and cells whose unparseable `r` falls back to the row default. The
        // one exception is the malformed-OOXML shape where an explicit cell
        // sits exactly one row below its enclosing `<row r>` (for example,
        // `<row r="5"><c r="A6">`), which office_oxide 0.1.17 stores
        // identically to an omitted `c/@r`.
        let sheets = [
            (
                "<row r=\"5\"><c r=\"A5\"><v>1</v></c></row>",
                "A5",
                4,
                "A5:A5",
            ),
            ("<row><c r=\"A5\"><v>1</v></c></row>", "A5", 4, "A5:A5"),
            (
                "<row r=\"0\"><c r=\"A5\"><v>1</v></c></row>",
                "A5",
                4,
                "A5:A5",
            ),
            (
                "<row r=\"9999999\"><c r=\"A1\"><v>1</v></c></row>",
                "A1",
                0,
                "A1:A1",
            ),
            (
                "<row r=\"3\"><c r=\"A0\"><v>1</v></c></row>",
                "A3",
                2,
                "A3:A3",
            ),
        ];
        for (rows, reference, row, used_range) in sheets {
            let xlsx = xlsx_payload_of(&xlsx_worksheet(rows));
            let sheet = &xlsx.sheets[0];
            let cells = sheet
                .cells
                .iter()
                .map(|cell| (cell.reference.as_str(), cell.row))
                .collect::<Vec<_>>();
            assert_eq!(cells, [(reference, row)], "{rows}");
            assert_eq!(sheet.used_range.as_deref(), Some(used_range), "{rows}");
        }

        // Known malformed-OOXML collision in office_oxide 0.1.17: `<row r="5"><c r="A6">`
        // parses to `row.index == 5` and `cell.reference.row == 5`, matching an omitted
        // `c/@r`, so it normalizes to row 4 ("A5").
        let collision = xlsx_payload_of(&xlsx_worksheet(
            "<row r=\"5\"><c r=\"A6\"><v>1</v></c></row>",
        ));
        let sheet = &collision.sheets[0];
        assert_eq!(
            sheet
                .cells
                .iter()
                .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
                .collect::<Vec<_>>(),
            [("A5", 4, 0)]
        );
        assert_eq!(sheet.used_range.as_deref(), Some("A5:A5"));
        assert_eq!((sheet.max_row, sheet.max_col), (Some(4), Some(0)));
    }

    #[test]
    fn xlsx_row_index_zero_keeps_cells_at_the_first_row() {
        // `<row r="0">` is not a legal Excel row, but the parser accepts
        // the index as written and defaults its cells to it; the correction
        // must leave those cells at row 0 instead of underflowing below it.
        let xlsx = xlsx_payload_of(&xlsx_worksheet("<row r=\"0\"><c><v>1</v></c></row>"));
        let sheet = &xlsx.sheets[0];
        assert_eq!(
            sheet
                .cells
                .iter()
                .map(|cell| (cell.reference.as_str(), cell.row))
                .collect::<Vec<_>>(),
            [("A1", 0)]
        );
        assert_eq!(sheet.used_range.as_deref(), Some("A1:A1"));
    }

    #[test]
    fn xlsx_mixed_explicit_and_implicit_cells_share_row_coordinates() {
        let xlsx = xlsx_payload_of(&xlsx_worksheet(
            "<row r=\"1\"><c r=\"A1\"><v>1</v></c><c><v>2</v></c></row>\
             <row r=\"2\"><c r=\"A2\"><v>3</v></c><c><v>4</v></c></row>\
             <row><c><v>5</v></c><c r=\"D3\"><v>6</v></c></row>",
        ));
        let sheet = &xlsx.sheets[0];
        assert_eq!(
            sheet
                .cells
                .iter()
                .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
                .collect::<Vec<_>>(),
            [
                ("A1", 0, 0),
                ("B1", 0, 1),
                ("A2", 1, 0),
                ("B2", 1, 1),
                ("A3", 2, 0),
                ("D3", 2, 3),
            ]
        );
        assert_eq!(sheet.used_range.as_deref(), Some("A1:D3"));
        assert_eq!((sheet.max_row, sheet.max_col), (Some(2), Some(3)));
    }

    #[test]
    fn xlsx_fully_implicit_rows_use_sequential_zero_based_coordinates() {
        let xlsx = xlsx_payload_of(&xlsx_worksheet(
            "<row><c><v>1</v></c><c/></row>\
             <row><c><v>2</v></c><c/></row>",
        ));
        let sheet = &xlsx.sheets[0];
        assert_eq!(
            sheet
                .cells
                .iter()
                .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
                .collect::<Vec<_>>(),
            [("A1", 0, 0), ("B1", 0, 1), ("A2", 1, 0), ("B2", 1, 1)]
        );
        assert_eq!(sheet.used_range.as_deref(), Some("A1:B2"));
        assert_eq!((sheet.max_row, sheet.max_col), (Some(1), Some(1)));
    }

    #[test]
    fn xlsx_implicit_cells_cover_sparse_and_last_excel_rows() {
        let sparse = xlsx_payload_of(&xlsx_worksheet("<row r=\"5\"><c><v>10</v></c><c/></row>"));
        let sheet = &sparse.sheets[0];
        assert_eq!(
            sheet
                .cells
                .iter()
                .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
                .collect::<Vec<_>>(),
            [("A5", 4, 0), ("B5", 4, 1)]
        );
        assert_eq!(sheet.cells[0].value, Some(XlsxScalar::Number(10.0)));
        assert_eq!(sheet.cells[1].value, None);
        assert_eq!(sheet.used_range.as_deref(), Some("A5:B5"));
        assert_eq!((sheet.max_row, sheet.max_col), (Some(4), Some(1)));

        let last = xlsx_payload_of(&xlsx_worksheet("<row r=\"1048576\"><c/></row>"));
        let sheet = &last.sheets[0];
        assert_eq!(
            sheet
                .cells
                .iter()
                .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
                .collect::<Vec<_>>(),
            [("A1048576", 1_048_575, 0)]
        );
        assert_eq!(sheet.used_range.as_deref(), Some("A1048576:A1048576"));
        assert_eq!((sheet.max_row, sheet.max_col), (Some(1_048_575), Some(0)));
    }

    #[test]
    fn xlsx_uniform_implicit_shared_formulas_keep_their_relative_rows() {
        let xlsx = xlsx_payload_of(&xlsx_worksheet(
            "<row><c/><c><f t=\"shared\" ref=\"B1:B2\" si=\"0\">A1</f><v>10</v></c></row>\
             <row><c/><c><f t=\"shared\" si=\"0\"/><v>20</v></c></row>",
        ));
        let sheet = &xlsx.sheets[0];
        assert_eq!(
            sheet
                .cells
                .iter()
                .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
                .collect::<Vec<_>>(),
            [("A1", 0, 0), ("B1", 0, 1), ("A2", 1, 0), ("B2", 1, 1)]
        );
        assert_eq!(sheet.cells[1].formula.as_deref(), Some("A1"));
        assert_eq!(sheet.cells[3].formula.as_deref(), Some("A2"));
        assert_eq!(sheet.cells[1].value, Some(XlsxScalar::Number(10.0)));
        assert_eq!(sheet.cells[3].value, Some(XlsxScalar::Number(20.0)));
        assert_eq!(sheet.formulas_dropped, 0);
        assert_eq!(sheet.used_range.as_deref(), Some("A1:B2"));
        assert_eq!((sheet.max_row, sheet.max_col), (Some(1), Some(1)));
    }

    #[test]
    fn xlsx_already_zero_based_implicit_rows_are_not_shifted_again() {
        let worksheet = xlsx_implicit_row_worksheet();
        let zip = structure_xlsx_package(&[&worksheet], None);
        let raw = office_oxide::xlsx::XlsxDocument::from_reader(Cursor::new(&zip))
            .expect("fixture parses cleanly");
        let mut fixed = raw.clone();
        for worksheet in &mut fixed.worksheets {
            for row in &mut worksheet.rows {
                let row_index = row.index;
                for cell in &mut row.cells {
                    cell.reference.row = row_index.saturating_sub(1);
                }
            }
        }
        assert_eq!(structure_xlsx(&raw, None), structure_xlsx(&fixed, None));
    }

    /// Escape text for a worksheet SSt/inline/error value.
    fn xml_text(text: &str) -> String {
        text.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    }

    /// A workbook over caller-built worksheet parts, with an optional
    /// shared-string part (referenced as index 0). Worksheets are named
    /// `Sheet0`, `Sheet1`, … in part order.
    fn structure_xlsx_package(sheets: &[&str], shared: Option<&str>) -> Vec<u8> {
        structure_xlsx_package_with(sheets, shared, None, false)
    }

    /// [`structure_xlsx_package`] with the two parts number-format decoding
    /// needs: an `xl/styles.xml` and the 1904 date-system flag.
    fn structure_xlsx_package_with(
        sheets: &[&str],
        shared: Option<&str>,
        styles: Option<&str>,
        date1904: bool,
    ) -> Vec<u8> {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        let workbook_sheets: String = (0..sheets.len())
            .map(|index| {
                format!(
                    "<sheet name=\"Sheet{index}\" sheetId=\"{}\" r:id=\"rId{}\"/>",
                    index + 1,
                    index + 1
                )
            })
            .collect();
        let workbook_properties = if date1904 {
            "<workbookPr date1904=\"1\"/>"
        } else {
            ""
        };
        let workbook = format!(
            "<?xml version=\"1.0\"?><workbook xmlns=\"{M}\" xmlns:r=\"{R}\">\
             {workbook_properties}<sheets>\
             {workbook_sheets}</sheets><definedNames>\
             <definedName name=\"Fan\">Sheet0!$A$1</definedName></definedNames></workbook>"
        );
        let sheet_rels: String = (0..sheets.len())
            .map(|index| {
                format!(
                    "<Relationship Id=\"rId{}\" Type=\"{R}/worksheet\" \
                     Target=\"worksheets/sheet{index}.xml\"/>",
                    index + 1
                )
            })
            .collect();
        let mut extra_rel_index = sheets.len() + 1;
        let mut shared_rel = String::new();
        if shared.is_some() {
            shared_rel = format!(
                "<Relationship Id=\"rId{extra_rel_index}\" Type=\"{R}/sharedStrings\" \
                 Target=\"sharedStrings.xml\"/>"
            );
            extra_rel_index += 1;
        }
        let styles_rel = if styles.is_some() {
            format!(
                "<Relationship Id=\"rId{extra_rel_index}\" Type=\"{R}/styles\" \
                 Target=\"styles.xml\"/>"
            )
        } else {
            String::new()
        };
        let workbook_rels = format!(
            "<?xml version=\"1.0\"?><Relationships \
             xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
             {sheet_rels}{shared_rel}{styles_rel}</Relationships>"
        );
        let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
</Types>";
        let root_rels = format!(
            "<?xml version=\"1.0\"?><Relationships \
             xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
             <Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
             </Relationships>"
        );
        let mut parts: Vec<(String, Vec<u8>)> = vec![
            (
                "[Content_Types].xml".to_string(),
                content_types.as_bytes().to_vec(),
            ),
            ("_rels/.rels".to_string(), root_rels.as_bytes().to_vec()),
            ("xl/workbook.xml".to_string(), workbook.as_bytes().to_vec()),
            (
                "xl/_rels/workbook.xml.rels".to_string(),
                workbook_rels.as_bytes().to_vec(),
            ),
        ];
        for (index, sheet) in sheets.iter().enumerate() {
            parts.push((
                format!("xl/worksheets/sheet{index}.xml"),
                sheet.as_bytes().to_vec(),
            ));
        }
        if let Some(shared) = shared {
            parts.push((
                "xl/sharedStrings.xml".to_string(),
                shared.as_bytes().to_vec(),
            ));
        }
        if let Some(styles) = styles {
            parts.push(("xl/styles.xml".to_string(), styles.as_bytes().to_vec()));
        }
        let refs: Vec<(&str, &[u8])> = parts
            .iter()
            .map(|(name, body)| (name.as_str(), body.as_slice()))
            .collect();
        zip_of(&refs)
    }

    /// The sheet part for a fan-out workbook: every cell references
    /// shared string 0.
    fn structure_xlsx_fanout_sheet(cells: usize) -> String {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let rows: String = (1..=cells)
            .map(|row| format!("<row r=\"{row}\"><c r=\"A{row}\" t=\"s\"><v>0</v></c></row>"))
            .collect();
        format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{rows}</sheetData>\
             <mergeCells count=\"1\"><mergeCell ref=\"A1:A2\"/></mergeCells></worksheet>"
        )
    }

    /// One shared string as the workbook's SST part.
    fn structure_xlsx_shared_sst(shared: &str) -> String {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        format!(
            "<?xml version=\"1.0\"?><sst xmlns=\"{M}\" count=\"1\" uniqueCount=\"1\">\
             <si><t>{}</t></si></sst>",
            xml_text(shared)
        )
    }

    /// A one-sheet workbook whose `cells` cells all reference one shared
    /// string: the SST fan-out shape.
    fn structure_xlsx_shared_fanout(shared: &str, cells: usize) -> Vec<u8> {
        let sheet = structure_xlsx_fanout_sheet(cells);
        let shared = structure_xlsx_shared_sst(shared);
        structure_xlsx_package(&[&sheet], Some(&shared))
    }

    /// A workbook carrying all three text shapes — shared string (A1),
    /// inline string (A2), error (A3) — so the per-cell cap can be held
    /// across every shape in one pass.
    fn structure_xlsx_text_shapes(shared: &str, inline: &str, error: &str) -> Vec<u8> {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let sheet = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c></row>\
             <row r=\"2\"><c r=\"A2\" t=\"inlineStr\"><is><t>{}</t></is></c></row>\
             <row r=\"3\"><c r=\"A3\" t=\"e\"><v>{}</v></c></row>\
             </sheetData></worksheet>",
            xml_text(inline),
            xml_text(error)
        );
        let shared = structure_xlsx_shared_sst(shared);
        structure_xlsx_package(&[&sheet], Some(&shared))
    }

    #[test]
    fn the_xlsx_cell_text_cap_bounds_every_text_shape_at_codepoint_boundaries() {
        // A 40,000-scalar multi-byte string in all three text shapes: the
        // default 32,768-scalar cap cuts each on a codepoint boundary, and
        // both truncation markers say so.
        let long = "é".repeat(40_000);
        let report = structure_of(
            "text.xlsx",
            &structure_xlsx_text_shapes(&long, &long, &long),
        );
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(xlsx.text_truncated);
        assert!(!xlsx.entries_truncated);
        assert_eq!(xlsx.sheets[0].cells.len(), 3);
        for cell in &xlsx.sheets[0].cells {
            assert!(cell.value_truncated, "{}", cell.reference);
            let Some(XlsxScalar::Text(text)) = &cell.value else {
                panic!("{} is not text", cell.reference);
            };
            assert_eq!(text.chars().count(), DEFAULT_XLSX_CELL_CHARS);
            // 'é' is two UTF-8 bytes: a byte cut would not be a codepoint
            // boundary (and `long.starts_with` would fail).
            assert_eq!(text.len(), DEFAULT_XLSX_CELL_CHARS * 2);
            assert!(long.starts_with(text.as_ref()));
        }
        // Text inside the cap is untouched and unflagged.
        let short = "within budget";
        let report = structure_of(
            "short.xlsx",
            &structure_xlsx_text_shapes(short, short, short),
        );
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(!xlsx.text_truncated);
        for cell in &xlsx.sheets[0].cells {
            assert!(!cell.value_truncated, "{}", cell.reference);
            assert_eq!(cell.value, Some(XlsxScalar::Text(short.into())));
        }
        // The cap counts scalar values, not bytes: a multibyte string
        // whose byte length exceeds the cap but whose scalar count does
        // not is within budget, so it is neither cut nor flagged.
        let wide = "é".repeat(20_000);
        let report = structure_of(
            "wide.xlsx",
            &structure_xlsx_text_shapes(&wide, &wide, &wide),
        );
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(!xlsx.text_truncated);
        for cell in &xlsx.sheets[0].cells {
            assert!(!cell.value_truncated, "{}", cell.reference);
            assert_eq!(cell.value, Some(XlsxScalar::Text(wide.as_str().into())));
        }
    }

    #[test]
    fn the_xlsx_cell_text_cap_honours_a_positive_override() {
        let shared = "é".repeat(100);
        let options = StructureOptions::default().with_max_cell_chars(10);
        let report = document_structure(
            structure_xlsx_shared_fanout(&shared, 1),
            Some("capped.xlsx"),
            None,
            Backend::Auto,
            &options,
        )
        .unwrap();
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        let cell = &xlsx.sheets[0].cells[0];
        assert!(cell.value_truncated);
        let Some(XlsxScalar::Text(text)) = &cell.value else {
            panic!("text expected");
        };
        assert_eq!(text.chars().count(), 10);
        assert!(shared.starts_with(text.as_ref()));
        assert!(xlsx.text_truncated);
    }

    /// A workbook stylesheet with the number formats the temporal decode
    /// exercises: declared date/datetime/duration codes, the built-in time
    /// and date ids, a plain number, General, a mixed `positive;negative`
    /// format, and a bare cell format that inherits its `cellStyleXfs`
    /// number format.
    fn structure_xlsx_temporal_styles() -> String {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        format!(
            "<?xml version=\"1.0\"?><styleSheet xmlns=\"{M}\">\
             <numFmts count=\"4\">\
             <numFmt numFmtId=\"164\" formatCode=\"yyyy-mm-dd\"/>\
             <numFmt numFmtId=\"165\" formatCode=\"yyyy-mm-dd hh:mm:ss\"/>\
             <numFmt numFmtId=\"166\" formatCode=\"[hh]:mm:ss\"/>\
             <numFmt numFmtId=\"167\" formatCode=\"0.00;[Red]yyyy-mm-dd\"/>\
             </numFmts>\
             <cellStyleXfs count=\"1\"><xf numFmtId=\"14\"/></cellStyleXfs>\
             <cellXfs count=\"10\">\
             <xf numFmtId=\"0\"/>\
             <xf numFmtId=\"164\"/>\
             <xf numFmtId=\"165\"/>\
             <xf numFmtId=\"21\"/>\
             <xf numFmtId=\"166\"/>\
             <xf numFmtId=\"14\"/>\
             <xf numFmtId=\"2\"/>\
             <xf numFmtId=\"0\" xfId=\"0\"/>\
             <xf numFmtId=\"167\"/><xf numFmtId=\"27\"/>\
             </cellXfs></styleSheet>"
        )
    }

    /// One worksheet part over the temporal stylesheet, covering every
    /// temporal shape plus the formula and `t="d"` cases.
    fn structure_xlsx_temporal_sheet() -> String {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\" s=\"1\"><v>46037</v></c></row>\
             <row r=\"2\"><c r=\"A2\" s=\"2\"><v>46037.5</v></c></row>\
             <row r=\"3\"><c r=\"A3\" s=\"3\"><v>0.5</v></c></row>\
             <row r=\"4\"><c r=\"A4\" s=\"4\"><v>1.520833333333333</v></c></row>\
             <row r=\"5\"><c r=\"A5\" s=\"5\"><v>46037</v></c></row>\
             <row r=\"6\"><c r=\"A6\" s=\"6\"><v>46037</v></c></row>\
             <row r=\"7\"><c r=\"A7\"><v>3.5</v></c></row>\
             <row r=\"8\"><c r=\"A8\" s=\"7\"><v>46037</v></c></row>\
             <row r=\"9\"><c r=\"A9\" s=\"1\"><v>60</v></c></row>\
             <row r=\"10\"><c r=\"A10\" s=\"1\"><f>DATE(2026,1,15)</f><v>46037</v></c></row>\
             <row r=\"11\"><c r=\"A11\" s=\"1\"><f>TODAY()</f></c></row>\
             <row r=\"12\"><c r=\"A12\" t=\"d\"><v>2026-01-02T03:04:05.120</v></c></row>\
             <row r=\"13\"><c r=\"A13\" s=\"8\"><v>3.5</v></c></row>\
             <row r=\"14\"><c r=\"A14\" s=\"8\"><v>-3.5</v></c></row><row r=\"15\"><c r=\"A15\" s=\"9\"><v>46037</v></c></row><row r=\"16\"><c r=\"A16\" s=\"1\"><v>NaN</v></c></row><row r=\"17\"><c r=\"A17\" s=\"1\"><v>inf</v></c></row><row r=\"18\"><c r=\"A18\" s=\"1\"><v>1e300</v></c></row>\
             </sheetData></worksheet>"
        )
    }

    fn xlsx_temporal_report(date1904: bool) -> XlsxStructure {
        let styles = structure_xlsx_temporal_styles();
        let sheet = structure_xlsx_temporal_sheet();
        let report = document_structure(
            structure_xlsx_package_with(&[&sheet], None, Some(&styles), date1904),
            Some("temporal.xlsx"),
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        xlsx
    }

    #[test]
    fn the_xlsx_temporal_cells_decode_with_provenance() {
        let xlsx = xlsx_temporal_report(false);
        assert!(!xlsx.date1904);
        assert!(!xlsx.number_format_omitted);
        let by_ref = |reference: &str| {
            xlsx.sheets[0]
                .cells
                .iter()
                .find(|cell| cell.reference == reference)
                .unwrap_or_else(|| panic!("{reference}"))
        };

        // Date, datetime, time and elapsed duration from declared and
        // built-in formats.
        let a1 = by_ref("A1");
        assert_eq!(a1.kind, "date");
        assert_eq!(a1.value, Some(XlsxScalar::Text("2026-01-15".into())));
        assert_eq!(a1.raw_serial, Some(46037.0));
        assert_eq!(a1.number_format_id, Some(164));
        assert_eq!(a1.number_format.as_deref(), Some("yyyy-mm-dd"));
        assert!(!a1.value_truncated);

        let a2 = by_ref("A2");
        assert_eq!(a2.kind, "datetime");
        assert_eq!(
            a2.value,
            Some(XlsxScalar::Text("2026-01-15T12:00:00".into()))
        );
        assert_eq!(a2.raw_serial, Some(46037.5));
        assert_eq!(a2.number_format_id, Some(165));

        let a3 = by_ref("A3");
        assert_eq!(a3.kind, "time");
        assert_eq!(a3.value, Some(XlsxScalar::Text("12:00:00".into())));
        assert_eq!(a3.raw_serial, Some(0.5));
        // The built-in code text is reported for a built-in id.
        assert_eq!(a3.number_format_id, Some(21));
        assert_eq!(a3.number_format.as_deref(), Some("h:mm:ss"));

        let a4 = by_ref("A4");
        assert_eq!(a4.kind, "duration");
        assert_eq!(a4.value, Some(XlsxScalar::Text("PT36H30M".into())));
        assert_eq!(a4.number_format_id, Some(166));
        assert_eq!(a4.number_format.as_deref(), Some("[hh]:mm:ss"));

        // Built-in date id, and the bare cell format inheriting it.
        assert_eq!(by_ref("A5").kind, "date");
        assert_eq!(by_ref("A5").number_format_id, Some(14));
        assert_eq!(by_ref("A5").number_format.as_deref(), Some("m/d/yyyy"));
        assert_eq!(by_ref("A8").kind, "date");
        assert_eq!(by_ref("A8").number_format_id, Some(14));

        // A non-temporal styled number keeps its provenance and its value.
        let a6 = by_ref("A6");
        assert_eq!(a6.kind, "number");
        assert_eq!(a6.value, Some(XlsxScalar::Number(46037.0)));
        assert_eq!(a6.raw_serial, None);
        assert_eq!(a6.number_format_id, Some(2));
        assert_eq!(a6.number_format.as_deref(), Some("0.00"));
        // An unstyled number reports no provenance.
        let a7 = by_ref("A7");
        assert_eq!(a7.kind, "number");
        assert_eq!(a7.number_format_id, None);
        assert_eq!(a7.number_format, None);
        assert_eq!(a7.raw_serial, None);

        // The phantom 1900-02-29: declared kind, no value, the serial kept.
        let a9 = by_ref("A9");
        assert_eq!(a9.kind, "date");
        assert_eq!(a9.value, None);
        assert_eq!(a9.raw_serial, Some(60.0));

        // A cached formula result decodes through the same path, formula
        // and cache flag preserved; an uncached formula stays empty.
        let a10 = by_ref("A10");
        assert_eq!(a10.kind, "date");
        assert_eq!(a10.value, Some(XlsxScalar::Text("2026-01-15".into())));
        assert_eq!(a10.formula.as_deref(), Some("DATE(2026,1,15)"));
        assert!(a10.has_cached_value);
        assert_eq!(a10.raw_serial, Some(46037.0));
        let a11 = by_ref("A11");
        assert_eq!(a11.kind, "empty");
        assert_eq!(a11.value, None);
        assert_eq!(a11.raw_serial, None);
        assert!(!a11.has_cached_value);

        // `t="d"`: strict `T`, milliseconds kept, no serial.
        let a12 = by_ref("A12");
        assert_eq!(a12.kind, "datetime");
        assert_eq!(
            a12.value,
            Some(XlsxScalar::Text("2026-01-02T03:04:05.12".into()))
        );
        assert_eq!(a12.raw_serial, None);

        // A mixed `positive;negative` format: the sign picks the section, so
        // the positive cell stays a number and the negative one is a date
        // format over an unrepresentable serial.
        let a13 = by_ref("A13");
        assert_eq!(a13.kind, "number");
        assert_eq!(a13.raw_serial, None);
        let a14 = by_ref("A14");
        assert_eq!(a14.kind, "date");
        assert_eq!(a14.value, None);
        assert_eq!(a14.raw_serial, Some(-3.5));

        // A locale-dependent built-in id (office_oxide's table carries no
        // code text for 27–36/50–58): the id and the date classification are
        // reported, the code is not, and nothing claims it was omitted for
        // size.
        let a15 = by_ref("A15");
        assert_eq!(a15.kind, "date");
        assert_eq!(a15.value, Some(XlsxScalar::Text("2026-01-15".into())));
        assert_eq!(a15.raw_serial, Some(46037.0));
        assert_eq!(a15.number_format_id, Some(27));
        assert_eq!(a15.number_format, None);
        assert!(!xlsx.number_format_omitted);

        // Non-finite and out-of-calendar magnitudes are refused as dates but
        // kept exactly as the file states them.
        let a16 = by_ref("A16");
        assert_eq!(a16.kind, "date");
        assert_eq!(a16.value, None);
        assert!(a16.raw_serial.is_some_and(f64::is_nan));
        let a17 = by_ref("A17");
        assert_eq!(a17.kind, "date");
        assert_eq!(a17.value, None);
        assert!(a17.raw_serial.is_some_and(|serial| serial.is_infinite()));
        let a18 = by_ref("A18");
        assert_eq!(a18.kind, "date");
        assert_eq!(a18.value, None);
        assert_eq!(a18.raw_serial, Some(1.0e300));
    }

    #[test]
    fn the_xlsx_temporal_decode_honours_the_1904_date_system() {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let sheet = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\" s=\"1\"><v>0</v></c></row>\
             <row r=\"2\"><c r=\"A2\" s=\"1\"><v>0.5</v></c></row>\
             <row r=\"3\"><c r=\"A3\" s=\"1\"><v>44575</v></c></row>\
             </sheetData></worksheet>"
        );
        let report = document_structure(
            structure_xlsx_package_with(
                &[&sheet],
                None,
                Some(&structure_xlsx_temporal_styles()),
                true,
            ),
            Some("mac.xlsx"),
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(xlsx.date1904);
        let by_ref = |reference: &str| {
            xlsx.sheets[0]
                .cells
                .iter()
                .find(|cell| cell.reference == reference)
                .unwrap()
        };
        assert_eq!(
            by_ref("A1").value,
            Some(XlsxScalar::Text("1904-01-01".into()))
        );
        assert_eq!(
            by_ref("A2").value,
            Some(XlsxScalar::Text("1904-01-01T12:00:00".into()))
        );
        assert_eq!(
            by_ref("A3").value,
            Some(XlsxScalar::Text("2026-01-15".into()))
        );
        assert_eq!(by_ref("A1").raw_serial, Some(0.0));
    }

    #[test]
    fn an_oversized_number_format_leaves_the_cell_non_temporal() {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let huge = "y".repeat(5 * 1024 * 1024);
        let styles = format!(
            "<?xml version=\"1.0\"?><styleSheet xmlns=\"{M}\">\
             <numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"{huge}\"/></numFmts>\
             <cellXfs count=\"1\"><xf numFmtId=\"164\"/></cellXfs></styleSheet>"
        );
        let sheet = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\" s=\"0\"><v>46037</v></c></row>\
             </sheetData></worksheet>"
        );
        let report = document_structure(
            structure_xlsx_package_with(&[&sheet], None, Some(&styles), false),
            Some("hostile.xlsx"),
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(xlsx.number_format_omitted);
        let cell = &xlsx.sheets[0].cells[0];
        assert_eq!(cell.kind, "number");
        assert_eq!(cell.value, Some(XlsxScalar::Number(46037.0)));
        assert_eq!(cell.number_format, None);
        assert_eq!(cell.number_format_id, Some(164));
        assert_eq!(cell.raw_serial, None);
    }

    #[test]
    fn a_repeated_shared_string_is_interned_once_per_sst_index() {
        // One SST entry, four cells: every cell shares the one capped
        // `Arc<str>`, so the fan-out costs one allocation, never four.
        let report = structure_of(
            "fanout.xlsx",
            &structure_xlsx_shared_fanout("repeated label", 4),
        );
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        let texts: Vec<&Arc<str>> = xlsx.sheets[0]
            .cells
            .iter()
            .filter_map(|cell| match &cell.value {
                Some(XlsxScalar::Text(text)) => Some(text),
                _ => None,
            })
            .collect();
        assert_eq!(texts.len(), 4);
        for text in &texts[1..] {
            assert!(Arc::ptr_eq(texts[0], text));
        }
    }

    #[test]
    fn the_xlsx_text_budget_stops_emission_and_keeps_metadata() {
        // 256 Ki four-byte scalars (1 MiB of UTF-8) across 64 cells plus a
        // 65th temporal cell, with a 2×2^20-scalar per-cell cap: Phase 1
        // metadata is charged before cells, leaving strictly less than 64 MiB
        // so 63 complete 1 MiB cells fit and the 64th exceeds the 64 MiB
        // cumulative byte budget — stopping emission with both markers set
        // while metadata stays complete.
        let shared = "🦀".repeat(256 * 1024);
        let options = StructureOptions::default().with_max_cell_chars(2 * 1024 * 1024);
        // The 65th cell is temporal: its ten-byte ISO date must charge the
        // same budget as shared text rather than slipping through as a new
        // value shape after earlier cells exhaust the 64 MiB budget.
        let sheet = structure_xlsx_fanout_sheet(64).replace(
            "</sheetData>",
            "<row r=\"65\"><c r=\"A65\" s=\"0\"><v>46037</v></c></row></sheetData>",
        );
        let shared = structure_xlsx_shared_sst(&shared);
        let styles = "<?xml version=\"1.0\"?><styleSheet \
             xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
             <cellXfs count=\"1\"><xf numFmtId=\"14\"/></cellXfs></styleSheet>";
        let report = document_structure(
            structure_xlsx_package_with(&[&sheet], Some(&shared), Some(styles), false),
            Some("fanout.xlsx"),
            None,
            Backend::Auto,
            &options,
        )
        .unwrap();
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        let sheet = &xlsx.sheets[0];
        // Phase 1 charges the `"Fan"` defined name (14 bytes), `"Sheet0"`
        // header (6 bytes), and `"A1:A2"` merge ref (5 bytes) — 25 bytes
        // total — before cells (and any per-cell `number_format` bytes also
        // charge the budget), leaving 64 MiB - 25 bytes so 63 complete 1 MiB
        // cells fit.
        assert_eq!(sheet.cells.len(), 63);
        assert!(xlsx.entries_truncated);
        assert!(xlsx.text_truncated);
        // The per-field cap did not fire (each cell is below the scalar
        // override); the UTF-8 byte budget alone stopped the walk.
        assert!(sheet.cells.iter().all(|cell| !cell.value_truncated));
        // Metadata is intact: the full computed range, the sheet name,
        // the merged range and the defined name.
        assert_eq!(sheet.used_range.as_deref(), Some("A1:A65"));
        assert_eq!((sheet.max_row, sheet.max_col), (Some(64), Some(0)));
        assert_eq!(sheet.name, "Sheet0");
        assert_eq!(sheet.merged_cells, ["A1:A2"]);
        assert_eq!(xlsx.defined_names.len(), 1);
        assert_eq!(xlsx.defined_names[0].name, "Fan");
    }

    #[test]
    fn the_xlsx_text_budget_is_shared_across_sheets() {
        // Two sheets, 33 cells each, 1 MiB per cell: the 64 MiB budget is
        // the whole payload's (with Phase 1 metadata — defined name, two
        // sheet names, and two merge refs, 36 bytes total — charged first),
        // so the first sheet emits all 33 and the second stops after 30. The
        // second sheet still exists with its complete metadata — the budget
        // halts emission, not the sheet walk.
        let shared = "a".repeat(1024 * 1024);
        let first = structure_xlsx_fanout_sheet(33);
        let second = structure_xlsx_fanout_sheet(33);
        let sst = structure_xlsx_shared_sst(&shared);
        let options = StructureOptions::default().with_max_cell_chars(2 * 1024 * 1024);
        let report = document_structure(
            structure_xlsx_package(&[&first, &second], Some(&sst)),
            Some("two-sheets.xlsx"),
            None,
            Backend::Auto,
            &options,
        )
        .unwrap();
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert_eq!(xlsx.sheets.len(), 2);
        assert_eq!(xlsx.sheets[0].cells.len(), 33);
        assert_eq!(xlsx.sheets[1].cells.len(), 30);
        assert!(xlsx.entries_truncated);
        assert!(xlsx.text_truncated);
        assert_eq!(xlsx.sheets[1].name, "Sheet1");
        assert_eq!(xlsx.sheets[1].used_range.as_deref(), Some("A1:A33"));
        assert_eq!(xlsx.sheets[1].merged_cells, ["A1:A2"]);
    }

    fn structure_xlsx_with_extras(
        sheet_xml: &str,
        comments_xml: Option<&str>,
        sheet_rels_xml: Option<&str>,
        defined_names_xml: &str,
        sheet_name: &str,
    ) -> Vec<u8> {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
        const CT: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
        let workbook = format!(
            "<?xml version=\"1.0\"?><workbook xmlns=\"{M}\" xmlns:r=\"{R}\">\
             <sheets><sheet name=\"{}\" sheetId=\"1\" r:id=\"rId1\"/></sheets>\
             {defined_names_xml}</workbook>",
            xml_text(sheet_name)
        );
        let workbook_rels = format!(
            "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
             </Relationships>"
        );
        let content_types = format!(
            "<?xml version=\"1.0\"?><Types xmlns=\"{CT}\">\
             <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
             <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
             <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
             </Types>"
        );
        let root_rels = format!(
            "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
             </Relationships>"
        );
        let mut parts: Vec<(&str, Vec<u8>)> = vec![
            ("[Content_Types].xml", content_types.into_bytes()),
            ("_rels/.rels", root_rels.into_bytes()),
            ("xl/workbook.xml", workbook.into_bytes()),
            ("xl/_rels/workbook.xml.rels", workbook_rels.into_bytes()),
            ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes().to_vec()),
        ];
        if let Some(rels) = sheet_rels_xml {
            parts.push((
                "xl/worksheets/_rels/sheet1.xml.rels",
                rels.as_bytes().to_vec(),
            ));
        }
        if let Some(comments) = comments_xml {
            parts.push(("xl/comments1.xml", comments.as_bytes().to_vec()));
        }
        let borrowed: Vec<(&str, &[u8])> = parts.iter().map(|(k, v)| (*k, v.as_slice())).collect();
        zip_of(&borrowed)
    }

    #[test]
    fn xlsx_non_value_text_fields_are_capped_and_flagged() {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
        let long = "é".repeat(40_000);
        let formula = format!("\"{long}\"");
        // Keep the external relationship target under office_oxide's 64 KiB
        // `MAX_RELATIONSHIP_TARGET_BYTES` while still exceeding `DEFAULT_XLSX_CELL_CHARS`.
        let href = format!("https://example.com/{}", "a".repeat(40_000));
        let sheet_xml = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\" xmlns:r=\"{R}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><f>{}</f><v>1</v></c></row>\
             </sheetData><hyperlinks>\
             <hyperlink ref=\"A1\" r:id=\"rId2\" tooltip=\"{}\"/>\
             </hyperlinks></worksheet>",
            xml_text(&formula),
            xml_text(&long),
        );
        let sheet_rels = format!(
            "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/comments\" Target=\"../comments1.xml\"/>\
             <Relationship Id=\"rId2\" Type=\"{R}/hyperlink\" Target=\"{}\" TargetMode=\"External\"/>\
             </Relationships>",
            xml_text(&href),
        );
        let comments_xml = format!(
            "<?xml version=\"1.0\"?><comments xmlns=\"{M}\">\
             <authors><author>{}</author></authors>\
             <commentList><comment ref=\"A1\" authorId=\"0\"><text><t>{}</t></text></comment></commentList>\
             </comments>",
            xml_text(&long),
            xml_text(&long),
        );
        let defined_names = format!(
            "<definedNames><definedName name=\"BigName\" localSheetId=\"0\">{}</definedName></definedNames>",
            xml_text(&long)
        );
        let zip = structure_xlsx_with_extras(
            &sheet_xml,
            Some(&comments_xml),
            Some(&sheet_rels),
            &defined_names,
            "Data",
        );
        let report = structure_of("capped-fields.xlsx", &zip);
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(xlsx.text_truncated);
        assert!(!xlsx.entries_truncated);
        let sheet = &xlsx.sheets[0];
        assert_eq!(sheet.formulas_dropped, 0);
        assert!(!sheet.comments_truncated);

        let cell = &sheet.cells[0];
        assert!(cell.formula_truncated);
        assert!(!cell.value_truncated);
        let capped_formula = cell.formula.as_deref().expect("formula present");
        assert_eq!(capped_formula.chars().count(), DEFAULT_XLSX_CELL_CHARS);
        assert!(formula.starts_with(capped_formula));

        let comment = &sheet.comments[0];
        assert!(comment.text_truncated);
        assert_eq!(comment.text.chars().count(), DEFAULT_XLSX_CELL_CHARS);
        assert!(long.starts_with(&comment.text));
        assert_eq!(
            comment.author.as_deref().unwrap().chars().count(),
            DEFAULT_XLSX_CELL_CHARS
        );

        let dn = &xlsx.defined_names[0];
        assert!(dn.text_truncated);
        assert_eq!(dn.value.chars().count(), DEFAULT_XLSX_CELL_CHARS);
        assert!(long.starts_with(&dn.value));

        let link = &sheet.hyperlinks[0];
        assert!(link.text_truncated);
        assert_eq!(
            link.href.as_deref().unwrap().chars().count(),
            DEFAULT_XLSX_CELL_CHARS
        );
        assert_eq!(
            link.tooltip.as_deref().unwrap().chars().count(),
            DEFAULT_XLSX_CELL_CHARS
        );
    }

    #[test]
    fn xlsx_cumulative_text_budget_bounds_comments_and_formulas() {
        // 65 comments of 1 MiB each under a 2 MiB per-field cap: the sheet
        // name ("Comments", 8 bytes) and each comment's `cell_ref` ("A1".."A63")
        // also charge the 64 MiB cumulative budget, so 63 complete 1 MiB
        // comments fit and the 64th exceeds 64 MiB — tripping
        // `entries_truncated`, `text_truncated`, and `sheet.comments_truncated`.
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
        let one_mib = "c".repeat(1024 * 1024);
        let mut comment_entries = String::new();
        for idx in 1..=65 {
            comment_entries.push_str(&format!(
                "<comment ref=\"A{idx}\"><text><t>{one_mib}</t></text></comment>"
            ));
        }
        let comments_xml = format!(
            "<?xml version=\"1.0\"?><comments xmlns=\"{M}\"><commentList>{comment_entries}</commentList></comments>"
        );
        let sheet_xml = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>1</v></c></row></sheetData></worksheet>"
        );
        let sheet_rels = format!(
            "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/comments\" Target=\"../comments1.xml\"/>\
             </Relationships>"
        );
        let zip = structure_xlsx_with_extras(
            &sheet_xml,
            Some(&comments_xml),
            Some(&sheet_rels),
            "",
            "Comments",
        );
        let options = StructureOptions::default()
            .with_max_bytes(128 * 1024 * 1024)
            .with_max_cell_chars(2 * 1024 * 1024);
        let report = document_structure(
            zip,
            Some("many-comments.xlsx"),
            None,
            Backend::Auto,
            &options,
        )
        .unwrap();
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(xlsx.entries_truncated);
        assert!(xlsx.text_truncated);
        let sheet = &xlsx.sheets[0];
        assert!(sheet.comments_truncated);
        assert_eq!(sheet.comments.len(), 63);

        // 65 formula cells of 1 MiB each: the sheet name ("Formulas", 8 bytes)
        // is charged in Phase 1, leaving 64 MiB - 8 bytes -> 63 complete 1 MiB
        // formula cells fit and the 64th trips the cumulative budget.
        let one_mib_formula = "a".repeat(1024 * 1024);
        let mut rows = String::new();
        for idx in 1..=65 {
            rows.push_str(&format!(
                "<row r=\"{idx}\"><c r=\"A{idx}\"><f>{one_mib_formula}</f><v>1</v></c></row>"
            ));
        }
        let formula_sheet = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{rows}</sheetData></worksheet>"
        );
        let formula_zip = structure_xlsx_with_extras(&formula_sheet, None, None, "", "Formulas");
        let formula_report = document_structure(
            formula_zip,
            Some("many-formulas.xlsx"),
            None,
            Backend::Auto,
            &options,
        )
        .unwrap();
        let StructurePayload::Xlsx(formula_xlsx) = formula_report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(formula_xlsx.entries_truncated);
        assert!(formula_xlsx.text_truncated);
        assert_eq!(formula_xlsx.sheets[0].cells.len(), 63);
        assert!(!formula_xlsx.sheets[0].comments_truncated);
    }

    #[test]
    fn xlsx_upstream_dropped_shared_formulas_are_reported_on_sheet() {
        // A shared-formula master exceeding Excel's 8,192-char limit plus one
        // follower causes office_oxide to drop both formulas and record
        // `ws.formulas_dropped == 2` while preserving cached values.
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let oversized_master = format!("\"{}\"", "x".repeat(8_200));
        let sheet_xml = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><f t=\"shared\" ref=\"A1:A2\" si=\"0\">{}</f><v>10</v></c></row>\
             <row r=\"2\"><c r=\"A2\"><f t=\"shared\" si=\"0\"/><v>20</v></c></row>\
             </sheetData></worksheet>",
            xml_text(&oversized_master)
        );
        let zip = structure_xlsx_with_extras(&sheet_xml, None, None, "", "Shared");
        let report = structure_of("dropped-shared.xlsx", &zip);
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        let sheet = &xlsx.sheets[0];
        assert_eq!(sheet.formulas_dropped, 2);
        assert_eq!(sheet.cells.len(), 2);
        assert_eq!(sheet.cells[0].formula, None);
        assert!(!sheet.cells[0].has_cached_value);
        assert_eq!(sheet.cells[0].value, Some(XlsxScalar::Number(10.0)));
        assert_eq!(sheet.cells[1].formula, None);
        assert!(!sheet.cells[1].has_cached_value);
        assert_eq!(sheet.cells[1].value, Some(XlsxScalar::Number(20.0)));
    }

    #[test]
    fn xlsx_upstream_comments_truncated_flag_propagates_to_sheet() {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let sheet_xml = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>1</v></c></row></sheetData></worksheet>"
        );
        let zip = structure_xlsx_with_extras(&sheet_xml, None, None, "", "UpstreamLoss");
        let mut raw = office_oxide::xlsx::XlsxDocument::from_reader(Cursor::new(&zip))
            .expect("fixture parses cleanly");
        raw.worksheets[0].comments_truncated = true;
        let xlsx = structure_xlsx(&raw, None);
        assert!(xlsx.sheets[0].comments_truncated);
    }

    #[test]
    fn xlsx_headers_merges_tabs_and_refs_are_capped_at_multibyte_boundaries() {
        // Cap+1 multibyte strings on every file-controlled metadata field
        // outside cell values/formulas: sheet name, declared_dimension,
        // merged_cells, chartsheets, unreadable_sheets, hyperlink.cell_ref,
        // and comment.cell_ref.
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
        const CT: &str = "http://schemas.openxmlformats.org/package/2006/content-types";

        let cap = 16usize;
        let over = "é".repeat(cap + 1);
        let expected = "é".repeat(cap);

        let workbook = format!(
            "<?xml version=\"1.0\"?><workbook xmlns=\"{M}\" xmlns:r=\"{R}\"><sheets>\
             <sheet name=\"{over}\" sheetId=\"1\" r:id=\"rId1\"/>\
             <sheet name=\"{over}\" sheetId=\"2\" r:id=\"rId2\"/>\
             <sheet name=\"{over}\" sheetId=\"3\" r:id=\"rId3\"/>\
             </sheets></workbook>"
        );
        let workbook_rels = format!(
            "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
             <Relationship Id=\"rId2\" Type=\"{R}/chartsheet\" Target=\"chartsheets/chart1.xml\"/>\
             <Relationship Id=\"rId3\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet3.xml\"/>\
             </Relationships>"
        );
        let sheet1 = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\" xmlns:r=\"{R}\">\
             <dimension ref=\"{over}\"/>\
             <sheetData><row r=\"1\"><c r=\"A1\"><v>1</v></c></row></sheetData>\
             <mergeCells count=\"1\"><mergeCell ref=\"{over}\"/></mergeCells>\
             <hyperlinks><hyperlink ref=\"{over}\" location=\"A1\"/></hyperlinks>\
             </worksheet>"
        );
        let sheet1_rels = format!(
            "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/comments\" Target=\"../comments1.xml\"/>\
             </Relationships>"
        );
        let comments = format!(
            "<?xml version=\"1.0\"?><comments xmlns=\"{M}\"><commentList>\
             <comment ref=\"{over}\"><text><t>ok</t></text></comment>\
             </commentList></comments>"
        );
        let chart1 = format!("<?xml version=\"1.0\"?><chartsheet xmlns=\"{M}\"/>");
        let content_types = format!(
            "<?xml version=\"1.0\"?><Types xmlns=\"{CT}\">\
             <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
             <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
             <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
             </Types>"
        );
        let root_rels = format!(
            "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
             </Relationships>"
        );
        let zip = zip_of(&[
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
            ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
            (
                "xl/worksheets/_rels/sheet1.xml.rels",
                sheet1_rels.as_bytes(),
            ),
            ("xl/comments1.xml", comments.as_bytes()),
            ("xl/chartsheets/chart1.xml", chart1.as_bytes()),
            ("xl/worksheets/sheet3.xml", b"<worksheet"),
        ]);

        let options = StructureOptions::default().with_max_cell_chars(cap);
        let report =
            document_structure(zip, Some("capped-meta.xlsx"), None, Backend::Auto, &options)
                .expect("workbook parses cleanly");
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(xlsx.text_truncated);
        assert!(!xlsx.entries_truncated);
        assert_eq!(xlsx.chartsheets, vec![expected.clone()]);
        assert_eq!(xlsx.unreadable_sheets, vec![expected.clone()]);

        let sheet = &xlsx.sheets[0];
        assert_eq!(sheet.name, expected);
        assert_eq!(sheet.declared_dimension.as_deref(), Some(expected.as_str()));
        assert_eq!(sheet.merged_cells, vec![expected.clone()]);
        assert_eq!(sheet.hyperlinks.len(), 1);
        assert_eq!(sheet.hyperlinks[0].cell_ref, expected);
        assert!(sheet.hyperlinks[0].text_truncated);
        assert_eq!(sheet.comments.len(), 1);
        assert_eq!(sheet.comments[0].cell_ref, expected);
        assert!(sheet.comments[0].text_truncated);
    }

    #[test]
    fn xlsx_multi_sheet_budget_exhaustion_omits_sheets_whole() {
        // 65 worksheets each carrying a 1 MiB name and one cell under a 2 MiB
        // per-field cap: 64 sheets fill the 64 MiB cumulative text budget
        // exactly, and the 65th sheet is omitted whole (never emitted with an
        // empty placeholder name and never marshalling its cells).
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
        const CT: &str = "http://schemas.openxmlformats.org/package/2006/content-types";

        let one_mib_name = "s".repeat(1024 * 1024);
        let mut sheet_tags = String::new();
        let mut wb_rels = String::new();
        let sheet_xml = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>42</v></c></row></sheetData></worksheet>"
        );
        let mut parts: Vec<(String, Vec<u8>)> = Vec::new();
        for idx in 1..=65 {
            sheet_tags.push_str(&format!(
                "<sheet name=\"{one_mib_name}\" sheetId=\"{idx}\" r:id=\"rId{idx}\"/>"
            ));
            wb_rels.push_str(&format!(
                "<Relationship Id=\"rId{idx}\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet{idx}.xml\"/>"
            ));
            parts.push((
                format!("xl/worksheets/sheet{idx}.xml"),
                sheet_xml.as_bytes().to_vec(),
            ));
        }
        let workbook = format!(
            "<?xml version=\"1.0\"?><workbook xmlns=\"{M}\" xmlns:r=\"{R}\"><sheets>{sheet_tags}</sheets></workbook>"
        );
        let workbook_rels = format!(
            "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">{wb_rels}</Relationships>"
        );
        let content_types = format!(
            "<?xml version=\"1.0\"?><Types xmlns=\"{CT}\">\
             <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
             <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
             <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
             </Types>"
        );
        let root_rels = format!(
            "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
             </Relationships>"
        );
        let mut all_parts: Vec<(&str, &[u8])> = vec![
            ("[Content_Types].xml", content_types.as_bytes()),
            ("_rels/.rels", root_rels.as_bytes()),
            ("xl/workbook.xml", workbook.as_bytes()),
            ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
        ];
        for (path, bytes) in &parts {
            all_parts.push((path.as_str(), bytes.as_slice()));
        }
        let zip = zip_of(&all_parts);

        let options = StructureOptions::default()
            .with_max_bytes(128 * 1024 * 1024)
            .with_max_cell_chars(2 * 1024 * 1024);
        let report = document_structure(zip, Some("huge-tabs.xlsx"), None, Backend::Auto, &options)
            .expect("workbook parses cleanly");
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert_eq!(xlsx.sheets.len(), 64);
        assert!(xlsx.entries_truncated);
        assert!(xlsx.text_truncated);
        assert!(xlsx.sheets.iter().all(|s| s.name.len() == 1024 * 1024));
        assert!(xlsx.sheets.iter().all(|s| s.cells.len() == 1));
    }

    #[test]
    fn xlsx_per_cell_number_format_charges_cumulative_text_budget() {
        // A 255-scalar format code built from 4-byte emoji is 1,011 UTF-8
        // bytes (at the per-style cap, never omitted). Repeated across 66,500
        // numeric cells (well below MAX_STRUCTURE_ENTRIES = 200,000), its
        // per-cell byte charge hits the 64 MiB cumulative budget while
        // keeping one shared `Arc<str>` across emitted cells.
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let fmt_code = format!("\"{}\"0", "🦀".repeat(252));
        assert_eq!(fmt_code.chars().count(), MAX_XLSX_NUMBER_FORMAT_CHARS);
        let fmt_bytes = fmt_code.len();
        assert_eq!(fmt_bytes, 1 + 252 * 4 + 2);

        let styles = format!(
            "<?xml version=\"1.0\"?><styleSheet xmlns=\"{M}\"><numFmts count=\"1\">\
             <numFmt numFmtId=\"164\" formatCode=\"{}\"/>\
             </numFmts><cellXfs count=\"1\"><xf numFmtId=\"164\"/></cellXfs></styleSheet>",
            xml_text(&fmt_code).replace('"', "&quot;")
        );
        let total_cells = 66_500usize;
        let mut rows = String::with_capacity(total_cells * 48);
        for row in 1..=total_cells {
            rows.push_str(&format!(
                "<row r=\"{row}\"><c r=\"A{row}\" s=\"0\"><v>1</v></c></row>"
            ));
        }
        let sheet_xml = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{rows}</sheetData></worksheet>"
        );
        let zip = structure_xlsx_package_with(&[&sheet_xml], None, Some(&styles), false);

        let report = document_structure(
            zip,
            Some("fmt-budget.xlsx"),
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .expect("workbook parses cleanly");
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert!(!xlsx.number_format_omitted);
        assert!(xlsx.entries_truncated);
        assert!(xlsx.text_truncated);
        let sheet = &xlsx.sheets[0];
        // Phase 1 charged defined_name "Fan" (3) + "Sheet0!$A$1" (11) +
        // sheet.name "Sheet0" (6) = 20 bytes (no mergeCells in this sheet).
        let expected_cells = (MAX_XLSX_STRUCTURE_TEXT_BYTES - 20) / fmt_bytes;
        assert_eq!(sheet.cells.len(), expected_cells);
        let first_fmt = sheet.cells[0]
            .number_format
            .as_ref()
            .expect("number format present");
        assert!(
            sheet
                .cells
                .iter()
                .all(|c| Arc::ptr_eq(c.number_format.as_ref().unwrap(), first_fmt))
        );
    }

    #[test]
    fn xlsx_cell_text_budget_latch_stops_zero_text_cells_on_later_sheets() {
        // Sheet0 trips MAX_XLSX_STRUCTURE_TEXT_BYTES while remaining_text_bytes
        // is still positive. Sheet1 holds plain numeric (zero-text-byte) cells:
        // the cell-only text-exhaustion latch must stop Phase 2 emission across
        // later sheets rather than letting zero-byte cells repopulate Sheet1.
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let chunk = DEFAULT_XLSX_CELL_CHARS; // 32,768 ASCII bytes (no per-cell truncation)
        let phase1_bytes = "Fan".len() + "Sheet0!$A$1".len() + "Sheet0".len() + "Sheet1".len();
        let remaining_after_phase1 = MAX_XLSX_STRUCTURE_TEXT_BYTES - phase1_bytes;
        let admitted_on_sheet0 = remaining_after_phase1 / chunk;
        let leftover_bytes = remaining_after_phase1 % chunk;
        assert!(
            leftover_bytes > 0,
            "fixture must leave positive remaining_text_bytes after tripping the budget"
        );

        let mut sheet0_rows = String::with_capacity((admitted_on_sheet0 + 1) * 48);
        for row in 1..=(admitted_on_sheet0 + 1) {
            use std::fmt::Write;
            let _ = write!(
                sheet0_rows,
                "<row r=\"{row}\"><c r=\"A{row}\" t=\"s\"><v>0</v></c></row>"
            );
        }
        let sheet0_xml = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{sheet0_rows}</sheetData></worksheet>"
        );
        let sheet1_xml = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>1</v></c></row>\
             <row r=\"2\"><c r=\"A2\"><v>2</v></c></row>\
             </sheetData></worksheet>"
        );
        let sst = structure_xlsx_shared_sst(&"a".repeat(chunk));
        let zip = structure_xlsx_package(&[&sheet0_xml, &sheet1_xml], Some(&sst));

        let report = structure_of("latch-two-sheets.xlsx", &zip);
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert_eq!(xlsx.sheets.len(), 2);
        assert_eq!(xlsx.sheets[0].cells.len(), admitted_on_sheet0);
        assert!(
            xlsx.sheets[1].cells.is_empty(),
            "zero-text numeric cells on Sheet1 must remain stopped after Sheet0 tripped the budget"
        );
        assert_eq!(xlsx.sheets[1].used_range.as_deref(), Some("A1:A2"));
        assert!(xlsx.entries_truncated);
        assert!(xlsx.text_truncated);
    }

    #[test]
    fn xlsx_cell_text_budget_exact_fit_and_one_byte_over_boundary() {
        // Cell-side cumulative text budget boundary:
        // - bytes == remaining_text_bytes -> admitted cleanly, neither truncation flag set
        // - bytes == remaining_text_bytes + 1 -> refused, both truncation flags set
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let chunk = DEFAULT_XLSX_CELL_CHARS; // 32,768 ASCII bytes
        let phase1_bytes = "Fan".len() + "Sheet0!$A$1".len() + "Sheet0".len();
        let remaining_after_phase1 = MAX_XLSX_STRUCTURE_TEXT_BYTES - phase1_bytes;
        let full_cells = remaining_after_phase1 / chunk;
        let exact_tail = remaining_after_phase1 % chunk;
        assert!(
            exact_tail > 0 && exact_tail < DEFAULT_XLSX_CELL_CHARS,
            "tail cell must stay within per-cell cap so only the cumulative budget is exercised"
        );

        let mut base_rows = String::with_capacity(full_cells * 48);
        for row in 1..=full_cells {
            use std::fmt::Write;
            let _ = write!(
                base_rows,
                "<row r=\"{row}\"><c r=\"A{row}\" t=\"s\"><v>0</v></c></row>"
            );
        }
        let tail_row = full_cells + 1;
        let build_case = |tail_bytes: usize| -> XlsxStructure {
            let sheet_xml = format!(
                "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{base_rows}\
                 <row r=\"{tail_row}\"><c r=\"A{tail_row}\" t=\"s\"><v>1</v></c></row>\
                 </sheetData></worksheet>"
            );
            let sst = format!(
                "<?xml version=\"1.0\"?><sst xmlns=\"{M}\" count=\"2\" uniqueCount=\"2\">\
                 <si><t>{}</t></si><si><t>{}</t></si></sst>",
                "a".repeat(chunk),
                "b".repeat(tail_bytes),
            );
            let zip = structure_xlsx_package(&[&sheet_xml], Some(&sst));
            let report = structure_of("cell-text-boundary.xlsx", &zip);
            let StructurePayload::Xlsx(xlsx) = report.payload else {
                panic!("xlsx payload expected");
            };
            xlsx
        };

        let exact = build_case(exact_tail);
        assert_eq!(exact.sheets[0].cells.len(), full_cells + 1);
        assert!(!exact.entries_truncated);
        assert!(!exact.text_truncated);
        let tail_cell = &exact.sheets[0].cells[full_cells];
        assert!(!tail_cell.value_truncated);
        assert!(matches!(
            &tail_cell.value,
            Some(XlsxScalar::Text(text)) if text.len() == exact_tail
        ));

        let over = build_case(exact_tail + 1);
        assert_eq!(over.sheets[0].cells.len(), full_cells);
        assert!(over.entries_truncated);
        assert!(over.text_truncated);
    }

    #[test]
    fn the_entry_cap_truncates_with_a_marker() {
        // The unified 200,000-entry boundary across metadata and cells,
        // measured through the real reader: 1 sheet + 199,998 cells and
        // 1 sheet + 199,999 cells (= 200,000) fit; 1 sheet + 200,000 cells
        // truncates to 199,999 cells with `entries_truncated == true` and
        // `text_truncated == false`, while Phase 1 sheet metadata stays intact.
        let cells = |count: usize| {
            let mut rows = String::with_capacity(count * 44);
            for row in 1..=count {
                use std::fmt::Write;
                let _ = write!(
                    rows,
                    "<row r=\"{row}\"><c r=\"A{row}\"><v>{row}</v></c></row>"
                );
            }
            let sheet = format!(
                "<?xml version=\"1.0\"?><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>{rows}</sheetData></worksheet>"
            );
            structure_xlsx_with_extras(&sheet, None, None, "", "Big")
        };
        for (count, expected, truncated) in [
            (199_998, 199_998, false),
            (199_999, 199_999, false),
            (200_000, 199_999, true),
        ] {
            let report = structure_of("big.xlsx", &cells(count));
            let StructurePayload::Xlsx(xlsx) = report.payload else {
                panic!("xlsx payload expected");
            };
            assert_eq!(xlsx.sheets.len(), 1, "{count}");
            assert_eq!(xlsx.sheets[0].cells.len(), expected, "{count}");
            assert_eq!(xlsx.entries_truncated, truncated, "{count}");
            // the entry cap is not a text bound: numeric cells carry no text
            assert!(!xlsx.text_truncated, "{count}");
            // Phase 1 sheet metadata stays complete past the cap: the FULL
            // computed range even when cells were dropped in Phase 2
            let sheet = &xlsx.sheets[0];
            assert_eq!(
                sheet.used_range.as_deref(),
                Some(format!("A1:A{count}").as_str()),
                "{count}"
            );
            assert_eq!(
                (sheet.max_row, sheet.max_col),
                (Some(count - 1), Some(0)),
                "{count}"
            );
            assert_eq!(sheet.name, "Big");
        }
    }

    #[test]
    fn xlsx_metadata_entry_cap_bounds_comments_and_phase2_cells() {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
        let comment_count = MAX_STRUCTURE_ENTRIES + 50;
        let single_comment = "<comment ref=\"A1\"><text><t>c</t></text></comment>";
        let mut comments = String::with_capacity(128 + comment_count * single_comment.len());
        comments.push_str("<?xml version=\"1.0\"?><comments xmlns=\"");
        comments.push_str(M);
        comments.push_str("\"><commentList>");
        for _ in 0..comment_count {
            comments.push_str(single_comment);
        }
        comments.push_str("</commentList></comments>");
        let sheet = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>1</v></c></row></sheetData></worksheet>"
        );
        let sheet_rels = format!(
            "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/comments\" Target=\"../comments1.xml\"/>\
             </Relationships>"
        );
        let zip = structure_xlsx_with_extras(&sheet, Some(&comments), Some(&sheet_rels), "", "Big");
        let report = structure_of("many-comments.xlsx", &zip);
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert_eq!(xlsx.sheets.len(), 1);
        let sheet = &xlsx.sheets[0];
        assert_eq!(sheet.comments.len(), MAX_STRUCTURE_ENTRIES - 1);
        assert!(sheet.cells.is_empty());
        let total_entries = xlsx.sheets.len()
            + xlsx.chartsheets.len()
            + xlsx.unreadable_sheets.len()
            + xlsx.unreadable_parts.len()
            + xlsx.defined_names.len()
            + sheet.merged_cells.len()
            + sheet.hyperlinks.len()
            + sheet.comments.len()
            + sheet.cells.len();
        assert_eq!(total_entries, MAX_STRUCTURE_ENTRIES);
        assert!(xlsx.entries_truncated);
        assert!(!xlsx.text_truncated);
        assert!(sheet.comments_truncated);
    }

    #[test]
    fn xlsx_malformed_styles_degrades_safely_and_surfaces_unreadable_parts() {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let sheet = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\" s=\"1\"><v>46037</v></c></row>\
             </sheetData></worksheet>"
        );
        let zip = structure_xlsx_package_with(&[&sheet], None, Some("<styleSheet><broken"), false);

        let report = structure_of("bad-styles.xlsx", &zip);
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        let cell = &xlsx.sheets[0].cells[0];
        assert_eq!(cell.kind, "number");
        assert_eq!(cell.value, Some(XlsxScalar::Number(46_037.0)));
        assert_eq!(cell.raw_serial, None);
        assert_eq!(cell.number_format_id, None);
        assert_eq!(cell.number_format, None);
        assert_eq!(xlsx.unreadable_parts, ["xl/styles.xml"]);
        assert!(!xlsx.entries_truncated);
        assert!(!xlsx.text_truncated);

        // Per-field max_cell_chars also caps unreadable_parts and sets text_truncated.
        let capped_report = document_structure(
            zip,
            Some("bad-styles.xlsx"),
            None,
            Backend::Auto,
            &StructureOptions::default().with_max_cell_chars(8),
        )
        .expect("bad-styles with max_cell_chars=8");
        let StructurePayload::Xlsx(capped) = capped_report.payload else {
            panic!("xlsx payload expected");
        };
        assert_eq!(capped.unreadable_parts, ["xl/style"]);
        assert!(capped.text_truncated);
        assert!(!capped.entries_truncated);
    }

    #[test]
    fn xlsx_truncated_worksheet_salvaged_rows_surface_damage_and_respect_cap() {
        const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        let truncated_sheet = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>10</v></c></row>\
             <row r=\"2\"><c r=\"A2\"><v>20</v></c></row>\
             <row r=\"3\"><c r=\"A3\"><v>30</v></c></row>\
             <row r=\"4\"><c r=\"A4\"><v>99"
        );
        let zip = structure_xlsx_package_with(&[&truncated_sheet], None, None, false);

        let report = structure_of("salvaged.xlsx", &zip);
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert_eq!(xlsx.sheets.len(), 1);
        let sheet = &xlsx.sheets[0];
        assert_eq!(sheet.used_range.as_deref(), Some("A1:A3"));
        assert_eq!(sheet.cells.len(), 3);
        let values: Vec<_> = sheet.cells.iter().map(|c| c.value.clone()).collect();
        assert_eq!(
            values,
            vec![
                Some(XlsxScalar::Number(10.0)),
                Some(XlsxScalar::Number(20.0)),
                Some(XlsxScalar::Number(30.0)),
            ]
        );
        let damage = sheet
            .damage
            .as_deref()
            .expect("truncated worksheet must surface damage notice");
        assert!(!damage.is_empty());
        assert!(!xlsx.entries_truncated);
        assert!(!xlsx.text_truncated);

        // Per-field max_cell_chars also caps sheet.damage and sets text_truncated.
        let capped_report = document_structure(
            zip,
            Some("salvaged.xlsx"),
            None,
            Backend::Auto,
            &StructureOptions::default().with_max_cell_chars(8),
        )
        .expect("salvaged worksheet with max_cell_chars=8");
        let StructurePayload::Xlsx(capped) = capped_report.payload else {
            panic!("xlsx payload expected");
        };
        let capped_damage = capped.sheets[0]
            .damage
            .as_deref()
            .expect("capped damage notice must remain Some");
        assert_eq!(capped_damage.chars().count(), 8);
        assert!(damage.starts_with(capped_damage));
        assert!(capped.text_truncated);
        assert!(!capped.entries_truncated);
    }

    #[test]
    fn the_structure_ceiling_and_audit_bind_the_office_leg() {
        // the office leg's input ceiling: the same message shape as
        // page_geometry's office leg (the 32 MiB default under None)
        let big = vec![b'x'; 33 * 1024 * 1024];
        let err = document_structure(
            big,
            Some("big.docx"),
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("input ceiling is 32.0 MiB"),
            "{err}"
        );
        // a zip bomb dies in the audit before the engine parses anything
        // (the office leg runs the same audit every office lane runs)
        let bomb = zip_container(&[("word/document.xml", 8, b"x", Some(600 * 1024 * 1024))]);
        let err = document_structure(
            bomb,
            Some("bomb.docx"),
            None,
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("decompression limit exceeded"),
            "{err}"
        );
    }

    #[test]
    fn zip_parts_deduplicates_repeated_eocd_candidates_and_caps_amplification() {
        // Build a valid minimal DOCX with 50 entries and append 200 valid
        // duplicate EOCD records whose comments swallow later records.
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            (
                "[Content_Types].xml".into(),
                br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#.to_vec(),
            ),
            (
                "_rels/.rels".into(),
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#.to_vec(),
            ),
            (
                "word/document.xml".into(),
                br#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>hello</w:t></w:r></w:p></w:body></w:document>"#.to_vec(),
            ),
        ];
        for i in 0..47 {
            entries.push((format!("junk/{i}.bin"), vec![b'x']));
        }
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect();
        let base_zip = zip_of(&refs);
        let cd_offset = base_zip
            .windows(4)
            .position(|w| w == ZIP_CENTRAL_SIG)
            .expect("central directory signature present");
        let records = entries.len() as u16;
        let mut tail = Vec::new();
        for _ in 0..200 {
            let mut rec = Vec::with_capacity(22 + tail.len());
            rec.extend_from_slice(&ZIP_EOCD_SIG);
            rec.extend_from_slice(&0u16.to_le_bytes());
            rec.extend_from_slice(&0u16.to_le_bytes());
            rec.extend_from_slice(&records.to_le_bytes());
            rec.extend_from_slice(&records.to_le_bytes());
            rec.extend_from_slice(&0u32.to_le_bytes());
            rec.extend_from_slice(&(cd_offset as u32).to_le_bytes());
            rec.extend_from_slice(&(tail.len() as u16).to_le_bytes());
            rec.extend_from_slice(&tail);
            tail = rec;
        }
        let mut duplicated = base_zip.clone();
        duplicated.extend_from_slice(&tail);

        // Deduplication yields exactly the 50 unique entries, not 201 * 50.
        let parts = zip_parts(&duplicated).unwrap().unwrap();
        assert_eq!(parts.len(), entries.len());
        let converted = to_markdown(duplicated, None, Some("docx"), Backend::Oxide, None).unwrap();
        assert!(converted.output.contains("hello"), "{}", converted.output);

        // Varying-delta EOCD records targeting the same CD with distinct
        // prepend offsets cannot amplify past the cumulative record budget.
        let mut varying_tail = Vec::new();
        for delta in 1u32..=120 {
            let stated_offset = (cd_offset as u32).saturating_sub(delta);
            let mut rec = Vec::with_capacity(22 + varying_tail.len());
            rec.extend_from_slice(&ZIP_EOCD_SIG);
            rec.extend_from_slice(&0u16.to_le_bytes());
            rec.extend_from_slice(&0u16.to_le_bytes());
            rec.extend_from_slice(&records.to_le_bytes());
            rec.extend_from_slice(&records.to_le_bytes());
            rec.extend_from_slice(&0u32.to_le_bytes());
            rec.extend_from_slice(&stated_offset.to_le_bytes());
            rec.extend_from_slice(&(varying_tail.len() as u16).to_le_bytes());
            rec.extend_from_slice(&varying_tail);
            varying_tail = rec;
        }
        let mut hostile = base_zip;
        hostile.extend_from_slice(&varying_tail);
        let err = zip_parts(&hostile)
            .err()
            .expect("excessive varying-delta EOCDs must fail closed");
        assert!(
            err.to_string().contains("central-directory audit budget"),
            "{err}"
        );
    }

    // --- the end-of-directory resolver: the indexed answer must equal the
    // pre-index answer, candidate for candidate -------------------------

    /// A zip32 end record with every field a fixture wants to vary, so a
    /// shape can be pinned by the field it exercises rather than by
    /// byte-patching a writer's output.
    fn zip32_end_record(
        disk: u16,
        cd_disk: u16,
        on_this_disk: u16,
        total: u16,
        cd_size: u32,
        cd_offset: u32,
    ) -> Vec<u8> {
        let mut out = ZIP_EOCD_SIG.to_vec();
        out.extend(disk.to_le_bytes());
        out.extend(cd_disk.to_le_bytes());
        out.extend(on_this_disk.to_le_bytes());
        out.extend(total.to_le_bytes());
        out.extend(cd_size.to_le_bytes());
        out.extend(cd_offset.to_le_bytes());
        out.extend(0u16.to_le_bytes()); // comment length
        out
    }

    /// The zip32 end record that puts a candidate on the zip64 ladder: all
    /// three sentinel fields set, honest disks and counts.
    fn sentinel_zip32_end_record() -> Vec<u8> {
        zip32_end_record(0, 0, u16::MAX, u16::MAX, u32::MAX, u32::MAX)
    }

    /// A zip64 end record's fields at their fixed 56-byte width (the size
    /// field names the bytes after itself, so 44 is the minimal honest
    /// record).
    #[derive(Clone, Copy)]
    struct Zip64Record {
        size: u64,
        disk: u32,
        disk_with: u32,
        on_this_disk: u64,
        count: u64,
        cd_size: u64,
        cd_offset: u64,
    }

    impl Zip64Record {
        fn honest(count: u64) -> Self {
            Self {
                size: 44,
                disk: 0,
                disk_with: 0,
                on_this_disk: count,
                count,
                cd_size: 0,
                cd_offset: 0,
            }
        }

        fn encode(self) -> Vec<u8> {
            let mut out = ZIP64_EOCD_SIG.to_vec();
            out.extend(self.size.to_le_bytes());
            out.extend(45u16.to_le_bytes()); // version made by
            out.extend(45u16.to_le_bytes()); // version needed
            out.extend(self.disk.to_le_bytes());
            out.extend(self.disk_with.to_le_bytes());
            out.extend(self.on_this_disk.to_le_bytes());
            out.extend(self.count.to_le_bytes());
            out.extend(self.cd_size.to_le_bytes());
            out.extend(self.cd_offset.to_le_bytes());
            out
        }
    }

    /// The 20-byte zip64 locator: the directory's disk, the offset the
    /// record is declared at, and the disk count.
    fn zip64_locator(disk: u32, record: u64, disks: u32) -> Vec<u8> {
        let mut out = ZIP64_LOCATOR_SIG.to_vec();
        out.extend(disk.to_le_bytes());
        out.extend(record.to_le_bytes());
        out.extend(disks.to_le_bytes());
        out
    }

    /// A container whose zip64 footer is laid out by hand: each record is
    /// written at its offset in the order given (later writes win, so a
    /// fixture can make records overlap the way a hostile writer can), then
    /// the locator, then an all-sentinel zip32 end record 20 bytes past it
    /// (the locator's only legal position).
    fn zip64_layout(
        records: &[(usize, Zip64Record)],
        locator_at: usize,
        (locator_disk, declared_record, disks): (u32, u64, u32),
    ) -> Vec<u8> {
        let eocd_at = locator_at + 20;
        let end = records
            .iter()
            .map(|&(at, _)| at + 56)
            .chain([eocd_at + 22])
            .max()
            .unwrap_or(eocd_at + 22);
        let mut bytes = vec![b'x'; end];
        for &(at, record) in records {
            bytes[at..at + 56].copy_from_slice(&record.encode());
        }
        bytes[locator_at..locator_at + 20].copy_from_slice(&zip64_locator(
            locator_disk,
            declared_record,
            disks,
        ));
        bytes[eocd_at..eocd_at + 22].copy_from_slice(&sentinel_zip32_end_record());
        bytes
    }

    /// A real archive with an honest zip64 footer: the zip64 end record
    /// directly before its locator, the record's own directory size and
    /// offset, and an all-sentinel zip32 end record.
    fn zip64_of(parts: &[(&str, &[u8])]) -> Vec<u8> {
        let zip32 = zip_of(parts);
        let body = &zip32[..zip32.len() - 22];
        let cd_offset = body
            .windows(4)
            .position(|window| window == ZIP_CENTRAL_SIG)
            .expect("zip_of writes a central directory");
        let record_at = body.len();
        let count = parts.len() as u64;
        let mut out = body.to_vec();
        out.extend(
            Zip64Record {
                size: 44,
                disk: 0,
                disk_with: 0,
                on_this_disk: count,
                count,
                cd_size: (record_at - cd_offset) as u64,
                cd_offset: cd_offset as u64,
            }
            .encode(),
        );
        out.extend(zip64_locator(0, record_at as u64, 1));
        out.extend(sentinel_zip32_end_record());
        out
    }

    /// The pre-index resolver, kept verbatim as the differential oracle for
    /// [`EocdScanIndex`]: the same ladder, but every candidate rescans the
    /// buffer for the central signature and the zip64 end record. Only the
    /// tests call it; the resolved triple is `(records, base, delta)`.
    fn reference_resolve_eocd(bytes: &[u8], pos: usize) -> Option<(u64, u64, u64)> {
        let comment_len = le16(bytes, pos + 20)? as usize;
        let end = pos.checked_add(22)?.checked_add(comment_len)?;
        if end > bytes.len() {
            return None;
        }
        if le16(bytes, pos + 4)? != le16(bytes, pos + 6)? {
            return None;
        }
        let on_this_disk = u64::from(le16(bytes, pos + 8)?);
        let total = u64::from(le16(bytes, pos + 10)?);
        let cd_size = le32(bytes, pos + 12)?;
        let cd_offset = u64::from(le32(bytes, pos + 16)?);
        let zip64_capped =
            total == u64::from(u16::MAX) || cd_size == u32::MAX || cd_offset == u64::from(u32::MAX);
        if zip64_capped && let Some(locator) = read_zip64_locator(bytes, pos) {
            return reference_resolve_zip64(bytes, pos, locator);
        }
        reference_resolve_zip32(bytes, pos, on_this_disk, total, cd_offset)
    }

    fn reference_resolve_zip32(
        bytes: &[u8],
        pos: usize,
        on_this_disk: u64,
        total: u64,
        cd_offset: u64,
    ) -> Option<(u64, u64, u64)> {
        if total == 0 {
            if on_this_disk == 0 {
                return Some((0, pos as u64, 0));
            }
            let base = cd_offset.max(pos as u64);
            if base == pos as u64 {
                return None;
            }
            return Some((on_this_disk, base, 0));
        }
        if cd_offset >= pos as u64 {
            return None;
        }
        let base = reference_locate_cd_base(bytes, cd_offset, pos)?;
        Some((
            on_this_disk.max(total),
            base as u64,
            base as u64 - cd_offset,
        ))
    }

    fn reference_locate_cd_base(bytes: &[u8], cd_offset: u64, limit: usize) -> Option<usize> {
        let stated = usize::try_from(cd_offset).ok()?;
        let stated_end = stated.checked_add(4)?;
        if bytes.get(stated..stated_end)?.starts_with(&ZIP_CENTRAL_SIG) {
            return Some(stated);
        }
        let window = bytes.get(stated..limit)?;
        let mut probe = 0;
        while let Some(hit) = memchr::memchr(0x02, &window[probe..]) {
            let at = probe + hit;
            probe = at + 1;
            let Some(sig) = at.checked_sub(3) else {
                continue;
            };
            if window[sig..=at].starts_with(&ZIP_CENTRAL_SIG) {
                return Some(stated + sig);
            }
        }
        None
    }

    fn reference_resolve_zip64(
        bytes: &[u8],
        eocd_pos: usize,
        (locator_disk, declared_record, disks): (u32, u64, u32),
    ) -> Option<(u64, u64, u64)> {
        let locator = eocd_pos.checked_sub(20)?;
        if declared_record >= locator as u64 || disks > 1 {
            return None;
        }
        let start = usize::try_from(declared_record).ok()?;
        let window = bytes.get(start..locator)?;
        let mut probe = 0;
        while let Some(hit) = memchr::memchr(0x06, &window[probe..]) {
            let at = probe + hit;
            probe = at + 1;
            let Some(record) = at.checked_sub(3) else {
                continue;
            };
            if !window[record..=at].starts_with(&ZIP64_EOCD_SIG) {
                continue;
            }
            let record = start + record;
            let delta = record as u64 - declared_record;
            let record_size = le64(bytes, record + 4)?;
            if record_size < 40 {
                continue;
            }
            if record_size.checked_add(12) != Some((locator - record) as u64) {
                continue;
            }
            let tail = record_size.saturating_sub(44) as usize;
            let record_end = record.checked_add(56)?.checked_add(tail)?;
            if record_end > bytes.len() {
                continue;
            }
            let disk = le32(bytes, record + 16)?;
            let disk_with = le32(bytes, record + 20)?;
            if disk_with != locator_disk {
                continue;
            }
            let on_this_disk = le64(bytes, record + 24)?;
            let count = le64(bytes, record + 32)?;
            let cd_offset = le64(bytes, record + 48)?;
            if (record as u64) < count.saturating_mul(46).saturating_add(cd_offset) {
                continue;
            }
            if disk != disk_with || on_this_disk > count {
                return None;
            }
            let base = cd_offset.checked_add(delta)?;
            return Some((count, base, delta));
        }
        None
    }

    /// Every end-record candidate a production scan visits, in its backward
    /// order.
    fn eocd_candidates(bytes: &[u8]) -> Vec<usize> {
        let mut candidates = Vec::new();
        let mut probe = bytes.len();
        while let Some(hit) = memchr::memrchr(0x06, &bytes[..probe]) {
            probe = hit;
            if let Some(pos) = hit.checked_sub(3)
                && bytes[pos..=hit].starts_with(&ZIP_EOCD_SIG)
            {
                candidates.push(pos);
            }
        }
        candidates
    }

    /// Assert one shared index answers every candidate exactly as the
    /// pre-index reference does (the shape both production scans use),
    /// in both the normal direct-then-indexed path and a forced-indexed pass,
    /// returning how many candidates the fixture carried and how many of
    /// them resolved.
    fn assert_indexed_matches_reference(label: &str, bytes: &[u8]) -> (usize, usize) {
        let candidates = eocd_candidates(bytes);
        let mut normal_index = EocdScanIndex::new(bytes, 0);
        let mut forced_index = EocdScanIndex {
            direct_central_scan_bytes: bytes.len(),
            direct_zip64_scan_bytes: bytes.len(),
            ..EocdScanIndex::new(bytes, 0)
        };
        let mut resolved = 0;
        for &pos in &candidates {
            let expected = reference_resolve_eocd(bytes, pos);
            let normal = resolve_eocd(&mut normal_index, pos)
                .expect("normal index must not exceed budget on test fixture")
                .map(|found| (found.records, found.base, found.delta));
            let forced = resolve_eocd(&mut forced_index, pos)
                .expect("forced index must not exceed budget on test fixture")
                .map(|found| (found.records, found.base, found.delta));
            resolved += usize::from(normal.is_some());
            assert_eq!(
                normal, expected,
                "{label}: candidate at {pos} resolved differently from the pre-index reference (normal)"
            );
            assert_eq!(
                forced, expected,
                "{label}: candidate at {pos} resolved differently from the pre-index reference (forced-indexed)"
            );
        }
        (candidates.len(), resolved)
    }

    /// The audited parts of an archive, as the fields a resolution decision
    /// determines (`name`, `method`, rebased local-header start).
    fn audited_parts(bytes: &[u8]) -> Vec<(Vec<u8>, u16, u64)> {
        zip_parts(bytes)
            .expect("fixture must be auditable")
            .expect("fixture must carry a zip directory")
            .into_iter()
            .map(|part| (part.name.to_vec(), part.method, part.header_start))
            .collect()
    }

    /// A deterministic xorshift draw (the suite's usual spelling), so the
    /// synthetic layouts below are reproduced exactly on every run.
    fn xorshift(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    /// A value the resolver branches on: zero, the record widths, the zip64
    /// sentinels, and a small range, so a synthetic layout lands on
    /// interesting field values far more often than uniform noise would.
    fn interesting_field(state: &mut u64) -> u64 {
        const VALUES: [u64; 12] = [
            0,
            1,
            4,
            20,
            22,
            40,
            44,
            46,
            56,
            0xFFFF,
            u32::MAX as u64,
            u64::MAX,
        ];
        VALUES[(xorshift(state) % VALUES.len() as u64) as usize]
    }

    /// One synthetic signature block: a signature and its fixed-width body
    /// filled with [`interesting_field`] words, so blocks can be dropped at
    /// any offset and deliberately overlap.
    fn synthetic_signature_block(state: &mut u64) -> Vec<u8> {
        let (sig, width) = match xorshift(state) % 4 {
            0 => (ZIP_CENTRAL_SIG.as_slice(), 46),
            1 => (ZIP_EOCD_SIG.as_slice(), 22),
            2 => (ZIP64_EOCD_SIG.as_slice(), 56),
            _ => (ZIP64_LOCATOR_SIG.as_slice(), 20),
        };
        let mut out = sig.to_vec();
        while out.len() < width {
            out.extend((interesting_field(state) as u32).to_le_bytes());
        }
        out.truncate(width);
        out
    }

    /// A synthetic zip64 footer laid out honestly for its own position —
    /// record, its locator, the sentinel end record — with exactly one field
    /// drawn to a branch-relevant value, so the sweep reaches both the
    /// resolving and the rejecting paths at random offsets.
    fn synthetic_zip64_footer(at: usize, state: &mut u64) -> Vec<u8> {
        let count = xorshift(state) % 3;
        let mut record = Zip64Record::honest(count);
        match xorshift(state) % 6 {
            0 => record.disk = 1,                 // hard rejection after the disk match
            1 => record.disk_with = 1,            // locator-disk skip
            2 => record.on_this_disk = count + 1, // hard rejection on the counts
            3 => record.size = 40,                // never in a locator's bucket
            4 => record.count = 0,
            _ => {}
        }
        let mut out = record.encode();
        out.extend(zip64_locator(0, at as u64, 1));
        out.extend(sentinel_zip32_end_record());
        out
    }

    /// A synthetic container of scattered signature blocks at random,
    /// sometimes-overlapping offsets: a hostile layout the resolver must
    /// answer identically with and without the index.
    fn synthetic_eocd_container(seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        let len = 64 + (xorshift(&mut state) % 512) as usize;
        let mut bytes = vec![b'x'; len];
        for _ in 0..(2 + xorshift(&mut state) % 12) {
            let at = (xorshift(&mut state) as usize) % len;
            let block = if xorshift(&mut state).is_multiple_of(3) {
                synthetic_zip64_footer(at, &mut state)
            } else {
                synthetic_signature_block(&mut state)
            };
            let end = (at + block.len()).min(len);
            bytes[at..end].copy_from_slice(&block[..end - at]);
        }
        bytes
    }

    #[test]
    fn the_indexed_eocd_resolver_matches_the_pre_index_reference_on_every_shape() {
        // The families the resolution ladder distinguishes, each pinned as
        // bytes: a valid zip32 archive, the same archive behind a prepend
        // (the fallback-search shape), a prepend whose junk carries a decoy
        // central signature (the fallback's first hit is garbage), a
        // declared offset no central signature follows (the fallback miss),
        // a multi-disk end record, an honest zip64 footer, false zip64
        // records before the resolving one, a locator-disk skip, a hard
        // rejection with a resolvable record behind it in the same locator
        // bucket, and two candidates naming the same declared record.
        let zip32 = zip_of(&[("a.txt", b"alpha"), ("b.txt", b"beta")]);
        let prepended = [b"#!/bin/sh\nexec java -jar sfx.jar\n".as_slice(), &zip32].concat();
        let mut decoy_prepend = b"junk".to_vec();
        decoy_prepend.extend_from_slice(&ZIP_CENTRAL_SIG);
        decoy_prepend.extend_from_slice(b"\xff\xff\xff\xff");
        decoy_prepend.extend_from_slice(&zip32);

        let mut fallback_miss = b"prefix".to_vec();
        fallback_miss.extend(std::iter::repeat_n(b'x', 32));
        fallback_miss.extend(zip32_end_record(0, 0, 1, 1, 0, 4));
        // A later signature is outside this candidate's search window.
        fallback_miss.extend_from_slice(&ZIP_CENTRAL_SIG);

        let mut multi_disk = zip32.clone();
        let last = multi_disk.len() - 22;
        multi_disk[last..].copy_from_slice(&zip32_end_record(1, 0, 1, 1, 0, 0));

        // Both false records sit before the one that resolves and miss the
        // locator's bucket on their own size.
        let false_records_before_valid = zip64_layout(
            &[
                (0, Zip64Record::honest(1)),
                (300, Zip64Record::honest(1)),
                (344, Zip64Record::honest(1)),
            ],
            400,
            (0, 0, 1),
        );
        let skipped = Zip64Record {
            disk_with: 1,
            ..Zip64Record::honest(1)
        };
        let locator_disk_skip = zip64_layout(&[(300, skipped)], 356, (0, 300, 1));
        let skipped_then_valid = Zip64Record {
            size: 88,
            ..skipped
        };
        let locator_disk_skip_then_valid = zip64_layout(
            &[(300, skipped_then_valid), (344, Zip64Record::honest(1))],
            400,
            (0, 300, 1),
        );

        let mut directory_fit_miss = Zip64Record::honest(6);
        directory_fit_miss.size = 88;
        let directory_fit_miss_then_valid = zip64_layout(
            &[(300, directory_fit_miss), (344, Zip64Record::honest(1))],
            400,
            (0, 300, 1),
        );

        let before_declared_start = zip64_layout(
            &[
                (
                    300,
                    Zip64Record {
                        size: 88,
                        ..Zip64Record::honest(1)
                    },
                ),
                (344, Zip64Record::honest(1)),
            ],
            400,
            (0, 344, 1),
        );

        // The bucket's first record passes the locator's disk check and then
        // rejects the whole candidate on its own disk fields, so the
        // resolvable record behind it is never reached — the one behaviour a
        // pre-filtered index would silently change.
        let mut hard_rejection = Zip64Record::honest(1);
        hard_rejection.size = 88;
        hard_rejection.disk = 1;
        let hard_reject_then_valid = zip64_layout(
            &[(300, hard_rejection), (344, Zip64Record::honest(1))],
            400,
            (0, 300, 1),
        );
        let mut count_rejection = Zip64Record::honest(1);
        count_rejection.size = 88;
        count_rejection.on_this_disk = 2;
        let count_reject_then_valid = zip64_layout(
            &[(300, count_rejection), (344, Zip64Record::honest(1))],
            400,
            (0, 300, 1),
        );

        // Two candidates naming the same declared record offset, each
        // resolving the record its own locator sits after.
        let mut duplicate_locators = vec![b'x'; 100];
        duplicate_locators.extend(Zip64Record::honest(1).encode());
        duplicate_locators.extend(zip64_locator(0, 100, 1));
        duplicate_locators.extend(sentinel_zip32_end_record());
        duplicate_locators.extend([b'x'; 2]);
        duplicate_locators.extend(Zip64Record::honest(1).encode());
        duplicate_locators.extend(zip64_locator(0, 100, 1));
        duplicate_locators.extend(sentinel_zip32_end_record());

        let zip64 = zip64_of(&[("a.txt", b"alpha"), ("b.txt", b"beta")]);

        for (label, bytes, expected) in [
            ("zip32", zip32, (1, 1)),
            ("prepended", prepended, (1, 1)),
            ("decoy_prepend", decoy_prepend, (1, 1)),
            ("fallback_miss", fallback_miss, (1, 0)),
            ("multi_disk", multi_disk, (1, 0)),
            ("zip64", zip64, (1, 1)),
            (
                "false_records_before_valid",
                false_records_before_valid,
                (1, 1),
            ),
            ("locator_disk_skip", locator_disk_skip, (1, 0)),
            (
                "locator_disk_skip_then_valid",
                locator_disk_skip_then_valid,
                (1, 1),
            ),
            (
                "directory_fit_miss_then_valid",
                directory_fit_miss_then_valid,
                (1, 1),
            ),
            ("before_declared_start", before_declared_start, (1, 1)),
            ("hard_reject_then_valid", hard_reject_then_valid, (1, 0)),
            ("count_reject_then_valid", count_reject_then_valid, (1, 0)),
            ("duplicate_locators", duplicate_locators, (2, 2)),
        ] {
            let counts = assert_indexed_matches_reference(label, &bytes);
            assert_eq!(
                counts, expected,
                "{label}: the fixture must carry the candidates its shape claims"
            );
        }
    }

    #[test]
    fn synthetic_eocd_layouts_resolve_identically_with_and_without_the_index() {
        // Deterministic sweep over hostile layouts: every signature kind at
        // random, overlapping offsets with branch-relevant field values, so
        // the index's pre-filters and bucket ordering are compared against
        // the reference on shapes no hand-built fixture enumerates.
        let mut candidates_seen = 0;
        let mut resolved = 0;
        for seed in 1..=64u64 {
            let bytes = synthetic_eocd_container(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let (candidates, hits) =
                assert_indexed_matches_reference(&format!("seed {seed}"), &bytes);
            candidates_seen += candidates;
            resolved += hits;
        }
        // Guard the sweep against silently degenerating into fixtures with
        // no candidates or none that resolve.
        assert!(
            candidates_seen > 64,
            "sweep produced {candidates_seen} candidates"
        );
        assert!(resolved > 0, "sweep resolved no candidate");
    }

    #[test]
    fn dual_signature_floods_resolve_to_the_directory_of_the_clean_archive() {
        // A real archive plus decoy end records whose declared directory
        // offsets point into a flood of central-directory and zip64-end
        // signatures: every decoy must resolve exactly as the pre-index
        // reference decides (none of them to a walkable directory), so the
        // audited union and the sniffed parts stay the real entries.
        let owned: Vec<(String, Vec<u8>)> = (0..24)
            .map(|i| (format!("part{i}.txt"), format!("body {i}").into_bytes()))
            .collect();
        let parts: Vec<(&str, &[u8])> = owned
            .iter()
            .map(|(name, body)| (name.as_str(), body.as_slice()))
            .collect();
        let clean = zip_of(&parts);
        let eocd_at = clean.len() - 22;
        let mut flood = clean[..eocd_at].to_vec();

        // A region of central signatures whose record bodies cannot parse,
        // then a region of zip64 end records no decoy locator can reach.
        let unparsable_cd = flood.len();
        flood.extend_from_slice(&ZIP_CENTRAL_SIG);
        flood.extend(std::iter::repeat_n(0xFFu8, 42));
        flood.extend_from_slice(&ZIP_CENTRAL_SIG);
        flood.extend(std::iter::repeat_n(0xFFu8, 42));
        let zip64_flood_at = flood.len();
        for _ in 0..64 {
            flood.extend(Zip64Record::honest(1).encode());
        }

        for _ in 0..200 {
            flood.extend(zip32_end_record(0, 0, 1, 1, 0, unparsable_cd as u32));
        }
        for _ in 0..200 {
            flood.extend(zip64_locator(0, zip64_flood_at as u64, 1));
            flood.extend(sentinel_zip32_end_record());
        }
        // The real end record stays last, where the backward candidate scan
        // meets it first and the decoys behind it are the rest of the union.
        flood.extend_from_slice(&clean[eocd_at..]);

        // All 401 candidates are visited: the 200 zip32 decoys resolve to
        // the unparsable signature run (their walk then fails), the 200
        // zip64 decoys resolve to no record at all, and only the real end
        // record resolves to a walkable directory.
        assert_eq!(
            assert_indexed_matches_reference("dual_flood", &flood),
            (401, 201)
        );
        assert_eq!(audited_parts(&flood), audited_parts(&clean));
        let sniffed: Vec<Vec<u8>> = first_eocd_zip_parts(ZipWindow::whole(&flood))
            .expect("flood must still sniff a directory")
            .into_iter()
            .map(|part| part.name.to_vec())
            .collect();
        let clean_sniffed: Vec<Vec<u8>> = first_eocd_zip_parts(ZipWindow::whole(&clean))
            .expect("clean archive must sniff a directory")
            .into_iter()
            .map(|part| part.name.to_vec())
            .collect();
        assert_eq!(sniffed, clean_sniffed);
    }

    #[test]
    fn sparse_central_signature_index_is_exact_across_stride_boundaries() {
        let mut bytes = vec![b'x'; CENTRAL_SIG_STRIDE * 6];
        let p0 = 16;
        // Cluster 1: skipped sig at prev + stride - 1, stored sig at prev + stride.
        // Cluster 2: skipped sig at prev2 + stride - 1, stored sig at prev2 + stride + 1.
        let p1 = p0 + CENTRAL_SIG_STRIDE * 3;
        let placements = [
            p0,
            p0 + CENTRAL_SIG_STRIDE - 1,
            p0 + CENTRAL_SIG_STRIDE,
            p1,
            p1 + CENTRAL_SIG_STRIDE - 1,
            p1 + CENTRAL_SIG_STRIDE + 1,
        ];
        for at in placements {
            bytes[at..at + 4].copy_from_slice(&ZIP_CENTRAL_SIG);
        }

        let mut index = EocdScanIndex {
            direct_central_scan_bytes: bytes.len(),
            ..EocdScanIndex::new(&bytes, 0)
        };
        let query_points = [
            0,
            p0,
            p0 + 1,
            p0 + CENTRAL_SIG_STRIDE - 5,
            p0 + CENTRAL_SIG_STRIDE - 2,
            p0 + CENTRAL_SIG_STRIDE - 1,
            p0 + CENTRAL_SIG_STRIDE,
            p0 + CENTRAL_SIG_STRIDE + 1,
            p1 - 1,
            p1,
            p1 + 1,
            p1 + CENTRAL_SIG_STRIDE - 2,
            p1 + CENTRAL_SIG_STRIDE - 1,
            p1 + CENTRAL_SIG_STRIDE,
            p1 + CENTRAL_SIG_STRIDE + 1,
            p1 + CENTRAL_SIG_STRIDE + 2,
            bytes.len() - 4,
        ];
        let limit_points = [
            p0 + CENTRAL_SIG_STRIDE - 1,
            p0 + CENTRAL_SIG_STRIDE + 2,
            p0 + CENTRAL_SIG_STRIDE + 3,
            p0 + CENTRAL_SIG_STRIDE + 4,
            p1 + CENTRAL_SIG_STRIDE + 2,
            p1 + CENTRAL_SIG_STRIDE + 3,
            p1 + CENTRAL_SIG_STRIDE + 4,
            p1 + CENTRAL_SIG_STRIDE + 5,
            bytes.len(),
        ];
        for &stated in &query_points {
            for &limit in &limit_points {
                if stated >= limit {
                    continue;
                }
                let got = index
                    .locate_cd_base(stated, limit)
                    .expect("sparse index must not error on valid test buffer");
                let expected = reference_locate_cd_base(&bytes, stated as u64, limit);
                assert_eq!(
                    got, expected,
                    "stated={stated}, limit={limit}: sparse index drifted from reference"
                );
            }
        }
        assert!(index.sparse_central_sigs.is_some());
    }

    #[test]
    fn dense_central_signature_flood_stays_bounded_by_stride() {
        let dense_len = CENTRAL_SIG_STRIDE * 32;
        let gap_len = CENTRAL_SIG_STRIDE * 4;
        let mut bytes = Vec::with_capacity(dense_len + gap_len + 22 * 16);
        while bytes.len() < dense_len {
            bytes.extend_from_slice(&ZIP_CENTRAL_SIG);
        }
        let gap_start = bytes.len();
        bytes.resize(gap_start + gap_len, 0);
        // Enough decoys scanning the empty gap to exhaust direct_central_scan_bytes
        // and force sparse_central_sigs construction across the dense flood.
        for _ in 0..16 {
            bytes.extend(zip32_end_record(0, 0, 1, 1, 0, gap_start as u32));
        }

        let candidates = eocd_candidates(&bytes);
        let mut index = EocdScanIndex::new(&bytes, 0);
        for &pos in &candidates {
            assert!(
                resolve_eocd(&mut index, pos)
                    .expect("sparse index must fit within cap")
                    .is_none()
            );
        }
        let (stride, sigs) = index
            .sparse_central_sigs
            .as_ref()
            .expect("multi-decoy gap misses must engage sparse_central_sigs");
        assert_eq!(*stride, CENTRAL_SIG_STRIDE);
        assert!(
            sigs.len() <= bytes.len() / CENTRAL_SIG_STRIDE + 1,
            "sparse_central_sigs kept {} entries for {} bytes",
            sigs.len(),
            bytes.len()
        );
        assert_eq!(
            assert_indexed_matches_reference("dense_central_flood", &bytes),
            (16, 0)
        );
    }

    #[test]
    fn dense_zip64_flood_targeting_one_locator_deduplicates_and_preserves_hard_rejection() {
        for (label, first_bad) in [
            (
                "disk_mismatch",
                Zip64Record {
                    disk: 1,
                    ..Zip64Record::honest(0)
                },
            ),
            (
                "on_this_disk_exceeds_count",
                Zip64Record {
                    on_this_disk: 1,
                    ..Zip64Record::honest(0)
                },
            ),
        ] {
            let record_count = 200;
            let locator_at = record_count * 56;
            let mut records = Vec::with_capacity(record_count);
            for i in 0..record_count {
                let offset = i * 56;
                let mut rec = if i == 0 {
                    first_bad
                } else {
                    Zip64Record::honest(0)
                };
                rec.size = (locator_at - offset - 12) as u64;
                records.push((offset, rec));
            }
            let bytes = zip64_layout(&records, locator_at, (0, 0, 1));
            let candidates = eocd_candidates(&bytes);
            assert_eq!(candidates.len(), 1);
            let mut index = EocdScanIndex {
                direct_zip64_scan_bytes: bytes.len(),
                ..EocdScanIndex::new(&bytes, 0)
            };
            let resolved = resolve_eocd(&mut index, candidates[0])
                .expect("single-locator flood must deduplicate within cap");
            assert!(
                resolved.is_none(),
                "{label}: first matching record must hard-reject the candidate"
            );
            let map = index
                .zip64_first_match
                .as_ref()
                .expect("forced-indexed pass must populate zip64_first_match");
            assert_eq!(
                map.len(),
                1,
                "{label}: 200 records targeting one locator must deduplicate to 1 map entry"
            );
            assert_eq!(map.get(&locator_at), Some(&0));
            assert_eq!(assert_indexed_matches_reference(label, &bytes), (1, 0));
        }
    }

    #[test]
    fn distinct_zip64_locator_cap_fails_closed_in_audit_and_sniff() {
        // 6 distinct valid ZIP64 (record, locator, sentinel EOCD) units.
        let mut bytes = Vec::new();
        for _ in 0..6 {
            let record_at = bytes.len();
            bytes.extend(Zip64Record::honest(0).encode());
            bytes.extend(zip64_locator(0, record_at as u64, 1));
            bytes.extend(sentinel_zip32_end_record());
        }

        // At the exact cap (6), both audit and sniff succeed cleanly.
        let exact_index = EocdScanIndex {
            direct_zip64_scan_bytes: bytes.len(),
            max_zip64_entries: 6,
            ..EocdScanIndex::new(&bytes, 0)
        };
        assert!(
            first_eocd_zip_parts_with_index(exact_index).is_some_and(|parts| parts.is_empty()),
            "exact cap must resolve cleanly"
        );

        // One over the cap (5 < 6), zip_parts fails closed with a budget error
        // and first_eocd_zip_parts returns None immediately.
        let capped_audit = EocdScanIndex {
            direct_zip64_scan_bytes: bytes.len(),
            max_zip64_entries: 5,
            ..EocdScanIndex::new(&bytes, 0)
        };
        let err = match zip_parts_with_index(capped_audit) {
            Err(err) => err,
            Ok(_) => panic!("exceeding the zip64 index cap must fail closed"),
        };
        assert!(
            err.to_string().contains("signature-index budget"),
            "unexpected error: {err}"
        );

        let capped_sniff = EocdScanIndex {
            direct_zip64_scan_bytes: bytes.len(),
            max_zip64_entries: 5,
            ..EocdScanIndex::new(&bytes, 0)
        };
        assert!(
            first_eocd_zip_parts_with_index(capped_sniff).is_none(),
            "sniff must fail closed to None when the zip64 index cap is exceeded"
        );
    }

    #[test]
    fn normal_and_single_decoy_scans_allocate_neither_eocd_index() {
        let zip32 = zip_of(&[("a.txt", b"alpha")]);
        let prepended = [b"#!/bin/sh\n".as_slice(), &zip32].concat();
        let zip64 = zip64_of(&[("a.txt", b"alpha")]);
        for (label, bytes) in [
            ("zip32", zip32.as_slice()),
            ("prepended_zip32", prepended.as_slice()),
            ("zip64", zip64.as_slice()),
        ] {
            let mut index = EocdScanIndex::new(bytes, 0);
            for pos in eocd_candidates(bytes) {
                let _ = resolve_eocd(&mut index, pos).expect("normal scan must not error");
            }
            assert!(
                index.sparse_central_sigs.is_none(),
                "{label}: normal scan must not build sparse_central_sigs"
            );
            assert!(
                index.zip64_first_match.is_none(),
                "{label}: normal scan must not build zip64_first_match"
            );
        }
    }

    #[test]
    fn forced_index_windowed_walk_matches_direct_walk_with_nonzero_base() {
        let padding = vec![b'p'; 64 * 1024];
        let parts: [(&str, &[u8]); 2] =
            [("mimetype", b"application/epub+zip"), ("big.bin", &padding)];
        let zip32 = zip_of(&parts);
        let prepended_zip32 = [vec![b'x'; 2048].as_slice(), &zip32].concat();
        let zip64 = zip64_of(&parts);

        for (label, archive, expect_sparse, expect_zip64_map) in [
            ("prepended_zip32", prepended_zip32, true, false),
            ("zip64", zip64, false, true),
        ] {
            let base = archive.len() - 4096;
            assert!(base > 0, "{label}: test requires a nonzero window base");
            let window = &archive[base..];
            let candidates = eocd_candidates(window);
            assert!(
                !candidates.is_empty(),
                "{label}: tail window must contain EOCD"
            );

            let mut direct_index = EocdScanIndex::new(window, base as u64);
            let mut forced_index = EocdScanIndex {
                direct_central_scan_bytes: window.len(),
                direct_zip64_scan_bytes: window.len(),
                ..EocdScanIndex::new(window, base as u64)
            };
            for &pos in &candidates {
                let direct = resolve_eocd(&mut direct_index, pos)
                    .expect("direct windowed scan must not error")
                    .map(|found| (found.records, found.base, found.delta));
                let forced = resolve_eocd(&mut forced_index, pos)
                    .expect("forced-index windowed scan must not error")
                    .map(|found| (found.records, found.base, found.delta));
                assert_eq!(
                    forced, direct,
                    "{label}: forced-index windowed resolution drifted from direct walk at pos={pos}"
                );
            }
            assert_eq!(
                forced_index.sparse_central_sigs.is_some(),
                expect_sparse,
                "{label}: sparse_central_sigs engagement mismatch"
            );
            assert_eq!(
                forced_index.zip64_first_match.is_some(),
                expect_zip64_map,
                "{label}: zip64_first_match engagement mismatch"
            );

            let whole_parts: Vec<(Vec<u8>, u16, u64)> =
                first_eocd_zip_parts(ZipWindow::whole(&archive))
                    .expect("whole archive must resolve")
                    .into_iter()
                    .map(|part| (part.name.to_vec(), part.method, part.header_start))
                    .collect();
            let forced_parts: Vec<(Vec<u8>, u16, u64)> =
                first_eocd_zip_parts_with_index(EocdScanIndex {
                    direct_central_scan_bytes: window.len(),
                    direct_zip64_scan_bytes: window.len(),
                    ..EocdScanIndex::new(window, base as u64)
                })
                .expect("forced-index tail window must resolve")
                .into_iter()
                .map(|part| (part.name.to_vec(), part.method, part.header_start))
                .collect();
            assert_eq!(
                forced_parts, whole_parts,
                "{label}: forced-index tail window parts drifted from whole-input walk"
            );

            // A window starting AFTER the directory/zip64 record must reject
            // identically on both direct and forced-index paths.
            let tiny_base = archive.len() - 64;
            let tiny_window = &archive[tiny_base..];
            assert!(
                first_eocd_zip_parts_with_index(EocdScanIndex::new(tiny_window, tiny_base as u64))
                    .is_none(),
                "{label}: direct walk must reject a directory starting before window base"
            );
            assert!(
                first_eocd_zip_parts_with_index(EocdScanIndex {
                    direct_central_scan_bytes: tiny_window.len(),
                    direct_zip64_scan_bytes: tiny_window.len(),
                    ..EocdScanIndex::new(tiny_window, tiny_base as u64)
                })
                .is_none(),
                "{label}: forced-index walk must reject a directory starting before window base"
            );
        }
    }

    #[test]
    fn a_tail_window_walks_the_same_directory_a_whole_input_walk_does() {
        use std::io::{Seek as _, SeekFrom};

        // The late-container resolver reads only a file's tail window, so
        // every declared offset in the footer is input-absolute while the walk
        // sees window coordinates. Both footers must resolve to the same parts
        // the whole-input walk finds: the directory (and the metadata that
        // names the format) can lie far past a 64 KiB sniff prefix.
        let padding = vec![b'p'; LATE_ZIP_WINDOW_BYTES + 512 * 1024];
        let parts: [(&str, &[u8]); 2] =
            [("mimetype", b"application/epub+zip"), ("big.bin", &padding)];
        let deflated = zip_container(&[
            ("mimetype", 8, b"application/epub+zip", None),
            ("big.bin", 0, &padding, None),
        ]);
        for (label, archive) in [
            ("zip32", zip_of(&parts)),
            ("zip64", zip64_of(&parts)),
            ("zip32-deflated", deflated),
        ] {
            let names = |window: ZipWindow<'_>| -> Vec<Vec<u8>> {
                first_eocd_zip_parts(window)
                    .unwrap_or_else(|| panic!("{label}: no directory resolved"))
                    .into_iter()
                    .map(|part| part.name.to_vec())
                    .collect()
            };
            let whole = names(ZipWindow::whole(&archive));
            assert_eq!(whole.len(), parts.len(), "{label}: {whole:?}");
            let base = archive.len() - 4096;
            let windowed = names(ZipWindow {
                bytes: &archive[base..],
                base: base as u64,
            });
            assert_eq!(windowed, whole, "{label}: window walk drifted");
            assert_eq!(sniff(&archive), Some("epub"), "{label}");

            let prefix = &archive[..SNIFF_PREFIX_BYTES];
            assert_eq!(
                sniff_late_zip_bytes(&archive, prefix, None),
                Some(Kind::Epub),
                "{label}: resident late resolution did not classify the outer package"
            );

            let path = std::env::temp_dir().join(format!(
                "tors-late-container-{label}-{}",
                std::process::id()
            ));
            std::fs::write(&path, &archive).expect("write late-container fixture");
            let mut file = std::fs::File::open(&path).expect("open late-container fixture");
            let len = file.metadata().expect("stat late-container fixture").len();
            file.seek(SeekFrom::Start(SNIFF_PREFIX_BYTES as u64))
                .expect("position late-container fixture after its prefix");
            let resolved = sniff_late_zip_container(&mut file, len, prefix, None)
                .expect("read late-container fixture");
            let cursor = file.stream_position().expect("read restored cursor");
            drop(file);
            std::fs::remove_file(&path).expect("remove late-container fixture");
            assert_eq!(
                resolved,
                Some(Kind::Epub),
                "{label}: file late resolution did not classify the outer package"
            );
            assert_eq!(
                cursor, SNIFF_PREFIX_BYTES as u64,
                "{label}: cursor was not restored"
            );
        }
    }

    #[test]
    fn sniff_bounds_zip_metadata_decompression_while_preserving_large_body_ooxml() {
        // Oversized deflated `mimetype` (> 4 KiB cap, even when declaring a
        // tiny uncompressed size): sniff returns None without inflating the
        // full payload.
        let big_mime = vec![b'a'; 16 * 1024];
        let mime_bomb = zip_container(&[("mimetype", 8, &big_mime, Some(100))]);
        assert_eq!(sniff(&mime_bomb), None);

        // Oversized deflated `[Content_Types].xml` (> 2 MiB cap, even when
        // declaring a tiny uncompressed size): sniff returns None without
        // inflating past the sniff cap.
        let big_ct = vec![b' '; 3 * 1024 * 1024];
        let ct_bomb = zip_container(&[
            (
                "_rels/.rels",
                0,
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
                None,
            ),
            ("[Content_Types].xml", 8, &big_ct, Some(100)),
        ]);
        assert_eq!(sniff(&ct_bomb), None);

        // Legitimate DOCX with a > 3 MiB deflated `word/document.xml` body
        // still sniffs as "docx" because metadata resolves it without
        // inflating the document body.
        let big_body = vec![b'x'; 3 * 1024 * 1024];
        let large_docx = zip_container(&[
            (
                "[Content_Types].xml",
                0,
                br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
                None,
            ),
            (
                "_rels/.rels",
                0,
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
                None,
            ),
            ("word/document.xml", 8, &big_body, Some(3 * 1024 * 1024)),
        ]);
        assert_eq!(sniff(&large_docx), Some("docx"));
    }

    #[test]
    fn structure_docx_assigns_section_indices_monotonically_across_many_breaks() {
        let count = 2_000usize;
        let mut body = String::from(
            r#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>"#,
        );
        for _ in 0..count {
            body.push_str(
                r#"<w:p><w:pPr><w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr></w:pPr><w:r><w:t>p</w:t></w:r></w:p>"#,
            );
        }
        body.push_str("</w:body></w:document>");
        let docx = zip_of(&[
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
            ),
            ("word/document.xml", body.as_bytes()),
        ]);
        let report = structure_of("sections.docx", &docx);
        let StructurePayload::Docx(payload) = report.payload else {
            panic!("docx payload expected");
        };
        assert_eq!(payload.sections, count + 1);
        assert_eq!(payload.section_breaks.len(), count);
        assert_eq!(payload.blocks.len(), count);
        for (idx, block) in payload.blocks.iter().enumerate() {
            assert_eq!(block.index, idx);
            assert_eq!(block.section, idx);
        }
    }

    #[test]
    fn structure_html_flags_entries_truncated_when_dom_depth_exceeds_limit() {
        let deep_html = format!(
            "<html><body><p>SHALLOW</p>{}<h1>DEEPMARK</h1>{}</body></html>",
            "<div>".repeat(1100),
            "</div>".repeat(1100)
        );
        let report = structure_of("deep.html", deep_html.as_bytes());
        let StructurePayload::Html(payload) = report.payload else {
            panic!("html payload expected");
        };
        assert!(
            payload.entries_truncated,
            "content dropped past depth 1024 must set entries_truncated=true"
        );

        let shallow_html = format!(
            "<html><body><p>SHALLOW</p>{}<h1>DEEPMARK</h1>{}</body></html>",
            "<div>".repeat(10),
            "</div>".repeat(10)
        );
        let shallow = structure_of("shallow.html", shallow_html.as_bytes());
        let StructurePayload::Html(shallow_payload) = shallow.payload else {
            panic!("html payload expected");
        };
        assert!(!shallow_payload.entries_truncated);
        assert!(
            shallow_payload
                .nodes
                .iter()
                .any(|n| n.text.as_deref() == Some("DEEPMARK"))
        );
    }

    #[test]
    fn unclosed_script_and_style_never_leak_and_non_html_contexts_stay_intact() {
        let cases = [
            ("script", "<script>", r#"var secret = "S3CR3T";"#),
            (
                "script",
                "<SCRIPT type=\"module\">",
                r#"var secret = "S3CR3T";"#,
            ),
            ("script", "<script/>", r#"var secret = "S3CR3T";"#),
            ("style", "<style>", ".S3CR3T{color:red}"),
            ("style", "<STYLE media=\"screen\">", ".S3CR3T{color:red}"),
            ("script", "<math><mtext><script>", "var S3CR3T = 1;"),
            ("style", "<math><mtext><style>", ".S3CR3T{color:red}"),
            (
                "script",
                r#"<math><annotation-xml encoding="text/html"><script>"#,
                "var S3CR3T = 1;",
            ),
            (
                "style",
                r#"<math><annotation-xml encoding="text/html"><style>"#,
                ".S3CR3T{color:red}",
            ),
            ("script", "<svg><foreignObject><script>", "var S3CR3T = 1;"),
            ("style", "<svg><foreignObject><style>", ".S3CR3T{color:red}"),
        ];
        for (tag, open, payload) in cases {
            let html = format!(
                "<html><head><title>T</title></head><body><p>before</p>{open}{payload}<p>after</p></body></html>"
            );
            let md = to_markdown(
                html.as_bytes().to_vec(),
                None,
                Some("html"),
                Backend::Auto,
                None,
            )
            .unwrap()
            .output;
            assert!(
                !md.contains("S3CR3T"),
                "{open}: leaked into to_markdown: {md:?}"
            );
            assert!(
                md.contains("before"),
                "{open}: dropped preceding content: {md:?}"
            );

            let txt = to_text(
                html.as_bytes().to_vec(),
                None,
                Some("html"),
                Backend::Auto,
                None,
            )
            .unwrap()
            .output;
            assert!(
                !txt.contains("S3CR3T"),
                "{open}: leaked into to_text: {txt:?}"
            );

            let excl = [tag.to_string()];
            let extracted = html_extract(
                html.as_bytes().to_vec(),
                None,
                ConvertOptions {
                    exclude_tags: Some(&excl),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(extracted.title.as_deref(), Some("T"));
            assert!(
                !extracted.markdown.contains("S3CR3T"),
                "{open}: leaked into html_extract: {:?}",
                extracted.markdown
            );

            let structure = structure_of("page.html", html.as_bytes());
            let StructurePayload::Html(doc) = structure.payload else {
                panic!("html payload expected");
            };
            assert!(
                !doc.nodes
                    .iter()
                    .filter_map(|n| n.text.as_deref())
                    .any(|t| t.contains("S3CR3T")),
                "{open}: leaked into document_structure"
            );
        }

        // Non-rawtext contexts containing literal `<script>` must not close or
        // drop subsequent body content.
        for benign in [
            "<html><body><!-- <script> --><p>kept</p></body></html>",
            "<html><body><p title=\"<script>\">kept</p></body></html>",
            "<html><body><textarea><script></textarea><p>kept</p></body></html>",
        ] {
            let md = to_markdown(
                benign.as_bytes().to_vec(),
                None,
                Some("html"),
                Backend::Auto,
                None,
            )
            .unwrap()
            .output;
            assert!(md.contains("kept"), "{benign}: lost body content: {md:?}");
        }
    }

    #[test]
    fn unterminated_rawtext_closes_at_every_feed_boundary_shift() {
        // The scanner hands the tokenizer bounded FEED_CHUNK slices, so an open
        // tag, its raw text, and an end tag can each straddle a feed boundary.
        // Every placement must reach the whole-buffer answer: close an
        // unterminated raw-text element at EOF, leave a terminated one alone,
        // and never split a character.
        for shift in 0..=12usize {
            let pad = "x".repeat(FEED_CHUNK - 8 - shift);
            let unterminated = format!("{pad}<script>var secret = 1;");
            assert_eq!(
                close_unterminated_script_or_style(&unterminated).as_ref(),
                format!("{unterminated}</script>"),
                "open tag at feed boundary -{shift}"
            );
            let terminated = format!("{pad}<script>var secret = 1;</script>");
            let untouched = close_unterminated_script_or_style(&terminated);
            assert_eq!(untouched.as_ref(), terminated, "shift {shift}");
            assert!(
                matches!(untouched, Cow::Borrowed(_)),
                "a closed element needs no owned copy (shift {shift})"
            );
            let unterminated = format!("{pad}<style>.a{{color:red}}");
            assert_eq!(
                close_unterminated_script_or_style(&unterminated).as_ref(),
                format!("{unterminated}</style>"),
                "style open tag at feed boundary -{shift}"
            );
        }

        // The end tag itself, starting one to eleven bytes before a boundary:
        // `</scr` + `ipt>` must still close the element (an undetected close
        // would append a second, bogus `</script>` at EOF).
        for shift in 0..=10usize {
            let payload = "x".repeat(FEED_CHUNK - 9 - shift);
            let terminated = format!("<script>{payload}</script>");
            assert_eq!(
                close_unterminated_script_or_style(&terminated).as_ref(),
                terminated,
                "end tag at feed boundary -{shift}"
            );
            let unterminated = format!("<script>{payload}");
            assert_eq!(
                close_unterminated_script_or_style(&unterminated).as_ref(),
                format!("{unterminated}</script>"),
                "same body without the end tag (shift {shift})"
            );
        }

        // A two-byte character straddling the boundary: the feed must extend to
        // the next character boundary instead of slicing it in half.
        for pad_len in [FEED_CHUNK - 1, FEED_CHUNK - 2] {
            let pad = format!("{}é", "x".repeat(pad_len));
            let terminated = format!("{pad}<script>var secret = 1;</script>");
            assert_eq!(
                close_unterminated_script_or_style(&terminated).as_ref(),
                terminated,
                "multibyte character at feed offset {pad_len}"
            );
        }

        // A fresh queue must not re-apply BOM discard at a later feed head.
        // U+FEFF makes this end-tag name differ from `script`, so the raw text
        // still runs to EOF; deleting it would close the element early.
        let open_and_partial_end = "<script>secret</scr";
        let html = format!(
            "{}{open_and_partial_end}\u{feff}ipt>still raw",
            "x".repeat(FEED_CHUNK - open_and_partial_end.len())
        );
        assert!(html.as_bytes()[FEED_CHUNK..].starts_with("\u{feff}".as_bytes()));
        assert_eq!(
            close_unterminated_script_or_style(&html).as_ref(),
            format!("{html}</script>")
        );

        // The no-candidate fast path allocates nothing at all.
        let plain = "<html><body><p>no script or style here</p></body></html>";
        assert!(matches!(
            close_unterminated_script_or_style(plain),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn deeply_nested_empty_pptx_answers_catchably() {
        let pptx_with_presentation = |presentation: &[u8]| -> Vec<u8> {
            zip_of(&[
                (
                    "[Content_Types].xml",
                    br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#,
                ),
                (
                    "_rels/.rels",
                    br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#,
                ),
                ("ppt/presentation.xml", presentation),
            ])
        };
        let nested = |depth: usize| -> Vec<u8> {
            pptx_with_presentation(
                format!(
                    "<?xml version=\"1.0\"?><p:presentation \
                     xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\">\
                     <p:sldIdLst/>{}{}</p:presentation>",
                    "<p:extLst>".repeat(depth),
                    "</p:extLst>".repeat(depth),
                )
                .as_bytes(),
            )
        };

        // Nesting anydoc tolerates: the fallback parses the package through
        // office_oxide's guarded reader and answers the empty deck.
        // `p:extLst` nests far deeper than either reader recurses, so this is
        // the shape the parse stack exists for.
        let nested_but_readable = nested(200);
        for backend in [Backend::Auto, Backend::Anydoc, Backend::Oxide] {
            let md = to_markdown(nested_but_readable.clone(), None, None, backend, None).unwrap();
            assert_eq!((md.format, md.output.as_str()), ("pptx", ""), "{backend:?}");
        }

        // Past anydoc's own nesting bound the deck is a catchable refusal,
        // never empty output and never an abort: the fallback does not get to
        // answer for a package no reader could have walked.
        let past_the_bound = nested(5_000);
        for backend in [Backend::Auto, Backend::Anydoc] {
            to_markdown(past_the_bound.clone(), None, None, backend, None)
                .expect_err("a deck past the readers' nesting bound is refused");
        }
    }

    #[test]
    fn valid_zero_slide_pptx_converts_on_all_backends_while_dangling_slides_refuse() {
        let make_pptx = |pres_xml: &[u8]| -> Vec<u8> {
            zip_of(&[
                (
                    "[Content_Types].xml",
                    br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#,
                ),
                (
                    "_rels/.rels",
                    br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#,
                ),
                ("ppt/presentation.xml", pres_xml),
            ])
        };

        let absent_list = make_pptx(
            br#"<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>"#,
        );
        let empty_list = make_pptx(
            br#"<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst/></p:presentation>"#,
        );

        for deck in [&absent_list, &empty_list] {
            for backend in [Backend::Auto, Backend::Anydoc, Backend::Oxide] {
                let md = to_markdown(deck.clone(), None, None, backend, None).unwrap();
                assert_eq!((md.format, md.output.as_str()), ("pptx", ""));
                let txt = to_text(deck.clone(), None, None, backend, None).unwrap();
                assert_eq!((txt.format, txt.output.as_str()), ("pptx", ""));
            }
        }

        // A deck whose slide list references a missing relationship is
        // genuinely malformed and must still be refused on the default lane.
        let dangling = make_pptx(
            br#"<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId999"/></p:sldIdLst></p:presentation>"#,
        );
        assert!(to_markdown(dangling, None, None, Backend::Auto, None).is_err());

        // A deck with an absent/empty slide list whose
        // `ppt/_rels/presentation.xml.rels` still carries a dangling slide
        // relationship (Transitional or Strict) is corrupt and must be refused
        // instead of silently returning empty output.
        let make_pptx_with_rels = |pres_xml: &[u8], pres_rels: &[u8]| -> Vec<u8> {
            zip_of(&[
                (
                    "[Content_Types].xml",
                    br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#,
                ),
                (
                    "_rels/.rels",
                    br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#,
                ),
                ("ppt/presentation.xml", pres_xml),
                ("ppt/_rels/presentation.xml.rels", pres_rels),
            ])
        };

        let empty_pres = br#"<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>"#;

        for (label, slide_rel_type) in [
            (
                "transitional",
                "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide",
            ),
            (
                "strict",
                "http://purl.oclc.org/ooxml/officeDocument/relationships/slide",
            ),
        ] {
            let rels = format!(
                r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{slide_rel_type}" Target="slides/slide1.xml"/></Relationships>"#
            );
            let corrupt = make_pptx_with_rels(empty_pres, rels.as_bytes());
            for backend in [Backend::Auto, Backend::Anydoc] {
                assert!(
                    to_markdown(corrupt.clone(), None, None, backend, None).is_err(),
                    "{label}: dangling slide relationship must refuse on {backend:?}"
                );
                assert!(
                    to_text(corrupt.clone(), None, None, backend, None).is_err(),
                    "{label}: dangling slide relationship must refuse to_text on {backend:?}"
                );
            }
        }

        // Valid empty presentation carrying only non-slide relationships
        // (such as a theme or presentation properties) still converts cleanly.
        let non_slide_rels = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/presProps" Target="presProps.xml"/></Relationships>"#;
        let valid_with_rels = make_pptx_with_rels(empty_pres, non_slide_rels);
        for backend in [Backend::Auto, Backend::Anydoc, Backend::Oxide] {
            let md = to_markdown(valid_with_rels.clone(), None, None, backend, None).unwrap();
            assert_eq!((md.format, md.output.as_str()), ("pptx", ""));
        }
    }

    #[test]
    fn html_title_handles_deeply_nested_elements_in_linear_time() {
        let deep = format!("{}<title>Deep Title</title>", "<div>".repeat(100_000));
        assert_eq!(title_of(&deep), Some("Deep Title".to_string()));

        // Mismatched end tags beneath deeply nested HTML inside a foreign
        // integration point also stay strictly linear.
        let deep_foreign = format!(
            "<math><mtext>{}{}</mtext></math><title>After Foreign</title>",
            "<div>".repeat(20_000),
            "</span>".repeat(20_000),
        );
        assert_eq!(title_of(&deep_foreign), Some("After Foreign".to_string()));
    }

    #[test]
    fn oxide_xlsx_compacts_sparse_empty_columns_without_altering_dense_sheets() {
        let build_xlsx = |sheet_rows: &str| -> Vec<u8> {
            let main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
            let rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
            let ct = "<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/><Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/></Types>";
            let root_rels = format!(
                "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"{rel_ns}/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>"
            );
            let wb = format!(
                "<?xml version=\"1.0\"?><workbook xmlns=\"{main_ns}\" xmlns:r=\"{rel_ns}\"><sheets><sheet name=\"Sparse\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>"
            );
            let wb_rels = format!(
                "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"{rel_ns}/worksheet\" Target=\"worksheets/sheet1.xml\"/></Relationships>"
            );
            let sheet = format!(
                "<?xml version=\"1.0\"?><worksheet xmlns=\"{main_ns}\"><sheetData>{sheet_rows}</sheetData></worksheet>"
            );
            zip_of(&[
                ("[Content_Types].xml", ct.as_bytes()),
                ("_rels/.rels", root_rels.as_bytes()),
                ("xl/workbook.xml", wb.as_bytes()),
                ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
                ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
            ])
        };

        // 800 rows whose only populated cell sits in column XFD (column 16,384).
        let mut xfd_only_rows = String::new();
        for r in 1..=800 {
            xfd_only_rows.push_str(&format!(
                "<row r=\"{r}\"><c r=\"XFD{r}\" t=\"inlineStr\"><is><t>v{r}</t></is></c></row>"
            ));
        }
        let xfd_only = build_xlsx(&xfd_only_rows);
        let md = to_markdown(xfd_only, None, Some("xlsx"), Backend::Oxide, None)
            .unwrap()
            .output;
        assert!(
            md.len() < 32_768,
            "sparse XFD sheet expanded unexpectedly to {} bytes",
            md.len()
        );
        assert!(md.contains("| v1 |"));
        assert!(md.contains("| v800 |"));

        // Sparse interior gap: column A and column XFD populated across 800 rows.
        let mut gap_rows = String::new();
        for r in 1..=800 {
            gap_rows.push_str(&format!(
                "<row r=\"{r}\"><c r=\"A{r}\" t=\"inlineStr\"><is><t>left{r}</t></is></c><c r=\"XFD{r}\" t=\"inlineStr\"><is><t>right{r}</t></is></c></row>"
            ));
        }
        let gap_xlsx = build_xlsx(&gap_rows);
        let gap_md = to_markdown(gap_xlsx, None, Some("xlsx"), Backend::Oxide, None)
            .unwrap()
            .output;
        assert!(
            gap_md.len() < 65_536,
            "sparse A+XFD sheet expanded unexpectedly to {} bytes",
            gap_md.len()
        );
        assert!(gap_md.contains("| left1 | right1 |"));
        assert!(gap_md.contains("| left800 | right800 |"));

        // Normal dense sheet with a single empty spacer column B stays intact.
        let dense_xlsx = build_xlsx(
            "<row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>H1</t></is></c><c r=\"C1\" t=\"inlineStr\"><is><t>H3</t></is></c></row>\
             <row r=\"2\"><c r=\"A2\" t=\"inlineStr\"><is><t>a</t></is></c><c r=\"C2\" t=\"inlineStr\"><is><t>c</t></is></c></row>",
        );
        let dense_md = to_markdown(dense_xlsx, None, Some("xlsx"), Backend::Oxide, None)
            .unwrap()
            .output;
        assert!(dense_md.contains("| H1 |  | H3 |"), "{dense_md:?}");
        assert!(dense_md.contains("| a |  | c |"), "{dense_md:?}");
    }
    // --- the borrowing entrypoints: every surface answers from a caller
    // --- buffer it borrows, so the binding layer can hand a `data=` call's
    // --- `PyBytes` straight through instead of copying it first. The
    // --- assertions are absolute rather than a differential against the
    // --- `Vec<u8>` twins: under the mandated one-line delegation every twin
    // --- IS its `_cow` sibling plus `Cow::Owned`, so a Vec-vs-Cow comparison
    // --- could never fail. `both_spellings` holds the two `Cow` arms to the
    // --- same answer, and each test pins what its surface promises. The
    // --- binding's Python VmHWM tests own the allocation half.

    /// One `_cow` entrypoint's answer, normalized so both spellings are
    /// comparable: errors by their rendered message (the text the binding
    /// layer raises, so a refusal-path divergence is visible too),
    /// successes by value.
    type Answer<T> = Result<T, String>;

    fn rendered<T>(answer: Result<T, DocumentError>) -> Answer<T> {
        answer.map_err(|err| err.to_string())
    }

    /// Run `probe` with a borrowed and with an owned buffer over the same
    /// bytes and return the answer: both ownership spellings must agree.
    fn both_spellings<T: PartialEq + std::fmt::Debug>(
        bytes: &[u8],
        probe: impl Fn(Cow<'_, [u8]>) -> T,
    ) -> T {
        let borrowed = probe(Cow::Borrowed(bytes));
        let owned = probe(Cow::Owned(bytes.to_vec()));
        assert_eq!(borrowed, owned, "Cow::Borrowed and Cow::Owned diverged");
        borrowed
    }

    #[test]
    fn conversion_cow_entrypoints_render_the_caller_buffer_in_place() {
        let html = POLLUTED_HTML.as_bytes().to_vec();
        let docx = write_docx_bytes();
        let pdf = two_page_pdf("first page", "second page");
        // The conversion pair takes its knobs by value, so a factory keeps the
        // closure captures copyable.
        let knobs = || ConvertOptions::default();

        // The conversion pair. The borrow-only HTML lane must render the real
        // body from the caller's bytes; the lanes whose readers need an owned
        // buffer (office, PDF) must convert identically; `to_text` must
        // normalize the same way.
        let (format_name, markdown) = both_spellings(&html, |cow| {
            rendered(to_markdown_with_cow(
                cow,
                None,
                Some("html"),
                Backend::Auto,
                None,
                knobs(),
            ))
            .map(|converted| (converted.format, converted.output))
        })
        .expect("the HTML lane converts borrowed bytes");
        assert_eq!(format_name, "html");
        assert!(
            markdown.contains("Real Heading"),
            "lost the body: {markdown:?}"
        );
        assert!(
            !markdown.contains("tracking junk"),
            "leaked script text: {markdown:?}"
        );

        // Auto exercises anydoc's borrow-only reader; Oxide exercises the
        // office reader that must materialize the borrowed container.
        for backend in [Backend::Auto, Backend::Oxide] {
            let (format_name, markdown) = both_spellings(&docx, |cow| {
                rendered(to_markdown_with_cow(
                    cow,
                    None,
                    Some("docx"),
                    backend,
                    None,
                    knobs(),
                ))
                .map(|converted| (converted.format, converted.output))
            })
            .unwrap_or_else(|err| panic!("{backend:?} DOCX lane refused borrowed bytes: {err}"));
            assert_eq!(format_name, "docx");
            assert!(markdown.contains("Torque figures"), "{markdown:?}");
        }

        let (format_name, markdown) = both_spellings(&pdf, |cow| {
            rendered(to_markdown_with_cow(
                cow,
                None,
                Some("pdf"),
                Backend::Auto,
                Some(vec![1]),
                knobs(),
            ))
            .map(|converted| (converted.format, converted.output))
        })
        .expect("the PDF lane converts borrowed bytes");
        assert_eq!(format_name, "pdf");
        assert!(markdown.contains("second page"), "{markdown:?}");
        assert!(!markdown.contains("first page"), "{markdown:?}");

        let text = both_spellings(&html, |cow| {
            rendered(to_text_with_cow(
                cow,
                None,
                Some("html"),
                Backend::Auto,
                None,
                knobs(),
            ))
            .map(|converted| converted.output)
        })
        .expect("the text lane converts borrowed bytes");
        assert!(text.contains("Real Heading"), "{text:?}");
    }

    /// The refusals that fire before any engine runs must fire identically
    /// from a borrowed buffer, with their own typed messages.
    #[test]
    fn conversion_cow_refusals_fire_with_their_own_messages() {
        let html = POLLUTED_HTML.as_bytes().to_vec();
        for (label, format, pages, password, max_bytes, expected) in [
            (
                "unknown format",
                Some("nope"),
                None,
                None,
                None,
                "unknown format name",
            ),
            (
                "pages on a non-PDF",
                Some("html"),
                Some(vec![0]),
                None,
                None,
                "pages= applies to PDF documents only",
            ),
            (
                "password on a non-PDF",
                Some("html"),
                None,
                Some("pw"),
                None,
                "password= applies to PDF documents only",
            ),
            (
                "zero budget",
                Some("html"),
                None,
                None,
                Some(0),
                "max_bytes must be positive",
            ),
        ] {
            let error = both_spellings(&html, |cow| {
                rendered(to_markdown_with_cow(
                    cow,
                    None,
                    format,
                    Backend::Auto,
                    pages.clone(),
                    ConvertOptions {
                        password,
                        max_bytes,
                        exclude_tags: None,
                    },
                ))
                .err()
            })
            .unwrap_or_else(|| panic!("{label} must be refused, not converted"));
            assert!(
                error.contains(expected),
                "{label} answered {error:?}, not {expected:?}"
            );
        }
    }

    /// The geometry surfaces' no-geometry row is the answer the binding's
    /// `data=` no-read door relies on: an explicit no-geometry `format=` must
    /// produce the single-flow unit from ZERO bytes, because that door hands
    /// the core an empty slice rather than the caller's buffer.
    #[test]
    fn geometry_cow_entrypoints_answer_no_geometry_rows_from_zero_bytes() {
        let options = ConvertOptions::default();
        let empty: &[u8] = &[];
        let geometry = both_spellings(empty, |cow| {
            rendered(page_geometry_cow(
                cow,
                None,
                Some("html"),
                Backend::Auto,
                &options,
            ))
        })
        .expect("the no-geometry row answers without any bytes");
        assert_eq!(geometry, vec![None], "one unit, no geometry");
        let layout = both_spellings(empty, |cow| {
            rendered(page_layout_cow(
                cow,
                None,
                Some("html"),
                Backend::Auto,
                None,
                &options,
            ))
        })
        .unwrap_or_else(|err| panic!("page_layout refused the no-read door: {err}"));
        assert_eq!(layout.len(), 1, "page_layout: one single-flow unit");
        assert_eq!(layout[0].format, "html", "page_layout");
        assert!(layout[0].geometry.is_none(), "page_layout: no geometry");
        for (label, answered) in [
            (
                "page_tables",
                both_spellings(empty, |cow| {
                    rendered(page_tables_cow(
                        cow,
                        None,
                        Some("html"),
                        Backend::Auto,
                        None,
                        &options,
                    ))
                    .map(|entries| entries.len())
                }),
            ),
            (
                "page_images",
                both_spellings(empty, |cow| {
                    rendered(page_images_cow(
                        cow,
                        None,
                        Some("html"),
                        Backend::Auto,
                        None,
                        &options,
                        pdf_impl::ImageDecode::None,
                        None,
                    ))
                    .map(|entries| entries.len())
                }),
            ),
            (
                "page_text_chars",
                both_spellings(empty, |cow| {
                    rendered(page_text_chars_cow(
                        cow,
                        None,
                        Some("html"),
                        Backend::Auto,
                        None,
                        &options,
                    ))
                    .map(|entries| entries.len())
                }),
            ),
        ] {
            assert_eq!(answered, Ok(1), "{label}: one single-flow unit");
        }
    }

    /// The PDF legs of all five geometry surfaces, from a borrowed buffer:
    /// the readers require an owned `Vec<u8>`, so this is where the one copy
    /// legitimately happens — and the answer must still be one entry per page.
    #[test]
    fn geometry_cow_entrypoints_convert_borrowed_pdf_buffers() {
        let pdf = two_page_pdf("first page", "second page");
        let html = POLLUTED_HTML.as_bytes().to_vec();
        let options = ConvertOptions::default();
        assert_eq!(
            both_spellings(&pdf, |cow| rendered(page_geometry_cow(
                cow,
                None,
                Some("pdf"),
                Backend::Auto,
                &options,
            ))
            .map(|entries| entries.len())),
            Ok(2),
            "page_geometry_cow: one entry per page"
        );
        assert_eq!(
            both_spellings(&pdf, |cow| rendered(page_layout_cow(
                cow,
                None,
                Some("pdf"),
                Backend::Auto,
                None,
                &options,
            ))
            .map(|entries| entries.len())),
            Ok(2),
            "page_layout_cow: one entry per page"
        );
        assert_eq!(
            both_spellings(&pdf, |cow| rendered(page_tables_cow(
                cow,
                None,
                Some("pdf"),
                Backend::Auto,
                None,
                &options,
            ))
            .map(|entries| entries.len())),
            Ok(2),
            "page_tables_cow: one entry per page"
        );
        assert_eq!(
            both_spellings(&pdf, |cow| rendered(page_images_cow(
                cow,
                None,
                Some("pdf"),
                Backend::Auto,
                None,
                &options,
                pdf_impl::ImageDecode::None,
                None,
            ))
            .map(|entries| entries.len())),
            Ok(2),
            "page_images_cow: one entry per page"
        );
        assert_eq!(
            both_spellings(&pdf, |cow| rendered(page_text_chars_cow(
                cow,
                None,
                Some("pdf"),
                Backend::Auto,
                None,
                &options,
            ))
            .map(|entries| entries.len())),
            Ok(2),
            "page_text_chars_cow: one entry per page"
        );
        let refusal = both_spellings(&html, |cow| {
            rendered(page_geometry_cow(
                cow,
                None,
                Some("pdf"),
                Backend::Anydoc,
                &options,
            ))
            .err()
        })
        .expect("anydoc refuses the PDF geometry row");
        assert!(
            refusal.contains("geometry"),
            "the capability refusal names the surface: {refusal:?}"
        );
    }

    /// The structure surface from a borrowed buffer: the office leg needs an
    /// owned container, the HTML leg reads in place, and the refusals that
    /// fire before either engine runs keep their own messages.
    #[test]
    fn structure_cow_entrypoints_parse_borrowed_containers() {
        let html = POLLUTED_HTML.as_bytes().to_vec();
        let docx = write_docx_bytes();
        let pdf = two_page_pdf("first page", "second page");
        let structure = |bytes: &[u8], format_name: &'static str, knobs: StructureOptions| {
            both_spellings(bytes, |cow| {
                rendered(document_structure_cow(
                    cow,
                    None,
                    Some(format_name),
                    Backend::Auto,
                    &knobs,
                ))
            })
        };
        let report = structure(&docx, "docx", StructureOptions::default())
            .expect("the docx office leg parses a borrowed container");
        let StructurePayload::Docx(docx_payload) = report.payload else {
            panic!("docx bytes must answer the docx payload");
        };
        assert_eq!(report.format, "docx");
        assert!(
            docx_payload
                .blocks
                .iter()
                .any(|block| block.text.contains("Torque figures")),
            "the borrowed container lost its body: {docx_payload:?}"
        );

        let report = structure(&html, "html", StructureOptions::default())
            .expect("the html structure leg parses borrowed bytes");
        let StructurePayload::Html(html_payload) = report.payload else {
            panic!("html bytes must answer the html payload");
        };
        assert_eq!(report.format, "html");
        assert!(
            html_payload
                .nodes
                .iter()
                .filter_map(|node| node.text.as_deref())
                .any(|text| text.contains("Real Heading")),
            "the borrow-only lane lost its body: {html_payload:?}"
        );

        let error = structure(&pdf, "pdf", StructureOptions::default())
            .expect_err("the structure surface serves no PDF row");
        assert!(
            error.contains("pdf"),
            "the refusal names the resolved format: {error:?}"
        );
        let error = structure(
            &docx,
            "docx",
            StructureOptions {
                max_cell_chars: Some(0),
                ..StructureOptions::default()
            },
        )
        .expect_err("a zero cell cap is refused");
        assert!(
            error.contains("max_cell_chars must be positive"),
            "{error:?}"
        );
    }

    /// The fused HTML pass reads the caller's bytes in place: one read, both
    /// answers (title and boilerplate-stripped markdown) from a borrowed
    /// buffer.
    #[test]
    fn html_extract_cow_reads_the_caller_buffer_in_place() {
        let html = POLLUTED_HTML.as_bytes().to_vec();
        let (title, markdown) = both_spellings(&html, |cow| {
            rendered(html_extract_cow(cow, None, ConvertOptions::default()))
                .map(|extracted| (extracted.title, extracted.markdown))
        })
        .expect("the HTML lane extracts borrowed bytes");
        assert_eq!(title.as_deref(), Some("Page Title"));
        assert!(markdown.contains("Real Heading"), "{markdown:?}");
        assert!(
            !markdown.contains("tracking junk"),
            "leaked script text: {markdown:?}"
        );
    }
}

//! PDF text/markdown extraction over `pdf_oxide`, the core behind the
//! `pdf_extract`/`pdf_page_count`/`pdf_classify`/`pdf_link_uris`/
//! `pdf_outlines`/`pdf_form_fields`/`page_geometry`/`pages=` surfaces of the
//! `tors-documents` payload crate.
//!
//! What this layer is for: one place where the PDF library lives. The pyo3
//! bindings resolve the input (a `path=` they read, or the caller's `data=`
//! bytes) and release the GIL; the *choice* of extractor: pdf_oxide, its
//! conversion options, the per-page + whole-document composition, the
//! page-subset join, the text-vs-image preflight, the link-annotation walk:
//! is decided here and nowhere else, so a future swap of the underlying
//! library touches this file alone (the same seam role every other
//! `*_impl` module plays for its own algorithm). Bytes-in, answers-out: the
//! payload owns the file read; this seam never touches the filesystem.
//!
//! Why pdf_oxide and not the alternatives that were measured against it
//! (on this box, over hand-built born-digital/two-column/link-annot
//! fixtures plus a 9-page synthetic document):
//!
//! - **pypdf** (the incumbent in the caller that motivated this surface):
//!   pure-Python, GIL-held at bytecode granularity, no structure output, no
//!   link preservation, merges visual lines across column gaps. Measured
//!   13.1ms against pdf_oxide's 3.5ms on the same 9-page document.
//! - **pypdfium2/pdfium**: native but not thread-safe (its own bindings
//!   document this; downstream users wrap every call in a global lock), and
//!   the shipped wheel holds the GIL for each whole-document call: measured
//!   worst heartbeat gap 23.6ms on the 9-pager under a 10ms ping, growing
//!   with document size, because the binding never calls `Python::detach`.
//! - **pdf_oxide**: pure-Rust, `Send + Sync` document type, 100% pass rate on
//!   the veraPDF/pdf.js/SafeDocs corpora (3,830 PDFs) per its benchmark
//!   methodology, MIT or Apache-2.0, and (decisive for tors) a plain Rust
//!   API this crate calls directly under `py.detach`, so the whole
//!   open+extract+convert pass is GIL-free rather than GIL-held.
//!
//! The composition, and why exactly these outputs: the caller (a
//! knowledge-indexing extractor) needs (a) a per-page plain-text probe
//! ("does this page carry a text layer at all") to route scanned PDFs to OCR
//! instead of indexing them as empty, and (b) the document's IR for
//! chunking/embedding. For (a), `extract_text(page)` is pdf_oxide's per-page
//! plain-text surface (glyph-walk assembly), and per-page `classify_page(page)`
//! is the text-vs-image preflight (no OCR, no page rasterization; fails closed
//! on errors returned by `classify_page`) that names pages needing OCR and
//! exposes per-page classification signals. For (b), `to_markdown` per page (joined
//! with [`PAGE_SEPARATOR`], byte-identical to `to_markdown_all`) with default
//! `ConversionOptions`: measured to be the structure-preserving choice:
//! heading detection on, images off (no base64 bloat in IR),
//! StructureTreeFirst reading order falling back to XY-Cut on untagged PDFs,
//! and `/Link` annotations rendered as `[text](uri)`. The plain-text
//! whole-document surface was measured and rejected for (b): it joins text
//! across column gaps line-by-line, interleaving two columns into single
//! visual lines, where the markdown converter's reading-order pass keeps the
//! columns as separate blocks.
//!
//! The page-subset conversion (`markdown_pages`) joins per-page markdown
//! with pdf_oxide's own inter-page separator, measured: `to_markdown_all`
//! is that join, so a full document range selected through `pages=`
//! reproduces the whole-document conversion byte-for-byte. Its sibling
//! `page_markdown` serves the same per-page conversions as a list instead of
//! a join: one open, one parse, and no guessing where a page ends from a
//! separator a page's own content may contain. Its `page_text` sibling does
//! the same for (a): the per-page `extract_text` sequence `extract` returns as
//! its first element, without paying for the whole-document markdown. Both
//! plain-text surfaces take a layout option ([`page_text_with_options`],
//! [`extract_with_options`]): [`PdfTextLayout::Raw`] is that same engine
//! assembly, [`PdfTextLayout::Visual`] renders the page's guarded visual
//! reading order from the shared visual-row assembler in
//! [`crate::pdf_page_analysis_impl`], and [`PdfTextLayout::Paragraphs`] adds
//! canonical paragraph breaks on top of that order. Both decline to `Raw` on a
//! page whose column layout cannot be determined.
//!
//! # The unbounded-recursion crash class: three in-repo layers plus upstream
//!
//! pdf_oxide 0.3.78's object parser (`parse_object`, its parser.rs:169) is
//! mutually recursive with its array/dictionary parsers (parser.rs:423,
//! parser.rs:485; two frames per nesting level) and has no depth cap: its
//! `ParserConfig::max_nesting: 100` (parser_config.rs:109) is dead code,
//! zero uses outside that file. Measured on this box (8 MiB main stack,
//! 2026-09-16): a trailer nesting `[` arrays 10,658 deep opens, 10,659
//! SIGSEGVs, and a 20,000-deep one kills every entry point that opens a
//! document (all six share this file's open prologue) with exit -11
//! in ~170 ms,
//! uncatchable from Python (`except BaseException` never runs). A
//! keyed-dictionary bomb (`<< /K ` per level) dies the same way at
//! N≥12,000; bare `<< << <<` (no key between the opens) does not recurse,
//! the lexer refuses it catchably. Upstream fix: commit 68da2cf8 on
//! upstream's release/v0.3.79 branch, not on crates.io at this writing.
//! Until a
//! published release carries it, the shared open prologue runs three in-repo
//! layers, kept
//! afterwards as defense-in-depth (a future upstream cap and these agree on
//! the 100 value by construction):
//!
//! 1. **Raw nesting scan** ([`scan_document`]): one linear byte walk before
//!    `PdfDocument::from_bytes`, counting `[`/`]` and
//!    `<<`/`>>` nesting (a `<<` is a dictionary open, never a hex-string
//!    open) and skipping the regions pdf_oxide's parser never recurses
//!    through: `stream…endstream` payloads, literal strings `(…)` (escape-
//!    and nesting-aware), hex strings, and `%` comments. It is a region
//!    lexer (normal, comment, literal string, hex string, stream payload)
//!    with no object model: O(bytes) time and O(nesting) state (one array
//!    counter plus the stack of open `<<` offsets, both capped by
//!    [`MAX_OBJECT_NESTING`]), so over-depth comes back as a catchable
//!    `InvalidPdf` refusal (the malformed-document `ValueError` shape)
//!    instead of signal death. The two nesting kinds are counted
//!    separately: a `]` decrements only the array counter, so a mismatched
//!    `<<]` sequence cannot keep dictionary opens unbounded. Each
//!    stream's dictionary is rescanned from its own `<<` to its `>>`, so a
//!    pass also refuses once cumulative rescanned dictionary bytes exceed
//!    twice the scanned size: dictionary rescan work stays bounded by the
//!    input size no matter how many dictionaries overlap. The whitespace and
//!    comments skipped to validate a declared `/Length` are bounded the same
//!    way: many streams can point a mismatched length into one long shared
//!    run, and each would walk it again before falling back to `endstream`.
//!    The cap is
//!    [`MAX_OBJECT_NESTING`], pdf_oxide's own dead-config value. Measured
//!    (release, this box, load ~1.5): ~1.0 ms/MiB, flat across 0.2/1.6/
//!    6.5 MiB mixed-token fixtures (±15%); a depth bomb exits at the cap,
//!    ~2 µs regardless of N.
//! 2. **Compressed-object scan** (the same walk, collecting streams): a raw
//!    byte walk cannot see inside compressed streams, and pdf_oxide parses
//!    a `/Type /ObjStm` stream's contents with the same uncapped
//!    `parse_object` (its objstm.rs:168); measured, the ObjStm bomb
//!    SIGSEGVs at N=12,000 raw-equivalent. The walk therefore collects
//!    every `/Type /ObjStm` and `/Type /XRef` stream it passes, inflates
//!    the FlateDecode ones (flate2, the decoder pdf_oxide itself uses; its
//!    inflate is capped at its flate.rs:155, its recursion is not)
//!    under a hard [`MAX_INFLATED_BYTES`] ceiling, and runs the same
//!    depth scan over the inflated (or, unfiltered, raw) payload. The
//!    ceiling breach is the same catchable refusal: the scan must not open
//!    a decompression-bomb path while closing the recursion one. Measured
//!    residual of the class: pdf_oxide reads compressed xref-stream DATA as
//!    packed binary rows and never recurses into it (the xref bomb
//!    converts, pre-scan, at any depth), so the xref scan is containment
//!    for attacker-shaped junk, not a crash fix. Two engine behaviors the
//!    collection must mirror field for field, both measured as SIGSEGV
//!    bypasses before the mirror existed (2026-09-16, ~1.1 KB documents,
//!    rc=-11): pdf_oxide resolves filter names through a spec-abbreviation
//!    and case-insensitive table (its decoders/mod.rs: ISO 32000-1 Table 6,
//!    `/Fl` IS FlateDecode, and so is `/flatedecode`), and its stream
//!    reader accepts a bare `stream` keyword with a CR-only or MISSING
//!    end-of-line, starting the payload right after the keyword (its
//!    parser.rs: "SPEC VIOLATION ... Accepting in lenient mode"). The
//!    collection mirrors both spellings and all four EOL shapes, and an
//!    ObjStm/XRef stream whose dict declares a filter pdf_oxide can decode
//!    but this scan cannot (LZW, RunLength, ASCIIHex/85, the image
//!    filters, Brotli) is refused outright, the same fail-closed posture
//!    the office zip audit takes: a payload the scan cannot itself
//!    inflate is a payload whose nesting it cannot bound, and the engine's
//!    uncapped `parse_object` behind it is exactly what this layer exists
//!    to guard.
//! 3. **Stack headroom** ([`with_depth_headroom`]): every entry point runs
//!    its whole native pass on a thread with a 256 MiB stack (virtual,
//!    lazily paged) instead of the caller's 8 MiB main stack, and a
//!    panicked `JoinHandle::join` maps to the same catchable `InvalidPdf`.
//!    The parser's measured cost is ~790 bytes of stack per nesting level
//!    (8 MiB dies at 10,659 levels), so the kill point moves from ~10.7k
//!    levels to ~341k, and a pdf_oxide panic becomes a `ValueError` instead
//!    of process death. Measured containment cost: ~22 µs spawn+join, ~34 µs
//!    end-to-end on the two-page fixture (release, this box), noise
//!    against any parse. One on-record limit of any linear scan: a document
//!    crafted to lie about its stream boundaries (a `>>` glued to
//!    `endstream`) can hide structure from the walks; this layer is that
//!    shape's backstop.
//!
//! When pdf_oxide ships the real cap (0.3.79+, commit 68da2cf8), the layers
//! stay: they are the seam's own memory-safety floor, not lane policy; they
//! run regardless of `max_bytes` (the scans never read `ConvertOptions` or
//! any ceiling), cost the one linear pass plus ~22 µs of containment
//! measured above, and cover future regressions in the same class. The
//! `documents_markdown` fuzz target remains the repro harness for the
//! upstream defect and stays out of every run list until 0.3.79 publishes.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use pdf_oxide::content::{Operator, parse_content_stream_images_only};
use pdf_oxide::converters::ConversionOptions;
use pdf_oxide::decoders::CcittParams;
use pdf_oxide::document::PdfDocument;
use pdf_oxide::extractors::auto::{ImageCodecClass, text_quality_gate};

// Public: the payload crate's error mapping and `documents_impl`'s
// `PagesError` both name this type through `pdf_impl`.
pub use pdf_oxide::Error as PdfError;
// Public: `ImageBytes::Raw`'s `pixel_format` field names this type, so
// the payload crate's binding needs it reachable through `pdf_impl`.
pub use pdf_oxide::extractors::images::PixelFormat;
use pdf_oxide::extractors::images::{ColorSpace, ImageData, PdfFilter, PdfImageHandle};
use pdf_oxide::extractors::text::{ArtifactType, PaginationSubtype};
use pdf_oxide::extractors::{PageLabelExtractor, PageLabelRange, PageLabelStyle};
use pdf_oxide::object::{Object, ObjectRef};
use pdf_oxide::{AnnotationSubtype, LinkAction};

// Public: the classification options and the column-layout evidence live in
// the engine-decoupled [`pdf_page_analysis_impl`] core (plain ratios, word
// strings, and unrotated span geometry only), and this module is their one
// public path.
pub use crate::pdf_page_analysis_impl::{ClassifyOptions, ColumnLayout, InvisibleTextPolicy};
// Public: the flat preorder bookmark item outlives the handle that produced it.
pub use crate::pdf_outlines_impl::PdfOutlineItem;
// Public: the owned AcroForm field and widget types outlive the handle.
pub use crate::pdf_forms_impl::{FormFieldType, FormFieldValue, PdfFormField, PdfFormWidget};
use crate::pdf_page_analysis_impl::{
    PageAnalysis, PdfPageFrame, SpanInput, TextQualityEvidence, UpstreamWordSignals,
    analyze_page_columns, analyze_page_spans, drawn_raster_recovers_empty_page,
    has_invisible_text_sidecar_ratio, invisible_text_masks_scanned_page,
    render_paragraph_page_text, render_visual_page_text, rotate_box_forward,
    ungated_fragmentation_falsely_scanned,
};

/// One `pdf_extract` result: the per-page plain text and the whole-document
/// markdown, as the binding marshals them.
pub struct PdfExtract {
    /// The requested layout's per-page plain text, page order: the text-layer
    /// probe surface. Empty-string pages (image-only/scanned) are kept so the
    /// per-page average is honest, and a zero-page document yields an empty
    /// vec, which the caller reads as "no text layer at all".
    /// [`page_text_with_options`] serves this same list on its own when given
    /// the same options, without the markdown pass.
    pub pages: Vec<String>,
    /// Whole-document markdown assembled from per-page `to_markdown` joined
    /// with [`PAGE_SEPARATOR`] (byte-identical to `to_markdown_all`):
    /// headings, lists, tables, and `[text](uri)` links, default conversion
    /// options. The layout option never touches it.
    pub markdown: String,
}

/// How a text surface orders a page's plain text.
///
/// `#[non_exhaustive]`: a later reading-order mode is an additive variant
/// rather than a breaking change.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PdfTextLayout {
    /// The engine's own text assembly (`extract_text(page)` verbatim): the
    /// answer every pre-existing call already gets.
    #[default]
    Raw,
    /// Guarded visual reading order: the page's detected text flows read one at
    /// a time, with column, crossing-band, table-record, and paragraph-gap
    /// boundaries as block breaks, so verified two-column gutters (down to the
    /// 9 pt corridor floor) and multi-span titles read cleanly without
    /// interleaving. A page declared `/Rotate 90|180|270` and a run at a
    /// cardinal content angle read in their own upright frame: the gutter is
    /// always render-space x (a half-turned reading frame's gutter is mirrored
    /// into render x and its two column counts swap sides; text whose reading
    /// frame is a quarter turn (`90`/`270`) from the display reads as one flow
    /// with `column_count == 1` and `gutter = None`, while a `/Rotate 90|270`
    /// page whose content is turned to match reads upright in display space and
    /// supports two columns with a render-x gutter), and a page of stacked
    /// blocks is read band by band with a wrapped table cell rebuilt into the
    /// record it belongs to, its soft wraps carried into the line. A disjoint
    /// rotated frame (an upright folio, a sideways margin stamp) reads as its
    /// own block: one strictly above the body reads before it, a margin stamp
    /// or a folio below after it. A page whose layout the detector cannot
    /// determine (a page rotation that is not a quarter turn, a non-cardinal,
    /// mirrored, or vertically written body run, overlapping orientation frames
    /// or more than one substantial orientation frame, a sideways two-column
    /// flow, sub-floor or ambiguous gutters, a dense multi-column prose grid, a
    /// table wider than sixteen columns, a multi-column block that no table
    /// rule verifies, non-finite or degenerate geometry, a page below the
    /// evidence floor, or an ambiguous wrapped alignment) declines and falls
    /// back to [`Raw`](Self::Raw) byte-for-byte rather than guessing, and no
    /// `/Link` action or URI is ever read or rendered into the text.
    Visual,
    /// Canonical plain-text paragraph restoration: [`Visual`](Self::Visual)'s
    /// reading order plus the paragraph breaks the page's own line geometry
    /// supports (heading blocks, list items and their continuations, indented
    /// first lines, and short lines that wrapped early), so wrapped prose keeps
    /// its soft line breaks while gaining blank-line-separated blocks. Lines of
    /// a rebuilt table record keep the record breaks visual mode chose and take
    /// none of the prose rules. Falls back to
    /// [`Raw`](Self::Raw) byte-for-byte wherever [`Visual`](Self::Visual) does,
    /// and never reads a `/Link` action or URI into the text.
    Paragraphs,
}

/// Options for [`page_text_with_options`] and [`extract_with_options`].
///
/// `#[non_exhaustive]`: build it with [`PdfTextOptions::new`] (or
/// [`Default`]) so a later additive option cannot break callers.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PdfTextOptions {
    /// How each page's plain text is ordered.
    pub layout: PdfTextLayout,
}

impl PdfTextOptions {
    /// Options with the given layout and every other option at its default.
    pub fn new(layout: PdfTextLayout) -> Self {
        Self { layout }
    }
}

/// One page's preflight verdict, pdf_oxide's classification mapped onto
/// this seam's own vocabulary (the engine's type never crosses the seam).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageKind {
    /// Usable native text dominates: extract the text layer.
    TextLayer,
    /// Image-dominated, no/garbled text: OCR the page.
    Scanned,
    /// Native text and image regions containing text: hybrid.
    ImageText,
    /// Heterogeneous within the page (text + image-table/figure).
    Mixed,
    /// Blank/near-empty: neither extract nor OCR; not an error. Distinct
    /// from [`PageKind::Scanned`]: a blank page is not an image to recover,
    /// and pdf_oxide's `pages_needing_ocr` deliberately excludes it.
    Empty,
}

impl PageKind {
    /// The stable wire name (the payload exposes the kinds as strings).
    pub fn name(self) -> &'static str {
        match self {
            PageKind::TextLayer => "text",
            PageKind::Scanned => "scanned",
            PageKind::ImageText => "image_text",
            PageKind::Mixed => "mixed",
            PageKind::Empty => "empty",
        }
    }

    /// Map `pdf_oxide`'s `#[non_exhaustive]` `PageKind` into this seam's
    /// vocabulary, failing closed on any unrecognized future variant instead
    /// of silently degrading it to [`PageKind::Empty`].
    fn try_from_engine(kind: pdf_oxide::extractors::auto::PageKind) -> Result<PageKind, PdfError> {
        match kind {
            pdf_oxide::extractors::auto::PageKind::TextLayer => Ok(PageKind::TextLayer),
            pdf_oxide::extractors::auto::PageKind::Scanned => Ok(PageKind::Scanned),
            pdf_oxide::extractors::auto::PageKind::ImageText => Ok(PageKind::ImageText),
            pdf_oxide::extractors::auto::PageKind::Mixed => Ok(PageKind::Mixed),
            pdf_oxide::extractors::auto::PageKind::Empty => Ok(PageKind::Empty),
            other => Err(PdfError::Unsupported(format!(
                "unrecognized PDF page classification kind from pdf_oxide: {other:?}"
            ))),
        }
    }

    /// Whether the page carries any native text (the `has_text` rule).
    pub fn has_text(self) -> bool {
        matches!(
            self,
            PageKind::TextLayer | PageKind::ImageText | PageKind::Mixed
        )
    }

    /// Whether the page requires OCR routing (matches `pdf_oxide`'s rule
    /// verbatim: `Scanned`, `ImageText`, and `Mixed`; `Empty` is excluded).
    pub fn needs_ocr(self) -> bool {
        matches!(
            self,
            PageKind::Scanned | PageKind::ImageText | PageKind::Mixed
        )
    }
}

/// Machine-readable diagnostic reason for a page's classification verdict,
/// mapped from `pdf_oxide::extractors::auto::ReasonCode` onto this seam's
/// own vocabulary (no upstream engine type crosses the seam).
///
/// Synced mirrors (keep vocabulary in lockstep on any variant change):
/// `tors-documents/python/tors_documents/__init__.pyi`,
/// `python/tors/documents/__init__.pyi`, `docs/api.md`, and
/// `tools/typing_consumer.py`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClassifyReason {
    /// Extracted or classified cleanly (for example, hybrid `ImageText`).
    Ok,
    /// Native text present and high-confidence.
    NativeTextHighConfidence,
    /// No usable text layer on the page.
    NoTextLayerPresent,
    /// Text layer present but below the usable-quality or coverage threshold;
    /// also assigned when [`InvisibleTextPolicy::Reocr`] reclassifies an
    /// invisible-text OCR sidecar over a scan (distinguishable via
    /// [`PageClassification::invisible_text_ratio`]).
    TextLayerBelowThreshold,
    /// Glyphs without usable ToUnicode/`(cid:NN)`/garbled mapping.
    GlyphMappingMissing,
    /// Encrypted and not authorised to extract.
    EncryptedNoExtractPermission,
    /// An image-table was reconstructed into structured table data.
    ImageTableReconstructed,
    /// A table region was detected but structure could not be recovered.
    ImageTableNoStructure,
    /// A chart/figure was detected; its internal data is not transcribed.
    ChartNotTranscribed,
    /// OCR was needed but unavailable.
    OcrRequestedButUnavailable,
    /// OCR ran but confidence was low.
    OcrLowConfidenceFallback,
    /// Page yielded no recoverable content.
    Empty,
    /// Fallback for an unrecognized future diagnostic reason emitted by
    /// `pdf_oxide` so an append-only upstream diagnostic addition degrades
    /// only this token without failing document routing.
    Unrecognized,
}

impl ClassifyReason {
    /// Frozen `snake_case` diagnostic wire name (matches `pdf_oxide`'s
    /// `ReasonCode` serde spelling verbatim, plus `"unrecognized"` for any
    /// unknown future upstream variant).
    pub fn name(self) -> &'static str {
        match self {
            ClassifyReason::Ok => "ok",
            ClassifyReason::NativeTextHighConfidence => "native_text_high_confidence",
            ClassifyReason::NoTextLayerPresent => "no_text_layer_present",
            ClassifyReason::TextLayerBelowThreshold => "text_layer_below_threshold",
            ClassifyReason::GlyphMappingMissing => "glyph_mapping_missing",
            ClassifyReason::EncryptedNoExtractPermission => "encrypted_no_extract_permission",
            ClassifyReason::ImageTableReconstructed => "image_table_reconstructed",
            ClassifyReason::ImageTableNoStructure => "image_table_no_structure",
            ClassifyReason::ChartNotTranscribed => "chart_not_transcribed",
            ClassifyReason::OcrRequestedButUnavailable => "ocr_requested_but_unavailable",
            ClassifyReason::OcrLowConfidenceFallback => "ocr_low_confidence_fallback",
            ClassifyReason::Empty => "empty",
            ClassifyReason::Unrecognized => "unrecognized",
        }
    }

    /// Map `pdf_oxide`'s `#[non_exhaustive]` `ReasonCode` into this seam's
    /// diagnostic vocabulary, degrading any unknown future variant to
    /// [`ClassifyReason::Unrecognized`] so document routing stays intact.
    fn from_engine(raw: pdf_oxide::extractors::auto::ReasonCode) -> Self {
        use pdf_oxide::extractors::auto::ReasonCode;
        match raw {
            ReasonCode::Ok => Self::Ok,
            ReasonCode::NativeTextHighConfidence => Self::NativeTextHighConfidence,
            ReasonCode::NoTextLayerPresent => Self::NoTextLayerPresent,
            ReasonCode::TextLayerBelowThreshold => Self::TextLayerBelowThreshold,
            ReasonCode::GlyphMappingMissing => Self::GlyphMappingMissing,
            ReasonCode::EncryptedNoExtractPermission => Self::EncryptedNoExtractPermission,
            ReasonCode::ImageTableReconstructed => Self::ImageTableReconstructed,
            ReasonCode::ImageTableNoStructure => Self::ImageTableNoStructure,
            ReasonCode::ChartNotTranscribed => Self::ChartNotTranscribed,
            ReasonCode::OcrRequestedButUnavailable => Self::OcrRequestedButUnavailable,
            ReasonCode::OcrLowConfidenceFallback => Self::OcrLowConfidenceFallback,
            ReasonCode::Empty => Self::Empty,
            _ => Self::Unrecognized,
        }
    }
}

/// Per-page classification verdict and supporting inspection signals from
/// `pdf_oxide`'s `classify_page` preflight.
///
/// Signal values reflect `pdf_oxide`'s best-effort `gather_page_signals` pass
/// (native text spans, embedded images, content-stream `Tr` operators, and
/// vector paths). `gather_page_signals` decodes embedded raster images to
/// measure `image_area_ratio`: an image whose codec or payload cannot be
/// decoded contributes no area, so the field is `0.0` when none of the page's
/// rasters can be decoded, even though the page paints them. The verdict and
/// `reason` therefore come from the drawn
/// image boxes as well: a textless page the engine called [`PageKind::Empty`]
/// whose drawn raster box areas, clipped to the MediaBox, summed over paints
/// (including overlaps), and restricted to images at least two pixels wide and
/// tall, cover at least a hundredth of the page is reported as the scan it is
/// ([`ClassifyReason::NoTextLayerPresent`]), while `image_area_ratio` keeps
/// reporting what the engine measured.
///
/// The four word-shape fields come from one `extract_words` pass per page on
/// top of the signal pass, and degrade to `None` together if that pass fails:
/// they are additive evidence, never a reason to fail a classification.
///
/// `columns` is the page's structural column evidence, from the same span parse
/// [`page_layout`] serves and through the same render-frame normalization, so it
/// always agrees with [`AnalyzedPageLayout::columns`](struct@AnalyzedPageLayout)
/// for the same page. It degrades to `None` on its own if that frame or span
/// read fails, and is `None` for every page the detector cannot reason about.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/python/tors_documents/__init__.pyi`,
/// `python/tors/documents/__init__.pyi`, `docs/api.md`, and
/// `tools/typing_consumer.py`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageClassification {
    /// 0-based page index.
    pub page_index: usize,
    /// Decided per-page classification verdict.
    pub kind: PageKind,
    /// Machine-readable diagnostic reason for the verdict.
    pub reason: ClassifyReason,
    /// Non-artifact Unicode scalar count from the native text layer
    /// (`pdf_oxide`'s `text_glyph_count`, computed as `s.text.chars().count()`).
    pub text_char_count: usize,
    /// Clamped `[0.0, 1.0]` ratio of native text-box area intersected with
    /// the page box to total page area.
    pub text_area_ratio: f32,
    /// Clamped `[0.0, 1.0]` ratio of summed CTM-transformed image-box area
    /// intersected with the page box to total page area.
    pub image_area_ratio: f32,
    /// Ratio `[0.0, 1.0]` of text-showing bytes drawn under PDF text
    /// rendering mode `3 Tr` (invisible OCR-sidecar text) to all text-showing
    /// bytes.
    pub invisible_text_ratio: f32,
    /// Ratio `[0.0, 1.0]` of replacement (`U+FFFD`), control, and private-use
    /// characters to total extracted text characters.
    pub garbled_ratio: f32,
    /// Count of painted vector paths on the page.
    pub vector_path_count: usize,
    /// Ratio `[0.0, 1.0]` of words of two scalars or fewer to the page's word
    /// count: the broken-CMap signature, where every glyph arrives as its own
    /// "word". `None` below 8 words, and on any page where fewer than 90% of
    /// the alphabetic scalars belong to a script with space-delimited words
    /// (Latin, Cyrillic, Greek, Arabic, Hebrew, Devanagari) — CJK, Thai, Lao,
    /// Khmer, Myanmar, Tibetan, unknown scripts — where the ratio measures
    /// tokenisation rather than extraction quality.
    pub fragmented_word_ratio: Option<f32>,
    /// Ratio `[0.0, 1.0]` of adjacent equal word pairs to the page's word
    /// count: the 2-column born-digital scramble signature. `None` below 8
    /// words. Script-agnostic: repeated tokens are evidence whatever the
    /// script.
    pub consecutive_repeat_ratio: Option<f32>,
    /// Mean length in alphabetic scalars of the page's plain words (edge
    /// punctuation trimmed; digit-bearing, identifier, path, URL, email, and
    /// hex-digest tokens excluded; combining diacritics carry no length, so
    /// NFC and NFD measure alike). `None` below 24 alphabetic scalars, and
    /// under the same supported-script share as
    /// [`Self::fragmented_word_ratio`].
    pub mean_word_length: Option<f32>,
    /// Ratio `[0.0, 1.0]` of the page's alphabetic scalars that sit in plain
    /// words of 20 scalars or more: a length heuristic for run-together
    /// (missing-word-space) text. Character-weighted, so one long token among
    /// short words reads far higher than its token share; legitimate long
    /// compound words in compounding languages (such as German, Dutch, or
    /// Finnish) can also trigger this heuristic. `None` under the same
    /// conditions as [`Self::mean_word_length`].
    pub run_together_ratio: Option<f32>,
    /// The page's structural column evidence: its text flows and the geometry
    /// that says so. `None` on any page whose column structure the detector
    /// cannot determine (see [`ColumnLayout`]), and whenever this additive
    /// evidence could not be extracted — never a reason to fail the
    /// classification.
    pub columns: Option<ColumnLayout>,
}

/// One `pdf_classify` result: the page tree's text-vs-image preflight.
pub struct Classification {
    /// Pages in the document: the total physical count, independent of any
    /// `pages=` selection, so it stays the whole-document measure while the
    /// fields below describe the inspected pages.
    pub page_count: usize,
    /// Every inspected page's verdict, in page order, derived from
    /// [`Self::pages`] (`pages.iter().map(|page| page.kind).collect()`): the
    /// full answer for those pages, because the OCR list alone cannot derive
    /// it (an `Empty` page is neither text nor an image to recover). Under a
    /// `pages=` selection this is aligned to `pages`, not to `page_count`.
    pub page_kinds: Vec<PageKind>,
    /// The 0-based physical indices of inspected pages needing OCR
    /// (`Scanned`, `ImageText`, or `Mixed`): empty for a born-digital
    /// document, every inspected page for a scan, the difference for a mixed
    /// document. Blank pages are not listed (they are `Empty`, not `Scanned`:
    /// see [`PageKind::Empty`]). The routing
    /// rules are the caller's: all pages listed = "we cannot do anything
    /// with this locally", an empty list = extract, a partial list =
    /// per-page or whole-doc OCR.
    pub pages_needing_ocr: Vec<usize>,
    /// The inspected page classification verdicts and supporting inspection
    /// signals, in 0-based page order: every physical page for a whole-document
    /// call, or the normalized `pages=` selection for a subset.
    pub pages: Vec<PageClassification>,
}

/// The object-nesting ceiling the scans enforce: pdf_oxide 0.3.78's own
/// `ParserConfig::max_nesting` default (its parser_config.rs:109, "PDF spec
/// recommended limit"), dead code upstream, enforced here instead. When
/// upstream ships the parser cap (commit 68da2cf8, 0.3.79+),
/// the two agree on this value by construction; the const stays as
/// defense-in-depth either way.
const MAX_OBJECT_NESTING: usize = 100;

/// The hard cumulative ceiling on inflating compressed streams during the
/// pre-scan (all `/Type /ObjStm` and `/Type /XRef` streams and filter chain
/// stages combined for one document). Object streams hold only non-stream
/// objects (dictionaries, page trees: the spec forbids streams inside them),
/// so a legitimate document inflating past this implies a file far beyond the
/// 512 MiB input backstop; the breach is refused catchably so the depth
/// defense cannot itself be turned into a decompression bomb.
const MAX_INFLATED_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum number of `/ObjStm` or `/XRef` streams inspected by the pre-scan in
/// one document, bounding per-stream scan work on pathological inputs.
const MAX_SCAN_OBJECT_STREAMS: usize = 8_192;

/// Maximum number of filters allowed in a single `/ObjStm` or `/XRef` filter
/// chain (e.g. repeated `/FlateDecode` layers).
const MAX_FILTER_CHAIN_LEN: usize = 8;

/// Maximum number of pages accepted per PDF document across all PDF surfaces.
/// Checked before allocating per-page vectors so a tiny document with a
/// pathological page tree cannot drive unbounded allocations or quadratic work.
pub const MAX_PAGES: usize = 50_000;

/// Maximum `/Pages` intermediate-node depth in a PDF page tree, matching
/// pdf_oxide's own tree-walk depth cap.
const MAX_PAGE_TREE_DEPTH: usize = 50;

/// Maximum Form XObject expansion visits allowed on a single page before
/// refusing the page as a resource-exhaustion hazard.
const MAX_FORM_XOBJECT_VISITS: usize = 32_768;

/// Maximum image handles allowed on a single page when Form XObjects are
/// expanded before refusing the page as a resource-exhaustion hazard.
const MAX_PAGE_IMAGE_HANDLES: usize = 16_384;

/// Maximum cumulative decoded Form XObject stream bytes allowed across one
/// document call before refusing the call as a resource-exhaustion hazard.
const MAX_DOC_FORM_DECODE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum distinct `(form_ref, effective_res_owner)` Form XObject evaluations
/// allowed across one document call, decoupled from the per-page visit ceiling.
const MAX_DOC_FORM_NODE_EVALS: usize = 65_536;

/// Maximum cumulative Form XObject expansion visits allowed across all pages
/// inspected in a single document call.
const MAX_DOC_FORM_VISITS: usize = 262_144;

/// Upstream `pdf_oxide 0.3.78` cycle-stack depth cap inside
/// `collect_image_handles_from_form_xobject`.
const ENGINE_FORM_RECURSION_CAP: usize = 100;

/// The stack pdf_oxide's parser runs on: 256 MiB, virtual and lazily paged
/// (the resident cost is what a parse actually touches). The recursion that
/// kills the process costs two frames per nesting level
/// (`parse_object` → `parse_array`/`parse_dictionary`, parser.rs:169/:423/
/// :485), so the stack is the crash surface: the caller's 8 MiB main thread
/// dies at ~10.7k levels (measured, module docs above) and this holds
/// ~32x more. A panic unwinds into `JoinHandle::join`, mapped to the same
/// catchable `InvalidPdf` refusal as the scans (see
/// [`with_depth_headroom`]) instead of process death.
const PARSER_STACK_BYTES: usize = 256 * 1024 * 1024;

fn nesting_refusal() -> PdfError {
    PdfError::InvalidPdf(format!(
        "the document nests arrays/dictionaries more than {MAX_OBJECT_NESTING} levels deep: \
         pdf_oxide 0.3.78's object parser has no depth cap (its ParserConfig::max_nesting is \
         dead code; the parser cap lands upstream in 0.3.79, commit 68da2cf8) and would exhaust \
         the native stack and kill the process, so the document is refused here, before parsing"
    ))
}

/// The scan's refusal when its stream-dictionary rescans would grow past
/// twice the scanned size. Each `>>stream` rescans its dictionary from the
/// matching `<<`, and open dictionaries can overlap, so without a cumulative
/// ceiling the rescan work would multiply by the nesting depth.
fn dict_scan_refusal(ceiling: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "the document's stream dictionaries need more than {ceiling} cumulative dictionary \
         bytes re-scanned (twice the scanned size): refused before parsing, because overlapping \
         dictionaries would otherwise be re-scanned once per close"
    ))
}

/// The scan's refusal when the whitespace/comments skipped while validating
/// declared stream lengths grow past twice the scanned size. A direct
/// `/Length` whose end lands in a long whitespace or comment run is skipped to
/// the next token before the walk falls back to `endstream`, so many streams
/// can each walk the same shared run.
fn length_scan_refusal(ceiling: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "the document's stream length checks need more than {ceiling} cumulative bytes skipped \
         (twice the scanned size): refused before parsing, because many streams can declare \
         their end inside the same whitespace or comment run"
    ))
}

/// The walks' one refusal when compressed object/xref stream inflation
/// exceeds [`MAX_INFLATED_BYTES`] in total.
fn inflated_size_refusal() -> PdfError {
    PdfError::InvalidPdf(format!(
        "compressed object streams inflate past the {MAX_INFLATED_BYTES}-byte total scan ceiling: \
         refused before parsing (the ceiling bounds the scan's own work and memory, so the nesting \
         defense cannot be turned into a decompression bomb)"
    ))
}

fn stream_count_refusal() -> PdfError {
    PdfError::InvalidPdf(format!(
        "this document contains more than {MAX_SCAN_OBJECT_STREAMS} object/xref streams: \
         refused before parsing to bound pre-scan work"
    ))
}

fn filter_chain_refusal(count: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "an object stream declares a {count}-stage filter chain exceeding the \
         {MAX_FILTER_CHAIN_LEN}-stage scan limit: refused as malformed"
    ))
}

fn undecodable_filter_refusal(filter: &str) -> PdfError {
    PdfError::InvalidPdf(format!(
        "this document's object stream declares the {filter} filter: this pre-scan \
         inflates FlateDecode and unfiltered object streams only, because the engine \
         behind it parses their contents with an uncapped recursive object parser and \
         this scan must bound what reaches it: refused as malformed"
    ))
}

fn undecodable_flate_refusal() -> PdfError {
    PdfError::InvalidPdf(
        "an object/xref stream declared FlateDecode but its payload could not be cleanly \
         inflated for pre-scan: refused fail-closed because pdf_oxide's FlateDecoder runs \
         heuristic recovery strategies whose output cannot be left unscanned before its \
         uncapped recursive object parser"
            .into(),
    )
}

/// The document's own [`MAX_PAGES`] safety-cap refusal, raised while the page
/// tree is counted and before any caller `max_pages=` is consulted: a
/// structural open-time guard, deliberately distinct from
/// [`PagesError::PageLimitExceeded`]'s caller-policy message and never
/// classified in the Python error taxonomy.
fn max_pages_refusal(count: usize, limit: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "PDF page count {count} exceeds the max_pages ceiling of {limit}"
    ))
}

/// Cumulative resource budget shared across all `/ObjStm` and `/XRef` streams
/// inspected during one [`scan_document`] pass.
struct ScanBudget {
    inflated_bytes_remaining: u64,
    streams_remaining: usize,
}

impl ScanBudget {
    fn new() -> Self {
        Self {
            inflated_bytes_remaining: MAX_INFLATED_BYTES,
            streams_remaining: MAX_SCAN_OBJECT_STREAMS,
        }
    }
}

#[inline]
fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, b'\0' | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

#[inline]
fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

#[inline]
fn is_pdf_name_terminator(b: u8) -> bool {
    is_pdf_whitespace(b) || is_pdf_delimiter(b)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decode ISO 32000-1 §7.3.5 `#XX` hex escapes in a PDF name token (without
/// the leading `/`). Mirrors `pdf_oxide::lexer::decode_name_escapes`: valid
/// two-hex-digit sequences decode to their byte; incomplete or non-hex `#`
/// sequences stay literal.
fn decode_pdf_name(raw: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if !raw.contains(&b'#') {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'#'
            && i + 2 < raw.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    std::borrow::Cow::Owned(out)
}

fn skip_ws_and_comments(bytes: &[u8], mut i: usize) -> usize {
    let n = bytes.len();
    while i < n {
        if is_pdf_whitespace(bytes[i]) {
            i += 1;
        } else if bytes[i] == b'%' {
            i += 1;
            while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
        } else {
            break;
        }
    }
    i
}

fn skip_literal_string(bytes: &[u8], mut i: usize) -> usize {
    let n = bytes.len();
    i += 1;
    let mut parens = 1usize;
    while i < n && parens > 0 {
        match bytes[i] {
            b'\\' => i += 1,
            b'(' => parens += 1,
            b')' => parens -= 1,
            _ => {}
        }
        i += 1;
    }
    i.min(n)
}

fn skip_hex_string(bytes: &[u8], mut i: usize) -> usize {
    let n = bytes.len();
    i += 1;
    while i < n && bytes[i] != b'>' {
        i += 1;
    }
    (i + 1).min(n)
}

fn scan_token_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && !is_pdf_name_terminator(bytes[i]) {
        i += 1;
    }
    i
}

fn check_objstm_name(decoded_name: &[u8], found: &mut bool) {
    if decoded_name == b"ObjStm" || decoded_name == b"XRef" {
        *found = true;
    }
}

/// Skip one PDF value starting at `start` (already past whitespace/comments),
/// recording any decoded `/ObjStm` or `/XRef` name encountered inside nested
/// dictionaries or arrays. Always advances by at least one byte when
/// `start < bytes.len()`.
fn skip_pdf_value(bytes: &[u8], start: usize, has_objstm_or_xref: &mut bool) -> usize {
    let n = bytes.len();
    if start >= n {
        return n;
    }
    match bytes[start] {
        b'(' => skip_literal_string(bytes, start),
        b'<' if bytes.get(start + 1) == Some(&b'<') => {
            let mut i = start + 2;
            let mut nest = 1usize;
            while i < n && nest > 0 {
                match bytes[i] {
                    b'%' => {
                        i += 1;
                        while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                            i += 1;
                        }
                    }
                    b'(' => i = skip_literal_string(bytes, i),
                    b'<' if bytes.get(i + 1) == Some(&b'<') => {
                        nest += 1;
                        i += 2;
                    }
                    b'<' => i = skip_hex_string(bytes, i),
                    b'>' if bytes.get(i + 1) == Some(&b'>') => {
                        nest -= 1;
                        i += 2;
                    }
                    b'[' => {
                        nest += 1;
                        i += 1;
                    }
                    b']' => {
                        nest = nest.saturating_sub(1);
                        i += 1;
                    }
                    b'/' => {
                        let end = scan_token_end(bytes, i + 1);
                        let decoded = decode_pdf_name(&bytes[i + 1..end]);
                        check_objstm_name(&decoded, has_objstm_or_xref);
                        i = end;
                    }
                    _ => i += 1,
                }
            }
            i
        }
        b'<' => skip_hex_string(bytes, start),
        b'[' => {
            let mut i = start + 1;
            let mut nest = 1usize;
            while i < n && nest > 0 {
                match bytes[i] {
                    b'%' => {
                        i += 1;
                        while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                            i += 1;
                        }
                    }
                    b'(' => i = skip_literal_string(bytes, i),
                    b'<' if bytes.get(i + 1) == Some(&b'<') => {
                        nest += 1;
                        i += 2;
                    }
                    b'<' => i = skip_hex_string(bytes, i),
                    b'>' if bytes.get(i + 1) == Some(&b'>') => {
                        nest = nest.saturating_sub(1);
                        i += 2;
                    }
                    b'[' => {
                        nest += 1;
                        i += 1;
                    }
                    b']' => {
                        nest -= 1;
                        i += 1;
                    }
                    b'/' => {
                        let end = scan_token_end(bytes, i + 1);
                        let decoded = decode_pdf_name(&bytes[i + 1..end]);
                        check_objstm_name(&decoded, has_objstm_or_xref);
                        i = end;
                    }
                    _ => i += 1,
                }
            }
            i
        }
        b'/' => {
            let end = scan_token_end(bytes, start + 1);
            let decoded = decode_pdf_name(&bytes[start + 1..end]);
            check_objstm_name(&decoded, has_objstm_or_xref);
            end
        }
        b')' | b'>' | b']' | b'{' | b'}' => start + 1,
        _ => {
            let end1 = scan_token_end(bytes, start);
            if end1 == start {
                return start + 1;
            }
            // Indirect object reference (`N G R`) is a single value.
            if bytes[start..end1].iter().all(u8::is_ascii_digit) {
                let g_start = skip_ws_and_comments(bytes, end1);
                let g_end = scan_token_end(bytes, g_start);
                if g_end > g_start && bytes[g_start..g_end].iter().all(u8::is_ascii_digit) {
                    let r_start = skip_ws_and_comments(bytes, g_end);
                    let r_end = scan_token_end(bytes, r_start);
                    if &bytes[r_start..r_end] == b"R" {
                        return r_end;
                    }
                }
            }
            end1
        }
    }
}

/// Metadata extracted from a stream's dictionary slice (`<< ... >>`) in one
/// linear pass with ISO 32000 `#XX` name escapes decoded.
struct StreamDictMeta<'a> {
    is_objstm_or_xref: bool,
    length: Option<usize>,
    filter_bytes: Option<&'a [u8]>,
}

fn parse_direct_length(val: &[u8]) -> Option<usize> {
    let digits = val.strip_prefix(b"+").unwrap_or(val);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse::<usize>().ok()
}

fn parse_stream_dict_meta(dict: &[u8]) -> StreamDictMeta<'_> {
    if dict.len() < 4 || !dict.starts_with(b"<<") || !dict.ends_with(b">>") {
        return StreamDictMeta {
            is_objstm_or_xref: false,
            length: None,
            filter_bytes: None,
        };
    }
    let inner = &dict[2..dict.len() - 2];
    let mut saw_objstm_or_xref_name = false;
    let mut has_n = false;
    let mut has_first = false;
    let mut saw_non_name_type = false;
    let mut type_is_other_name = false;
    let mut length = None;
    let mut filter_bytes = None;

    let mut i = 0usize;
    while i < inner.len() {
        i = skip_ws_and_comments(inner, i);
        if i >= inner.len() {
            break;
        }
        if inner[i] == b'/' {
            let name_end = scan_token_end(inner, i + 1);
            let key = decode_pdf_name(&inner[i + 1..name_end]);
            check_objstm_name(&key, &mut saw_objstm_or_xref_name);

            let val_start = skip_ws_and_comments(inner, name_end);
            if val_start >= inner.len() {
                break;
            }
            let val_end = skip_pdf_value(inner, val_start, &mut saw_objstm_or_xref_name);
            let val = &inner[val_start..val_end];
            match key.as_ref() {
                b"Type" => {
                    if let Some(raw_name) = val.strip_prefix(b"/") {
                        let decoded = decode_pdf_name(raw_name);
                        check_objstm_name(&decoded, &mut saw_objstm_or_xref_name);
                        type_is_other_name =
                            decoded.as_ref() != b"ObjStm" && decoded.as_ref() != b"XRef";
                    } else {
                        saw_non_name_type = true;
                        type_is_other_name = false;
                    }
                }
                b"N" => has_n = true,
                b"First" => has_first = true,
                b"Length" => length = parse_direct_length(val),
                b"Filter" => filter_bytes = Some(val),
                _ => {}
            }
            i = val_end;
        } else {
            let next = skip_pdf_value(inner, i, &mut saw_objstm_or_xref_name);
            i = next.max(i + 1);
        }
    }

    // `pdf_oxide::objstm::parse_object_stream_with_decryption` only rejects
    // `/Type` when `type_obj.as_name()` yields a name other than `ObjStm`; an
    // absent `/Type` or a non-name `/Type` (such as `(ObjStm)`) is accepted as
    // long as `/N` and `/First` are present. Treat all such candidate streams
    // as object/xref streams so they are always inflated and scanned, while
    // leaving streams with only `/N` (e.g. ICCBased color profiles) untouched.
    let is_objstm_or_xref = saw_objstm_or_xref_name
        || (has_n && has_first && !type_is_other_name)
        || (saw_non_name_type && (has_n || has_first));

    StreamDictMeta {
        is_objstm_or_xref,
        length,
        filter_bytes,
    }
}

/// Payload start after the `stream` keyword at `i`, mirroring pdf_oxide's
/// `parse_stream_data`: CRLF, LF, or lone CR is skipped, and a missing EOL
/// starts the payload immediately after `stream`.
fn stream_payload_start(bytes: &[u8], i: usize) -> usize {
    let after = i + b"stream".len();
    let skip = match bytes.get(after) {
        Some(b'\n') => 1,
        Some(b'\r') if bytes.get(after + 1) == Some(&b'\n') => 2,
        Some(b'\r') => 1,
        _ => 0,
    };
    after + skip
}

/// The `endstream` that terminates a payload when `/Length` is absent,
/// indirect, out-of-bounds, or disagrees with the stream terminator. Never
/// found: the payload runs to EOF and the walk ends.
fn endstream_at(bytes: &[u8], from: usize) -> usize {
    let Some(tail) = bytes.get(from..) else {
        return bytes.len();
    };
    memchr::memmem::find(tail, b"endstream").map_or(bytes.len(), |pos| from + pos)
}

/// Resolve a stream's `(payload_end, resume_pos)`: honors direct `/Length`
/// when it lands before `endstream` (over optional whitespace/comments), so
/// valid streams containing literal `endstream` bytes are never split early
/// and fake object markers inside stream data are skipped; falls back to
/// [`endstream_at`] when `/Length` is absent, indirect, or invalid. The
/// whitespace/comments skipped here are charged against the pass's
/// `length_scan_bytes`: a declared end that lands in a long shared run makes
/// every stream walk that run again before falling back.
fn stream_payload_extent(
    bytes: &[u8],
    payload_start: usize,
    declared_length: Option<usize>,
    length_scan_bytes: &mut usize,
) -> Result<(usize, usize), PdfError> {
    if let Some(len) = declared_length
        && let Some(end) = payload_start.checked_add(len)
        && end <= bytes.len()
    {
        let after_ws = skip_ws_and_comments(bytes, end);
        let planned = length_scan_bytes.saturating_add(after_ws - end);
        let ceiling = bytes.len().saturating_mul(2);
        if planned > ceiling {
            return Err(length_scan_refusal(ceiling));
        }
        *length_scan_bytes = planned;
        if bytes[after_ws..].starts_with(b"endstream") {
            return Ok((end, after_ws + b"endstream".len()));
        }
    }
    let pos = endstream_at(bytes, payload_start);
    let next_i = if pos < bytes.len() {
        pos + b"endstream".len()
    } else {
        bytes.len()
    };
    Ok((pos, next_i))
}

/// The filter names pdf_oxide resolves and decodes (its decoders/mod.rs:
/// the exact names, the Table 6 abbreviations, the case-insensitive
/// fallback) that this scan has no decoder for. A dict declaring one of
/// these on an ObjStm/XRef stream is refused fail-closed.
const UNDECODABLE_FILTERS: &[&str] = &[
    "ASCIIHexDecode",
    "ASCII85Decode",
    "LZWDecode",
    "RunLengthDecode",
    "CCITTFaxDecode",
    "DCTDecode",
    "JBIG2Decode",
    "JPXDecode",
    "BrotliDecode",
];

enum ScanFilter {
    Flate,
    Unsupported(String),
}

/// Classify a decoded PDF filter name under pdf_oxide's exact resolution
/// vocabulary (`decoders/mod.rs::normalize_filter_name`): exact Table 6
/// abbreviations, case-insensitive full names, and fail-closed on any
/// unknown filter name.
fn classify_filter_name(decoded: &[u8]) -> ScanFilter {
    match decoded {
        b"Fl" => return ScanFilter::Flate,
        b"AHx" => return ScanFilter::Unsupported("ASCIIHexDecode".into()),
        b"A85" => return ScanFilter::Unsupported("ASCII85Decode".into()),
        b"LZW" => return ScanFilter::Unsupported("LZWDecode".into()),
        b"RL" => return ScanFilter::Unsupported("RunLengthDecode".into()),
        b"CCF" => return ScanFilter::Unsupported("CCITTFaxDecode".into()),
        b"DCT" => return ScanFilter::Unsupported("DCTDecode".into()),
        _ => {}
    }
    if decoded.eq_ignore_ascii_case(b"FlateDecode") {
        return ScanFilter::Flate;
    }
    for &known in UNDECODABLE_FILTERS {
        if decoded.eq_ignore_ascii_case(known.as_bytes()) {
            return ScanFilter::Unsupported(known.into());
        }
    }
    ScanFilter::Unsupported(String::from_utf8_lossy(decoded).into_owned())
}

/// Parse an `/ObjStm` or `/XRef` stream's `/Filter` value (single name, array
/// of names, or `null`), decoding `#XX` escapes and counting repeated
/// FlateDecode stages. Fails closed on unsupported filters, non-name/indirect
/// entries, or chains longer than [`MAX_FILTER_CHAIN_LEN`].
fn parse_filter_value(val: &[u8]) -> Result<usize, PdfError> {
    if val == b"null" {
        return Ok(0);
    }
    if let Some(raw_name) = val.strip_prefix(b"/") {
        let decoded = decode_pdf_name(raw_name);
        return match classify_filter_name(&decoded) {
            ScanFilter::Flate => Ok(1),
            ScanFilter::Unsupported(name) => Err(undecodable_filter_refusal(&name)),
        };
    }
    if let Some(inner) = val.strip_prefix(b"[").and_then(|s| s.strip_suffix(b"]")) {
        let mut flate_layers = 0usize;
        let mut i = 0usize;
        while i < inner.len() {
            i = skip_ws_and_comments(inner, i);
            if i >= inner.len() {
                break;
            }
            if inner[i] != b'/' {
                return Err(undecodable_filter_refusal("non-name"));
            }
            let end = scan_token_end(inner, i + 1);
            let decoded = decode_pdf_name(&inner[i + 1..end]);
            match classify_filter_name(&decoded) {
                ScanFilter::Flate => {
                    flate_layers += 1;
                    if flate_layers > MAX_FILTER_CHAIN_LEN {
                        return Err(filter_chain_refusal(flate_layers));
                    }
                }
                ScanFilter::Unsupported(name) => return Err(undecodable_filter_refusal(&name)),
            }
            i = end;
        }
        return Ok(flate_layers);
    }
    Err(undecodable_filter_refusal("indirect or non-name"))
}

/// Layer 2: one stream object the walk collected, `/Type /ObjStm` or
/// `/Type /XRef` in its dict (decoded with `#XX` name escapes). Applies the
/// full declared FlateDecode filter chain (including repeated layers like
/// `[/FlateDecode /FlateDecode]`) under the shared [`ScanBudget`], failing
/// closed on unsupported, indirect, or over-budget filter chains, and runs
/// the nesting walk over the resulting bytes.
fn scan_stream_object(
    meta: &StreamDictMeta<'_>,
    payload: &[u8],
    budget: &mut ScanBudget,
) -> Result<(), PdfError> {
    if !meta.is_objstm_or_xref {
        return Ok(());
    }
    if budget.streams_remaining == 0 {
        return Err(stream_count_refusal());
    }
    budget.streams_remaining -= 1;

    let flate_layers = match meta.filter_bytes {
        None => 0,
        Some(val) => parse_filter_value(val)?,
    };
    if flate_layers == 0 {
        return scan_walk(payload, None);
    }
    let mut inflated = inflate_capped(payload, budget)?;
    for _ in 1..flate_layers {
        inflated = inflate_capped(&inflated, budget)?;
    }
    scan_walk(&inflated, None)
}

fn is_flate_truncation(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::UnexpectedEof {
        return true;
    }
    let msg = err.to_string();
    msg.contains("incomplete deflate stream") || msg.contains("unexpected end")
}

fn try_inflate_reader(
    reader: impl std::io::Read,
    budget: &mut ScanBudget,
) -> Result<(Vec<u8>, std::io::Result<()>), PdfError> {
    use std::io::Read;
    let remaining = budget.inflated_bytes_remaining;
    let mut inflated = Vec::new();
    let res = reader
        .take(remaining.saturating_add(1))
        .read_to_end(&mut inflated)
        .map(|_| ());
    if inflated.len() as u64 > remaining {
        return Err(inflated_size_refusal());
    }
    budget.inflated_bytes_remaining -= inflated.len() as u64;
    Ok((inflated, res))
}

/// Inflate one FlateDecode stage under the shared cumulative [`ScanBudget`].
///
/// Accepts only the shapes whose decoded bytes match `pdf_oxide`'s
/// `FlateDecoder::decode` without triggering further heuristic recovery:
/// standard zlib (complete, or cleanly truncated at EOF where `pdf_oxide`
/// always returns Strategy 1's output) and complete raw deflate when standard
/// zlib produced no bytes (where `pdf_oxide` always returns Strategy 2's
/// output). Any other non-empty payload (such as a corrupt zlib header,
/// junk-prefixed deflate data that `pdf_oxide` could recover via header
/// correction or brute-force offset scanning, or partial misaligned garbage)
/// fails closed with `PdfError::InvalidPdf` rather than returning an empty
/// buffer and skipping the nesting scan.
fn inflate_capped(payload: &[u8], budget: &mut ScanBudget) -> Result<Vec<u8>, PdfError> {
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    let (out, res) = try_inflate_reader(flate2::read::ZlibDecoder::new(payload), budget)?;
    match res {
        Ok(()) => return Ok(out),
        Err(err) if !out.is_empty() && is_flate_truncation(&err) => return Ok(out),
        Err(_) if !out.is_empty() => return Err(undecodable_flate_refusal()),
        Err(_) => {}
    }
    let (out, res) = try_inflate_reader(flate2::read::DeflateDecoder::new(payload), budget)?;
    if res.is_ok() {
        return Ok(out);
    }
    Err(undecodable_flate_refusal())
}

/// The walk itself. `budget = Some(...)` marks the top-level pass (layers 1+2
/// together); the nested pass over an inflated or unfiltered payload owns its
/// own dictionary-rescan and length-skip ceilings and no shared scan budgets
/// (`None`).
fn scan_walk(bytes: &[u8], mut budget: Option<&mut ScanBudget>) -> Result<(), PdfError> {
    let n = bytes.len();
    // The cumulative ceiling on dictionary bytes re-scanned by this pass.
    // Each `>>stream` rescans the dictionary it closes, and nested open
    // dictionaries make those ranges overlap, so the pass bounds the total
    // rather than each dictionary alone.
    let dict_scan_ceiling = n.saturating_mul(2);
    let mut dict_scan_bytes = 0usize;
    // Cumulative whitespace/comments skipped while validating declared stream
    // lengths. Each check skips from its declared end to the next non-
    // whitespace byte; a mismatched length that lands in a long shared run
    // makes every stream walk that run again before falling back to
    // `endstream`, so the pass bounds the total.
    let mut length_scan_bytes = 0usize;
    let mut i = 0usize;
    // Array and dictionary nesting are counted separately: `]` and `>>` each
    // close only their own kind, so a mismatched `<<]` cannot keep `<<` opens
    // growing while the shared depth stays flat.
    let mut array_depth = 0usize;
    // Stack of open `<<` offsets so a matching `>>` always pairs with its own
    // dictionary open even if unreferenced bytes earlier in the file contained
    // unmatched `[` or `<<` tokens. Bounded by [`MAX_OBJECT_NESTING`] together
    // with `array_depth`.
    let mut dict_opens: Vec<usize> = Vec::new();
    // Set when a `>>` closes a dictionary; preserved across PDF whitespace and
    // `%` comments (pdf_oxide's lexer skips both before `stream`), cleared on
    // any other token.
    let mut pending_stream_dict: Option<(usize, usize)> = None;
    while i < n {
        match bytes[i] {
            // PDF whitespace: preserve `pending_stream_dict`.
            b'\0' | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ' => {
                i += 1;
            }
            // A comment runs to EOL: pdf_oxide's lexer treats it as whitespace
            // between `>>` and `stream`, so preserve `pending_stream_dict`.
            b'%' => {
                i += 1;
                while i < n && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    i += 1;
                }
            }
            // A literal string: balanced parens, backslash escapes the next
            // byte. pdf_oxide never recurses into one; neither does this.
            b'(' => {
                pending_stream_dict = None;
                i = skip_literal_string(bytes, i);
            }
            // A dictionary open (`<<`, two bytes: a lone `<` is a hex string).
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                pending_stream_dict = None;
                dict_opens.push(i);
                if array_depth.saturating_add(dict_opens.len()) > MAX_OBJECT_NESTING {
                    return Err(nesting_refusal());
                }
                i += 2;
            }
            // A hex string `<…>`: a token, not nesting; skip to its close.
            b'<' => {
                pending_stream_dict = None;
                i = skip_hex_string(bytes, i);
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                pending_stream_dict = dict_opens.pop().map(|open| (open, i + 2));
                i += 2;
            }
            // A lone `>` (a hex close handled at its `<`, or stray junk).
            b'>' => {
                pending_stream_dict = None;
                i += 1;
            }
            b'[' => {
                pending_stream_dict = None;
                array_depth += 1;
                if array_depth.saturating_add(dict_opens.len()) > MAX_OBJECT_NESTING {
                    return Err(nesting_refusal());
                }
                i += 1;
            }
            // A close below zero floors there: junk in a binary region
            // (xref gaps, comment tails) can never manufacture depth.
            b']' => {
                pending_stream_dict = None;
                array_depth = array_depth.saturating_sub(1);
                i += 1;
            }
            b's' if pending_stream_dict.is_some() && bytes[i..].starts_with(b"stream") => {
                if let Some((dict_start, dict_end)) = pending_stream_dict.take() {
                    let dict = &bytes[dict_start..dict_end];
                    let planned = dict_scan_bytes.saturating_add(dict.len());
                    if planned > dict_scan_ceiling {
                        return Err(dict_scan_refusal(dict_scan_ceiling));
                    }
                    dict_scan_bytes = planned;
                    let payload_start = stream_payload_start(bytes, i);
                    let meta = parse_stream_dict_meta(dict);
                    let (payload_end, next_i) = stream_payload_extent(
                        bytes,
                        payload_start,
                        meta.length,
                        &mut length_scan_bytes,
                    )?;
                    if let Some(scan_budget) = budget.as_deref_mut() {
                        scan_stream_object(&meta, &bytes[payload_start..payload_end], scan_budget)?;
                    }
                    i = next_i;
                } else {
                    i += 1;
                }
            }
            _ => {
                pending_stream_dict = None;
                i += 1;
            }
        }
    }
    Ok(())
}

/// Layers 1+2 over one document's bytes: the raw nesting walk, plus the
/// compressed-object scan for every `/Type /ObjStm` and `/Type /XRef`
/// stream it passes. Runs before `PdfDocument::from_bytes` in
/// [`ValidatedPdfDocument::open`], inside the bindings' `py.detach` regions: native work on
/// native bytes, the error surfacing only through the post-detach mapping
/// (`pdf_error` in the payload crate) as the malformed-document
/// `ValueError`.
fn scan_document(bytes: &[u8]) -> Result<(), PdfError> {
    let mut budget = ScanBudget::new();
    scan_walk(bytes, Some(&mut budget))
}

/// Validate the document's `/Pages` tree before any per-page work or
/// allocation: refuses cyclic `/Kids` edges, duplicate page or node
/// references (which violate ISO 32000 §7.7.3 and trigger quadratic O(n^2)
/// traversal and silent empty pages in pdf_oxide), excessive tree depth, and
/// trees exceeding `max_pages` leaf pages.
///
/// Runs iteratively (no call-stack recursion) and visits each distinct object
/// reference at most once. Missing or unparseable catalog/kid objects are
/// deferred to the engine's own error/partial-read paths so truncated-document
/// recovery behavior is preserved.
fn validate_page_tree(doc: &PdfDocument, max_pages: usize) -> Result<(), PdfError> {
    let Ok(catalog) = doc.catalog() else {
        return Ok(());
    };
    let Some(catalog_dict) = catalog.as_dict() else {
        return Ok(());
    };
    let Some(pages_entry) = catalog_dict.get("Pages") else {
        return Ok(());
    };

    let max_nodes = max_pages.saturating_mul(2).saturating_add(1024);
    let mut seen: std::collections::HashSet<pdf_oxide::object::ObjectRef> =
        std::collections::HashSet::new();
    let mut stack: Vec<(pdf_oxide::object::Object, usize)> = Vec::new();

    if let Some(pages_ref) = pages_entry.as_reference() {
        seen.insert(pages_ref);
        let Ok(root_node) = doc.load_object(pages_ref) else {
            return Ok(());
        };
        stack.push((root_node, 0));
    } else if pages_entry.as_dict().is_some() {
        stack.push((pages_entry.clone(), 0));
    } else {
        return Ok(());
    }

    let mut leaf_pages = 0usize;
    while let Some((node, depth)) = stack.pop() {
        let Some(node_dict) = node.as_dict() else {
            continue;
        };
        let node_type = node_dict.get("Type").and_then(|obj| obj.as_name());
        if node_type == Some("Page") {
            leaf_pages += 1;
            if leaf_pages > max_pages {
                return Err(max_pages_refusal(leaf_pages, max_pages));
            }
            continue;
        }
        let Some(kids_entry) = node_dict.get("Kids") else {
            continue;
        };
        let kids_resolved;
        let kids_obj = if let Some(kids_ref) = kids_entry.as_reference() {
            match doc.load_object(kids_ref) {
                Ok(obj) => {
                    kids_resolved = obj;
                    &kids_resolved
                }
                Err(_) => continue,
            }
        } else {
            kids_entry
        };
        let Some(kids) = kids_obj.as_array() else {
            continue;
        };
        if !kids.is_empty() && depth >= MAX_PAGE_TREE_DEPTH {
            return Err(PdfError::InvalidPdf(format!(
                "malformed PDF page tree: nesting depth exceeds {MAX_PAGE_TREE_DEPTH} levels"
            )));
        }
        seen.reserve(kids.len().min(max_nodes.saturating_sub(seen.len())));
        for kid in kids {
            let Some(kid_ref) = kid.as_reference() else {
                continue;
            };
            if !seen.insert(kid_ref) {
                return Err(PdfError::InvalidPdf(format!(
                    "malformed PDF page tree: duplicate or cyclic node reference {} {} R",
                    kid_ref.id, kid_ref.r#gen
                )));
            }
            if seen.len() > max_nodes {
                return Err(max_pages_refusal(seen.len(), max_pages));
            }
            let Ok(child) = doc.load_object(kid_ref) else {
                continue;
            };
            let child_is_page = child
                .as_dict()
                .and_then(|d| d.get("Type"))
                .and_then(|t| t.as_name())
                == Some("Page");
            if child_is_page {
                leaf_pages += 1;
                if leaf_pages > max_pages {
                    return Err(max_pages_refusal(leaf_pages, max_pages));
                }
            } else {
                stack.push((child, depth + 1));
            }
        }
    }
    Ok(())
}

/// Read the document's page count and enforce `max_pages` immediately before
/// any caller allocates per-page vectors.
fn checked_page_count(doc: &PdfDocument, max_pages: usize) -> Result<usize, PdfError> {
    let count = doc.page_count()?;
    if count > max_pages {
        return Err(max_pages_refusal(count, max_pages));
    }
    Ok(count)
}

enum BoundedImageHandlesError {
    /// Form XObject expansion or image-handle budget exceeded; must fail closed
    /// on every surface, including surfaces that degrade ordinary content-stream
    /// errors to an empty list.
    BudgetExceeded(PdfError),
    /// Underlying engine error returned by `PdfDocument::page_image_handles`.
    Engine(PdfError),
}

impl BoundedImageHandlesError {
    fn into_pdf_error(self) -> PdfError {
        match self {
            Self::BudgetExceeded(err) | Self::Engine(err) => err,
        }
    }
}

fn form_visits_refusal(page: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "PDF page {page} exceeds Form XObject expansion visit ceiling ({MAX_FORM_XOBJECT_VISITS})"
    ))
}

fn doc_form_visits_refusal(page: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "PDF page {page} exceeds document Form XObject expansion visit ceiling ({MAX_DOC_FORM_VISITS})"
    ))
}

fn doc_form_node_evals_refusal(page: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "PDF page {page} exceeds document Form XObject evaluation ceiling ({MAX_DOC_FORM_NODE_EVALS})"
    ))
}

fn doc_form_decode_bytes_refusal(page: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "PDF page {page} exceeds document Form XObject decoded stream budget ({MAX_DOC_FORM_DECODE_BYTES} bytes)"
    ))
}

fn page_image_handles_refusal(page: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "PDF page {page} exceeds page image handle ceiling ({MAX_PAGE_IMAGE_HANDLES})"
    ))
}

/// Resolve `/XObject` from a resolved `/Resources` object.
/// Returns `Err(())` if `/XObject` is an indirect reference whose target fails
/// to load (matching `pdf_oxide`'s error propagation inside Form XObject walks).
fn resolve_xobject_dict(
    doc: &PdfDocument,
    resources: &Object,
) -> Result<Option<HashMap<String, Object>>, ()> {
    let Some(res_dict) = resources.as_dict() else {
        return Ok(None);
    };
    let Some(xobj_entry) = res_dict.get("XObject") else {
        return Ok(None);
    };
    let resolved = doc.resolve_object(xobj_entry).map_err(|_| ())?;
    Ok(resolved.as_dict().cloned())
}

/// Resolve the page's `/Resources -> /XObject` dictionary, including inherited
/// `/Resources` merged by `PdfDocument::get_page`.
fn resolve_page_xobjects(doc: &PdfDocument, page: usize) -> Option<HashMap<String, Object>> {
    let page_obj = doc.get_page(page).ok()?;
    let page_dict = page_obj.as_dict()?;
    let res_entry = page_dict.get("Resources")?;
    let resources = doc.resolve_object(res_entry).ok()?;
    resolve_xobject_dict(doc, &resources).ok().flatten()
}

struct FormSummary {
    has_own_resources: bool,
    own_xobjects: Option<HashMap<String, Object>>,
    do_names: Vec<String>,
    inline_images: usize,
}

enum CachedXObject {
    Image,
    Form(Rc<FormSummary>),
    EncryptedForm,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FormSummaryOutcome {
    visits: usize,
    handles: usize,
}

struct FormEvalOutcome {
    visits: usize,
    handles: usize,
    hit_cycle: bool,
}

/// Document-scoped Form XObject expansion guard shared across pages within one
/// `classify`, `page_layout`, or `page_images` call.
///
/// Skips content-stream parsing and Form recursion (scanning declared XObject
/// subtypes linearly) when a page declares no Form XObjects in its resolved
/// (including inherited) `/Resources` `/XObject` dictionary. Otherwise, on
/// unencrypted PDFs it caches compact parsed [`FormSummary`] metadata
/// (dropping raw decoded bytes immediately) and memoizes
/// `(form_ref, effective_res_owner)` expansion counts across pages so shared
/// Forms are decoded at most once per call. Because a Form without its own
/// `/Resources` inherits its caller's resource dictionary, the same Form
/// object can expand differently under different effective resource owners:
/// Form-owned scopes (`Some(owner_ref)`) persist across pages in `memo`, while
/// page-inherited scopes (`None`) stay scoped to the current page so one page's
/// `/Resources` bindings can never leak into another page. Cycle-truncated and
/// recursion-capped subtrees are never memoized.
///
/// Across a document call, work is bounded by [`MAX_DOC_FORM_DECODE_BYTES`],
/// [`MAX_DOC_FORM_NODE_EVALS`], and [`MAX_DOC_FORM_VISITS`], alongside the
/// per-page [`MAX_FORM_XOBJECT_VISITS`] and [`MAX_PAGE_IMAGE_HANDLES`] limits.
/// Nested Form-to-Form expansion bounds apply to unencrypted PDFs; on
/// encrypted PDFs, where `pdf_oxide` does not expose Form stream decryption
/// publicly, the guard never calls `Object::decode_stream_data()` on Form
/// streams and instead bounds only page-level Form `Do` calls and direct
/// inline or XObject image handles from the decrypted page content stream
/// (nested encrypted Form-to-Form fan-out remains an upstream `pdf_oxide`
/// residual).
struct DocumentFormGuard {
    xobject_cache: HashMap<ObjectRef, CachedXObject>,
    memo: HashMap<(ObjectRef, Option<ObjectRef>), FormSummaryOutcome>,
    guarded_pages: HashSet<usize>,
    decoded_bytes: usize,
    node_evals: usize,
    doc_visits: usize,
}

impl DocumentFormGuard {
    fn new() -> Self {
        Self {
            xobject_cache: HashMap::new(),
            memo: HashMap::new(),
            guarded_pages: HashSet::new(),
            decoded_bytes: 0,
            node_evals: 0,
            doc_visits: 0,
        }
    }

    fn is_form_xobject(&self, doc: &PdfDocument, obj_ref: ObjectRef) -> bool {
        match self.xobject_cache.get(&obj_ref) {
            Some(CachedXObject::Form(_) | CachedXObject::EncryptedForm) => true,
            Some(CachedXObject::Image | CachedXObject::Other) => false,
            None => doc.is_form_xobject(obj_ref),
        }
    }

    fn ensure_loaded_unencrypted(
        &mut self,
        doc: &PdfDocument,
        page: usize,
        obj_ref: ObjectRef,
    ) -> Result<(), PdfError> {
        if self.xobject_cache.contains_key(&obj_ref) {
            return Ok(());
        }
        let Ok(obj) = doc.load_object(obj_ref) else {
            self.xobject_cache.insert(obj_ref, CachedXObject::Other);
            return Ok(());
        };
        let Some(dict) = obj.as_dict() else {
            self.xobject_cache.insert(obj_ref, CachedXObject::Other);
            return Ok(());
        };
        let kind = match dict.get("Subtype").and_then(Object::as_name) {
            Some("Image") => CachedXObject::Image,
            Some("Form") => {
                let has_own_resources = dict.contains_key("Resources");
                let own_xobjects = if let Some(form_res) = dict.get("Resources") {
                    let Ok(resolved_res) = doc.resolve_object(form_res) else {
                        self.xobject_cache.insert(
                            obj_ref,
                            CachedXObject::Form(Rc::new(FormSummary {
                                has_own_resources: true,
                                own_xobjects: None,
                                do_names: Vec::new(),
                                inline_images: 0,
                            })),
                        );
                        return Ok(());
                    };
                    let Ok(xobjs) = resolve_xobject_dict(doc, &resolved_res) else {
                        self.xobject_cache.insert(
                            obj_ref,
                            CachedXObject::Form(Rc::new(FormSummary {
                                has_own_resources: true,
                                own_xobjects: None,
                                do_names: Vec::new(),
                                inline_images: 0,
                            })),
                        );
                        return Ok(());
                    };
                    xobjs
                } else {
                    None
                };

                let mut do_names = Vec::new();
                let mut inline_images = 0usize;
                if let Ok(stream_data) = obj.decode_stream_data() {
                    self.decoded_bytes = self.decoded_bytes.saturating_add(stream_data.len());
                    if self.decoded_bytes > MAX_DOC_FORM_DECODE_BYTES {
                        return Err(doc_form_decode_bytes_refusal(page));
                    }
                    if let Ok(ops) = parse_content_stream_images_only(&stream_data) {
                        for op in ops {
                            match op {
                                Operator::Do { name } => do_names.push(name),
                                Operator::InlineImage { .. } => {
                                    inline_images = inline_images.saturating_add(1);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                CachedXObject::Form(Rc::new(FormSummary {
                    has_own_resources,
                    own_xobjects,
                    do_names,
                    inline_images,
                }))
            }
            _ => CachedXObject::Other,
        };
        self.xobject_cache.insert(obj_ref, kind);
        Ok(())
    }

    /// Inspect only the unencrypted object dictionary subtype; never decode
    /// Form streams on encrypted documents.
    fn ensure_loaded_encrypted(&mut self, doc: &PdfDocument, obj_ref: ObjectRef) {
        if self.xobject_cache.contains_key(&obj_ref) {
            return;
        }
        let kind = doc
            .load_object(obj_ref)
            .ok()
            .and_then(|obj| {
                obj.as_dict()
                    .and_then(|dict| dict.get("Subtype"))
                    .and_then(Object::as_name)
                    .map(|subtype| match subtype {
                        "Image" => CachedXObject::Image,
                        "Form" => CachedXObject::EncryptedForm,
                        _ => CachedXObject::Other,
                    })
            })
            .unwrap_or(CachedXObject::Other);
        self.xobject_cache.insert(obj_ref, kind);
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "recursive Form DFS threads document, page, resource scope, active stack, and page-scoped memo explicitly"
    )]
    fn eval_form(
        &mut self,
        doc: &PdfDocument,
        page: usize,
        form_ref: ObjectRef,
        inherited_res_owner: Option<ObjectRef>,
        inherited_xobjects: Option<&HashMap<String, Object>>,
        active_stack: &mut Vec<ObjectRef>,
        page_memo: &mut HashMap<ObjectRef, FormSummaryOutcome>,
    ) -> Result<FormEvalOutcome, PdfError> {
        if active_stack.contains(&form_ref) || active_stack.len() >= ENGINE_FORM_RECURSION_CAP {
            return Ok(FormEvalOutcome {
                visits: 0,
                handles: 0,
                hit_cycle: true,
            });
        }

        self.ensure_loaded_unencrypted(doc, page, form_ref)?;
        let summary = match self.xobject_cache.get(&form_ref) {
            Some(CachedXObject::Form(summary)) => Rc::clone(summary),
            _ => {
                return Ok(FormEvalOutcome {
                    visits: 0,
                    handles: 0,
                    hit_cycle: false,
                });
            }
        };

        let effective_res_owner = if summary.has_own_resources {
            Some(form_ref)
        } else {
            inherited_res_owner
        };
        let cached = if effective_res_owner.is_some() {
            self.memo.get(&(form_ref, effective_res_owner)).copied()
        } else {
            page_memo.get(&form_ref).copied()
        };
        if let Some(outcome) = cached {
            return Ok(FormEvalOutcome {
                visits: outcome.visits,
                handles: outcome.handles,
                hit_cycle: false,
            });
        }

        self.node_evals = self.node_evals.saturating_add(1);
        if self.node_evals > MAX_DOC_FORM_NODE_EVALS {
            return Err(doc_form_node_evals_refusal(page));
        }

        active_stack.push(form_ref);

        let mut visits = 1usize;
        let mut handles = summary.inline_images;
        let mut subtree_hit_cycle = false;

        if self.doc_visits.saturating_add(visits) > MAX_DOC_FORM_VISITS {
            active_stack.pop();
            return Err(doc_form_visits_refusal(page));
        }
        if handles > MAX_PAGE_IMAGE_HANDLES {
            active_stack.pop();
            return Err(page_image_handles_refusal(page));
        }

        let active_xobjects = if summary.has_own_resources {
            summary.own_xobjects.as_ref()
        } else {
            inherited_xobjects
        };

        if let Some(xobj_dict) = active_xobjects {
            for name in &summary.do_names {
                let Some(child_ref) = xobj_dict.get(name).and_then(Object::as_reference) else {
                    continue;
                };
                self.ensure_loaded_unencrypted(doc, page, child_ref)?;
                match self.xobject_cache.get(&child_ref) {
                    Some(CachedXObject::Image) => {
                        handles = handles.saturating_add(1);
                    }
                    Some(CachedXObject::Form(_)) => {
                        let child = self.eval_form(
                            doc,
                            page,
                            child_ref,
                            effective_res_owner,
                            Some(xobj_dict),
                            active_stack,
                            page_memo,
                        )?;
                        visits = visits.saturating_add(child.visits);
                        handles = handles.saturating_add(child.handles);
                        subtree_hit_cycle |= child.hit_cycle;
                    }
                    Some(CachedXObject::EncryptedForm | CachedXObject::Other) | None => {}
                }
                if visits > MAX_FORM_XOBJECT_VISITS {
                    active_stack.pop();
                    return Err(form_visits_refusal(page));
                }
                if self.doc_visits.saturating_add(visits) > MAX_DOC_FORM_VISITS {
                    active_stack.pop();
                    return Err(doc_form_visits_refusal(page));
                }
                if handles > MAX_PAGE_IMAGE_HANDLES {
                    active_stack.pop();
                    return Err(page_image_handles_refusal(page));
                }
            }
        }

        active_stack.pop();

        if !subtree_hit_cycle {
            let outcome = FormSummaryOutcome { visits, handles };
            if effective_res_owner.is_some() {
                self.memo.insert((form_ref, effective_res_owner), outcome);
            } else {
                page_memo.insert(form_ref, outcome);
            }
        }

        Ok(FormEvalOutcome {
            visits,
            handles,
            hit_cycle: subtree_hit_cycle,
        })
    }

    fn guard_unencrypted_page(
        &mut self,
        doc: &PdfDocument,
        page: usize,
        page_xobjects: &HashMap<String, Object>,
        page_ops: &[Operator],
    ) -> Result<FormSummaryOutcome, PdfError> {
        let mut active_stack = Vec::new();
        let mut page_memo = HashMap::new();
        let mut total_visits = 0usize;
        let mut total_handles = 0usize;

        for op in page_ops {
            match op {
                Operator::InlineImage { .. } => {
                    total_handles = total_handles.saturating_add(1);
                }
                Operator::Do { name } => {
                    let Some(obj_ref) = page_xobjects.get(name).and_then(Object::as_reference)
                    else {
                        continue;
                    };
                    self.ensure_loaded_unencrypted(doc, page, obj_ref)?;
                    match self.xobject_cache.get(&obj_ref) {
                        Some(CachedXObject::Image) => {
                            total_handles = total_handles.saturating_add(1);
                        }
                        Some(CachedXObject::Form(_)) => {
                            let outcome = self.eval_form(
                                doc,
                                page,
                                obj_ref,
                                None,
                                Some(page_xobjects),
                                &mut active_stack,
                                &mut page_memo,
                            )?;
                            total_visits = total_visits.saturating_add(outcome.visits);
                            total_handles = total_handles.saturating_add(outcome.handles);
                            self.doc_visits = self.doc_visits.saturating_add(outcome.visits);
                        }
                        Some(CachedXObject::EncryptedForm | CachedXObject::Other) | None => {}
                    }
                }
                _ => {}
            }
            if total_visits > MAX_FORM_XOBJECT_VISITS {
                return Err(form_visits_refusal(page));
            }
            if self.doc_visits > MAX_DOC_FORM_VISITS {
                return Err(doc_form_visits_refusal(page));
            }
            if total_handles > MAX_PAGE_IMAGE_HANDLES {
                return Err(page_image_handles_refusal(page));
            }
        }

        Ok(FormSummaryOutcome {
            visits: total_visits,
            handles: total_handles,
        })
    }

    fn guard_encrypted_page(
        &mut self,
        doc: &PdfDocument,
        page: usize,
        page_xobjects: &HashMap<String, Object>,
        page_ops: &[Operator],
    ) -> Result<FormSummaryOutcome, PdfError> {
        let mut page_form_dos = 0usize;
        let mut page_handles = 0usize;

        for op in page_ops {
            match op {
                Operator::InlineImage { .. } => {
                    page_handles = page_handles.saturating_add(1);
                }
                Operator::Do { name } => {
                    let Some(obj_ref) = page_xobjects.get(name).and_then(Object::as_reference)
                    else {
                        continue;
                    };
                    self.ensure_loaded_encrypted(doc, obj_ref);
                    match self.xobject_cache.get(&obj_ref) {
                        Some(CachedXObject::Image) => {
                            page_handles = page_handles.saturating_add(1);
                        }
                        Some(CachedXObject::EncryptedForm) => {
                            page_form_dos = page_form_dos.saturating_add(1);
                            self.doc_visits = self.doc_visits.saturating_add(1);
                            if page_form_dos > MAX_FORM_XOBJECT_VISITS {
                                return Err(form_visits_refusal(page));
                            }
                            if self.doc_visits > MAX_DOC_FORM_VISITS {
                                return Err(doc_form_visits_refusal(page));
                            }
                        }
                        Some(CachedXObject::Form(_) | CachedXObject::Other) | None => {}
                    }
                }
                _ => {}
            }
            if page_handles > MAX_PAGE_IMAGE_HANDLES {
                return Err(page_image_handles_refusal(page));
            }
        }

        Ok(FormSummaryOutcome {
            visits: page_form_dos,
            handles: page_handles,
        })
    }

    /// Evaluate a page against the Form XObject expansion ceilings and return
    /// its counted `(visits, handles)` summary (zero on the zero-Form fast path
    /// or when content read/parse errors delegate to the engine).
    fn guard_page_counts(
        &mut self,
        doc: &PdfDocument,
        page: usize,
    ) -> Result<FormSummaryOutcome, PdfError> {
        let Some(page_xobjects) = resolve_page_xobjects(doc, page) else {
            return Ok(FormSummaryOutcome {
                visits: 0,
                handles: 0,
            });
        };
        let has_form_xobject = page_xobjects.values().any(|entry| {
            entry
                .as_reference()
                .is_some_and(|obj_ref| self.is_form_xobject(doc, obj_ref))
        });
        if !has_form_xobject {
            return Ok(FormSummaryOutcome {
                visits: 0,
                handles: 0,
            });
        }

        // Upstream `page_image_handles` propagates `get_page_content_data`
        // errors and returns an empty vector on `parse_content_stream_images_only`
        // failures, so returning early here delegates both failure policies
        // without widening the engine's walk.
        let Ok(content_data) = doc.get_page_content_data(page) else {
            return Ok(FormSummaryOutcome {
                visits: 0,
                handles: 0,
            });
        };
        let Ok(page_ops) = parse_content_stream_images_only(&content_data) else {
            return Ok(FormSummaryOutcome {
                visits: 0,
                handles: 0,
            });
        };

        if doc.is_encrypted() {
            self.guard_encrypted_page(doc, page, &page_xobjects, &page_ops)
        } else {
            self.guard_unencrypted_page(doc, page, &page_xobjects, &page_ops)
        }
    }

    /// Guard `page` against Form XObject expansion hazards once per call.
    /// Subsequent calls for the same `page` within this document pass return
    /// immediately without re-walking or double-charging cumulative budgets.
    fn guard_page(&mut self, doc: &PdfDocument, page: usize) -> Result<(), PdfError> {
        if self.guarded_pages.contains(&page) {
            return Ok(());
        }
        let _ = self.guard_page_counts(doc, page)?;
        self.guarded_pages.insert(page);
        Ok(())
    }

    /// Read a page's image handles through the document-scoped Form XObject
    /// guard, distinguishing budget refusals from engine errors so callers that
    /// degrade ordinary content-stream failures still fail closed on Form DAG
    /// bombs.
    fn page_image_handles_checked<'a>(
        &mut self,
        doc: &'a PdfDocument,
        page: usize,
    ) -> Result<Vec<PdfImageHandle<'a>>, BoundedImageHandlesError> {
        self.guard_page(doc, page)
            .map_err(BoundedImageHandlesError::BudgetExceeded)?;
        doc.page_image_handles(page)
            .map_err(BoundedImageHandlesError::Engine)
    }

    /// Read a page's image handles after verifying its Form XObject expansion
    /// stays within the per-page and per-call ceilings.
    fn page_image_handles<'a>(
        &mut self,
        doc: &'a PdfDocument,
        page: usize,
    ) -> Result<Vec<PdfImageHandle<'a>>, PdfError> {
        self.page_image_handles_checked(doc, page)
            .map_err(BoundedImageHandlesError::into_pdf_error)
    }
}

thread_local! {
    /// True while the current thread is already running inside a
    /// [`with_depth_headroom`] 256 MiB worker stack, so re-entrant calls run
    /// directly without spawning a second thread.
    static IN_PARSER_HEADROOM: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Resets [`IN_PARSER_HEADROOM`] when a headroom worker returns or unwinds.
struct ParserHeadroomGuard;

impl Drop for ParserHeadroomGuard {
    fn drop(&mut self) {
        IN_PARSER_HEADROOM.with(|flag| flag.set(false));
    }
}

/// The parser containment layer: run one entry point's whole native pass on
/// a scoped thread with the 256 MiB stack ([`PARSER_STACK_BYTES`]) instead of
/// the caller's 8 MiB main stack, so any recursion path the scans missed needs
/// ~32x deeper nesting to be lethal (the measured ~790 bytes of stack per
/// level: 8 MiB dies at 10,659), and map a panicked `ScopedJoinHandle::join`
/// to the same catchable `InvalidPdf` the scans raise (`from_pdf` adapts it
/// for entry points whose error type wraps `PdfError`).
///
/// Using [`std::thread::scope`] lets handle methods borrow `&self` and caller
/// slices without cloning into `'static` closures, while [`IN_PARSER_HEADROOM`]
/// prevents nested calls from spawning a second worker thread. The spawned
/// thread never touches the GIL: every call site runs inside the bindings'
/// `py.detach` regions, so this is native work on native bytes; spawn failure
/// (an exhausted OS thread budget) is an environment failure, mapped to
/// `PdfError::Io` -> `OSError`, never a "malformed document" claim.
fn with_depth_headroom<T, E>(
    job: impl FnOnce() -> Result<T, E> + Send,
    from_pdf: fn(PdfError) -> E,
) -> Result<T, E>
where
    T: Send,
    E: Send,
{
    if IN_PARSER_HEADROOM.with(std::cell::Cell::get) {
        return job();
    }
    std::thread::scope(|scope| {
        let joined = std::thread::Builder::new()
            .stack_size(PARSER_STACK_BYTES)
            .spawn_scoped(scope, move || {
                IN_PARSER_HEADROOM.with(|flag| flag.set(true));
                let _guard = ParserHeadroomGuard;
                job()
            })
            .map_err(|io| {
                from_pdf(PdfError::Io(std::io::Error::other(format!(
                    "could not spawn the PDF parser thread: {io}"
                ))))
            })?;
        // Join explicitly inside the scope so a worker panic is converted into
        // `Err(InvalidPdf)` rather than propagated as a scope re-panic.
        joined.join().unwrap_or_else(|payload| {
            Err(from_pdf(PdfError::InvalidPdf(format!(
                "the PDF engine panicked while reading this document ({}): refused as malformed",
                panic_text(payload)
            ))))
        })
    })
}

/// The panic payload's text, or a placeholder for a non-string one (a
/// panic's payload is `Any`; the two string shapes are what `panic!` with a
/// formatted message produces).
fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(text) = payload.downcast_ref::<&'static str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "non-string panic payload".to_string()
    }
}

/// The identity adaptor: the entry points that take it (the PDF-only calls
/// that return `PdfError` directly plus the format-aware `page_geometry`)
/// already answer `PdfError`; the `pages=`-taking probes
/// (including `page_markdown`) answer `PagesError` instead.
fn pdf_error_identity(err: PdfError) -> PdfError {
    err
}

/// Map a [`PagesError`] back to the [`PdfError`] the selection-free entry
/// points return. Those entry points pass no `pages=` and no `max_pages=`, so
/// the `Pages` and `PageLimitExceeded` arms are unreachable for them; they
/// stay typed refusals rather than a panic so a future caller cannot turn a
/// selection or ceiling message into a crash.
fn pages_into_pdf(err: PagesError) -> PdfError {
    match err {
        PagesError::Pdf(err) => err,
        PagesError::Pages(what) => PdfError::InvalidPdf(what),
        err @ PagesError::PageLimitExceeded { .. } => PdfError::InvalidPdf(err.to_string()),
    }
}

/// A parsed, page-tree-validated, and unlocked PDF held open for repeated
/// reads.
///
/// The shared open prologue is every entry point's first native step, and
/// [`PdfDocumentHandle::open`] is its reusable-handle form: the depth scans,
/// parse, door check, page-tree walk, and page count happen once here, and the
/// handle then answers every read over the same engine document.
/// A multi-operation pipeline therefore pays that prologue once instead of
/// once per call, and the one-shot entry points reuse the exact per-page
/// passes the handle methods run (see `extract_pass`, `classify_pass`,
/// `markdown_pages_pass`, and their siblings), so the two paths cannot
/// drift.
///
/// The handle holds no per-call state. The engine document is safe to share
/// (`pdf_oxide`'s `PdfDocument` is `Send` and `Sync`), and the per-call
/// `DocumentFormGuard` is built inside each pass because it is `!Send` and
/// valid for one call only. Parser-stack containment ([`with_depth_headroom`])
/// is built in to [`PdfDocumentHandle::open`] and every engine-backed read, so
/// Rust and binding callers get the 256 MiB parser stack and panic-to-error
/// boundary automatically without spawning their own thread.
/// [`PdfDocumentHandle::page_count`] and [`PdfDocumentHandle::security`] are
/// `O(1)` cached getters with no spawn.
///
/// The security snapshot is captured at open, with the empty-password result
/// read before any supplied attempt (the ordering [`security`] documents), so
/// [`PdfDocumentHandle::security`] answers the same four fields without a
/// second open.
pub struct PdfDocumentHandle {
    doc: PdfDocument,
    page_count: usize,
    security: PdfSecurity,
}

impl PdfDocumentHandle {
    /// The reusable handle's doorway, built on the shared open prologue
    /// (module docs above): the depth scans run before pdf_oxide touches the
    /// bytes, and `scan_document` refuses the over-nested and compressed-bomb
    /// shapes catchably. Parser-stack containment ([`with_depth_headroom`]) is
    /// built in, so callers do not need to wrap this call in a separate stack
    /// thread. `None` keeps pdf_oxide's own doctrine: the empty password is
    /// tried at open (the common "owner-encrypted, user-readable" shape), and
    /// a document that stays locked fails this open with `EncryptedPdf`,
    /// mapped to `ValueError` by the payload, fail closed: a
    /// security state is never masked as empty output. A supplied password
    /// that does not unlock fails here, before any content work, with a
    /// message that names what happened (pdf_oxide's `authenticate` returns
    /// `Ok(false)` for a wrong one: not an error, so the seam makes it one).
    pub fn open(bytes: Vec<u8>, password: Option<&str>) -> Result<Self, PdfError> {
        with_depth_headroom(
            move || ValidatedPdfDocument::open(bytes, password)?.into_handle(),
            pdf_error_identity,
        )
    }

    /// The document's physical page count, cached at open. `open` validates
    /// the page tree and caches `PdfDocument::page_count` (`/Count`, with
    /// scanning fallback) under the 50,000-page cap, so this is an `O(1)`
    /// getter with no engine work or thread spawn.
    pub fn page_count(&self) -> usize {
        self.page_count
    }

    /// The security snapshot captured at open: the same four fields
    /// [`security`] reports, with the empty-password result read before the
    /// supplied attempt. `O(1)` cached getter with no engine work or thread
    /// spawn.
    pub fn security(&self) -> PdfSecurity {
        self.security
    }

    /// Per-page text plus the whole-document markdown, with a caller-level
    /// page ceiling (`extract_pass`).
    pub fn extract(
        &self,
        options: PdfTextOptions,
        max_pages: Option<usize>,
    ) -> Result<PdfExtract, PagesError> {
        with_depth_headroom(
            || extract_pass(&self.doc, self.page_count, options, max_pages),
            PagesError::Pdf,
        )
    }

    /// The text-vs-image preflight over a `pages=` selection
    /// (`classify_pass`).
    pub fn classify(
        &self,
        pages: Option<&[usize]>,
        options: ClassifyOptions,
        max_pages: Option<usize>,
    ) -> Result<Classification, PagesError> {
        with_depth_headroom(
            || classify_pass(&self.doc, self.page_count, pages, options, max_pages),
            PagesError::Pdf,
        )
    }

    /// Every page's `/Link` URI actions with a caller-level page ceiling
    /// (`link_uris_pass`).
    pub fn link_uris(&self, max_pages: Option<usize>) -> Result<Vec<Vec<String>>, PagesError> {
        with_depth_headroom(
            || link_uris_pass(&self.doc, self.page_count, max_pages),
            PagesError::Pdf,
        )
    }

    /// The document's bookmarks in flat preorder, with a caller-level page
    /// ceiling (`outlines_pass`).
    pub fn outlines(&self, max_pages: Option<usize>) -> Result<Vec<PdfOutlineItem>, PagesError> {
        with_depth_headroom(
            || outlines_pass(&self.doc, self.page_count, max_pages),
            PagesError::Pdf,
        )
    }

    /// The document's AcroForm terminal fields and widgets, with a
    /// caller-level page ceiling (`form_fields_pass`).
    pub fn form_fields(&self, max_pages: Option<usize>) -> Result<Vec<PdfFormField>, PagesError> {
        with_depth_headroom(
            || form_fields_pass(&self.doc, self.page_count, max_pages),
            PagesError::Pdf,
        )
    }

    /// Every page's display label (`page_labels_pass`).
    pub fn page_labels(&self) -> Result<Vec<Option<String>>, PdfError> {
        with_depth_headroom(
            || page_labels_pass(&self.doc, self.page_count),
            pdf_error_identity,
        )
    }

    /// One GFM markdown string per selected page (`page_markdown_pass`).
    pub fn page_markdown(
        &self,
        pages: Option<&[usize]>,
        max_pages: Option<usize>,
    ) -> Result<Vec<String>, PagesError> {
        with_depth_headroom(
            || page_markdown_pass(&self.doc, self.page_count, pages, max_pages),
            PagesError::Pdf,
        )
    }

    /// One plain-text string per selected page (`page_text_pass`).
    pub fn page_text(
        &self,
        pages: Option<&[usize]>,
        options: PdfTextOptions,
        max_pages: Option<usize>,
    ) -> Result<Vec<String>, PagesError> {
        with_depth_headroom(
            || page_text_pass(&self.doc, self.page_count, pages, options.layout, max_pages),
            PagesError::Pdf,
        )
    }

    /// The selected pages' markdown joined with [`PAGE_SEPARATOR`]
    /// (`markdown_pages_pass`).
    pub fn to_markdown(&self, pages: Option<&[usize]>) -> Result<String, PagesError> {
        with_depth_headroom(
            || markdown_pages_pass(&self.doc, self.page_count, pages),
            PagesError::Pdf,
        )
    }

    /// [`PdfDocumentHandle::to_markdown`] normalized to plain text, the exact
    /// `gfm_strip_impl::strip(markdown, false)` the standalone `to_text` runs.
    pub fn to_text(&self, pages: Option<&[usize]>) -> Result<String, PagesError> {
        Ok(crate::gfm_strip_impl::strip(
            &self.to_markdown(pages)?,
            false,
        ))
    }

    /// Every page's declared render box (`page_geometry_pass`).
    pub fn page_geometry(
        &self,
        max_pages: Option<usize>,
    ) -> Result<Vec<Option<PageBox>>, PagesError> {
        with_depth_headroom(
            || page_geometry_pass(&self.doc, self.page_count, max_pages),
            PagesError::Pdf,
        )
    }

    /// Every selected page's layout with its column analysis
    /// (`page_layout_analysis_pass`).
    pub fn page_layout_with_analysis(
        &self,
        pages: Option<&[usize]>,
        format: &str,
        max_pages: Option<usize>,
    ) -> Result<Vec<AnalyzedPageLayout>, PagesError> {
        with_depth_headroom(
            || page_layout_analysis_pass(&self.doc, self.page_count, pages, format, max_pages),
            PagesError::Pdf,
        )
    }

    /// Every selected page's layout, without the analysis
    /// (`page_layout_pass`).
    pub fn page_layout(
        &self,
        pages: Option<&[usize]>,
        format: &str,
        max_pages: Option<usize>,
    ) -> Result<Vec<PageLayoutData>, PagesError> {
        with_depth_headroom(
            || page_layout_pass(&self.doc, self.page_count, pages, format, max_pages),
            PagesError::Pdf,
        )
    }

    /// Every selected page's table boxes (`page_tables_pass`).
    pub fn page_tables(
        &self,
        pages: Option<&[usize]>,
        format: &str,
    ) -> Result<Vec<PageTablesData>, PagesError> {
        with_depth_headroom(
            || page_tables_pass(&self.doc, self.page_count, pages, format),
            PagesError::Pdf,
        )
    }

    /// Every selected page's image entries (`page_images_pass`).
    pub fn page_images(
        &self,
        pages: Option<&[usize]>,
        format: &str,
        decode: ImageDecode,
        max_image_bytes: Option<u64>,
    ) -> Result<Vec<PageImagesData>, PagesError> {
        with_depth_headroom(
            || {
                page_images_pass(
                    &self.doc,
                    self.page_count,
                    pages,
                    format,
                    decode,
                    max_image_bytes,
                )
            },
            PagesError::Pdf,
        )
    }

    /// Every selected page's character boxes (`page_text_chars_pass`).
    pub fn page_text_chars(
        &self,
        pages: Option<&[usize]>,
        format: &str,
    ) -> Result<Vec<PageCharsData>, PagesError> {
        with_depth_headroom(
            || page_text_chars_pass(&self.doc, self.page_count, pages, format),
            PagesError::Pdf,
        )
    }
}

/// How the shared open/parse/auth prologue treats a supplied password that
/// does not unlock the document or an encrypted document held with no
/// password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpenPolicy {
    /// The content door ([`ValidatedPdfDocument::open`]): fail closed on a
    /// wrong supplied password or a locked document with no password, and
    /// always validate the page tree.
    FailClosed,
    /// The reporting probe ([`security`]): answer the document's security
    /// state instead of raising on the caller's password choice, fold a
    /// handler-init failure into the `{encrypted, permissions: None}` report,
    /// and validate the page tree only when the document is readable under
    /// the credentials this call held.
    Reporting,
}

/// The parsed document and its authentication state from the one
/// open/parse/auth prologue both [`ValidatedPdfDocument::open`] and
/// [`security`] share. `empty_unlocks` is captured immediately after parsing
/// and before any supplied password is tried.
struct OpenedPdf {
    doc: PdfDocument,
    encrypted: bool,
    empty_unlocks: bool,
    unlocked: bool,
}

/// The shared open/parse/auth/page-tree prologue: depth scans, parse,
/// `is_encrypted`, the load-bearing pre-supplied `empty_unlocks` capture, the
/// optional supplied-password attempt, and the page-tree validation the
/// policy requires. `password` is the caller's supplied credential, never the
/// implicit empty attempt.
fn open_pdf(
    bytes: Vec<u8>,
    password: Option<&str>,
    policy: OpenPolicy,
) -> Result<OpenedPdf, PdfError> {
    scan_document(&bytes)?;
    // The auto-try of the empty password happens here, inside
    // from_bytes, and nowhere else unless a password is supplied.
    let doc = PdfDocument::from_bytes(bytes)?;
    let encrypted = doc.is_encrypted();
    // Captured BEFORE the supplied attempt (`security`'s ordering): the
    // snapshot's `owner_password_only` inference is about the empty
    // password's result, not the caller's. For a malformed/policy-denied
    // handler this is `false` — the honest answer, since the only
    // authentication before this line is from_bytes's own empty attempt.
    let empty_unlocks = doc.is_authenticated();
    let mut unlocked = empty_unlocks;
    if let Some(password) = password {
        match doc.authenticate(password.as_bytes()) {
            Ok(authenticated) => unlocked = authenticated,
            // A handler that could not initialize (malformed /Encrypt,
            // unsupported V/R, fips_strict's R<=4 MD5 denial) is ALREADY
            // described by encrypted=true + permissions=None: the reporting
            // probe reports it, never raising on the caller's choice to pass
            // a password. A live handler always has permissions (`Some`);
            // an init failure always has `None`.
            Err(_)
                if policy == OpenPolicy::Reporting && encrypted && doc.permissions().is_none() =>
            {
                unlocked = false;
            }
            Err(err) => return Err(err),
        }
        if policy == OpenPolicy::FailClosed && !unlocked {
            return Err(PdfError::InvalidPdf(
                "the password did not unlock this PDF (authenticate() returned false)".into(),
            ));
        }
    } else if policy == OpenPolicy::FailClosed && encrypted && !empty_unlocks {
        // pdf_oxide's markdown and text surfaces tolerate a locked
        // document: a structured warning, then empty output, measured
        // on an RC4-128 fixture (pypdf-written, user password
        // "torque"): `to_markdown_all` and `extract_text` both returned
        // empty strings with no error, while `classify_document` raised
        // `EncryptedPdf`. An empty-string answer would mask a security
        // state as "this document has no content": the exact shape this
        // seam's fail-closed doctrine forbids, so the door check raises
        // here, before any content pass, and every entry shares it.
        return Err(PdfError::EncryptedPdf);
    }
    let owner_password_only = encrypted && empty_unlocks;
    let validate = match policy {
        OpenPolicy::FailClosed => true,
        OpenPolicy::Reporting => !encrypted || unlocked || owner_password_only,
    };
    if validate {
        validate_page_tree(&doc, MAX_PAGES)?;
    }
    Ok(OpenedPdf {
        doc,
        encrypted,
        empty_unlocks,
        unlocked,
    })
}

/// The reusable handle's validated open state: [`open_pdf`] under
/// [`OpenPolicy::FailClosed`], before the checked page count turns it into a
/// handle. Keeping this separate preserves the one-shot selection lanes'
/// established refusal order.
struct ValidatedPdfDocument {
    doc: PdfDocument,
    encrypted: bool,
    empty_unlocks: bool,
    unlocked: bool,
}

impl ValidatedPdfDocument {
    fn open(bytes: Vec<u8>, password: Option<&str>) -> Result<Self, PdfError> {
        let opened = open_pdf(bytes, password, OpenPolicy::FailClosed)?;
        Ok(Self {
            doc: opened.doc,
            encrypted: opened.encrypted,
            empty_unlocks: opened.empty_unlocks,
            unlocked: opened.unlocked,
        })
    }

    fn into_counted(self) -> Result<(PdfDocument, usize), PdfError> {
        let page_count = checked_page_count(&self.doc, MAX_PAGES)?;
        Ok((self.doc, page_count))
    }

    fn into_handle(self) -> Result<PdfDocumentHandle, PdfError> {
        let page_count = checked_page_count(&self.doc, MAX_PAGES)?;
        let security =
            security_snapshot(&self.doc, self.encrypted, self.empty_unlocks, self.unlocked);
        Ok(PdfDocumentHandle {
            doc: self.doc,
            page_count,
            security,
        })
    }
}

type OptionalNormalizedSelection<'a> = Option<Cow<'a, [usize]>>;

/// Open a one-shot shape-first selection lane in its historical order: the
/// encryption door and page-tree validation, then selection normalization,
/// then the checked page count (skipping the unused security snapshot). The
/// normalized selection and counted document are returned together so the
/// shared pass can reuse both without changing that order.
fn open_with_shape_first_selection<'a>(
    bytes: Vec<u8>,
    password: Option<&str>,
    pages: Option<&'a [usize]>,
) -> Result<(PdfDocument, usize, OptionalNormalizedSelection<'a>), PagesError> {
    let validated = ValidatedPdfDocument::open(bytes, password).map_err(PagesError::Pdf)?;
    let selected = pages.map(normalize_selection).transpose()?;
    let (doc, page_count) = validated.into_counted().map_err(PagesError::Pdf)?;
    Ok((doc, page_count, selected))
}

/// The security snapshot [`PdfDocumentHandle::open`] captures and [`security`]
/// reports: `empty_unlocks` is the empty-password result read before any
/// supplied attempt, and `unlocked` is the supplied password's result when one
/// was given.
fn security_snapshot(
    doc: &PdfDocument,
    encrypted: bool,
    empty_unlocks: bool,
    unlocked: bool,
) -> PdfSecurity {
    PdfSecurity {
        encrypted,
        unlocked_with_supplied_password: unlocked,
        permissions: doc.permissions().map(PdfPermissions::from),
        owner_password_only: encrypted && empty_unlocks,
    }
}

/// Parse the document's bytes and extract per-page plain text plus the
/// whole-document markdown: one interleaved per-page pass over one open
/// document, so both outputs share the parse and per-page span cache. The
/// bytes are the payload's to provide: a `path=` it read, or the caller's
/// `data=` verbatim. The whole pass (scans, parse, extraction) runs under
/// [`with_depth_headroom`].
///
/// Equivalent to [`extract_with_options`] with [`PdfTextLayout::Raw`].
pub fn extract(bytes: Vec<u8>, password: Option<&str>) -> Result<PdfExtract, PdfError> {
    extract_with_options(bytes, password, PdfTextOptions::default())
}

/// [`extract`] with per-page text-layout options.
///
/// The options choose only how each page's plain text is ordered; the markdown
/// is the same bytes in every mode. Like [`extract`], the per-page text and the
/// markdown are produced in ONE interleaved pass over one open document, so a
/// [`PdfTextLayout::Visual`] or [`PdfTextLayout::Paragraphs`] call pays that
/// page's reading-order assembly instead of, not alongside, the plain-text read.
pub fn extract_with_options(
    bytes: Vec<u8>,
    password: Option<&str>,
    options: PdfTextOptions,
) -> Result<PdfExtract, PdfError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)?.into_counted()?;
            extract_pass(&doc, page_count, options, None).map_err(pages_into_pdf)
        },
        pdf_error_identity,
    )
}

/// [`extract_with_options`] with a caller-level page ceiling.
///
/// `max_pages` is compared against the document's page count after the page
/// tree is counted and strictly before the first page is extracted, so an
/// over-limit call reports the ceiling even when page 0 itself is damaged.
/// `None` is [`extract_with_options`] exactly (the document's own 50,000-page
/// cap remains the only limit).
pub fn extract_with_options_and_max_pages(
    bytes: Vec<u8>,
    password: Option<&str>,
    options: PdfTextOptions,
    max_pages: Option<usize>,
) -> Result<PdfExtract, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)
                .map_err(PagesError::Pdf)?
                .into_counted()
                .map_err(PagesError::Pdf)?;
            extract_pass(&doc, page_count, options, max_pages)
        },
        PagesError::Pdf,
    )
}

/// The shared open-document pass for `extract*` and
/// [`PdfDocumentHandle::extract`]: enforces `max_pages` against the already
/// checked `page_count` and runs the interleaved per-page extraction.
fn extract_pass(
    doc: &PdfDocument,
    page_count: usize,
    options: PdfTextOptions,
    max_pages: Option<usize>,
) -> Result<PdfExtract, PagesError> {
    // Before the first page is extracted, so an over-limit call reports the
    // ceiling even when page 0 itself is damaged.
    enforce_extraction_count(page_count, max_pages)?;
    extract_document(doc, page_count, options).map_err(PagesError::Pdf)
}

/// The interleaved per-page body both extraction entry points share: the
/// caller has already opened and counted the document (and enforced its own
/// ceiling), so this pass only walks `count` pages, text and markdown
/// interleaved.
fn extract_document(
    doc: &PdfDocument,
    count: usize,
    options: PdfTextOptions,
) -> Result<PdfExtract, PdfError> {
    let conversion = ConversionOptions::default();
    let mut pages = Vec::with_capacity(count);
    let mut markdown = String::new();
    for page in 0..count {
        // Interleave per page so `to_markdown` hits `pdf_oxide` 0.3.78's
        // 8-entry `page_spans_cache` (and 64-entry `page_content_cache`)
        // populated by the text pass instead of evicting and re-parsing
        // >8-page PDFs.
        pages.push(page_text_one(doc, page, options.layout)?);
        let page_md = doc.to_markdown(page, &conversion)?;
        if page > 0 {
            markdown.push_str(PAGE_SEPARATOR);
        }
        markdown.push_str(&page_md);
    }
    Ok(PdfExtract { pages, markdown })
}

/// The cheap page-count probe: parse the page tree, nothing else. For
/// callers that gate expensive downstream work on page count (the
/// docling-conversion caller's pre-flight) without paying for any content
/// extraction. Runs under [`with_depth_headroom`], like every entry point.
pub fn page_count(bytes: Vec<u8>, password: Option<&str>) -> Result<usize, PdfError> {
    with_depth_headroom(
        move || {
            let (_, count) = ValidatedPdfDocument::open(bytes, password)?.into_counted()?;
            Ok(count)
        },
        pdf_error_identity,
    )
}

/// The page-labels probe (ISO 32000 §12.4.2, the numbering tree): for
/// every page, the label a reader displays ("i", "A-1", "12"), or `None`
/// where the page declares no label. `None` is reserved for "no covering
/// range" — no `/PageLabels` tree at all (every page `None`), or pages
/// before the tree's first range (gaps exist only there: the tree is
/// sorted by start page and a range covers to the next one's start) — the
/// caller's fabricate-an-ordinal signal. A DECLARED label is always
/// `Some`, including the empty string: a styleless range (`/S` absent)
/// with no prefix declares the empty label (the engine's own render).
///
/// The engine walk: [`PageLabelExtractor::extract`], the numbering tree
/// only — catalog `/PageLabels`, `/Nums`/`/Kids`, nothing else — so the
/// cost is a few objects, rotation and crop irrelevant. The covering rule
/// is the engine's minus the fallback, replicated here and never reused
/// from the fabricating wrappers ([`PageLabelExtractor::get_label`] /
/// `all_page_labels` fabricate a 1-based ordinal for uncovered pages,
/// whereas this surface returns `None`): the LAST range in the extractor's stable-sorted
/// vec with `start_page ≤ i` covers page `i` (two ranges sharing a start
/// page resolve to the last in traversal order — root `/Nums` before
/// `/Kids`, kids in array order; a negative `/Nums` key is dropped at
/// parse; a range whose start page is past the last page is kept and
/// simply never covers). The walk is page-major over a FORWARD cursor:
/// each range activates once, as the walk reaches its start page, and
/// stays active until the next range's — `O(P + R)` for the whole
/// document, where the per-page reverse scan it replaces was
/// `O(P · R)` on a page tree that declares one range per page.
///
/// The arithmetic is u64/checked by construction here, NOT the engine's
/// [`PageLabelRange::format_label`]: that formatter adds
/// `u32 + u32` (a legal `/St 4294967294` panics in debug and wraps to
/// `"0"` in release two pages later) and truncates the `/St` integer to
/// u32 first (`/St 5000000000` reads back as 705032704). The u64 render
/// keeps the engine's per-style spellings — decimal, subtractive Roman
/// (the "m"-per-thousand run), bijective base-26 alpha (Z wraps to AA) —
/// under the BOUNDED-LABEL LAW: a label the render builds past
/// [`MAX_LABEL_CHARS`] is bounded OUT to `None`, never truncated (a
/// truncated roman numeral is a wrong label). The bound exists because
/// the subtractive Roman render is LINEAR in the value — one char per
/// thousand — so the same legal-but-hostile `/St 4294967294` that made
/// the engine's arithmetic wrap makes an unbounded u64 render a memory
/// amplifier: 4,294,967 chars PER PAGE, materialized for every page
/// (measured: 858,994,700 total chars, 1.67 GiB RSS at 200 pages). The
/// bound is checked on the run's length BEFORE any building, so a
/// bounded-out label costs O(1). The value is display-prohibitive — no
/// reader renders a four-million-character label — and `None` (the
/// page's declared label is unusable as a display string) is the honest
/// answer above it. Decimal and alpha renders are O(log n) (at most 20
/// and ~13 chars on u64) and can never reach the bound. An over-u32
/// `/St` still carries the engine's own truncation into the visible
/// label (the value the PDF's /St literally names is not representable;
/// the first rendered number is still the truncated one) — bounded or
/// not.
///
/// The same bound covers the range's `/P` prefix, measured in Unicode
/// scalar values and folded into the one per-label check: an active
/// range's prefix is counted ONCE when the cursor reaches it
/// (`prefix.chars().take(MAX_LABEL_CHARS + 1).count()` — a longer prefix
/// is never scanned past the cap), a prefix over [`MAX_LABEL_CHARS`]
/// bounds every page the range covers out to `None` BEFORE the number is
/// rendered, and a prefix that fits alone but not together with the number's
/// (ASCII) render also bounds out, before the combined allocation. Without this
/// half a tiny `/PageLabels` entry re-emits an arbitrarily long prefix on every page
/// it covers: one megabyte of `/P` in a ~6 MB, 50,000-page document is a
/// ~50 GiB output — the allocation amplification this bound closes,
/// losing no display label a reader would show.
///
/// The extractor's own retention is bounded before it runs: it decodes
/// a fresh owned prefix for EVERY `/Nums` reference, resolving a shared
/// indirect label dictionary once per reference (pdf_oxide's object cache
/// hands back clones), so a one-page file with R references to one large
/// `/P` retains R copies of it before any label bound above can run —
/// 50,000 references to a 1 MiB prefix is ~49 GiB from a ~1.5 MiB file.
/// [`check_page_label_prefix_budget`] walks the number tree first and
/// refuses the document with `PdfError::InvalidPdf` when those prefixes
/// could decode past [`MAX_PAGE_LABEL_PREFIX_BYTES`] (16 MiB), before the
/// extractor allocates any of them. That refusal is checked ahead of the
/// extractor call, so the corrupt-tree masking below cannot swallow it.
///
/// Above the per-label bound sits the DOCUMENT-wide ceiling: every
/// rendered label's UTF-8 bytes (prefix + number) are charged against
/// [`MAX_TOTAL_LABEL_BYTES`] (16 MiB) BEFORE the combined string is
/// built, and the label that would cross it fails the whole call closed
/// with `PdfError::InvalidPdf` — never a partial, silently truncated
/// list. The per-label bound alone still composes with the page count:
/// a 4 KiB prefix over 50,000 pages is 200 MiB of output from a ~5 MB
/// document. 16 MiB is thousands of maximal labels, far past any
/// document whose labels a reader displays. Unlike the
/// engine-failure masking below (a failed content read answered as the
/// empty answer), this refusal is this surface's own fail-closed
/// resource law and reaches the caller as an error.
///
/// The None ladder (failures raise; the per-page None is the only soft
/// answer): door/parse/page-count failures raise — document-level;
/// no `/PageLabels` → every page `None`; an `extract()` ERROR (a
/// non-dict `/PageLabels`, a non-dict tree node INCLUDING a `/Kids`
/// member, a non-dict label entry, a non-dict catalog, any
/// `load_object` failure) → every page `None` — the content-read-failure
/// law (a failed read of the reported thing is the empty answer),
/// documented here as a MASKING: a corrupt tree is presented as "no
/// labels", acceptable because the caller's fallback for both is the
/// same ordinal; depth-cap/cycle tree walks degrade engine-side to the
/// ranges found so far (a warning, not an error). A covered page whose
/// range is styleless with no prefix is `Some("")` — declared empty. A
/// prefix that fails to decode (unmapped PDFDocEncoding bytes are
/// dropped; invalid UTF-16 decodes to nothing) is silently lost: with
/// `/S` absent the page still answers `Some("")` (styleless +
/// no-prefix), with a style it answers the bare number. And the newest
/// rung, the bound: a page whose covering range's prefix-plus-render
/// passes [`MAX_LABEL_CHARS`] answers `None` for that page (the
/// bounded-out-label law, [`render_roman`] and [`ActiveLabelRange`]) —
/// the same soft answer, a different reason, named here so a consumer
/// can tell them apart only by the value that produced them. The one
/// label-side answer that is NOT per page is the document ceiling:
/// output past [`MAX_TOTAL_LABEL_BYTES`] raises, for the whole call.
///
/// The door: page labels are read from ENCRYPTED string objects, and the
/// extractor is NOT auth-gated engine-side — on a locked document it
/// returns ciphertext prefixes (`Èu1`) with no error. [`PdfDocumentHandle::open`] is the
/// ONLY gate: never call the extractor outside it, and a user-locked
/// document answers the door's `EncryptedPdf` refusal here like every
/// other entry (an owner-password-only one authenticates at open and
/// reads the decrypted prefixes). Zero pages: an empty vec (length is
/// always [`PdfDocument::page_count`]). Runs under
/// [`with_depth_headroom`], like every entry point.
pub fn page_labels(
    bytes: Vec<u8>,
    password: Option<&str>,
) -> Result<Vec<Option<String>>, PdfError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)?.into_counted()?;
            page_labels_pass(&doc, page_count)
        },
        pdf_error_identity,
    )
}

/// The shared open-document pass for [`page_labels`] and
/// [`PdfDocumentHandle::page_labels`]: the prefix-storage guard, the engine's
/// numbering-tree walk, and the bounded render over `page_count` pages.
fn page_labels_pass(doc: &PdfDocument, page_count: usize) -> Result<Vec<Option<String>>, PdfError> {
    // Ahead of the extractor, so the prefix-storage refusal is an error rather
    // than one of the masked per-page Nones below.
    check_page_label_prefix_budget(doc)?;
    // Security invariant: this extractor is NOT auth-gated engine-side and
    // returns ciphertext prefixes on locked files: the door is the ONLY gate.
    // An extract ERROR is the all-None masking the docstring states (the
    // content-read-failure law), never a raise.
    let ranges = PageLabelExtractor::extract(doc).unwrap_or_default();
    render_page_labels(&ranges, page_count)
}

/// The extraction seam's memory guard ([`page_labels`]): walk the same
/// `/PageLabels` number tree and charge every direct `/P` against
/// [`decoded_prefix_upper_bound`], refusing at
/// [`MAX_PAGE_LABEL_PREFIX_BYTES`] BEFORE the extractor decodes and
/// retains a prefix per `/Nums` reference. The walk stops early wherever
/// the extractor would reject the tree (it then answers all-`None`), so a
/// malformed tree costs the guard nothing; only the budget is an error.
/// Runs before [`PageLabelExtractor::extract`], whose own traversal this
/// mirrors — depth cap, cycle set, `/Nums` before `/Kids`, negative keys
/// skipped, direct `/P` strings only.
fn check_page_label_prefix_budget(doc: &PdfDocument) -> Result<(), PdfError> {
    let catalog = match doc.catalog() {
        Ok(catalog) => catalog,
        // The extractor reports the same failure; the caller masks it to
        // all-None and nothing is retained.
        Err(_) => return Ok(()),
    };
    let Some(catalog) = catalog.as_dict() else {
        return Ok(());
    };
    let Some(page_labels) = catalog.get("PageLabels") else {
        return Ok(());
    };
    let mut visited = std::collections::HashSet::new();
    let mut decoded_prefix_bytes = 0;
    // `ExtractorRejects` is not a guard failure: the extractor masks that
    // tree to all-None and retains nothing past the rejected node. The
    // walk's only error is the budget refusal, propagated here.
    let _ = scan_page_label_prefixes(doc, page_labels, &mut visited, 0, &mut decoded_prefix_bytes)?;
    Ok(())
}

/// An upper bound, in UTF-8 bytes, on the prefix [`PageLabelExtractor`]
/// will retain for one `/P`: UTF-16BE (BOM-led) packs two bytes per code
/// unit and no unit exceeds three UTF-8 bytes; PDFDocEncoding maps a byte
/// to at most one BMP scalar, so ASCII is one byte and only high bytes can
/// cost three. An undecodable prefix is dropped by the extractor, so
/// over-counting it is safe. Decoding exactly would either re-implement
/// the engine's PDFDocEncoding table or reach into the module it marks
/// private, so the guard charges a sound upper bound instead.
fn decoded_prefix_upper_bound(raw: &[u8]) -> usize {
    if raw.starts_with(&[0xFE, 0xFF]) {
        return (raw.len() - 2) / 2 * 3;
    }
    let high_bytes = raw.iter().filter(|byte| **byte >= 0x80).count();
    raw.len() + 2 * high_bytes
}

/// A number-tree scan's outcome: every reachable prefix measured, or a
/// node the engine extractor rejects (which it masks to all-`None`, so no
/// range past that point is retained and the guard has nothing left to
/// bound).
enum PageLabelPrefixScan {
    Measured,
    ExtractorRejects,
}

fn scan_page_label_prefixes(
    doc: &PdfDocument,
    node: &Object,
    visited: &mut std::collections::HashSet<pdf_oxide::object::ObjectRef>,
    depth: u32,
    decoded_prefix_bytes: &mut usize,
) -> Result<PageLabelPrefixScan, PdfError> {
    if depth >= PAGE_LABEL_TREE_DEPTH {
        return Ok(PageLabelPrefixScan::Measured);
    }
    if let Some(reference) = node.as_reference()
        && !visited.insert(reference)
    {
        return Ok(PageLabelPrefixScan::Measured);
    }
    let Some(resolved) = resolve_label_object(doc, node) else {
        return Ok(PageLabelPrefixScan::ExtractorRejects);
    };
    let Some(node) = resolved.as_dict() else {
        return Ok(PageLabelPrefixScan::ExtractorRejects);
    };
    if let Some(nums) = node.get("Nums") {
        let Some(nums) = resolve_label_object(doc, nums) else {
            return Ok(PageLabelPrefixScan::ExtractorRejects);
        };
        if let Some(pairs) = nums.as_array() {
            let mut index = 0;
            while index + 1 < pairs.len() {
                if pairs[index].as_integer().is_some_and(|start| start >= 0) {
                    let Some(label) = resolve_label_object(doc, &pairs[index + 1]) else {
                        return Ok(PageLabelPrefixScan::ExtractorRejects);
                    };
                    let Some(label) = label.as_dict() else {
                        return Ok(PageLabelPrefixScan::ExtractorRejects);
                    };
                    if let Some(prefix) = label.get("P").and_then(Object::as_string) {
                        *decoded_prefix_bytes =
                            decoded_prefix_bytes.saturating_add(decoded_prefix_upper_bound(prefix));
                        if *decoded_prefix_bytes > MAX_PAGE_LABEL_PREFIX_BYTES {
                            return Err(prefix_budget_refusal(*decoded_prefix_bytes));
                        }
                    }
                }
                index += 2;
            }
        }
    }
    if let Some(kids) = node.get("Kids") {
        let Some(kids) = resolve_label_object(doc, kids) else {
            return Ok(PageLabelPrefixScan::ExtractorRejects);
        };
        if let Some(kids) = kids.as_array() {
            for kid in kids {
                if matches!(
                    scan_page_label_prefixes(doc, kid, visited, depth + 1, decoded_prefix_bytes)?,
                    PageLabelPrefixScan::ExtractorRejects
                ) {
                    return Ok(PageLabelPrefixScan::ExtractorRejects);
                }
            }
        }
    }
    Ok(PageLabelPrefixScan::Measured)
}

/// Resolve a number-tree object the way [`PageLabelExtractor`] does: a
/// reference loads through the document (its cache clone is dropped here,
/// which is what keeps the guard's own retention at one object), a direct
/// object is borrowed. `None` = a load failure, which the extractor turns
/// into the all-`None` masking.
fn resolve_label_object<'a>(
    doc: &PdfDocument,
    object: &'a Object,
) -> Option<std::borrow::Cow<'a, Object>> {
    match object.as_reference() {
        Some(reference) => doc.load_object(reference).ok().map(std::borrow::Cow::Owned),
        None => Some(std::borrow::Cow::Borrowed(object)),
    }
}

/// The page-major bounded walk ([`page_labels`]): one forward cursor over
/// the extractor's stable-sorted `ranges` (`O(P + R)`), each activated
/// range's prefix measured once, and [`MAX_TOTAL_LABEL_BYTES`] charged
/// before each rendered label is built.
fn render_page_labels(
    ranges: &[PageLabelRange],
    page_count: usize,
) -> Result<Vec<Option<String>>, PdfError> {
    // The cursor's premise: `PageLabelExtractor::extract` returns the ranges
    // stable-sorted by start page (its own `sort_by_key`), which is what
    // makes "the last activated range wins" the covering rule.
    debug_assert!(
        ranges
            .windows(2)
            .all(|pair| pair[0].start_page <= pair[1].start_page),
        "the extractor's ranges are stable-sorted by start page"
    );
    let mut labels = Vec::with_capacity(page_count);
    let mut active: Option<ActiveLabelRange<'_>> = None;
    let mut next_range = 0;
    let mut total_bytes = 0;
    for page in 0..page_count {
        // Every range whose start page this page has reached takes over, in
        // traversal order: the last one wins (the covering rule).
        while next_range < ranges.len() && ranges[next_range].start_page <= page {
            active = Some(ActiveLabelRange::new(&ranges[next_range]));
            next_range += 1;
        }
        let label = match &active {
            Some(range) => range.render(page, &mut total_bytes)?,
            None => None,
        };
        labels.push(label);
    }
    Ok(labels)
}

/// One activated range from the walk: the extractor's range plus the two
/// facts a bounded render needs, measured once when the cursor reaches it
/// (the prefix scalar count is per RANGE, not per page).
struct ActiveLabelRange<'a> {
    range: &'a PageLabelRange,
    /// The range's prefix in Unicode scalar values, capped at
    /// `MAX_LABEL_CHARS + 1` — the cap is all the bound needs to know, so
    /// an over-long prefix is never scanned to its end.
    prefix_chars: usize,
}

impl<'a> ActiveLabelRange<'a> {
    fn new(range: &'a PageLabelRange) -> Self {
        Self {
            range,
            prefix_chars: range
                .prefix
                .as_deref()
                .map_or(0, |prefix| prefix.chars().take(MAX_LABEL_CHARS + 1).count()),
        }
    }

    /// The label for `page`, or `None` where it bounds out (the
    /// bounded-label law, [`page_labels`]): the per-label bound is checked
    /// on the prefix's scalars plus the number render's scalars BEFORE the
    /// combined string is built, and the document ceiling on the label's
    /// UTF-8 bytes before that build too — never a truncated label, never
    /// a partially built list.
    fn render(&self, page: usize, total_bytes: &mut usize) -> Result<Option<String>, PdfError> {
        if self.prefix_chars > MAX_LABEL_CHARS {
            return Ok(None);
        }
        // start_value is the engine's u32 (an over-u32 /St is the engine's
        // own truncation, already applied at parse); the render arithmetic
        // is u64, so no legal value panics or wraps (format_label's
        // u32 + u32 does both — page_labels's docstring). The bound above it
        // is the render's own law: a value whose render is
        // display-prohibitive bounds out to None, never a truncated string.
        let number = self.range.start_value as u64 + (page - self.range.start_page) as u64;
        let Some(rendered) = render_label_number(self.range.style, number) else {
            return Ok(None);
        };
        let prefix = self.range.prefix.as_deref().unwrap_or_default();
        // Every style renders ASCII, so the render's byte length is its
        // scalar count (the combined-label bound's other half).
        if self.prefix_chars + rendered.len() > MAX_LABEL_CHARS {
            return Ok(None);
        }
        let label_bytes = prefix.len() + rendered.len();
        let next_total = total_bytes.saturating_add(label_bytes);
        if next_total > MAX_TOTAL_LABEL_BYTES {
            return Err(label_bytes_refusal(next_total));
        }
        *total_bytes = next_total;
        Ok(Some(if prefix.is_empty() {
            rendered
        } else {
            format!("{prefix}{rendered}")
        }))
    }
}

/// The per-style NUMBER render, the engine's spellings on u64 arithmetic
/// ([`ActiveLabelRange::render`] prepends the prefix): decimal;
/// subtractive Roman, bounded ([`MAX_LABEL_CHARS`] — the one style whose
/// length is linear in the value); bijective base-26 alpha (1=A … 26=Z,
/// 27=AA — no zero glyph, so Z wraps to AA; O(log₂₆ n), never bounded);
/// styleless renders the empty string (the prefix, alone, if any). `None`
/// = the bounded-out number. Every render is ASCII, which is what makes
/// its byte length its scalar count one level up.
fn render_label_number(style: PageLabelStyle, number: u64) -> Option<String> {
    match style {
        PageLabelStyle::Decimal => Some(number.to_string()),
        PageLabelStyle::RomanUpper => render_roman(number, true),
        PageLabelStyle::RomanLower => render_roman(number, false),
        PageLabelStyle::AlphaUpper => Some(render_alpha(number, true)),
        PageLabelStyle::AlphaLower => Some(render_alpha(number, false)),
        // The engine's own render: an empty string — the prefix, if any, is
        // the whole label.
        PageLabelStyle::None => Some(String::new()),
    }
}

/// The bounded-label law's own constant: 4 KiB per label. A display label
/// has no use past a few hundred chars; the bound exists because the
/// subtractive Roman render is linear in the value (one char per
/// thousand), so a hostile-but-legal `/St` (4294967294) renders 4.29
/// million chars per page — measured 858,994,700 total chars, 1.67 GiB
/// RSS at 200 pages before the bound. Above it the label is bounded OUT
/// (None), never truncated.
pub(crate) const MAX_LABEL_CHARS: usize = 4 * 1024;

/// The document-wide ceiling on the rendered labels' UTF-8 bytes: 16 MiB.
/// The per-label bound stops one label from being a memory amplifier, but
/// it still composes with the page count — a 4 KiB `/P` prefix over
/// 50,000 pages is 200 MiB of output from a ~5 MB document — so the walk
/// charges every label against this total and fails closed, with
/// `PdfError::InvalidPdf`, before building the label that would cross it.
/// Thousands of maximal labels fit; no document whose labels a reader
/// displays comes near it.
const MAX_TOTAL_LABEL_BYTES: usize = 16 * 1024 * 1024;

/// The extraction seam's ceiling on the decoded `/P` prefix bytes one
/// document may retain: 16 MiB. The extractor decodes a fresh owned
/// prefix per `/Nums` reference, so a shared indirect label dictionary
/// is copied once per reference before the render bounds above can run;
/// [`check_page_label_prefix_budget`] charges each reference against
/// [`decoded_prefix_upper_bound`] and refuses past this ceiling. 16 MiB
/// is thousands of maximal labels and far past any displayable tree.
const MAX_PAGE_LABEL_PREFIX_BYTES: usize = 16 * 1024 * 1024;

/// The engine's own `/PageLabels` number-tree depth cap (pdf_oxide 0.3.78
/// `MAX_NUMBER_TREE_DEPTH`): the guard must stop where the extractor stops
/// or it would measure subtrees the extractor never reads.
const PAGE_LABEL_TREE_DEPTH: u32 = 100;

/// [`page_labels`]'s refusal when the extraction seam's prefix budget is
/// crossed: the charged decoded upper bound has passed
/// [`MAX_PAGE_LABEL_PREFIX_BYTES`], so extraction is refused before it
/// copies the prefixes per reference.
fn prefix_budget_refusal(decoded_upper_bound: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "the document's /PageLabels prefixes could decode to {decoded_upper_bound} bytes in \
         total (an upper bound), past the {MAX_PAGE_LABEL_PREFIX_BYTES}-byte extraction ceiling: \
         refused before extraction, because the engine retains one decoded prefix per /Nums \
         reference and a shared label dictionary would otherwise be copied once per reference"
    ))
}

/// [`page_labels`]'s refusal when the rendered labels would pass
/// [`MAX_TOTAL_LABEL_BYTES`]: fail closed on the label that crosses the
/// ceiling, never a partial or silently truncated list.
fn label_bytes_refusal(would_be: usize) -> PdfError {
    PdfError::InvalidPdf(format!(
        "the document's page labels would reach {would_be} bytes of output, past the \
         {MAX_TOTAL_LABEL_BYTES}-byte total ceiling: refused before allocating the label \
         that would cross it"
    ))
}

/// The longest a sub-1000 roman tail can render: 12 (`DCCCLXXXVIII` —
/// 888; the subtractive pairs only shorten a render). The bound's head
/// room, so a render the check admits can never pass [`MAX_LABEL_CHARS`]
/// at build time.
const ROMAN_TAIL_MAX: u64 = 16;

/// Subtractive Roman numerals, the engine's table on u64, BOUNDED
/// ([`MAX_LABEL_CHARS`]): the "m"-per-thousand run is checked on its
/// LENGTH before anything is built (the tail renders at most
/// [`ROMAN_TAIL_MAX`] chars, so the check is conservative), and a run the
/// bound refuses returns `None` — never a truncated numeral, never the
/// 4.29M-char build (page_labels's docstring carries the measured
/// before).
fn render_roman(n: u64, uppercase: bool) -> Option<String> {
    if n == 0 {
        return Some(String::new());
    }
    // The bound, BEFORE the build: run + tail_max over MAX_LABEL_CHARS
    // is bounded out. (u64 arithmetic: `(n / 1000) as usize` could wrap
    // on a 32-bit usize.)
    if n / 1000 > (MAX_LABEL_CHARS as u64 - ROMAN_TAIL_MAX) {
        return None;
    }
    let numerals = [
        (1000, "m"),
        (900, "cm"),
        (500, "d"),
        (400, "cd"),
        (100, "c"),
        (90, "xc"),
        (50, "l"),
        (40, "xl"),
        (10, "x"),
        (9, "ix"),
        (5, "v"),
        (4, "iv"),
        (1, "i"),
    ];
    let mut n = n;
    let mut result = String::new();
    for (value, numeral) in numerals.iter() {
        while n >= *value {
            result.push_str(numeral);
            n -= *value;
        }
    }
    debug_assert!(
        result.len() <= MAX_LABEL_CHARS,
        "the bound check is the law"
    );
    Some(if uppercase {
        result.to_uppercase()
    } else {
        result
    })
}

/// Bijective base-26 (1=A, 26=Z, 27=AA), the engine's algorithm on u64.
fn render_alpha(mut n: u64, uppercase: bool) -> String {
    if n == 0 {
        return String::new();
    }
    let base = if uppercase { b'A' } else { b'a' };
    let mut result = String::new();
    while n > 0 {
        n -= 1;
        result.insert(0, (base + (n % 26) as u8) as char);
        n /= 26;
    }
    result
}

/// Attach 0-based page-index context to a per-page classification failure
/// while preserving `PdfError::Io`, `PdfError::EncryptedPdf`, and
/// `PdfError::Unsupported` variants cleanly without duplicating page or error
/// prefixes when `err` already carries `PDF page {page}` context.
fn contextualize_classify_page_error(page: usize, err: PdfError) -> PdfError {
    let page_prefix = format!("PDF page {page} ");
    match err {
        PdfError::Io(io) => PdfError::Io(std::io::Error::new(
            io.kind(),
            format!("PDF page {page} classification failed: {io}"),
        )),
        PdfError::EncryptedPdf => PdfError::EncryptedPdf,
        PdfError::Unsupported(msg) => {
            PdfError::Unsupported(format!("PDF page {page} classification failed: {msg}"))
        }
        PdfError::InvalidPdf(msg) if msg.starts_with(&page_prefix) => PdfError::InvalidPdf(msg),
        PdfError::InvalidPdf(msg) => {
            PdfError::InvalidPdf(format!("PDF page {page} classification failed: {msg}"))
        }
        other => PdfError::InvalidPdf(format!("PDF page {page} classification failed: {other}")),
    }
}

/// The text-vs-image preflight: page count, per-page verdicts, OCR routing
/// list (`Scanned`, `ImageText`, or `Mixed`), and per-page inspection signals
/// from one explicit `for page in 0..page_count` pass that runs the
/// call-scoped Form XObject expansion guard before `classify_page(page)`, then
/// `classify_page(page)` for the verdict, diagnostic reason, and core signals,
/// best-effort `extract_words(page)` for word-shape evidence
/// (`fragmented_word_ratio`, `consecutive_repeat_ratio`, `mean_word_length`,
/// `run_together_ratio`), and best-effort `RenderFrame::read` +
/// `extract_spans(page)` for structural column layout (`columns`).
///
/// Fails closed on encrypted documents (`PdfError::EncryptedPdf`), on
/// unencrypted pages or multi-page calls that exceed the nested Form XObject
/// expansion or image-handle ceilings (and on unlocked encrypted PDFs when
/// page-level Form `Do` or direct image counts exceed those ceilings; nested
/// encrypted Form-to-Form fan-out is not decrypted by the guard and remains an
/// upstream `pdf_oxide` residual) with `PdfError::InvalidPdf` naming the
/// 0-based page index (enforced before `classify_page` extracts images), and
/// on every error returned by `classify_page` (with 0-based page index
/// context) instead of `pdf_oxide::PdfDocument::classify_document`'s blanket
/// downgrade to `Empty`. `pdf_oxide 0.3.78`'s best-effort
/// `gather_page_signals` (`extract_images(page).unwrap_or_default()` /
/// `extract_images_filtered`) swallows image decode failures rather than
/// returning an error, so an undecodable image contributes no measured area
/// and a damaged scan with no decodable raster reaches the per-page verdict
/// with `image_area_ratio == 0.0`. Such a page is recovered as
/// `Scanned`/`NoTextLayerPresent` when it has no glyphs and its
/// MediaBox-clipped drawn image box areas, summed over paints (including
/// overlaps) and counting only images at least two pixels wide and tall, cover
/// at least a hundredth of the MediaBox. Drawn-raster recovery applies only to
/// textless `Empty` pages, so an undecodable JBIG2 or JPX scan stamped with
/// clean native text (such as a page number or header) still classifies as
/// `TextLayer` under the engine's decode-blind short-text heuristic. Errors
/// returned by the handle or MediaBox reads also fail closed with the page
/// index; the handle API's existing best-effort degradation for skipped
/// `/Contents` array members, content-operator syntax damage, and non-budget
/// skipped Form XObjects still yields no boxes. The measured signals keep
/// reporting the engine's own numbers. Unselected pages outside `pages=` are
/// never inspected: retrying healthy pages with `pages=[i]` isolates them,
/// whereas retrying an over-budget page alone refuses identically (skipping or
/// dropping that page avoids its refusal). Runs under [`with_depth_headroom`],
/// like every entry point.
///
/// A page the engine reads as `Scanned`/`GlyphMappingMissing` whose only
/// defect is the engine's unfenced fragmented-word ratio (a short, clean,
/// image-free page of one to seven words whose words pass the engine's own
/// quality gate) is reported as the text layer it is
/// (`TextLayer`/`NativeTextHighConfidence`), with every measured signal left
/// untouched.
///
/// Equivalent to [`classify_with_options`] with the SemVer-preserving default
/// [`InvisibleTextPolicy::UseExisting`].
pub fn classify(bytes: Vec<u8>, password: Option<&str>) -> Result<Classification, PdfError> {
    classify_with_options(
        bytes,
        password,
        ClassifyOptions::new(InvisibleTextPolicy::UseExisting),
    )
}

/// [`classify`] with per-page policy options.
///
/// The short-clean-text repair above runs first and the options only ever
/// reinterpret the final verdict: with [`InvisibleTextPolicy::Reocr`] a
/// `TextLayer` page whose text is at least half invisible (`3 Tr`) beneath an
/// image covering at least half the page is reported as the scan it is
/// (`Scanned`, `TextLayerBelowThreshold`) before `page_kinds` and
/// `pages_needing_ocr` are derived, so the routing answer stays coherent.
/// Coverage that the engine measured from decoded images is used first; when
/// that measurement falls short of the scan floor, the page's drawn image boxes
/// answer instead.
/// Every error path and every signal field is exactly [`classify`]'s.
///
/// Equivalent to [`classify_pages`] with the whole document selected.
pub fn classify_with_options(
    bytes: Vec<u8>,
    password: Option<&str>,
    options: ClassifyOptions,
) -> Result<Classification, PdfError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)?.into_counted()?;
            classify_pass(&doc, page_count, None, options, None).map_err(pages_into_pdf)
        },
        pdf_error_identity,
    )
}

/// [`classify_with_options`] over a `pages=` selection: classify only
/// the selected physical pages, in normalized document order, and report the
/// document's total page count alongside them. `None` is the whole document,
/// exactly [`classify_with_options`].
///
/// Every rollup (`page_kinds`, `pages_needing_ocr`) and the payload's derived
/// `has_text`/`image_only` scope to the selected pages, so a caller can ask
/// "do the pages I care about need OCR?" without the unselected pages, including
/// unselected damaged ones, changing the answer. `page_count` stays the total
/// physical count: the inspected subset is what `pages` carries. Document-level
/// failures inside the shared open prologue (malformed bytes, encryption, an invalid page tree)
/// still fail closed for the whole call.
///
/// The refusal precedence is [`open_with_shape_first_selection`]'s: the
/// selection shape is validated before the page tree is counted, preserving
/// the byte-pinned order the markdown and text surfaces use.
pub fn classify_pages(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    options: ClassifyOptions,
) -> Result<Classification, PagesError> {
    classify_pages_with_max_pages(bytes, pages, password, options, None)
}

/// [`classify_pages`] with a caller-level page ceiling.
///
/// The ceiling is compared against the normalized selection's length after
/// the selection resolves and strictly before the first selected page is
/// classified, so an over-limit call reports the ceiling even when the first
/// selected page is damaged. The refusal precedence is otherwise
/// [`classify_pages`]'s: the selection shape is validated before the page
/// tree is counted, the byte-pinned order the markdown and text surfaces
/// share. `None` is [`classify_pages`] exactly.
pub fn classify_pages_with_max_pages(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    options: ClassifyOptions,
    max_pages: Option<usize>,
) -> Result<Classification, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count, selected) =
                open_with_shape_first_selection(bytes, password, pages)?;
            classify_pass(&doc, page_count, selected.as_deref(), options, max_pages)
        },
        PagesError::Pdf,
    )
}

/// The shared open-document pass for `classify*` and
/// [`PdfDocumentHandle::classify`]: resolves `pages` against the already
/// checked `page_count`, enforces `max_pages`, and folds the selected pages.
fn classify_pass(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
    options: ClassifyOptions,
    max_pages: Option<usize>,
) -> Result<Classification, PagesError> {
    let selected = resolve_selection_for_count(page_count, pages)?;
    enforce_extraction_count(selected.len(), max_pages)?;
    classify_selected(doc, page_count, selected.iter().copied(), options).map_err(PagesError::Pdf)
}

/// Classify the given physical pages (already resolved against the open
/// document) and derive every rollup from the final verdicts. `page_count` is
/// the document's total, so a subset's classification reports both the whole
/// and the inspected slice.
fn classify_selected(
    doc: &PdfDocument,
    page_count: usize,
    selected: impl IntoIterator<Item = usize>,
    options: ClassifyOptions,
) -> Result<Classification, PdfError> {
    let selected = selected.into_iter();
    // The range and the slice iterator both report their exact length, so the
    // whole-document path keeps its single up-front allocation and a subset
    // allocates only for the pages it actually inspects.
    let mut pages = Vec::with_capacity(selected.size_hint().0);
    let mut form_guard = DocumentFormGuard::new();
    for page in selected {
        pages.push(classify_one_page(doc, page, options, &mut form_guard)?);
    }
    // Every rollup comes from the final per-page verdicts, after the repair
    // and the invisible-text policy have both had their say, so no derived
    // answer can describe a page the loop no longer reports that way.
    let page_kinds = pages.iter().map(|page| page.kind).collect();
    let pages_needing_ocr = pages
        .iter()
        .filter(|page| page.kind.needs_ocr())
        .map(|page| page.page_index)
        .collect();
    Ok(Classification {
        page_count,
        page_kinds,
        pages_needing_ocr,
        pages,
    })
}

/// One page's verdict and evidence: the pre-classification Form XObject guard,
/// the engine's own classification, the short-clean-text repair, the
/// drawn-raster recovery of a textless page the engine called empty, the
/// invisible-text policy, and the additive word-shape and column evidence.
///
/// Every classification surface classifies a page through this one path, so a
/// page's verdict cannot depend on which loop reached it.
fn classify_one_page(
    doc: &PdfDocument,
    page: usize,
    options: ClassifyOptions,
    form_guard: &mut DocumentFormGuard,
) -> Result<PageClassification, PdfError> {
    // Enforce the Form XObject expansion budget before `doc.classify_page`
    // invokes `gather_page_signals` -> `extract_images`, which expands Form
    // XObject DAGs unboundedly when leaves decode. Subsequent Pass B/C handle
    // reads for `page` hit `form_guard`'s guarded-page set in O(1).
    form_guard
        .guard_page(doc, page)
        .map_err(|err| contextualize_classify_page_error(page, err))?;

    let raw = doc
        .classify_page(page)
        .map_err(|err| contextualize_classify_page_error(page, err))?;
    let mut kind = PageKind::try_from_engine(raw.kind)
        .map_err(|err| contextualize_classify_page_error(page, err))?;
    let mut reason = ClassifyReason::from_engine(raw.reason);

    // One word-clustering pass feeds both the reported word-shape evidence and,
    // for a short clean page the engine called a scan, the quality-gate
    // re-check.
    let words = doc.extract_words(page).ok();
    let word_texts: Vec<&str> = words
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|word| word.text.as_str())
        .collect();
    let evidence = if words.is_some() {
        TextQualityEvidence::analyze(
            &word_texts,
            UpstreamWordSignals {
                fragmented_word_ratio: raw.signals.fragmented_word_ratio,
                consecutive_repeat_ratio: raw.signals.consecutive_repeat_ratio,
            },
        )
    } else {
        TextQualityEvidence::default()
    };

    // The repair runs before the invisible-text policy and rewrites only the
    // verdict: every measured signal and every word-shape field keeps reporting
    // what the engine measured. Evaluate the cheap O(1) measured guard first;
    // only on a candidate page passing it and the quality gate do we walk the
    // page's image handles to catch undecodable codecs, inline images, and
    // images inside Form XObjects.
    let engine_called_it_a_glyph_mapping_scan =
        kind == PageKind::Scanned && reason == ClassifyReason::GlyphMappingMissing;
    let has_measured_raster =
        raw.signals.codec != ImageCodecClass::None || raw.signals.image_area_ratio != 0.0;
    let falsely_scanned = |has_raster: bool, gate_clean: bool| {
        ungated_fragmentation_falsely_scanned(
            engine_called_it_a_glyph_mapping_scan,
            raw.signals.text_glyph_count,
            raw.signals.garbled_ratio,
            has_raster,
            raw.signals.fragmented_word_ratio,
            evidence.engine_word_count,
            gate_clean,
        )
    };
    if falsely_scanned(has_measured_raster, true)
        && falsely_scanned(false, upstream_quality_gate_clean(&word_texts))
    {
        let has_drawn_raster = page_has_drawn_raster(doc, page, form_guard)
            .map_err(|err| contextualize_classify_page_error(page, err))?;
        if falsely_scanned(has_drawn_raster, true) {
            kind = PageKind::TextLayer;
            reason = ClassifyReason::NativeTextHighConfidence;
        }
    }

    // A textless page the engine called empty can still be a scan whose raster
    // it could not decode: JBIG2, JPEG 2000, or a corrupt payload contributes
    // no measured image coverage at all. Recover it only from the drawn image
    // boxes, and only when the page has no glyphs to conflict with that
    // reading, so a genuine blank page keeps the engine's verdict.
    if kind == PageKind::Empty && raw.signals.text_glyph_count == 0 {
        let handle_area_ratio = drawn_raster_area_ratio(doc, page, form_guard)
            .map_err(|err| contextualize_classify_page_error(page, err))?;
        if drawn_raster_recovers_empty_page(true, raw.signals.text_glyph_count, handle_area_ratio) {
            kind = PageKind::Scanned;
            reason = ClassifyReason::NoTextLayerPresent;
        }
    }

    // The invisible-text policy reinterprets the verdict, never the signals.
    // The measured coverage answers the common case; only a page whose text is
    // a sidecar but whose decoded coverage falls short of the scan floor needs
    // the drawn-bbox measure, the same blind spot the empty-page repair above
    // covers.
    if options.invisible_text_policy == InvisibleTextPolicy::Reocr && kind == PageKind::TextLayer {
        let mut masks_scan = invisible_text_masks_scanned_page(
            true,
            raw.signals.image_area_ratio,
            raw.signals.invisible_text_ratio,
        );
        if !masks_scan && has_invisible_text_sidecar_ratio(raw.signals.invisible_text_ratio) {
            let handle_area_ratio = drawn_raster_area_ratio(doc, page, form_guard)
                .map_err(|err| contextualize_classify_page_error(page, err))?;
            masks_scan = invisible_text_masks_scanned_page(
                true,
                handle_area_ratio,
                raw.signals.invisible_text_ratio,
            );
        }
        if masks_scan {
            kind = PageKind::Scanned;
            reason = ClassifyReason::TextLayerBelowThreshold;
        }
    }

    Ok(PageClassification {
        page_index: page,
        kind,
        reason,
        text_char_count: raw.signals.text_glyph_count,
        text_area_ratio: raw.signals.text_area_ratio,
        image_area_ratio: raw.signals.image_area_ratio,
        invisible_text_ratio: raw.signals.invisible_text_ratio,
        garbled_ratio: raw.signals.garbled_ratio,
        vector_path_count: raw.signals.vector_path_count,
        fragmented_word_ratio: evidence.fragmented_word_ratio,
        consecutive_repeat_ratio: evidence.consecutive_repeat_ratio,
        mean_word_length: evidence.mean_word_length,
        run_together_ratio: evidence.run_together_ratio,
        columns: page_column_layout(doc, page),
    })
}

/// Whether the page paints any raster image, including codecs that
/// `extract_images` cannot decode (such as JBIG2 or JPEG 2000), inline
/// images, and images inside Form XObjects. Fails closed on engine read errors
/// (returning `Ok(true)` so an unreadable page is never promoted) and
/// propagates Form XObject expansion budget refusals as `Err`.
fn page_has_drawn_raster(
    doc: &PdfDocument,
    page: usize,
    form_guard: &mut DocumentFormGuard,
) -> Result<bool, PdfError> {
    match form_guard.page_image_handles_checked(doc, page) {
        Ok(handles) => Ok(!handles.is_empty()),
        Err(BoundedImageHandlesError::Engine(_)) => Ok(true),
        Err(BoundedImageHandlesError::BudgetExceeded(err)) => Err(err),
    }
}

/// The share of the page's MediaBox that the page's drawn raster images cover,
/// measured from image dictionaries and paint operators alone.
///
/// The engine's own `image_area_ratio` decodes pixels, so it reports nothing
/// for a codec the build cannot decode and nothing for a corrupt payload. This
/// measure reads the same handles [`page_has_drawn_raster`] reads, clips each
/// painted box to the MediaBox, and sums the clipped areas across paints
/// (including overlapping draws, matching the engine's additive coverage
/// calculation), so an undecodable full-page scan still measures as the
/// page-filling image it is while a zero-area draw contributes nothing.
///
/// Handles below two pixels on either side are skipped: a 1x1 image stretched
/// across the page is a solid background fill and a 1xN strip is a gradient,
/// neither of which is scan content. Errors returned by the handle, content, or
/// MediaBox reads (including pages that exceed the Form XObject expansion
/// ceiling) propagate, so a read the API reports as failed never promotes a
/// page. The API's own best-effort degradation for skipped `/Contents` array
/// members, content-operator syntax damage, and non-budget skipped Form
/// XObjects still yields no handles.
fn drawn_raster_area_ratio(
    doc: &PdfDocument,
    page: usize,
    form_guard: &mut DocumentFormGuard,
) -> Result<f32, PdfError> {
    let handles = form_guard.page_image_handles(doc, page)?;
    if handles.is_empty() {
        return Ok(0.0);
    }
    let (llx, lly, urx, ury) = doc.get_page_media_box(page)?;
    let media_box_finite = [llx, lly, urx, ury].iter().all(|value| value.is_finite());
    if !media_box_finite {
        return Ok(0.0);
    }
    // The same normalized denominator the engine's signal pass uses, and the
    // box to clip each painted image against. `from_points` normalizes either
    // diagonal, and a quarter turn only swaps the two sides, so the product is
    // `/Rotate`-invariant.
    let page_box = pdf_oxide::geometry::Rect::from_points(llx, lly, urx, ury);
    let page_area = page_box.area().max(1.0);
    let mut image_area = 0.0f32;
    for handle in &handles {
        if handle.width < 2 || handle.height < 2 {
            continue;
        }
        let bbox = handle.bbox;
        let bbox_finite = [bbox.x, bbox.y, bbox.width, bbox.height]
            .iter()
            .all(|value| value.is_finite());
        if !bbox_finite || bbox.width <= 0.0 || bbox.height <= 0.0 {
            continue;
        }
        image_area += bbox
            .intersection(&page_box)
            .map_or(0.0, |overlap| overlap.area());
        if image_area >= page_area {
            return Ok(1.0);
        }
    }
    Ok((image_area / page_area).clamp(0.0, 1.0))
}

/// Whether the engine's own quality gate calls these words clean.
///
/// The engine joins the same word list with one space before gating it, so the
/// local join reproduces the verdict its scan cascade computed and discarded.
fn upstream_quality_gate_clean(word_texts: &[&str]) -> bool {
    text_quality_gate(&word_texts.join(" ")).is_none()
}

/// The page's structural column evidence for [`PageClassification`],
/// best-effort: the classification has already succeeded, so a frame or span
/// read that fails here degrades only `columns` to `None` and never changes an
/// error path of [`classify`].
fn page_column_layout(doc: &PdfDocument, page: usize) -> Option<ColumnLayout> {
    let frame = RenderFrame::read(doc, page).ok().flatten()?;
    let spans = doc.extract_spans(page).ok()?;
    analyze_span_columns(&frame, &spans)
}

/// One decoded `/P` permission flag set ([`security`]): the engine's
/// Table 22 decode, carried under this seam's own name — the engine's
/// type never crosses the seam (the payload's pyclass wraps THIS type,
/// the way `PageBox` maps to the shared `PageGeometry`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdfPermissions {
    /// Bit 3: print (low resolution).
    pub print_low_res: bool,
    /// Bit 4: modify (other than annotation / form fill).
    pub modify: bool,
    /// Bit 5: copy text and graphics.
    pub copy: bool,
    /// Bit 6: annotate and form-fill.
    pub annotate: bool,
    /// Bit 9 (rev ≥ 3): fill interactive form fields.
    pub fill_forms: bool,
    /// Bit 10 (rev ≥ 3): extract for accessibility.
    pub accessibility: bool,
    /// Bit 11 (rev ≥ 3): assemble (insert/rotate/delete pages).
    pub assemble: bool,
    /// Bit 12 (rev ≥ 3): print high resolution.
    pub print_high_res: bool,
    /// The raw `/P` integer, the engine's `*i as i32` view: a `/P`
    /// outside i32 (e.g. 4294967292) reports truncated (−4) — lossless
    /// ONLY within i32, the two's-complement form the spec itself
    /// writes. Callers enforcing a policy should prefer the named bits
    /// (advisory per §7.6.3.2) and keep `raw_p` for provenance.
    pub raw_p: i32,
}

impl From<pdf_oxide::encryption::PdfPermissions> for PdfPermissions {
    /// The engine's decoded flag set into this seam's own type: the
    /// fields are already the same law (the 8 named Table 22 bits plus
    /// the raw `/P`), so this is a field copy, the `PageBox` precedent.
    fn from(engine: pdf_oxide::encryption::PdfPermissions) -> Self {
        PdfPermissions {
            print_low_res: engine.print_low_res,
            modify: engine.modify,
            copy: engine.copy,
            annotate: engine.annotate,
            fill_forms: engine.fill_forms,
            accessibility: engine.accessibility,
            assemble: engine.assemble,
            print_high_res: engine.print_high_res,
            raw_p: engine.raw_p,
        }
    }
}

/// One `pdf_security` answer: the document's encryption
/// state, what the credentials THIS call held could read, the declared
/// `/P` permission flags, and the owner-password-only inference. The
/// four fields are read together (the reading rule, stated in
/// [`security`]'s docstring): they are not one boolean.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdfSecurity {
    /// The document carries an `/Encrypt` entry (handler present, or the
    /// trailer names one) — before and regardless of any authentication.
    pub encrypted: bool,
    /// Whether the content was readable under the credentials this call
    /// held: the supplied password's result when one was given, else the
    /// empty-password open law (`password=None` MEANS the implicit empty
    /// attempt, never "no attempt"). True for an unencrypted document,
    /// an owner-password-only one (the empty string opens it), and a
    /// locked one opened with its password; false for a locked document
    /// held with no password or a wrong one. NOT "readable" outright:
    /// see `owner_password_only` for the wrong-supplied-password trap.
    pub unlocked_with_supplied_password: bool,
    /// The declared `/P` permission flags: `None` when unencrypted AND
    /// when the `/Encrypt` dict fails to initialize (malformed shape,
    /// unsupported `/V`/`/R`, a crypto-policy denial — three states that
    /// collapse into `encrypted && permissions.is_none()` and are not
    /// distinguishable here); `Some` otherwise, INCLUDING
    /// pre-authentication (the raw `/P` off the parsed dict — advisory
    /// per §7.6.3.2: this probe reports, callers enforce).
    pub permissions: Option<PdfPermissions>,
    /// The empty password authenticated (encrypted && the open's own
    /// implicit empty attempt succeeded): the owner-password-only shape,
    /// whose content surfaces read fine without any password. An
    /// inference from the empty-password attempt, never a
    /// credential-kind probe (the engine never exposes user-vs-owner):
    /// an empty OWNER password with a non-empty USER password also
    /// reports true. Honest meaning: "the empty string opens this
    /// document".
    pub owner_password_only: bool,
}

/// The typed encryption/permissions probe: report the
/// document's security state, never unlock beyond the supplied password,
/// never raise for a state the caller asked about. Composes with the
/// door WITHOUT being the door: the fail-closed raise stays every
/// content surface's answer (including this family's, on a locked
/// document), while THIS surface answers `{encrypted, …}` instead —
/// state reporting, not an empty-answer masking.
///
/// The pass is the shared open/parse/auth prologue [`open_pdf`] under
/// [`OpenPolicy::Reporting`]: [`scan_document`] → [`PdfDocument::from_bytes`]
/// (the open's own two layers, but NOT the door check in
/// [`PdfDocumentHandle::open`]) → `is_encrypted()` → `is_authenticated()`
/// captured IMMEDIATELY (the only authentication that can have happened at
/// that point is the auto-try of the EMPTY password, so the capture IS "the
/// empty password authenticates" — no second attempt is ever made for it; a
/// failed empty attempt poisons nothing: the handler's key stays unset and
/// the object cache is only ever cleared ON the unauthenticated→authenticated
/// transition) → an optional supplied-password authenticate → `permissions()`.
///
/// Reporting, not raising (the uniformity law): a wrong password is
/// `Ok(false)`, reported; a locked document with no password reports
/// `{true, false, …}`; a malformed `/Encrypt` dict reports
/// `{true, false, None, false}` WITH OR WITHOUT a supplied password —
/// the report must not depend on the caller's password choice. Raises
/// only the family's own refusals: the depth scans, a parse failure,
/// IO, and nothing else. The three states conflated into
/// `encrypted && permissions.is_none()` — a malformed `/Encrypt`, an
/// unsupported `/V`/`/R`, and a crypto-policy denial
/// (`fips_strict`'s R≤4/MD5 refusal) — are not distinguishable in v1:
/// a caller cannot tell "needs a password" from "this build/policy
/// refuses the cipher" (deliberate; no typed flag).
///
/// The reading rule the fields imply: `readable = !encrypted ||
/// unlocked_with_supplied_password || owner_password_only`. The DOOR is
/// deliberately stricter: a wrong supplied password raises on every
/// content surface even when `owner_password_only` is true (the
/// owner-only + wrong-password cell reports
/// `{true, false, Some, true}` while `page_count(…, "wrong")` raises) —
/// do not read `unlocked == false` as "locked", read the rule.
///
/// The others: a supplied password on an UNENCRYPTED document is a no-op
/// (the engine answers `Ok(true)` — nothing to authenticate), never an
/// error; one password is tried per call (the supplied one) plus the
/// open's own single implicit empty attempt — no amplification, no
/// dictionary walk; `permissions` is advisory per §7.6.3.2 (the probe
/// reports, callers enforce); and `Some(permissions)` vs `None` is
/// "needs a password" vs "no password answer exists in this build" —
/// the conflation above. Runs under [`with_depth_headroom`], like every
/// entry point.
pub fn security(bytes: Vec<u8>, password: Option<&str>) -> Result<PdfSecurity, PdfError> {
    with_depth_headroom(
        move || {
            let opened = open_pdf(bytes, password, OpenPolicy::Reporting)?;
            // Pre-auth this is the raw /P off the parsed dict (measured
            // `Some(-4)` on a locked fixture): only handler
            // CONSTRUCTION is gated, and its failure is the None above.
            Ok(security_snapshot(
                &opened.doc,
                opened.encrypted,
                opened.empty_unlocks,
                opened.unlocked,
            ))
        },
        pdf_error_identity,
    )
}

/// One `page_geometry` entry: a page's declared render box, in points. The
/// cheap page-tree probe's unit of answer — the visible box (the CropBox ∩
/// MediaBox region a reader displays) extent with the axes swapped for a
/// quarter turn (the render space's own extent), the engine-normalized
/// rotation, and the crop provenance. A page whose box cannot be read, or
/// whose declared extent is non-positive/non-finite, is a `None` entry (see
/// [`page_geometry`]); `Some` always carries a positive, finite extent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PageBox {
    /// The page's render width in points: the visible box's extent, the
    /// axes swapped for a 90/270 rotation. Positive and finite.
    pub width_pt: f32,
    /// The page's render height in points (the same law).
    pub height_pt: f32,
    /// The page's `/Rotate` engine-normalized to {0, 90, 180, 270} (with
    /// page-tree inheritance): the turn the render has already applied. A
    /// non-right-angle declaration reports 0 (the engine's rule), and the
    /// page's box is then the honest unrotated-extraction frame.
    pub rotation: i32,
    /// The page's declared CropBox reduced to the MediaBox (the effective
    /// crop: the intersection the engine's visible box stands on),
    /// normalized corners, the unrotated source frame, points —
    /// provenance for the extent only: never re-applied, never re-swapped,
    /// and the width/height need not equal its extent at 90/270. `Some`
    /// only when a CropBox is declared AND it actually crops (the
    /// intersection differs from the MediaBox): `None` when undeclared,
    /// degenerate, out-of-medium, or equal to media — in every one of
    /// which the engine's own silent fallback has the visible box standing
    /// on the MediaBox, which the intersection-equals-media test reads
    /// back. (What is NOT carried deliberately: the box's ORIGIN. The
    /// crop is provenance for the extent, never a rectangle to transform;
    /// the layout transform fetches the visible-box corners per page
    /// itself.)
    pub crop: Option<(f32, f32, f32, f32)>,
}

impl PageBox {
    /// The visible box (unrotated, points) and the engine-normalized
    /// rotation to the entry: the extent from the visible box's corners
    /// with the axes swapped for a quarter turn, the crop rule applied.
    /// `None` for a page whose declared extent is non-positive or
    /// non-finite (undeclarable: a `Some(0, 0)` entry cannot be ingested
    /// by any consumer's own positive-extent contract).
    fn from_visible_box(
        visible: (f32, f32, f32, f32),
        rotation: i32,
        media: (f32, f32, f32, f32),
    ) -> Option<PageBox> {
        let (x0, y0, x1, y1) = visible;
        let (raw_width, raw_height) = (x1 - x0, y1 - y0);
        let finite_positive = |value: f32| value.is_finite() && value > 0.0;
        if !finite_positive(raw_width) || !finite_positive(raw_height) {
            return None;
        }
        // The render extent: the declared box's axes swap for a quarter
        // turn (the turn is already applied; the numbers are the rendered
        // page's own width and height).
        let (width_pt, height_pt) = match rotation {
            90 | 270 => (raw_height, raw_width),
            _ => (raw_width, raw_height),
        };
        // The crop rule: `Some` only when a declared CropBox actually
        // crops — its intersection with the MediaBox differs from the
        // MediaBox. Without a CropBox the visible box IS the media box,
        // and a degenerate, out-of-medium, media-equal, or media-superset
        // declaration intersects back to the media box (the engine's own
        // silent fallback, read back as no-crop). The corners are the
        // intersection's: resolved, either-diagonal-normalized, and
        // unrotated — the crop is provenance for the extent, never a
        // rectangle to transform.
        let crop = if visible == media {
            None
        } else {
            Some(visible)
        };
        Some(PageBox {
            width_pt,
            height_pt,
            rotation,
            crop,
        })
    }
}

/// The declared page-box probe: for every page, its visible box's render
/// extent, its engine-normalized rotation, and its effective-crop
/// provenance ([`PageBox`]). The page tree only — no content stream is
/// parsed, so the cost is the per-page dict walk, flat in the page count.
///
/// Per-entry `None` (the single carve-out to the surface's no-partial-
/// success rule): a page whose own box read fails — the page's `get_page`
/// walk included — on an index `page_count` reported is a `None` entry,
/// with its siblings intact. The rule is by construction, never by
/// error-message matching (the engine returns the same `InvalidPdf`
/// variant for every one of these shapes, so the message could not
/// distinguish them anyway). Zero pages: an empty vec. Encrypted
/// documents fail closed at the [`PdfDocumentHandle::open`] door check. Runs under
/// [`with_depth_headroom`], like every entry point.
pub fn page_geometry(
    bytes: Vec<u8>,
    password: Option<&str>,
) -> Result<Vec<Option<PageBox>>, PdfError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)?.into_counted()?;
            page_geometry_pass(&doc, page_count, None).map_err(pages_into_pdf)
        },
        pdf_error_identity,
    )
}

/// [`page_geometry`] with a caller-level page ceiling.
///
/// This surface has no `pages=` selection: a page index cannot name a
/// section, slide, or worksheet, so the ceiling is charged against the
/// document's TOTAL page count ([`enforce_extraction_count`]), not against a
/// selected subset. The check runs after the page tree is counted and before
/// the first page's box is read, so an over-limit call never pays for a page
/// it will refuse.
///
/// Returns `PagesError`, not the [`PdfError`] its selection-free sibling
/// returns, so the caller ceiling reaches Python as a plain `ValueError` with
/// the shared message rather than through pdf_oxide's `"Invalid PDF: "`
/// framing. `None` is [`page_geometry`] exactly.
pub fn page_geometry_with_max_pages(
    bytes: Vec<u8>,
    password: Option<&str>,
    max_pages: Option<usize>,
) -> Result<Vec<Option<PageBox>>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)
                .map_err(PagesError::Pdf)?
                .into_counted()
                .map_err(PagesError::Pdf)?;
            page_geometry_pass(&doc, page_count, max_pages)
        },
        PagesError::Pdf,
    )
}

/// The shared open-document pass for `page_geometry*` and
/// [`PdfDocumentHandle::page_geometry`]: enforces `max_pages` against the
/// already checked `page_count` and walks every page's render box.
fn page_geometry_pass(
    doc: &PdfDocument,
    page_count: usize,
    max_pages: Option<usize>,
) -> Result<Vec<Option<PageBox>>, PagesError> {
    enforce_extraction_count(page_count, max_pages)?;
    Ok(page_boxes(doc, page_count))
}

/// Every physical page's box, both geometry entry points' shared walk: the
/// caller has already opened and counted the document (and enforced its own
/// ceiling), so the per-page read is all that is left.
fn page_boxes(doc: &PdfDocument, count: usize) -> Vec<Option<PageBox>> {
    let mut out = Vec::with_capacity(count);
    for page in 0..count {
        out.push(page_box(doc, page).unwrap_or(None));
    }
    out
}

/// One page's box read ([`page_geometry`]'s per-page step): the canonical
/// page-frame read's [`PageBox`], with the engine error propagated unchanged
/// (the caller collapses it to its `None` entry, never a document failure).
fn page_box(doc: &PdfDocument, page: usize) -> Result<Option<PageBox>, PdfError> {
    read_page_frame(doc, page)
        .map_err(|err| err.source)
        .map(|frame| frame.map(|frame| frame.geometry))
}

// --- page_layout (render-space coordinate frame, one transform, one open) ---

/// One `page_layout` text span: a run's text, its render-space box, and
/// the font/style evidence a highlight/evidence consumer needs (`sequence`
/// is list order; `char_widths`/`heading_level`/`color`/`mcid` are
/// deliberately omitted).
#[derive(Clone, Debug, PartialEq)]
pub struct LayoutSpan {
    /// The run's text (the engine's span text verbatim).
    pub text: String,
    /// The run's box in the page's DECLARED RENDER SPACE (see
    /// [`map_box_forward`]) — `(x, y, w, h)`, y-up, the box's bottom edge
    /// at the glyph baseline.
    pub bbox: (f32, f32, f32, f32),
    /// The run's font size in points (the em-box's height).
    pub font_size: f32,
    /// The run's font name (the engine's resolved name).
    pub font_name: String,
    /// Bold evidence (the engine's weight resolution).
    pub is_bold: bool,
    /// Italic evidence.
    pub is_italic: bool,
    /// The run's own content rotation in degrees (the text-matrix angle):
    /// the honesty flag for rotated-run flattening — a non-zero value means
    /// the box is the engine's FLATTENED approximation and MUST NOT be
    /// used as a highlight box: it is transposed or mis-anchored at every
    /// non-zero content rotation, on ANY page (180° same-size/wrong-anchor
    /// with zero ink overlap; ±90° transposed; on a /Rotate 90/270 page
    /// additionally mapped, its line box degraded to a square).
    /// Does NOT cover vertical writing (see [`page_layout`]'s docstring for
    /// the measured behavior): a WMode-1 run (tategaki) carries
    /// `rotation_degrees == 0.0` — the angle is the text MATRIX's
    /// (`snap_run_rotation`); the writing mode plays no part in it — while
    /// its box is the flattened fiction at its worst (the vertical advance
    /// flattened onto x as a NEGATIVE width).
    pub rotation_degrees: f32,
    /// The engine's artifact stamp, `true` for two provenances it does not
    /// tell apart: marked content the PDF declares with a typed
    /// `/Artifact <<…>> BDC` whose `/Type` or `/Subtype` the engine
    /// recognizes (Pagination/Header/Footer/Watermark/PageNumber, Layout,
    /// Page, Background), and spans its running-artifact heuristics mark as
    /// pagination chrome (`Pagination(Other)`, the same value an unsubtyped
    /// `/Artifact << /Type /Pagination >>` resolves to) or as standalone page
    /// numbers (`Pagination(PageNumber)`). A bare `/Artifact BMC` and
    /// unrecognized types contribute no declared stamp, but their spans can
    /// still carry a heuristic stamp. `is_artifact == false` is NOT evidence
    /// of body text: header/footer detection must not rely on this flag alone.
    /// `is_artifact == true` is not proof of furniture either: this field
    /// reports the engine's raw value, while the `visual`/`paragraphs` text
    /// layouts and the column verdict treat `Pagination(Other)` as body
    /// (keeping it in geometric order) and exclude every other stamp (reading
    /// them last).
    pub is_artifact: bool,
}

/// One word inside a [`LayoutLine`]: the text and its render-space box.
/// Nested in lines — word boxes are the engine's own gap-clustered boxes,
/// never re-derived downstream.
#[derive(Clone, Debug, PartialEq)]
pub struct LayoutWord {
    /// The word's text.
    pub text: String,
    /// The word's box in render space (`(x, y, w, h)`, y-up).
    pub bbox: (f32, f32, f32, f32),
}

/// One `page_layout` text line: the engine's line (its own word
/// clustering — gap thresholds are NOT re-implemented downstream), its
/// render-space box, and its words. The join law holds per line: the
/// line text is the words' texts joined with single spaces (the engine's
/// own `TextLine::new` rule), and every word's box is inside the line's
/// box (the union law). Both are pinned in the tests.
#[derive(Clone, Debug, PartialEq)]
pub struct LayoutLine {
    /// The line's text (the engine's join of its words).
    pub text: String,
    /// The line's box in render space — the union of its words' boxes.
    pub bbox: (f32, f32, f32, f32),
    /// The line's words, in reading order.
    pub words: Vec<LayoutWord>,
}

/// One `page_layout` image box: an image draw's placement, from
/// `page_image_handles` ONLY (never `extract_images`: that surface
/// decodes every image, silently drops sub-8×8-px ones, and swallows
/// decode errors — disqualified for an evidence surface).
#[derive(Clone, Debug, PartialEq)]
pub struct LayoutImage {
    /// The image's axis-aligned box in render space (`(x, y, w, h)`,
    /// y-up) — the CTM-derived placement of the unit rectangle. Image
    /// boxes are NEVER visibility-filtered (the engine's 2 pt drop law is
    /// the TEXT walk's): an image wholly outside the visible box is still
    /// returned, with out-of-range coordinates — the consumer clips to
    /// the page box, and never reads "image present" as "image visible".
    pub bbox: (f32, f32, f32, f32),
    /// The image's pixel width (the XObject's `/Width`).
    pub width_px: u32,
    /// The image's pixel height.
    pub height_px: u32,
    /// The CTM's rotation angle in degrees, `atan2`-normalized to
    /// [0, 360) — NOT restricted to right angles (a sheared or
    /// arbitrarily-rotated CTM reports e.g. 45.0; a mirrored CTM 180.0
    /// though the pixels are reflected, not turned): evidence, never a
    /// transform instruction — the bbox is always the axis-aligned bound
    /// of the transformed unit square.
    pub rotation_degrees: f32,
    /// Page-local identity/z-order: the image's index among the page's
    /// painted images, in content-stream order — the only stable handle
    /// the engine offers.
    pub paint_order: u32,
}

/// One `page_layout` entry: the page's geometry (a [`PageBox`], the same
/// unit `page_geometry` returns — `None` on a PDF page whose resolved extent
/// is non-positive/non-finite, such as `/MediaBox [0 0 0 0]`, or on a
/// no-geometry/undeclared office unit), plus its text spans, lines, and
/// image boxes in the same render space. Output is parallel to the
/// normalized `pages=` selection, and every entry carries `page_index`
/// (normalization reorders; the caller maps back by it).
#[derive(Clone, Debug, PartialEq)]
pub struct PageLayoutData {
    /// The 0-based page this entry describes.
    pub page_index: usize,
    /// The 0-based page this entry's geometry lane serves — the resolved
    /// format's vocabulary name (`resolved_name` spelling: the same
    /// string `to_markdown` reports, the Excel kind's container-aware
    /// `xls`/`xlsx` case included). Provenance carried ON the entry: the
    /// format — not the entry's shape — tells you why `spans`/`lines`/
    /// `images` may be empty (an office row carries declared geometry
    /// with no text surfaces; a blank or scanned PDF page looks
    /// identical). Every entry of one call carries the same name: the
    /// format is resolved once per call, before any entry exists.
    pub format: String,
    /// The page's declared render box (the `page_geometry` entry).
    pub geometry: Option<PageBox>,
    /// The page's text spans, reading order.
    pub spans: Vec<LayoutSpan>,
    /// The page's text lines, reading order (words nested).
    pub lines: Vec<LayoutLine>,
    /// The page's image boxes, paint order.
    pub images: Vec<LayoutImage>,
}

/// One `page_layout_with_analysis` entry: the [`PageLayoutData`] entry
/// unchanged, plus the page's structural column evidence and the permutation
/// that renders its spans in reading order.
///
/// The layout entry keeps its exact shape and order — `spans` and `lines` stay
/// in the engine's own order, preserving the `TextChar::span_index` join law
/// with [`page_text_chars`] — so the analysis is purely additive evidence
/// beside it. `columns` and `visual_order` are present together or absent
/// together: a page the detector cannot reason about reports neither.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct AnalyzedPageLayout {
    /// The page's layout entry, exactly as [`page_layout`] returns it.
    pub layout: PageLayoutData,
    /// The page's verified column layout, or `None` when it cannot be
    /// determined.
    pub columns: Option<ColumnLayout>,
    /// A full permutation of `0..layout.spans.len()` in visual reading order,
    /// present exactly when `columns` is.
    pub visual_order: Option<Vec<usize>>,
}

/// The full forward rule (translate then rotate): a RAW y-up box
/// `(x, y, w, h)` in absolute user space, the page's visible-box corners
/// `(cx0, cy0, cx1, cy1)` (the `get_page_visible_box` output — fetched
/// ONCE per page and fed to both this and the `PageBox` build), and the
/// page's rotation: translate the box into visible-box-relative
/// coordinates (step 1: the source MediaBox/CropBox origin offset is
/// translated away, never re-added), then [`rotate_box_forward`] (step
/// 2). The page size (step 3: extents swapped for 90/270) is the
/// `PageBox`'s width/height, already built by
/// [`PageBox::from_visible_box`]. One rule for every box on the page —
/// spans, lines, words, images alike (pre-mapped spans arrive here via
/// [`unmap_engine_box`] first).
fn map_box_forward(
    raw: (f32, f32, f32, f32),
    visible: (f32, f32, f32, f32),
    rotation: i32,
) -> (f32, f32, f32, f32) {
    let (x, y, w, h) = raw;
    let (cx0, cy0, _, _) = visible;
    let translated = (x - cx0, y - cy0, w, h);
    rotate_box_forward(translated, (visible.2 - cx0, visible.3 - cy0), rotation)
}

/// The inverse of the ENGINE's own span mapping, for spans it already
/// rotated: pdf_oxide's postprocess rewrites a rotated page's span boxes
/// about the RAW MediaBox (`map_span_into_rotated_frame`,
/// document.rs:12731-12750: translate to MediaBox-relative, rotate with
/// `rotate_span_bbox(rel, rot, media_w, media_h)` — the same four-arm
/// formula as [`rotate_box_forward`] — translate back; the applied angle
/// lands in `page_rotation_applied`). Reconstruction of the inverse,
/// from that formula: translate the mapped box MediaBox-relative again,
/// apply the inverse rect map — for 90 the forward-90 map's inverse is
/// `(Mw − y′ − h′, x′, h′, w′)` (forward-90 is `(y, Mw−x−w, h, w)`:
/// solve each field), for 180 it is self-inverse, for 270 it is
/// `(y′, Mh − x′ − w′, h′, w′)` — then translate back to absolute raw
/// user space. The output feeds [`map_box_forward`], so every box the
/// probe returns (raw or engine-mapped) has gone through the ONE forward
/// rule; with no effective crop the round trip is the identity (the
/// engine's frame and tors's coincide), and with one it is exactly the
/// correction to the visible-box render frame.
fn unmap_engine_box(
    mapped: (f32, f32, f32, f32),
    media: (f32, f32, f32, f32),
    rotation: i32,
) -> (f32, f32, f32, f32) {
    let (llx, lly, urx, ury) = media;
    let (fw, fh) = (urx - llx, ury - lly);
    let (mx, my, mw, mh) = (mapped.0 - llx, mapped.1 - lly, mapped.2, mapped.3);
    let raw = match rotation {
        90 => (fw - my - mh, mx, mh, mw),
        180 => (fw - mx - mw, fh - my - mh, mw, mh),
        270 => (my, fh - mx - mw, mh, mw),
        _ => (mx, my, mw, mh),
    };
    (raw.0 + llx, raw.1 + lly, raw.2, raw.3)
}

/// Whether the engine has already mapped a span (or word) whose own
/// content rotation is `content_rotation` on a page rotated `rotation`:
/// pdf_oxide maps ALL spans on a 180 page, only rotated-content spans
/// (`rotation_degrees != 0`) on 90/270 pages, and nothing at 0
/// (document.rs:13086-13092). The spans carry the applied angle in
/// `page_rotation_applied` (consumed here, never exposed); words and
/// lines carry no such flag, so mappedness is derived from the same
/// rule's inputs — the page's rotation and the word's own content
/// rotation (lines never mix: the engine emits each rotated run as its
/// own line).
fn engine_mapped(rotation: i32, content_rotation: f32) -> bool {
    match rotation {
        90 | 270 => content_rotation != 0.0,
        180 => true,
        _ => false,
    }
}

/// One page's render frame, read once and shared by every span-derived surface
/// ([`page_layout`], [`page_layout_with_analysis`], and the classification's
/// [`PageClassification::columns`]), so a page's span boxes are normalized by
/// exactly one rule wherever they are read.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RenderFrame {
    /// The page's media box, the engine-premapped spans' own frame.
    media: (f32, f32, f32, f32),
    /// The page's visible box (CropBox ∩ MediaBox), the render space's frame.
    visible: (f32, f32, f32, f32),
    /// The page's engine-normalized `/Rotate`.
    rotation: i32,
    /// The page's declared render extent, built from the box pair.
    geometry: PageBox,
}

/// A failed page-frame box read and the stage that failed: the canonical
/// reader carries the detail so each surface's adapter applies its own error
/// policy without re-reading the boxes.
struct PageFrameReadError {
    stage: &'static str,
    source: PdfError,
}

/// The one canonical page-geometry read: the media box, visible box, and
/// engine-normalized rotation fetched once, folded into [`PageBox`] and the
/// transform frame ([`RenderFrame`]). `Ok(None)` for a page whose declared
/// extent is degenerate (non-positive or non-finite): there is no frame to
/// transform into. Every page-frame surface routes through this reader; its
/// adapter keeps that surface's documented error policy.
fn read_page_frame(
    doc: &PdfDocument,
    page: usize,
) -> Result<Option<RenderFrame>, PageFrameReadError> {
    let media = doc
        .get_page_media_box(page)
        .map_err(|source| PageFrameReadError {
            stage: "media box",
            source,
        })?;
    let visible = doc
        .get_page_visible_box(page)
        .map_err(|source| PageFrameReadError {
            stage: "visible box",
            source,
        })?;
    let rotation = doc
        .get_page_rotation(page)
        .map_err(|source| PageFrameReadError {
            stage: "rotation",
            source,
        })?;
    Ok(
        PageBox::from_visible_box(visible, rotation, media).map(|geometry| RenderFrame {
            media,
            visible,
            rotation,
            geometry,
        }),
    )
}

impl RenderFrame {
    /// Read the page's frame. `Ok(None)` for a page whose declared extent is
    /// degenerate (non-positive or non-finite): there is no frame to transform
    /// into, and no analysis to run.
    pub(crate) fn read(doc: &PdfDocument, page: usize) -> Result<Option<Self>, PdfError> {
        read_page_frame(doc, page).map_err(|err| page_layout_error(page, err.stage, err.source))
    }

    /// A box read in raw user space (an already-unmapped span, a line, a word,
    /// an image, or a form widget) as it appears in the page's render space.
    pub(crate) fn bbox(&self, raw: (f32, f32, f32, f32)) -> (f32, f32, f32, f32) {
        map_box_forward(raw, self.visible, self.rotation)
    }

    /// A span's own box in raw user space, y-up and **unrotated**: `(x, y, L,
    /// H)` with `L` the advance along the run's writing axis, `H` the font
    /// size, and the box's bottom edge on the glyph baseline. Spans the engine
    /// already mapped into the displayed frame are inverse-mapped back first,
    /// so this is the one intermediate every span-derived surface starts from:
    /// [`Self::span_bbox`] turns it into the display, and the column analysis
    /// applies the run's own content rotation and the page's rotation itself.
    fn raw_span_bbox(&self, span: &pdf_oxide::layout::TextSpan) -> (f32, f32, f32, f32) {
        let raw = (span.bbox.x, span.bbox.y, span.bbox.width, span.bbox.height);
        if self.rotation != 0 && span.page_rotation_applied == self.rotation {
            unmap_engine_box(raw, self.media, self.rotation)
        } else {
            raw
        }
    }

    /// A span's own box as it appears in the page's render space. Spans the
    /// engine already mapped are inverse-mapped to raw user space first, so
    /// every box then rides the one forward rule.
    fn span_bbox(&self, span: &pdf_oxide::layout::TextSpan) -> (f32, f32, f32, f32) {
        self.bbox(self.raw_span_bbox(span))
    }

    /// Whether a line's words are all in the engine's already-mapped frame:
    /// the engine emits each rotated run as its own line, so a line never mixes
    /// frames.
    fn line_mapped(&self, words: &[pdf_oxide::layout::Word]) -> bool {
        self.rotation != 0
            && words
                .iter()
                .all(|word| engine_mapped(self.rotation, word.rotation_degrees))
    }
}

/// The engine's spans as the analysis needs them: the same order, each box
/// translated once into visible-box space and left unrotated, and no engine type
/// past the seam.
fn span_inputs<'a>(
    frame: &RenderFrame,
    spans: &'a [pdf_oxide::layout::TextSpan],
) -> Vec<SpanInput<'a>> {
    // The one translation: the visible box's origin is the frame's origin, so
    // every later box is visible-relative and no surface re-adds it.
    let (cx0, cy0, _, _) = frame.visible;
    spans
        .iter()
        .map(|span| {
            let (x, y, width, height) = frame.raw_span_bbox(span);
            SpanInput {
                text: &span.text,
                font_name: &span.font_name,
                bbox: (x - cx0, y - cy0, width, height),
                font_size: span.font_size,
                is_bold: span.font_weight.is_bold(),
                is_italic: span.is_italic,
                rotation_degrees: span.rotation_degrees,
                is_mirrored: span.mirrored,
                is_furniture: is_layout_artifact(span.artifact_type.as_ref()),
                wmode: span.wmode,
            }
        })
        .collect()
}

/// Whether an engine artifact stamp is page furniture for the reading-order and
/// column surfaces.
///
/// The engine's `artifact_type` has two provenances it does not distinguish: a
/// `/Artifact` marked-content sequence the PDF declares, and a running-chrome
/// heuristic that stamps spans recurring in a page's top or bottom margin
/// band. The declared forms name what kind of furniture they are, so they stay
/// furniture. The heuristic's fallback is `Pagination(Other)` (the same value
/// an unsubtyped `/Artifact << /Type /Pagination >>` resolves to), which says
/// only "pagination-shaped", never "not body": an ordinary body line that
/// repeats its digit-collapsed shape near the top or bottom of consecutive
/// pages lands there too. Dropping those spans puts real body rows after
/// everything else on the page, so they keep their geometric place instead.
///
/// The match is exhaustive on purpose: an engine release that adds an artifact
/// kind or pagination subtype has to decide here whether it is furniture,
/// rather than inheriting an answer from a catch-all arm.
fn is_layout_artifact(artifact_type: Option<&ArtifactType>) -> bool {
    match artifact_type {
        None | Some(ArtifactType::Pagination(PaginationSubtype::Other)) => false,
        Some(ArtifactType::Pagination(
            PaginationSubtype::Header
            | PaginationSubtype::Footer
            | PaginationSubtype::Watermark
            | PaginationSubtype::PageNumber,
        )) => true,
        Some(ArtifactType::Layout | ArtifactType::Page | ArtifactType::Background) => true,
    }
}

/// The page frame in the same space [`span_inputs`] normalizes into: the
/// unrotated visible extent `(width, height)` after origin translation, and
/// the page's declared rotation, which the analysis applies itself.
fn detector_frame(frame: &RenderFrame) -> PdfPageFrame {
    PdfPageFrame {
        // `span_inputs` translates the visible origin away and leaves the runs
        // unrotated; give the detector the extent in that same space, not the
        // already-rotated page box.
        visible: (
            frame.visible.2 - frame.visible.0,
            frame.visible.3 - frame.visible.1,
        ),
        rotation: frame.rotation,
    }
}

/// The page's column analysis over its engine span parse.
fn analyze_spans(
    frame: &RenderFrame,
    spans: &[pdf_oxide::layout::TextSpan],
) -> Option<PageAnalysis> {
    analyze_page_spans(&detector_frame(frame), &span_inputs(frame, spans))
}

/// The page's column verdict over its engine span parse, without building the
/// visual-order permutation.
fn analyze_span_columns(
    frame: &RenderFrame,
    spans: &[pdf_oxide::layout::TextSpan],
) -> Option<ColumnLayout> {
    analyze_page_columns(&detector_frame(frame), &span_inputs(frame, spans))
}

/// The layout probe: one open, and per requested page the page's geometry
/// plus every text span, text line, and image box in the page's declared
/// render space ([`PageLayoutData`]). For the same entries with each page's
/// column evidence and visual reading order attached, see
/// [`page_layout_with_analysis`]. `pages` is the `pages=` selection:
/// `None` = the whole document in page order; `Some` is normalized here
/// with `markdown_pages`' exact rule and error strings
/// ([`normalize_selection`] / [`validate_selection_range`]), and the
/// output is parallel to the NORMALIZED selection, every entry carrying
/// its `page_index`. One open, per-page frame, text, and image-handle reads
/// (`get_page_media_box`, `get_page_visible_box`, `get_page_rotation`,
/// `extract_spans`, `extract_text_lines`, and `page_image_handles` behind the
/// call-scoped Form XObject expansion guard; `extract_spans`/
/// `extract_text_lines` share the cached span parse, and the guard caches
/// decoded Form summaries across pages while skipping content reads on pages
/// without Form XObjects).
///
/// Failure semantics: `page_layout` propagates every error `pdf_oxide`
/// surfaces across its selected-page frame (`get_page_media_box`,
/// `get_page_visible_box`, `get_page_rotation`), text (`extract_spans`,
/// `extract_text_lines`), and image-handle (`page_image_handles`) reads, and
/// also fails closed when an unencrypted selected page or document call
/// exceeds the nested Form XObject expansion or image-handle ceilings (on
/// encrypted PDFs, the guard bounds only page-level Form `Do` and direct
/// inline or XObject image counts without decrypting Form streams; nested
/// encrypted Form-to-Form fan-out remains an upstream `pdf_oxide` residual),
/// returning `Err(PagesError::Pdf(_))` with 0-based page-index and read-stage
/// context instead of discarding errors into blank entries (for example,
/// truncated or `null` page objects, `/Count > /Kids`, missing or dangling
/// `/MediaBox` targets, unreadable indirect `/XObject` dictionary targets,
/// surfaced single-stream `/Contents` errors such as broken `/FlateDecode` or
/// non-stream targets, or over-budget Form XObject expansion). Stage labels
/// (e.g. `(media box)`, `(images)`) identify the failing read call rather than
/// pinpointing the damaged object (a broken `/Contents` stream or over-budget
/// Form XObject expansion surfaces under `images`). Failure is all-or-nothing
/// across the requested selection, while unselected pages outside `pages=` are
/// never inspected: retrying healthy pages with `pages=[i]` isolates them,
/// whereas retrying an over-budget or damaged page alone refuses identically
/// (skipping or dropping that page avoids its refusal). Valid degenerate
/// extents (`/MediaBox [0 0 0 0]`, non-positive or non-finite) short-circuit
/// to `Ok` with `geometry: None` and empty `spans`/`lines`/`images` before
/// content reads run (no frame to transform into), so content corruption on a
/// degenerate-extent page is not reported. Beyond tors's own Form XObject
/// expansion guard, `page_layout` propagates only errors that `pdf_oxide`
/// returns: failures that `pdf_oxide` silently tolerates internally (for
/// example, individual broken `/Contents` array members, element-level
/// `/MediaBox` coercion, unreadable `/CropBox` fallback to `/MediaBox`,
/// dangling or non-dictionary `/Resources`/`/Font` entries falling back to
/// defaults or empty spans, or non-budget individual `Operator::Do` XObject
/// misses) are not surfaced by the engine and still return partial or default
/// results. Honest empty outputs remain `Ok`: valid blank pages,
/// scanned/image-only pages, undefined `/Contents` indirect references (which
/// `pdf_oxide` resolves to `null` per ISO 32000-1 §7.3.9, matching
/// [`extract`]), and content streams whose bytes decode cleanly but carry
/// unparseable tokens return the page's geometry with empty `spans`/`lines`
/// (and `images` as present). Encrypted documents fail closed at the
/// [`PdfDocumentHandle::open`]
/// door check.
///
/// Vertical-writing limitation (against pdf_oxide 0.3.78; `rotation_degrees`
/// does NOT cover vertical writing): a WMode-1 run — a Type0 font whose
/// `/Encoding` CMap name ends in `-V` (`/Identity-V`; the engine reads
/// the writing mode from the FONT on Tf, `text.rs:5307-5319` ←
/// `resolve_encoding_writing_mode`, `font_dict.rs:2316-2334`, and
/// `wmode_from_predefined_cmap_name`, `font_dict.rs:355-364` — or from an
/// embedded CMap stream's `/WMode 1 def`, `cmap.rs:540-557`) reports
/// `rotation_degrees == 0.0` (the angle is the text MATRIX's alone —
/// `snap_run_rotation`, `text.rs:1949-1979` — the writing mode plays no
/// part in it) while its box is the flattened fiction at its WORST.
/// Measured: `BT /F1 24 Tf 300 700 Td <00410042> Tj ET` under
/// /Identity-V (/DW 1000) → span bbox `(300, 700, -48, 24)` — the run's
/// vertical advance (-24 pt/glyph; the spec /DW2 default `w1y = -1000`,
/// routed into the y column by `advance_text_matrix`,
/// `graphics_state.rs:449-458`, summed by the vertical branch of
/// `advance_position_for_string`, `text.rs:8084-8104`, stamped
/// width-onto-x by both flush sites, `text.rs:7290-7295`/`8900-8906`) —
/// a NEGATIVE width, the glyphs' true ink a column at `(300, 652, 24,
/// 72)`, zero overlap. The line surface is wrong the same way one level
/// up: it re-lays the glyphs over the normalized box and reports the
/// REVERSED text (`"BA"` for `"AB"`, line box `(252, 700, 48, 24)`).
/// The engine's span carries `wmode == 1`, but `wmode` is omitted from
/// this surface, so a consumer cannot see it here. On a /Rotate
/// 90/270 page the vertical run is NOT engine-premapped
/// (`page_rotation_applied` stays 0 — the mapping keys on
/// `rotation_degrees`, `document.rs:13086-13092`), so the same fiction
/// rides the forward map into the rotated frame. Consumer law: a
/// highlight box for text that may be vertical writing (CJK tategaki)
/// cannot be validated by `rotation_degrees` alone — treat
/// vertical-writing sources as outside the highlight-box guarantee
/// entirely.
///
/// Runs under [`with_depth_headroom`], like every entry point.
pub fn page_layout(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    format: &'static str,
) -> Result<Vec<PageLayoutData>, PagesError> {
    page_layout_with_max_pages(bytes, pages, password, format, None)
}

/// [`page_layout`] with a caller-level page ceiling.
///
/// The ceiling is compared against the normalized selection's length after
/// the selection resolves and strictly before the first selected page is
/// read, so an over-limit call reports the ceiling even when the first
/// selected page is damaged. `None` is [`page_layout`] exactly.
pub fn page_layout_with_max_pages(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    format: &'static str,
    max_pages: Option<usize>,
) -> Result<Vec<PageLayoutData>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)
                .map_err(PagesError::Pdf)?
                .into_counted()
                .map_err(PagesError::Pdf)?;
            page_layout_pass(&doc, page_count, pages, format, max_pages)
        },
        PagesError::Pdf,
    )
}

/// [`page_layout`] plus each page's structural column evidence and visual
/// reading order ([`AnalyzedPageLayout`]).
///
/// Same open, same `pages=` rule, same per-page reads, and the same failure
/// semantics as [`page_layout`]: the [`PageLayoutData`] inside every entry is
/// exactly what [`page_layout`] returns for that page, with `spans` and `lines`
/// in the engine's own order, so the additive analysis never disturbs the
/// `TextChar::span_index` join law. The analysis runs over the span parse the
/// layout entry was built from, so asking for it costs no second parse. Runs
/// under [`with_depth_headroom`], like every entry point.
pub fn page_layout_with_analysis(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    format: &'static str,
) -> Result<Vec<AnalyzedPageLayout>, PagesError> {
    page_layout_with_analysis_and_max_pages(bytes, pages, password, format, None)
}

/// [`page_layout_with_analysis`] with a caller-level page ceiling, charged
/// exactly as [`page_layout_with_max_pages`] charges it: the two variants
/// answer the same pages over the same budget ceiling.
pub fn page_layout_with_analysis_and_max_pages(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    format: &'static str,
    max_pages: Option<usize>,
) -> Result<Vec<AnalyzedPageLayout>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)
                .map_err(PagesError::Pdf)?
                .into_counted()
                .map_err(PagesError::Pdf)?;
            page_layout_analysis_pass(&doc, page_count, pages, format, max_pages)
        },
        PagesError::Pdf,
    )
}

/// Shared open-document pass for [`page_layout_with_max_pages`] and
/// [`PdfDocumentHandle::page_layout`]. Callers own parser-stack containment
/// ([`with_depth_headroom`]) and pass the already checked `page_count`.
fn page_layout_pass(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
    format: &str,
    max_pages: Option<usize>,
) -> Result<Vec<PageLayoutData>, PagesError> {
    page_layout_fold(
        doc,
        page_count,
        pages,
        max_pages,
        |doc, page, form_guard| page_layout_one(doc, page, format, form_guard),
    )
}

/// Shared open-document pass for [`page_layout_with_analysis_and_max_pages`] and
/// [`PdfDocumentHandle::page_layout_with_analysis`]. Callers own parser-stack
/// containment ([`with_depth_headroom`]) and pass the already checked
/// `page_count`.
fn page_layout_analysis_pass(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
    format: &str,
    max_pages: Option<usize>,
) -> Result<Vec<AnalyzedPageLayout>, PagesError> {
    page_layout_fold(
        doc,
        page_count,
        pages,
        max_pages,
        |doc, page, form_guard| analyzed_page_layout_one(doc, page, format, form_guard),
    )
}

/// The spine both `page_layout` variants share: selection resolution against
/// the already checked `page_count` ([`resolve_selection_for_count`], so the
/// error strings are byte-identical across all surfaces), the caller-level
/// ceiling, one document-scoped [`DocumentFormGuard`], and the per-page reader
/// folded over it. Keeping the two variants on one spine is what stops their
/// `pages=` rule, their ceiling, and their error framing from drifting apart.
fn page_layout_fold<T>(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
    max_pages: Option<usize>,
    one_page: impl Fn(&PdfDocument, usize, &mut DocumentFormGuard) -> Result<T, PdfError>,
) -> Result<Vec<T>, PagesError> {
    let selected = resolve_selection_for_count(page_count, pages)?;
    // Before the first page is read, so an over-limit call never pays for
    // content it will refuse.
    enforce_extraction_count(selected.len(), max_pages)?;
    let mut form_guard = DocumentFormGuard::new();
    selected
        .iter()
        .map(|&page| one_page(doc, page, &mut form_guard))
        .collect::<Result<Vec<_>, _>>()
        .map_err(PagesError::Pdf)
}

/// Per-entry `None` shape for a valid page whose declared extent is
/// degenerate (non-positive or non-finite, e.g. `/MediaBox [0 0 0 0]`):
/// geometry `None` (no frame — the render space is defined by the box) with
/// empty spans/lines/images, the entry's `page_index` still carried.
fn empty_entry(page: usize, format: &str) -> PageLayoutData {
    PageLayoutData {
        page_index: page,
        format: format.to_string(),
        geometry: None,
        spans: Vec::new(),
        lines: Vec::new(),
        images: Vec::new(),
    }
}

/// Attach 0-based page-index and stage context to a per-page `page_layout`
/// error while preserving `Io`, `EncryptedPdf`, and `Decode`/`InvalidPdf`
/// without duplicating variant display or `PDF page {page}` prefixes.
fn page_layout_error(page: usize, stage: &str, err: PdfError) -> PdfError {
    let page_prefix = format!("PDF page {page} ");
    match err {
        PdfError::Io(io) => PdfError::Io(io),
        PdfError::EncryptedPdf => PdfError::EncryptedPdf,
        PdfError::InvalidPdf(msg) => {
            let detail = msg.strip_prefix(&page_prefix).unwrap_or(msg.as_str());
            PdfError::InvalidPdf(format!("page {page} ({stage}): {detail}"))
        }
        PdfError::Decode(msg) => PdfError::Decode(format!("page {page} ({stage}): {msg}")),
        other => PdfError::InvalidPdf(format!("page {page} ({stage}): {other}")),
    }
}

/// One page's layout read: the render frame, the assembled entry, and the
/// engine's span parse the entry was built from.
///
/// The raw spans are kept so [`page_layout_with_analysis`] runs the detector
/// over the very parse the entry was built from; [`page_layout`] simply drops
/// them.
struct PageLayoutRead {
    /// The page's render frame, `None` on a page whose declared extent is
    /// degenerate (there is no render space to transform into).
    frame: Option<RenderFrame>,
    /// The page's layout entry.
    data: PageLayoutData,
    /// The engine's spans in engine order, empty on a degenerate page.
    spans: Vec<pdf_oxide::layout::TextSpan>,
}

/// One page's layout ([`page_layout`]'s read): the box reads feed both the
/// `PageBox` build and the transform (fetched ONCE — `PageBox` deliberately
/// does not carry the visible-box origin). Frame and content-read errors
/// surfaced by `pdf_oxide` fail closed with page-index and stage context; a
/// valid page declaring a degenerate extent short-circuits to [`empty_entry`]
/// before content reads run.
fn read_page_layout(
    doc: &PdfDocument,
    page: usize,
    format: &str,
    form_guard: &mut DocumentFormGuard,
) -> Result<PageLayoutRead, PdfError> {
    let Some(frame) = RenderFrame::read(doc, page)? else {
        // A valid page declaring a non-positive/non-finite extent:
        // undeclarable — and the transform's frame with it.
        return Ok(PageLayoutRead {
            frame: None,
            data: empty_entry(page, format),
            spans: Vec::new(),
        });
    };

    // Spans. Engine-premapped ones inverse-map through the engine's
    // MediaBox-relative transform back to raw first; everything then rides the
    // one forward rule. Errors returned by `extract_spans` propagate;
    // `pdf_oxide 0.3.78` still tolerates certain decode errors and unparseable
    // content-stream tokens by returning empty spans.
    let spanned = doc
        .extract_spans(page)
        .map_err(|err| page_layout_error(page, "spans", err))?;
    let spans: Vec<LayoutSpan> = spanned
        .iter()
        .map(|span| LayoutSpan {
            text: span.text.clone(),
            bbox: frame.span_bbox(span),
            font_size: span.font_size,
            font_name: span.font_name.clone(),
            is_bold: span.font_weight.is_bold(),
            is_italic: span.is_italic,
            rotation_degrees: span.rotation_degrees,
            is_artifact: span.artifact_type.is_some(),
        })
        .collect();

    // Lines (words nested): the engine's own clustering over the cached span
    // parse. A line's words never mix frames (the engine emits each rotated run
    // as its own line), so the line's box is mapped-ness uniform; each word and
    // the line box take the same unmap→forward path as the spans. The line's
    // text is untouched (boxes transform; text never does) — the join law
    // survives by construction.
    let lines = doc
        .extract_text_lines(page)
        .map_err(|err| page_layout_error(page, "lines", err))?
        .iter()
        .map(|line| {
            let mapped = frame.line_mapped(&line.words);
            let map = |b: (f32, f32, f32, f32)| {
                let raw = if mapped {
                    unmap_engine_box(b, frame.media, frame.rotation)
                } else {
                    b
                };
                frame.bbox(raw)
            };
            LayoutLine {
                text: line.text.clone(),
                bbox: map((line.bbox.x, line.bbox.y, line.bbox.width, line.bbox.height)),
                words: line
                    .words
                    .iter()
                    .map(|word| LayoutWord {
                        text: word.text.clone(),
                        bbox: map((word.bbox.x, word.bbox.y, word.bbox.width, word.bbox.height)),
                    })
                    .collect(),
            }
        })
        .collect();

    // Images: handles ONLY (never extract_images), ALWAYS raw user space (the
    // engine never /Rotate-maps them), so the forward rule applies directly.
    // Errors returned by `page_image_handles` (including unreadable indirect
    // `/XObject` dictionary targets, surfaced content-stream reads, and
    // over-budget Form XObject expansion) propagate; `pdf_oxide` still
    // tolerates non-budget individual `Operator::Do` target misses and
    // unparseable tokens.
    let images = form_guard
        .page_image_handles(doc, page)
        .map_err(|err| page_layout_error(page, "images", err))?
        .iter()
        .map(|handle| LayoutImage {
            bbox: frame.bbox((
                handle.bbox.x,
                handle.bbox.y,
                handle.bbox.width,
                handle.bbox.height,
            )),
            width_px: handle.width,
            height_px: handle.height,
            rotation_degrees: handle.rotation_degrees,
            // The engine counts images painted on one page; u32 is far beyond
            // any real content stream's operator count, and the clamp beats a
            // wrong page-local identity if the impossible happens.
            paint_order: u32::try_from(handle.paint_order).unwrap_or(u32::MAX),
        })
        .collect();

    Ok(PageLayoutRead {
        frame: Some(frame),
        data: PageLayoutData {
            page_index: page,
            format: format.to_string(),
            geometry: Some(frame.geometry),
            spans,
            lines,
            images,
        },
        spans: spanned,
    })
}

/// One page's layout entry ([`page_layout`]'s per-page step): the read above,
/// with the analysis dropped.
fn page_layout_one(
    doc: &PdfDocument,
    page: usize,
    format: &str,
    form_guard: &mut DocumentFormGuard,
) -> Result<PageLayoutData, PdfError> {
    Ok(read_page_layout(doc, page, format, form_guard)?.data)
}

/// One page's layout with its column analysis
/// ([`page_layout_with_analysis`]'s per-page step): the same single read, with
/// the detector run over the same span parse and the same render frame the
/// layout entry came from.
fn analyzed_page_layout_one(
    doc: &PdfDocument,
    page: usize,
    format: &str,
    form_guard: &mut DocumentFormGuard,
) -> Result<AnalyzedPageLayout, PdfError> {
    let read = read_page_layout(doc, page, format, form_guard)?;
    let analysis = read
        .frame
        .and_then(|frame| analyze_spans(&frame, &read.spans));
    let (columns, visual_order) = match analysis {
        Some(analysis) => (Some(analysis.columns), Some(analysis.visual_order)),
        None => (None, None),
    };
    Ok(AnalyzedPageLayout {
        layout: read.data,
        columns,
        visual_order,
    })
}

// --- page_tables (frame-coherence gate, cell-box regimes, refused marker) ---

/// The table-primitive cap: `page_tables` counts the page's
/// `is_table_primitive()` paths and skips detection above this many — the
/// markdown lane's own `MAX_TABLE_EDGES` (document.rs:21549), the O(H×V)
/// intersection sweep's documented bail-out that public `extract_tables`
/// does NOT inherit. The cap makes this surface's worst case the engine's
/// documented one: one path walk, no O(E²) sweep. A skipped page returns
/// the refused entry (`tables_refused: true`) — at rotation 0 that
/// combination indicates the cap (or unreadable path input), nowhere else.
const MAX_TABLE_PRIMITIVES: usize = 1500;

/// One `page_tables` cell: the engine's cell text, its render-space box
/// ([`Cell`]'s regime is per-branch — see the field doc), and the merge
/// spans. `is_header` is deliberately omitted (every engine constructor
/// writes it equal to [`Row`]'s, so it carries no information [`Row`].
/// `is_header` does not); so are `mcids` and the synthesized `spans`.
#[derive(Clone, Debug, PartialEq)]
pub struct Cell {
    /// The cell's text (the engine's cell text verbatim; an empty cell is
    /// `""`).
    pub text: String,
    /// The cell's box in the page's DECLARED RENDER SPACE (see
    /// [`map_box_forward`]) — `(x, y, w, h)`, y-up. Its regime is the
    /// engine's, per branch: an intersection-branch cell's box is the
    /// RULING rectangle (always `Some`, empty cells included); the
    /// cluster/band/text branches take member-span unions (`None` when
    /// empty); a vertical merge pads merged rows with `bbox: None` cells
    /// inside an otherwise ruling-rect table. Not observable from the
    /// return value, kept asymmetric on purpose (normalizing either way
    /// invents geometry or discards it). GEOMETRY, not ownership: an empty
    /// cell's box is grid geometry, not a claim on the text inside it, and
    /// may lie OUTSIDE the page box (ruling lines are not crop-filtered —
    /// the unclipped law; the TEXT side is, so a grid can also lose enough
    /// cells to vanish entirely).
    pub bbox: Option<(f32, f32, f32, f32)>,
    /// The column span (the engine's; 1 unless a merge covers this cell).
    pub colspan: u32,
    /// The row span (the engine's; 1 unless a merge covers this cell).
    pub rowspan: u32,
}

/// One `page_tables` row: the row's cells and the engine's own header
/// verdict (boldness/font-size heuristics on the text/cluster branches;
/// ALWAYS false on the intersection branch — the pinned engine
/// limitation).
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// The row's cells, grid order. `len` may be LESS than the table's
    /// `col_count` when a colspan/rowspan merge covers cells (the
    /// cluster-branch merge — the intersection branch always emits
    /// exactly `col_count`); a consumer lays cells out by walking
    /// `colspan`, never by `cells[i]`-as-column-i.
    pub cells: Vec<Cell>,
    /// Whether the engine judged this row a header row.
    pub is_header: bool,
}

/// One `page_tables` table: the engine's detected grid.
#[derive(Clone, Debug, PartialEq)]
pub struct TableEntry {
    /// The grid's rows, the engine's order (branch-deterministic, never
    /// re-sorted here: a vertical merge emits its merged groups
    /// bottom-group-first, the cluster path top-first — both pinned).
    pub rows: Vec<Row>,
    /// Whether the engine found a header section (the intersection branch
    /// never sets it — always false there, a documented limitation).
    pub has_header: bool,
    /// The engine's grid column count. Rows may be shorter under merges
    /// (see [`Row::cells`]).
    pub col_count: usize,
    /// The table's box in render space — the ENGINE's own union (cell boxes
    /// on the intersection branch, member spans on the cluster/band/text
    /// branches, cluster line-extent × row-extent on the cluster grid, the
    /// two prior boxes after a vertical merge), pinned by goldens, never
    /// re-derived from the cells here. `Some` on every table the engine
    /// returns (the `min_table_cells ≥ 4` gate guarantees filled cells);
    /// `None` is retained only for engine parity and is not reachable
    /// today. NOT the table's ink extent: it includes empty grid cells and
    /// can lie outside the page box.
    pub bbox: Option<(f32, f32, f32, f32)>,
}

/// One `page_tables` entry: the page's geometry (the same [`PageBox`]
/// `page_geometry`/`page_layout` serve), plus the page's detected tables
/// with per-cell boxes in the same render space. Output is parallel to the
/// normalized `pages=` selection, and every entry carries `page_index`
/// (normalization reorders; the caller maps back by it).
#[derive(Clone, Debug, PartialEq)]
pub struct PageTablesData {
    /// The 0-based page this entry describes.
    pub page_index: usize,
    /// The resolved format's vocabulary name (`resolved_name` spelling —
    /// the same string `page_layout` stamps). Provenance carried ON the
    /// entry: the format — not the entry's shape — tells you why `tables`
    /// may be empty. On an OFFICE row `tables: []` is the per-format
    /// capability statement (tables are PDF-only: the engine IR's tables
    /// carry no coordinates), so there `format` marks "unsupported here",
    /// not "no tables" — and `tables_refused` stays false (not a per-page
    /// content judgment). On the pdf lane `tables: []` with
    /// `tables_refused: false` means "no tables / table extraction failed
    /// after a readable path walk" (deliberately indistinguishable by design
    /// on this surface), and
    /// `tables_refused: true` means THIS SURFACE declined a
    /// page whose inputs indicate possible table content.
    pub format: String,
    /// The page's declared render box (the `page_geometry` entry): `None`
    /// where the page's box cannot be read or declares no positive extent
    /// — then `tables` is empty too (no frame to map into).
    pub geometry: Option<PageBox>,
    /// The page's detected tables (the spatial detector's answer — see the
    /// divergence note on [`page_tables`]).
    pub tables: Vec<TableEntry>,
    /// Refusal marker: TRUE iff this surface deliberately declined to serve
    /// a page whose inputs indicate possible table content — the
    /// frame-incoherent `/Rotate` classes, the table-primitive edge cap, or
    /// an UNREADABLE path walk (fail-closed: no decision from an input that
    /// could not be read). Reading rule: `true` at rotation 0 → the edge cap
    /// or unreadable path input; with a non-zero rotation, `true` means frame
    /// incoherence or an unreadable path walk. FALSE for no-tables pages,
    /// for table-extraction failures after a readable path walk (unknowable —
    /// stays indistinguishable from no-tables by design), and on office rows (their marker is
    /// `format`).
    pub tables_refused: bool,
}

/// The frame-coherence gate's verdict for one page: which frame the engine's
/// table boxes are in (and so how they map forward), or that the page's
/// inputs are frame-INCOHERENT and the surface refuses. Computable from
/// public API only: the page's rotation, whether any path is a table
/// primitive (`has_rulings`), the spans' `page_rotation_applied` flags
/// (`any_mapped`/`all_mapped` — the engine-mapping flag, NOT
/// `rotation_degrees`, which is content rotation), and whether the path
/// WALK itself failed (`paths_error` — fail-closed: no decision from an
/// input that could not be read). Any combination not known to be coherent
/// is refused fail-closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Frame {
    /// The engine's table boxes are raw user space: [`map_box_forward`]
    /// directly (identity at rotation 0).
    Raw,
    /// The engine's table boxes are its own page-rotation mapping (the
    /// span union branches; a pathless page): [`unmap_engine_box`] first,
    /// then [`map_box_forward`] — page_layout's span treatment exactly.
    Mapped,
    /// Frame-incoherent inputs (the detector would compare text in one
    /// frame against rulings in another): refuse — `tables: []`,
    /// `tables_refused: true`.
    Incoherent,
}

/// Resolve the frame-coherence verdict. `span_mappedness` supplies the
/// spans' `(any_mapped, all_mapped)` pair and is called ONLY when the verdict
/// can depend on it — a non-zero rotation with a readable path walk — so
/// rotation-0 and paths-error pages skip the span parse entirely.
fn table_frame_gate(
    rotation: i32,
    has_rulings: bool,
    paths_error: bool,
    span_mappedness: impl FnOnce() -> (bool, bool),
) -> Frame {
    // Unreadable-input refusal FIRST (fail-closed): a failed path walk
    // feeds the gate no ruling bit at all — collapsing it into "no rulings"
    // (`unwrap_or_default`) would serve a 90/270 page with all-mapped spans
    // as Mapped even though the detector's path input may have been raw: the
    // exact disagreement the gate exists to refuse. No decision from an
    // input that could not be read.
    if paths_error {
        return Frame::Incoherent;
    }
    match rotation {
        // 0: the engine maps nothing and the forward rule is the identity;
        // every page at 0 is coherent by construction (any content, raw).
        0 => Frame::Raw,
        _ => {
            let (any_mapped, all_mapped) = span_mappedness();
            if any_mapped {
                // Mapped spans present. Coherent only when the page is
                // PATHLESS (no rulings) and EVERY span is mapped: then the
                // detector's whole input is in the engine's mapped frame and
                // the unmap→forward round trip is exact. With rulings the
                // frames disagree (the measured 180 ruled/symmetric and
                // 90/270 sideways-ruled failures); with a MIX of mapped and
                // raw spans the detector compares two text frames — all
                // refused (fail-closed: these are the unlisted combinations).
                if !has_rulings && all_mapped {
                    Frame::Mapped
                } else {
                    Frame::Incoherent
                }
            } else {
                // No mapped spans: the detector's text input is raw, and so
                // are the paths (paths are never page-rotation-mapped) — raw
                // throughout, forward-map exactly. (At 90/270 this is the
                // upright-text page, ruled or not; at 180 no spans survive
                // unmapped — the engine maps ALL of them — so this arm sees
                // only spanless 180 pages, which carry no table either way.)
                Frame::Raw
            }
        }
    }
}

/// The tables probe: one open, and per requested page the page's geometry
/// plus its detected tables with per-cell boxes in the page's declared
/// render space ([`PageTablesData`]). `pages` is the `pages=` selection:
/// `None` = the whole document in page order; `Some` is normalized here
/// with `markdown_pages`' exact rule and error strings
/// ([`normalize_selection`] / [`validate_selection_range`]), and the
/// output is parallel to the NORMALIZED selection, every entry carrying
/// its `page_index`.
///
/// The per-page pipeline: the page box reads ONCE via the canonical
/// [`read_page_frame`] (media, visible, rotation — the same triple
/// [`page_geometry`] folds); ONE `extract_paths` walk serves both the
/// primitive-cap count and the `has_rulings` gate input; one `extract_spans`
/// walk serves the gate's mappedness inputs, skipped entirely on rotation-0
/// and unreadable-path pages whose gate arms settle without mappedness; the
/// engine's `extract_tables` (spatial detector, default config) runs only
/// when the gate serves and the cap does not bite. Any `extract_tables` error
/// (a content-stream failure upstream of it included) is the content-read
/// policy, never an error: `tables: []`,
/// geometry intact (`unwrap_or_default`), deliberately indistinguishable
/// from a no-tables page. `extract_spans` failures poison nothing either:
/// they read as empty inputs (the frame gate then serves a no-tables page).
///
/// The frame-coherence gate (fail-closed default): the
/// detector's inputs live in two frames — text spans inherit the engine's
/// page-rotation mapping, paths never get it — and the detector compares
/// them in BOTH frames' disagreement regimes, where it misassigns or
/// loses the table (a ruled 2×2 on `/Rotate 180` is not detected at all;
/// a 180-symmetric grid comes back with every cell's text 180°-swapped;
/// sideways text under rulings misassigns). Three classes are coherent
/// and served exactly — rotation 0 (any content); 90/270 with NO
/// engine-mapped span (upright text; raw throughout); and a PATHLESS page
/// whose every span is engine-mapped (text-only tables;
/// `unmap_engine_box` → [`map_box_forward`], `page_layout`'s span
/// treatment) — every other combination refuses: `tables: []`,
/// `tables_refused: true`, geometry intact. Reading rule: at rotation 0,
/// `tables_refused` is the primitive cap or an unreadable path walk; with a
/// non-zero rotation it is frame incoherence or an unreadable path walk
/// (fail-closed: a failed `extract_paths` refuses the page
/// rather than deciding "no rulings" from an input it could not read).
///
/// Markdown divergence: this surface builds on the PUBLIC `extract_tables`
/// — spatial-only, unconsolidated. `to_markdown` renders tables through a
/// different, private pipeline (structure-tree-first for tagged PDFs,
/// fragment consolidation, the RTL decline guard, the edge cap, the
/// relaxed wide-table retry), so the TABLE SET can differ on any PDF:
/// `page_tables` is the spatial detector's answer, `to_markdown` renders a
/// different table set. Double-reporting: `page_layout` serves
/// `extract_spans`, which returns table members — content inside a
/// detected table's area may appear in BOTH surfaces; neither de-dups the
/// other, there is no identity join, and cell bboxes must NOT be used to
/// subtract from `page_layout` (an empty intersection cell's box is grid
/// geometry, not ownership).
///
/// Zero pages: an empty vec. Encrypted documents fail closed at the
/// [`PdfDocumentHandle::open`] door check (order: open → page_count →
/// normalize/validate, so
/// an encrypted document with a malformed selection answers the encryption
/// refusal). Full validation order is TWO-TIER: the BINDING parses the
/// `pages=` shape under the GIL before the detach (an empty selection, a
/// negative index, a non-index type — `parse_pages` refusals), so those
/// precede the door; the door precedes the core's range validation. Runs
/// under [`with_depth_headroom`], like every entry point.
pub fn page_tables(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    format: &'static str,
) -> Result<Vec<PageTablesData>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)
                .map_err(PagesError::Pdf)?
                .into_counted()
                .map_err(PagesError::Pdf)?;
            page_tables_pass(&doc, page_count, pages, format)
        },
        PagesError::Pdf,
    )
}

/// Shared open-document pass for [`page_tables`] and
/// [`PdfDocumentHandle::page_tables`]: resolves `pages` against the already
/// checked `page_count` ([`resolve_selection_for_count`]) and folds each
/// selected page. Callers own parser-stack containment
/// ([`with_depth_headroom`]).
fn page_tables_pass(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
    format: &str,
) -> Result<Vec<PageTablesData>, PagesError> {
    let selected = resolve_selection_for_count(page_count, pages)?;
    Ok(selected
        .iter()
        .map(|&page| page_tables_one(doc, page, format))
        .collect())
}

/// The per-entry `None`-geometry shape, [`empty_entry`]'s tables twin:
/// geometry `None` (no frame — the render space is defined by the box) with
/// no tables, the entry's `page_index` still carried, `tables_refused`
/// false (the empty-entry law; a PDF-only reachable state).
fn empty_tables_entry(page: usize, format: &str) -> PageTablesData {
    PageTablesData {
        page_index: page,
        format: format.to_string(),
        geometry: None,
        tables: Vec::new(),
        tables_refused: false,
    }
}

/// One page's tables ([`page_tables_pass`]'s per-page step): the box reads
/// feed both the `PageBox` build and the transform (fetched ONCE —
/// page_layout's law); the primitive count and the mappedness inputs feed
/// the gate; the engine's tables map through the ONE forward rule in the
/// gate's frame.
fn page_tables_one(doc: &PdfDocument, page: usize, format: &str) -> PageTablesData {
    // The frame: any error or degenerate extent here (the page's own
    // get_page walk included) is the per-entry None rule — geometry None, no
    // frame, so the content has no render space to be mapped into and no
    // tables are served (the empty-entry law).
    let Some(RenderFrame {
        media,
        visible,
        rotation,
        geometry,
    }) = read_page_frame(doc, page).ok().flatten()
    else {
        return empty_tables_entry(page, format);
    };

    // ONE path walk for both gate inputs: the table primitives' count IS
    // the has_rulings bit (0 = none). A path-walk FAILURE is tracked (the
    // Err): the gate refuses the page fail-closed (no decision from an
    // input that could not be read; collapsing a failed walk into "no
    // rulings" via unwrap_or_default could serve a Mapped page whose path
    // input was unread). `tables_refused: true` reports the refusal (see
    // the field's reading rule).
    let paths = doc.extract_paths(page);
    let paths_error = paths.is_err();
    let primitives = paths
        .unwrap_or_default()
        .iter()
        .filter(|p| p.is_table_primitive())
        .count();
    let has_rulings = primitives > 0;

    // Table-primitive cap: above the markdown lane's MAX_TABLE_EDGES the
    // surface skips detection — the refused entry, geometry intact
    // (rotation 0 distinguishes the cap from frame refusals).
    if primitives > MAX_TABLE_PRIMITIVES {
        return PageTablesData {
            page_index: page,
            format: format.to_string(),
            geometry: Some(geometry),
            tables: Vec::new(),
            tables_refused: true,
        };
    }

    // Frame-coherence gate (fail-closed default). The mappedness closure runs
    // only when the gate can use it (a readable path walk and a non-zero
    // rotation): rotation-0 and paths-error pages skip `extract_spans`. Inside
    // it, `page_rotation_applied == rotation` is the mapped bit — NOT
    // `rotation_degrees`, which is content rotation. A span-parse failure
    // reads as no spans (none mapped — the gate then serves a page the engine
    // will find no tables on, the same empty shape).
    let frame = table_frame_gate(rotation, has_rulings, paths_error, || {
        let spans = doc.extract_spans(page).unwrap_or_default();
        let mut any_mapped = false;
        let mut all_mapped = true;
        for span in &spans {
            let mapped = span.page_rotation_applied == rotation;
            any_mapped |= mapped;
            all_mapped &= mapped;
        }
        (any_mapped, all_mapped)
    });
    if frame == Frame::Incoherent {
        return PageTablesData {
            page_index: page,
            format: format.to_string(),
            geometry: Some(geometry),
            tables: Vec::new(),
            tables_refused: true,
        };
    }

    // The engine's tables, in the gate's frame. ANY extract_tables error
    // follows the content-read policy: empty, geometry intact, never
    // raised — the common failure shape is the same `tables: []`.
    let tables = doc
        .extract_tables(page)
        .unwrap_or_default()
        .iter()
        .map(|table| {
            let map = |b: Option<pdf_oxide::geometry::Rect>| {
                b.map(|rect| {
                    let box_ = (rect.x, rect.y, rect.width, rect.height);
                    // The engine pre-mapped these boxes: inverse-map about
                    // the MediaBox first (page_layout's span treatment),
                    // then the one forward rule. (Frame::Incoherent never
                    // reaches here — the gate refused above.)
                    let raw = if frame == Frame::Mapped {
                        unmap_engine_box(box_, media, rotation)
                    } else {
                        box_
                    };
                    map_box_forward(raw, visible, rotation)
                })
            };
            TableEntry {
                bbox: map(table.bbox),
                rows: table
                    .rows
                    .iter()
                    .map(|row| Row {
                        cells: row
                            .cells
                            .iter()
                            .map(|cell| Cell {
                                text: cell.text.clone(),
                                bbox: map(cell.bbox),
                                colspan: cell.colspan,
                                rowspan: cell.rowspan,
                            })
                            .collect(),
                        is_header: row.is_header,
                    })
                    .collect(),
                has_header: table.has_header,
                col_count: table.col_count,
            }
        })
        .collect();

    PageTablesData {
        page_index: page,
        format: format.to_string(),
        geometry: Some(geometry),
        tables,
        tables_refused: false,
    }
}

// --- page_images (image bytes behind handles, byte-source rules, caps) -------

/// The per-image decode ceiling: 256 MiB, matching the engine's own
/// flate/unpack/Indexed per-stream ceiling — the cap the engine would
/// enforce, enforced here as ARITHMETIC before the labour, as a typed
/// entry instead of an error string. Overridable per call
/// ([`page_images`]'s `max_image_bytes=`); a caller raising it past the
/// engine's env-read `PDF_OXIDE_MAX_DECOMPRESS_MB` knob (flate/unpack/
/// Indexed) merely moves the refusal into the engine's own error — the
/// docstring says so.
///
/// The cap binds on ACTUAL bytes: the chain-aware estimate is the
/// advisory pre-labour check, and the same cap re-runs on the decode's
/// real output immediately after the decode, before the bytes enter the
/// payload (the under-estimate class: a Flate→DCT chain's container is
/// the INFLATED stream, not the stored bytes — [`decode_estimate`]).
pub const DEFAULT_MAX_IMAGE_BYTES: u64 = 256 * 1024 * 1024;

/// The per-call cumulative decode ceiling: 512 MiB, matching the family's
/// `OXIDE_MAX_TOTAL_DECOMPRESSED` / `MAX_INPUT_READ` number. The budget
/// is checked at decode time — each image's ESTIMATE before its decode,
/// each ACTUAL after it — and the refusal is the typed SizeCap, never a
/// truncation (a truncated image is a wrong image with no marker). The
/// honest bound of what that buys: an under-estimated chain (an
/// inflation the estimate did not see) can push the call past budget by
/// at most one image's inflation — that image is refused (scope `Call`,
/// the actual counted), entries already served stand.
pub const MAX_CALL_IMAGE_BYTES: u64 = 512 * 1024 * 1024;

/// The container byte's format: a `Container` arm names what a
/// downstream tool receives. `Jpeg` — the DCT passthrough (a real JPEG
/// file, decryption applied); `Jp2` — a bare JPX stream whose bytes open
/// with the 12-byte JP2 signature box; `J2kCodestream` — a bare JPX
/// stream that opens with the SOC marker instead (a raw codestream, no
/// JP2 container boxes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainerFormat {
    /// The DCT container passthrough (the engine's `ImageData::Jpeg`).
    Jpeg,
    /// A bare JPX stream that begins with the JP2 signature box
    /// (`00 00 00 0C 6A 50 20 20 0D 0A 87 0A`) — a JP2 file.
    Jp2,
    /// A bare JPX stream that begins with the SOC marker (`FF 4F`) — a
    /// bare JPEG 2000 codestream.
    J2kCodestream,
}

/// Which side refused: the one image (its own chain's estimate over the
/// per-image cap) or the call (the cumulative budget the image would
/// push past).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapScope {
    /// The image's own estimate exceeds the per-image ceiling.
    Image,
    /// Serving this image would push the call's cumulative total past
    /// the per-call budget.
    Call,
}

/// The typed decode failure (`ImageBytes::Error`'s payload): the engine's
/// decode() failure (`Decode`), a filter this build cannot decode
/// (`Unsupported` — retrying cannot fix it), or this seam's own
/// ceiling refusing (`SizeCap` — with the limit and needed counts so a
/// caller can act on it).
#[derive(Clone, Debug, PartialEq)]
pub enum ImageDataError {
    /// The engine's decode() failed. The payload is the error's Display —
    /// the same string a `PagesError::Pdf` would carry.
    Decode(String),
    /// A filter this build cannot decode (the shipped wheel: JBIG2/JPX,
    /// feature-gated). The payload is the engine's own feature-naming
    /// string verbatim, or the composed refusal for an encrypted image
    /// whose container cannot be served.
    Unsupported(String),
    /// The seam's ceiling refused. `limit_bytes` is the ceiling that
    /// fired (`Image`: the per-image cap — the default
    /// [`DEFAULT_MAX_IMAGE_BYTES`] or the `max_image_bytes=` override;
    /// `Call`: [`MAX_CALL_IMAGE_BYTES`]); `needed_bytes` is the byte
    /// count that exceeded it. The caps bind on ACTUAL bytes, checked
    /// twice: `needed_bytes` is this image's chain-aware ESTIMATE when
    /// the pre-labour check fired, or the decode's ACTUAL output size
    /// when the post-decode check fired (an under-estimated chain — a
    /// Flate→DCT container's inflated stream — is caught there). For
    /// `Call`, the cumulative total (`spent` + this image's estimate or
    /// actual). A saturated estimate arithmetic reports `u64::MAX` (the
    /// true product does not fit u64; no cap admits it).
    SizeCap {
        /// Which ceiling fired.
        scope: CapScope,
        /// The ceiling, in bytes.
        limit_bytes: u64,
        /// The bytes the work needed (`Image`: this image's estimate or
        /// actual; `Call`: the spent total plus this image's estimate or
        /// actual).
        needed_bytes: u64,
    },
}

/// One `page_images` entry's opt-in decode result — the ALWAYS-PRESENT
/// four-arm sum: `NotRequested` (no decode asked, or a
/// containers-only selection that this image's filter chain does not
/// end in — the entry's `filters` say which), `Container` (the engine's
/// container passthrough, decryption included), `Raw` (decoded samples
/// that describe themselves), or `Error` (a typed refusal: decode,
/// unsupported, or size cap). Replaces `Option<Result<..>>`, whose
/// `None` would mean both "not requested" and "requested but not a
/// container" — two different facts, one value.
#[derive(Clone, Debug, PartialEq)]
pub enum ImageBytes {
    /// No bytes: no decode was requested, or a containers-only selection
    /// left this image out (its `filters` do not end in a standalone
    /// container format). Nothing was decoded for this entry.
    NotRequested,
    /// The container bytes: the engine's decode() passthrough — the
    /// file's bytes after the other filters are removed and DECRYPTION
    /// is applied (the engine's `ImageData::Jpeg` for any chain with a
    /// DCT filter; sniffed stream bytes for a bare JPX chain).
    /// NEVER `raw_compressed_bytes()` for a DCT image: on an
    /// unlocked encrypted PDF that returns CIPHERTEXT (measured: RC4-40,
    /// 301 bytes `c6 da e1 b8 …` vs decode()'s `ff d8 ff e0 …`), and
    /// there is no public per-stream decrypt entry point
    /// (`decode_stream_with_encryption` is `pub(crate)`). A bare JPX
    /// chain is the one carve-out: its container bytes come from
    /// `raw_compressed_bytes()` ONLY when they cannot be ciphertext —
    /// the image is inline (its bytes ride the already-decrypted content
    /// stream) or the document is unencrypted.
    Container {
        /// The container file's bytes (a valid file for a downstream
        /// tool; no re-encode, no pixel decode).
        bytes: Vec<u8>,
        /// What the bytes are ([`ContainerFormat`]).
        container: ContainerFormat,
    },
    /// Decoded samples (the engine's `ImageData::Raw`). The payload
    /// describes ITSELF: the engine's JPX path (a `rendering`-build
    /// arm) can return fewer samples than the dictionary advertises, and
    /// the Indexed→RGB expansion, the 16→8 reduction and the sub-byte
    /// unpack all rewrite the buffer — so `width_px`/`height_px` are the
    /// DECODED image's own dims, `components`/`bits_per_component` the
    /// buffer's true stride, and the entry's dictionary dims
    /// (`width_px`/`height_px`/`bits_per_component` on the
    /// [`PageImageEntry`]) stay the DICTIONARY's — a consumer
    /// computing a stride reads the payload's fields, never the entry's.
    Raw {
        /// The sample bytes.
        pixels: Vec<u8>,
        /// The decoded image's width (the dictionary's on every
        /// reachable path of this build).
        width_px: u32,
        /// The decoded image's height (as above).
        height_px: u32,
        /// The buffer's component count (the resolved color space's;
        /// the Indexed case names the base's — the expansion's stride.
        /// The engine's `DeviceN` answer is its parser's flat 4 even
        /// when the real ink count differs — the buffer LENGTH is the
        /// truth there).
        components: u8,
        /// The buffer's bits per component: 8 whenever a transform
        /// (sub-byte unpack, /Decode fold, 16→8 reduction) rewrote the
        /// samples; the dictionary's own value when the buffer stayed
        /// packed (CCITT, Lab, a space whose component count is not
        /// 1/3/4).
        bits_per_component: u8,
        /// The engine's display tag for the buffer (`RGB`/`Grayscale`/
        /// `CMYK`) — a 1/3/4-byte tag that can disagree with the actual
        /// stride (Lab → `RGB` over Lab samples; `ICCBased(2)` → `RGB`
        /// over a packed 2-component buffer): `components` and
        /// `bits_per_component` are the honest stride.
        pixel_format: PixelFormat,
        /// Whether the samples are still the values the image
        /// dictionary's own entries are expressed in (TRUE is the
        /// COMMON case — an 8-bpc image with no non-default /Decode in a
        /// 1/3/4-component space keeps it; it means "nothing transformed
        /// this buffer", never "this is exotic"). The engine's Indexed
        /// expansion, /Decode fold, 16→8 reduction and sub-byte unpack
        /// each clear it.
        samples_are_raw: bool,
        /// Whether a non-default `/Decode` array is already mapped into
        /// the samples — strictly narrower than `!samples_are_raw`: a
        /// consumer that applies `/Decode` itself (separation-plate
        /// routing) must read this one.
        decode_folded_in: bool,
        /// Whether an ICC profile rode the decode — NAME-ONLY:
        /// the profile's bytes are deliberately not carried (they can be
        /// hundreds of KiB and are shared per document); the space is
        /// named by the entry's `color_space`/`indexed_base`.
        icc: bool,
        /// The CCITT parameters the packed codestream cannot be decoded
        /// without (decode() returns the packed stream VERBATIM
        /// for a CCITT image — in == out — so a consumer has
        /// no PDF to read /DecodeParms from): all seven fields the
        /// engine carries. `None` for every non-CCITT image.
        ccitt: Option<CcittParams>,
    },
    /// The decode was asked and failed — a VISIBLE TYPED ENTRY (never a
    /// silently missing image): every handle field stays intact, the
    /// image's siblings stay intact.
    Error(ImageDataError),
}

/// One `page_images` image: the handle's evidence always, the bytes only
/// under opt-in decode. Identity is (page_index, paint_order) — the same
/// key `page_layout`'s `images` list orders by (the same enumeration, the
/// same transform; verified deterministic — the walk is content-stream
/// order, the XObject dict is only looked up, never iterated).
#[derive(Clone, Debug, PartialEq)]
pub struct PageImageEntry {
    /// The image's axis-aligned box in the page's DECLARED RENDER SPACE
    /// ([`map_box_forward`], `(x, y, w, h)`, y-up) — the SAME call
    /// `page_layout` gives `LayoutImage` (image handles are always raw
    /// user space; the engine never /Rotate-maps them), so
    /// the forward rule applies directly. `Option`: a page whose
    /// box cannot be read still paints its images, and the byte seam
    /// must not drop bytes for a frame reason — `None` = no frame
    /// to map into; the bytes (when decoded) are still served.
    pub bbox: Option<(f32, f32, f32, f32)>,
    /// XObject /Width (the dictionary's — see [`ImageBytes::Raw`] for
    /// the payload's own dims).
    pub width_px: u32,
    /// XObject /Height (the dictionary's).
    pub height_px: u32,
    /// The CTM angle, `atan2`-normalized to [0, 360) — evidence, not an
    /// instruction ([`LayoutImage::rotation_degrees`]' law, verbatim).
    pub rotation_degrees: f32,
    /// Page-local paint-order identity (u32, the [`page_layout`] clamp).
    pub paint_order: u32,
    /// The resolved color space, a stable spelled name: `"DeviceGray" |
    /// "DeviceRGB" | "DeviceCMYK" | "Indexed" | "CalGray" | "CalRGB" |
    /// "Lab" | "ICCBased(n)" | "Separation" | "DeviceN" | "Pattern"`.
    /// For an Indexed image this names the INDEX space;
    /// `indexed_base` names the base.
    pub color_space: String,
    /// Whether the resolved `color_space` is engine-verified: the
    /// engine falls back to `DeviceRGB` when a dictionary's /ColorSpace
    /// is absent or unparseable, and decode() then fails on
    /// that same dictionary — a `DeviceRGB` entry whose decode was NOT
    /// attempted and succeeded cannot be distinguished from the default,
    /// so the flag reads false there (unverified), and true for any
    /// space the fallback cannot produce or a decode that succeeded
    /// (a decode re-parses /ColorSpace and cannot succeed on the
    /// defaulted dictionary). A decode failure on a `DeviceRGB` entry
    /// keeps the flag false — conservative: the space is unverified
    /// whether the failure is the colorspace's or the stream's.
    pub color_space_declared: bool,
    /// For an Indexed image, the de-indexed base space's name; `None`
    /// otherwise (and when the base itself could not be parsed).
    pub indexed_base: Option<String>,
    /// /BitsPerComponent — the DICTIONARY's value, for `page_layout`
    /// parity; the buffer's own depth rides [`ImageBytes::Raw`].
    pub bits_per_component: u8,
    /// /Length — the compressed stream's size in bytes (an inline
    /// image's: the stored bytes between ID/EI).
    pub byte_size_compressed: u64,
    /// The filter chain, outermost first, spelled (`"FlateDecode"`,
    /// …) — `PdfFilter::Other(k)` keeps its raw PDF name (spilling
    /// "Other" would lose the filter that explains the bytes).
    pub filters: Vec<String>,
    /// Inline (BI/ID/EI) vs an XObject Do. Load-bearing beyond evidence:
    /// the JPX container rule keys on it (an inline image's raw bytes
    /// ride the already-decrypted content stream).
    pub is_inline: bool,
    /// The opt-in decode result — the always-present four-arm sum.
    pub data: ImageBytes,
}

/// One `page_images` entry: the page's image metadata and — only where
/// `decode` asked and the decode succeeded — the bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct PageImagesData {
    /// The 0-based page this entry describes (the pages= parallel-output
    /// law).
    pub page_index: usize,
    /// The resolved format's vocabulary name (page_layout's provenance
    /// law).
    pub format: String,
    /// The page's declared render box (`None` when the box cannot be read
    /// or declares no positive finite extent: no frame → no mapped boxes —
    /// but the images are still enumerated, their `bbox` `None` where no
    /// frame exists).
    pub geometry: Option<PageBox>,
    /// The page's images, paint order — the same order `page_layout`'s
    /// `images` lists (same enumeration, same transform).
    pub images: Vec<PageImageEntry>,
}

/// The `decode=` mode: `None` = the handle-evidence-only mode (nothing
/// decoded, `data` `NotRequested` everywhere); `Container` = decode,
/// containers only — images whose chain the engine classifies as a
/// container (a DCT filter anywhere, or a bare JPX stream) serve their
/// container bytes, everything else stays `NotRequested`; `Pixels` =
/// decode everything to the engine's own classification (`Raw`, or the
/// typed errors).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageDecode {
    /// Metadata only; decodes nothing.
    None,
    /// Decode, containers only (a SELECTION, not a post-filter).
    Container,
    /// Decode everything to the engine's classification.
    Pixels,
}

/// The filter's stable spelled name ([`PageImageEntry::filters`]).
/// `PdfFilter::Other(k)` keeps the raw PDF name.
fn filter_name(filter: &PdfFilter) -> String {
    match filter {
        PdfFilter::DCTDecode => "DCTDecode".to_string(),
        PdfFilter::JPXDecode => "JPXDecode".to_string(),
        PdfFilter::FlateDecode => "FlateDecode".to_string(),
        PdfFilter::LZWDecode => "LZWDecode".to_string(),
        PdfFilter::CCITTFaxDecode => "CCITTFaxDecode".to_string(),
        PdfFilter::JBIG2Decode => "JBIG2Decode".to_string(),
        PdfFilter::ASCIIHexDecode => "ASCIIHexDecode".to_string(),
        PdfFilter::ASCII85Decode => "ASCII85Decode".to_string(),
        PdfFilter::RunLengthDecode => "RunLengthDecode".to_string(),
        PdfFilter::Crypt => "Crypt".to_string(),
        PdfFilter::Other(name) => name.clone(),
        // PdfFilter is #[non_exhaustive]: a future variant's Debug IS its
        // name (every current variant's Debug spells the filter name).
        other => format!("{other:?}"),
    }
}

/// The chain classification the decode routes on, matched on the TYPED
/// `PdfFilter` variants (no intermediate name strings). Exactness: the
/// engine's `PdfFilter::from_name` normalizes every known spelling —
/// abbreviations included (`DCT`, `CCF`, `AHx`) — into the typed
/// variants, so a known filter never arrives as `Other`; `Other`
/// carries only unknown names and keeps its raw spelling for the
/// output list ([`filter_name`]).
///
/// A DCT filter anywhere in the chain (the engine's container rule).
fn chain_has_dct(chain: &[PdfFilter]) -> bool {
    chain.iter().any(|f| matches!(f, PdfFilter::DCTDecode))
}

/// A bare `[/JPXDecode]` chain — one JPX filter, nothing else.
fn chain_is_bare_jpx(chain: &[PdfFilter]) -> bool {
    matches!(chain, [PdfFilter::JPXDecode])
}

/// A CCITT filter anywhere in the chain (the packed-bit estimate).
fn chain_is_ccitt(chain: &[PdfFilter]) -> bool {
    chain.iter().any(|f| matches!(f, PdfFilter::CCITTFaxDecode))
}

/// The resolved color space's stable spelled name
/// ([`PageImageEntry::color_space`]).
fn color_space_name(color_space: &ColorSpace) -> String {
    match color_space {
        ColorSpace::DeviceRGB => "DeviceRGB".to_string(),
        ColorSpace::DeviceGray => "DeviceGray".to_string(),
        ColorSpace::DeviceCMYK => "DeviceCMYK".to_string(),
        ColorSpace::Indexed => "Indexed".to_string(),
        ColorSpace::CalGray => "CalGray".to_string(),
        ColorSpace::CalRGB => "CalRGB".to_string(),
        ColorSpace::Lab => "Lab".to_string(),
        ColorSpace::ICCBased(n) => format!("ICCBased({n})"),
        ColorSpace::Separation => "Separation".to_string(),
        ColorSpace::DeviceN => "DeviceN".to_string(),
        ColorSpace::Pattern => "Pattern".to_string(),
    }
}

/// The JP2 signature box (ISO/IEC 15944-1 / ITU-T T.805 §I.5.1): a
/// 12-byte box, length 12 + type `jP  ` + the 0x0D0A870A break.
const JP2_SIGNATURE_BOX: [u8; 12] = [
    0x00, 0x00, 0x00, 0x0C, 0x6A, 0x50, 0x20, 0x20, 0x0D, 0x0A, 0x87, 0x0A,
];

/// The JPEG 2000 SOC (Start Of Codestream) marker.
const SOC_MARKER: [u8; 2] = [0xFF, 0x4F];

/// Sniff whether a bare JPX stream's stored bytes form a standalone FILE a
/// downstream tool can open — the JP2 signature box (`Jp2`) or a bare
/// SOC codestream (`J2kCodestream`)? `None` = neither (serve the typed
/// error, never a file no tool can open).
fn sniff_jpx_container(bytes: &[u8]) -> Option<ContainerFormat> {
    if bytes.len() >= JP2_SIGNATURE_BOX.len()
        && bytes[..JP2_SIGNATURE_BOX.len()] == JP2_SIGNATURE_BOX
    {
        Some(ContainerFormat::Jp2)
    } else if bytes.len() >= SOC_MARKER.len() && bytes[..SOC_MARKER.len()] == SOC_MARKER {
        Some(ContainerFormat::J2kCodestream)
    } else {
        None
    }
}

/// The pre-decode byte estimate for one handle's decode — chain-aware:
/// the buffer the decode will produce (or the container it will pass
/// through), computed from the handle's dictionary alone. The engine's
/// own measured transforms, mirrored:
///
/// - **DCT anywhere** (the engine's `has_dct` rule): the decode returns
///   the CONTAINER bytes — the estimate is the stream's own length.
/// - **Bare JPX**: the reachable arm on this build is the container
///   (the stream's own bytes); a `jpeg2000`-feature build decodes
///   to samples whose cost the engine's own ceilings govern
///   (build-dependent, documented).
/// - **CCITT** stays packed: the packed-bit estimate (1-bit fax).
/// - **Lab / a space whose component count is not 1/3/4** stays packed
///   at the dictionary depth (`ceil(bpc/8)` bytes per component).
/// - **Indexed** expands to the BASE space's component count (measured:
///   an 8×8 8-bit Indexed image → 192 RGB bytes from 64 index bytes).
/// - **16-bit** reduces to one byte per component (measured: a 2×2
///   16-bit image → 4 bytes, bpc 8).
/// - **Sub-byte** unpacks to one byte per component.
///
/// The estimate is ADVISORY: a dictionary number is not a byte count,
/// and one chain class under-estimates by construction — a Flate→DCT
/// chain (`/Filter [/FlateDecode /DCTDecode]`) is applied
/// innermost-first, so the container the DCT arm returns is the INFLATED
/// stream (measured: 3,898 stored bytes → 4,000,000 container bytes)
/// while `byte_size_compressed` reads the STORED size. The estimate
/// still feeds the pre-labour check (cheap refusals stay cheap); the
/// GUARANTEE is the actual-bytes check immediately after the decode
/// ([`image_bytes_for`]) — the caps bind on ACTUAL bytes. Every product
/// here is saturating: a dictionary that overflows u64
/// (2^31 × 2^31 × 4 components) saturates the estimate at `u64::MAX`,
/// which no cap can admit — the arithmetic never wraps the cap away
/// (a wrapping `u64` multiply would wrap 2^31² CMYK to ≈0 and serve the
/// decode unchecked).
fn decode_estimate(handle: &PdfImageHandle<'_>) -> u64 {
    let chain = &handle.filter_chain;
    // DCT anywhere: the decode returns the container, never pixels.
    if chain_has_dct(chain) {
        return handle.byte_size_compressed;
    }
    // Bare JPX: the container path's cost is the stream itself.
    if chain_is_bare_jpx(chain) {
        return handle.byte_size_compressed;
    }
    let dims = u64::from(handle.width.max(1)).saturating_mul(u64::from(handle.height.max(1)));
    if chain_is_ccitt(chain) {
        // Stays packed: 1-bit fax samples, the packed-bit estimate.
        return dims.div_ceil(8);
    }
    // The component count the decode's buffer carries: Indexed expands to
    // the BASE's (an unparseable base cannot decode — the estimate floors
    // at the index samples' own 1).
    let components = if handle.color_space == ColorSpace::Indexed {
        handle
            .indexed_base()
            .map(|base| base.components() as u64)
            .unwrap_or(1)
    } else {
        handle.color_space.components() as u64
    };
    // The pixel-format stride the decode writes (the engine's
    // color_space_to_pixel_format table): a space whose component count
    // is not the stride's 1/3/4 stays packed (the engine's
    // `representable` gate), as does Lab (samples not confined to [0,1]).
    let stride = match handle.color_space {
        ColorSpace::DeviceGray | ColorSpace::CalGray | ColorSpace::Separation => 1,
        ColorSpace::DeviceRGB | ColorSpace::CalRGB | ColorSpace::Lab => 3,
        ColorSpace::DeviceCMYK => 4,
        ColorSpace::ICCBased(n) => match n {
            1 => 1,
            4 => 4,
            // The engine's table: every other N maps RGB (3).
            _ => 3,
        },
        ColorSpace::Indexed | ColorSpace::Pattern => 3,
        ColorSpace::DeviceN => 4,
    };
    let representable = components == stride && !matches!(handle.color_space, ColorSpace::Lab);
    if !representable {
        // Packed at the dictionary depth.
        return dims
            .saturating_mul(components)
            .saturating_mul(u64::from(handle.bits_per_component.div_ceil(8)));
    }
    // Unpacked/reduced to one byte per component (8 bpc unchanged, 16→8
    // reduced, sub-byte unpacked, Indexed expanded).
    dims.saturating_mul(components)
}

/// Map the engine's decode() error to the typed arm: a filter this build
/// cannot decode is `Unsupported` (the engine's feature-naming string
/// verbatim), everything else is `Decode` (the error's Display).
fn image_error(error: PdfError) -> ImageDataError {
    match &error {
        PdfError::UnsupportedFilter(payload) => ImageDataError::Unsupported(payload.clone()),
        other => ImageDataError::Decode(other.to_string()),
    }
}

/// One image's decode, under the per-image/per-call caps and byte-source rules:
/// the containers-only selection first, then the chain-aware pre-decode
/// estimate against the per-image cap and the call's cumulative budget,
/// then the decode itself, THEN the same two checks on the decode's
/// ACTUAL bytes before the result enters the payload. `spent` accumulates
/// the ACTUALS (container bytes or pixels) of every successful decode.
///
/// Why twice: the estimate is advisory (a dictionary number is not a
/// byte count), and one chain class under-estimates by construction —
/// a Flate→DCT chain is applied innermost-first, so the container the
/// DCT arm returns is the INFLATED stream (measured: 3,898 stored bytes
/// → 4,000,000 container bytes) while the estimate reads the stored
/// size. The actual check is the guarantee: the caps bind on ACTUAL
/// bytes, and an over-cap decode is refused as the typed SizeCap before
/// its bytes are served — never truncated.
///
/// The call budget is checked at decode time with actuals accumulating:
/// an under-estimated chain can push the call past budget by at most one
/// image's inflation (the budget check saw estimate, the decode
/// delivered actual). Entries already served stand; entries after the
/// inflation see the inflated `spent` and refuse.
fn actual_size_cap(actual: u64, max_image_bytes: u64, spent: u64) -> Option<ImageDataError> {
    if actual > max_image_bytes {
        return Some(ImageDataError::SizeCap {
            scope: CapScope::Image,
            limit_bytes: max_image_bytes,
            needed_bytes: actual,
        });
    }
    if spent.saturating_add(actual) > MAX_CALL_IMAGE_BYTES {
        return Some(ImageDataError::SizeCap {
            scope: CapScope::Call,
            limit_bytes: MAX_CALL_IMAGE_BYTES,
            needed_bytes: spent.saturating_add(actual),
        });
    }
    None
}

/// One handle's decode, the caps' labour behind [`page_images`]: the
/// containers-only selection, the chain-aware estimate against both
/// caps, the decode itself, and the same caps on the ACTUAL output
/// before the bytes are served ([`actual_size_cap`]).
///
/// Memory shape: the pinned pdf_oxide 0.3.78 serves a decode only by
/// borrow — `PdfImage::data(&self) -> &ImageData` (the `data` field is
/// private; no owned accessor exists within this repository's MSRV) —
/// so the decoded buffer is CLONED into the payload and one decode
/// transiently peaks at twice that image's decoded size (the engine's
/// buffer and the copy coexist for the clone). The decoded `PdfImage`
/// is dropped with the match arm — the shortest hold the borrow-only
/// API allows — and both caps refuse on actuals BEFORE the clone runs,
/// so an over-cap decode never pays it.
fn image_bytes_for(
    handle: &PdfImageHandle<'_>,
    doc: &PdfDocument,
    decode: ImageDecode,
    max_image_bytes: u64,
    spent: &mut u64,
) -> ImageBytes {
    let chain = &handle.filter_chain;
    let has_dct = chain_has_dct(chain);
    let bare_jpx = chain_is_bare_jpx(chain);
    // The containers-only selection: images whose chain the engine
    // classifies as a container (DCT anywhere — the engine's has_dct
    // rule) or a bare JPX stream; the rest keep `NotRequested` (the
    // `filters` list says why).
    if decode == ImageDecode::Container && !has_dct && !bare_jpx {
        return ImageBytes::NotRequested;
    }

    // Size caps: arithmetic BEFORE the labour, typed refusals, never
    // truncation.
    let estimate = decode_estimate(handle);
    if estimate > max_image_bytes {
        return ImageBytes::Error(ImageDataError::SizeCap {
            scope: CapScope::Image,
            limit_bytes: max_image_bytes,
            needed_bytes: estimate,
        });
    }
    if spent.saturating_add(estimate) > MAX_CALL_IMAGE_BYTES {
        return ImageBytes::Error(ImageDataError::SizeCap {
            scope: CapScope::Call,
            limit_bytes: MAX_CALL_IMAGE_BYTES,
            needed_bytes: spent.saturating_add(estimate),
        });
    }

    match handle.decode() {
        Ok(image) => match image.data() {
            // The engine's container passthrough (DCT anywhere — the
            // engine's own classification): decryption applied, no pixel
            // decode, no re-encode (NEVER raw_compressed_bytes). The
            // ACTUAL check runs on the container's bytes before they are
            // served: on a Flate→DCT chain this is the inflated stream
            // (the estimate read the stored size).
            ImageData::Jpeg(bytes) => {
                if let Some(cap) = actual_size_cap(bytes.len() as u64, max_image_bytes, *spent) {
                    return ImageBytes::Error(cap);
                }
                *spent = spent.saturating_add(bytes.len() as u64);
                ImageBytes::Container {
                    // The container copy — the arm's last use of the
                    // decoded image, released with the arm (the peak
                    // note at this function's doc).
                    bytes: bytes.clone(),
                    container: ContainerFormat::Jpeg,
                }
            }
            ImageData::Raw { pixels, format } => {
                // The refusal fires on the decode's ACTUAL bytes BEFORE
                // the buffer copy: an over-cap decode is refused typed
                // and the clone never runs.
                if let Some(cap) = actual_size_cap(pixels.len() as u64, max_image_bytes, *spent) {
                    return ImageBytes::Error(cap);
                }
                *spent = spent.saturating_add(pixels.len() as u64);
                // The buffer's component count: the resolved space's —
                // EXCEPT Indexed, whose expansion wrote the BASE space's
                // samples while the image's own space field stays
                // `Indexed` (components() == 1): the base's count is the
                // buffer's stride.
                let components = if image.color_space() == &ColorSpace::Indexed {
                    handle
                        .indexed_base()
                        .map(|base| base.components())
                        .unwrap_or(1)
                } else {
                    image.color_space().components()
                };
                ImageBytes::Raw {
                    width_px: image.width(),
                    height_px: image.height(),
                    components: u8::try_from(components).unwrap_or(u8::MAX),
                    bits_per_component: image.bits_per_component(),
                    pixel_format: *format,
                    samples_are_raw: image.samples_are_raw(),
                    decode_folded_in: image.decode_folded_in(),
                    icc: image.icc_profile().is_some(),
                    ccitt: image.ccitt_params().cloned(),
                    // The buffer copy — the arm's LAST use of the decoded
                    // image, released with the arm (the shortest hold the
                    // borrow-only upstream API allows; the peak note at
                    // this function's doc).
                    pixels: pixels.clone(),
                }
            }
        },
        Err(error) => {
            // Bare-JPX container — the CONTAINER mode's path: the
            // shipped build cannot decode JPX at all (feature-gated), so
            // the container is the only JPX content this surface can ever
            // serve — sniffed from the stream's stored bytes, which are
            // only readable when they cannot be ciphertext: an inline
            // image's bytes ride the already-decrypted content stream, and
            // an unencrypted document has no ciphertext to serve
            // (`raw_compressed_bytes()` returns `Object::Stream.data` with
            // NO decryption). Pixels mode does NOT sniff: it serves the
            // engine's own classification verbatim (the shipped build's
            // Unsupported; a `jpeg2000` build's Raw).
            if decode == ImageDecode::Container && bare_jpx {
                if handle.is_inline || !doc.is_encrypted() {
                    return match handle.raw_compressed_bytes() {
                        Ok(bytes) => match sniff_jpx_container(&bytes) {
                            Some(container) => {
                                if let Some(cap) =
                                    actual_size_cap(bytes.len() as u64, max_image_bytes, *spent)
                                {
                                    return ImageBytes::Error(cap);
                                }
                                *spent = spent.saturating_add(bytes.len() as u64);
                                ImageBytes::Container { bytes, container }
                            }
                            None => ImageBytes::Error(ImageDataError::Decode(
                                "the JPX stream is neither a JP2 file (signature box) nor a \
                                 bare J2K codestream (SOC marker)"
                                    .to_string(),
                            )),
                        },
                        Err(error) => ImageBytes::Error(image_error(error)),
                    };
                }
                // An encrypted, non-inline bare-JPX image: the container
                // cannot be served (its raw stream bytes ARE ciphertext)
                // and this build cannot decode the filter — the refusal
                // carries the engine's feature-naming string verbatim
                // AND names the encrypted-document cause.
                return ImageBytes::Error(ImageDataError::Unsupported(format!(
                    "{error}; the JPX container cannot be served because the document \
                     is encrypted (the raw stream bytes would be ciphertext — only a \
                     pixel decode decrypts them)"
                )));
            }
            ImageBytes::Error(image_error(error))
        }
    }
}

/// The image-bytes query: one open, and per requested page the page's
/// image handles (`PdfDocument::page_image_handles`, the unfiltered walk:
/// no 8x8 gate, no max-pixels filter, paint order; NEVER
/// `extract_images`, which silently drops sub-8x8 images and swallows
/// per-image decode errors) with each image's evidence, in the page's
/// declared render space, plus (under `decode`) the bytes behind the
/// handles ([`PageImageEntry::data`]).
///
/// `decode`: [`ImageDecode::None`] decodes nothing (metadata-only);
/// [`ImageDecode::Container`] decodes only the images whose chain the
/// engine classifies as a container (a DCT filter anywhere →
/// [`ContainerFormat::Jpeg`] via decode(); a bare JPX stream → sniffed
/// [`ContainerFormat::Jp2`] / [`ContainerFormat::J2kCodestream`]);
/// [`ImageDecode::Pixels`] decodes every image to the engine's own
/// classification (Raw, or the typed errors — on the shipped build a
/// JBIG2/JPX decode is the engine's `Unsupported` verbatim,
/// feature-gated; a `rendering`/`jpeg2000` build decodes them:
/// build-dependent, documented).
///
/// Caps: 256 MiB per image, 512 MiB per call cumulative — the caps
/// bind on ACTUAL bytes: the chain-aware pre-decode estimate
/// ([`decode_estimate`]) is the advisory pre-labour check (cheap
/// refusals stay cheap), and the same caps re-run on each decode's
/// ACTUAL output immediately after it, before the bytes enter the
/// payload — the under-estimate class (a Flate→DCT chain's container is
/// the INFLATED stream, measured 3,898 stored bytes → 4,000,000
/// container bytes) is caught there. Over-capped images are typed
/// `SizeCap{scope, limit, needed}` — refused, never truncated. The call
/// budget is a budget checked at decode time: an under-estimated chain
/// can push the call past it by at most one image's inflation (that
/// entry refuses, scope `Call`; entries already served stand). The caps
/// bind the SERVED bytes, not the decode's transient peak: the pinned
/// pdf_oxide serves a decode only by borrow (no owned accessor), so
/// serving a decoded image clones its buffer into the payload and
/// transiently peaks at twice the decoded size — with the default
/// per-image cap, up to ~768 MiB (256 MiB already served plus the last
/// image's 256 MiB decoded buffer and its 256 MiB copy).
/// `max_image_bytes` overrides the per-image ceiling, and raising it can
/// increase that peak; raising it past the engine's env-read
/// `PDF_OXIDE_MAX_DECOMPRESS_MB` (the flate/unpack/
/// Indexed ceilings it governs) cannot make the ENGINE decode more — the
/// over-ceiling refusal just moves into the engine's own error.
///
/// Honesty laws, stated where the engine leaves them: an image
/// XObject with a missing or non-positive /Width·/Height yields NO
/// handle at all (0 handles; the surface cannot see it); a non-budget
/// Form-XObject subtree's error is dropped by the engine's own
/// `if let Ok` (document.rs:23828); a missing or unparseable
/// /ColorSpace reports `DeviceRGB` with `color_space_declared: false`.
/// A caller who needs certainty about the paint count must compare
/// `images.len()` with the render's; this surface cannot prove
/// completeness beyond the three gaps above.
///
/// Failure semantics: a page whose box read fails still enumerates
/// (bytes must not drop for a frame reason), its entries' `bbox` `None`;
/// a page whose content stream fails to parse or returns an ordinary
/// engine error degrades to `images: []`, geometry intact (the engine's
/// empty-on-error law, document.rs:23771); an unencrypted page or multi-page
/// call that exceeds the call-scoped nested Form XObject expansion or
/// image-handle ceilings (or an encrypted PDF whose page-level Form `Do` or
/// direct inline or XObject image counts exceed those ceilings; nested
/// encrypted Form-to-Form fan-out is not decrypted by the guard and remains an
/// upstream `pdf_oxide` residual) fails closed with
/// `Err(PagesError::Pdf(PdfError::InvalidPdf(_)))` naming
/// the 0-based page index, aborting the whole call (unselected pages outside
/// `pages=` are never inspected: retrying healthy pages with `pages=[i]`
/// isolates them, whereas retrying an over-budget page alone refuses
/// identically and skipping that page avoids its refusal); a decode failure
/// is a visible typed entry (`Error(...)`), siblings intact; `pages=` is
/// `page_layout`'s exact rule and error strings; encrypted documents fail
/// closed at the [`PdfDocumentHandle::open`] door check. The identity key
/// `(page_index, paint_order)` pairs with `page_layout`'s `images` list:
/// the two surfaces are separate opens over the bytes, so a changed file
/// between the calls breaks the pairing (nothing is cached across opens).
///
/// Runs under [`with_depth_headroom`], like every entry point.
pub fn page_images(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    format: &'static str,
    decode: ImageDecode,
    max_image_bytes: Option<u64>,
) -> Result<Vec<PageImagesData>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)
                .map_err(PagesError::Pdf)?
                .into_counted()
                .map_err(PagesError::Pdf)?;
            page_images_pass(&doc, page_count, pages, format, decode, max_image_bytes)
        },
        PagesError::Pdf,
    )
}

/// Shared open-document pass for [`page_images`] and
/// [`PdfDocumentHandle::page_images`]: resolves `pages` against the already
/// checked `page_count` ([`resolve_selection_for_count`]), constructs one
/// document-scoped [`DocumentFormGuard`], and threads the cumulative 512 MiB
/// actual-bytes budget through each selected page. Callers own parser-stack
/// containment ([`with_depth_headroom`]).
fn page_images_pass(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
    format: &str,
    decode: ImageDecode,
    max_image_bytes: Option<u64>,
) -> Result<Vec<PageImagesData>, PagesError> {
    let selected = resolve_selection_for_count(page_count, pages)?;
    let max_image_bytes = max_image_bytes.unwrap_or(DEFAULT_MAX_IMAGE_BYTES);
    let mut spent: u64 = 0;
    let mut form_guard = DocumentFormGuard::new();
    selected
        .iter()
        .map(|&page| {
            page_images_one(
                doc,
                page,
                format,
                decode,
                max_image_bytes,
                &mut spent,
                &mut form_guard,
            )
            .map_err(PagesError::Pdf)
        })
        .collect()
}

/// One page's images ([`page_images_pass`]'s per-page step). The frame
/// reads feed the `PageBox` build and the transform, and never gate the
/// enumeration: a failed read leaves `geometry: None`/`bbox: None` and
/// the handles still listed.
fn page_images_one(
    doc: &PdfDocument,
    page: usize,
    format: &str,
    decode: ImageDecode,
    max_image_bytes: u64,
    spent: &mut u64,
    form_guard: &mut DocumentFormGuard,
) -> Result<PageImagesData, PdfError> {
    // The frame: any error here (the page's own get_page walk included)
    // yields `None` — and the enumeration continues, with the entries'
    // bbox `None` (no frame to map into; the bytes are still served). A
    // DEGENERATE box (zero/non-finite extent) is the same None-frame
    // answer — geometry `None` AND the entries' bbox `None`: a
    // zero-extent frame maps boxes into invented coordinates (e.g.
    // `(-50, 500, 100, 100)` out of a 0×0 page, where every other surface
    // serves nothing); the bytes are frame-independent and stay
    // enumerated.
    let frame = read_page_frame(doc, page).ok().flatten();
    let geometry = frame.map(|frame| frame.geometry);

    // The handles: the engine's unfiltered walk through the call-scoped Form
    // XObject expansion guard. Ordinary content-stream failures keep the
    // engine's empty-on-error law (`images: []`, geometry intact), while Form
    // XObject expansion budget refusals fail closed.
    let handles = match form_guard.page_image_handles_checked(doc, page) {
        Ok(handles) => handles,
        Err(BoundedImageHandlesError::Engine(_)) => Vec::new(),
        Err(BoundedImageHandlesError::BudgetExceeded(err)) => return Err(err),
    };
    let images = handles
        .iter()
        .map(|handle| {
            // Image handles are ALWAYS raw user space (the engine never
            // /Rotate-maps them): the forward rule applies directly —
            // but only when the page has a USABLE frame to map into. A
            // degenerate MediaBox (zero/non-finite extent) yields
            // geometry None and NO transform frame: mapping the bbox
            // through a zero-extent frame invents coordinates (e.g.
            // `(-50, 500, 100, 100)` out of a 0×0 page — every other
            // surface serves nothing there). The BYTES are
            // frame-independent and stay enumerated (enumeration never
            // drops for a frame reason) — only the BOX is gated on the
            // usable frame.
            let bbox = frame.map(|frame| {
                frame.bbox((
                    handle.bbox.x,
                    handle.bbox.y,
                    handle.bbox.width,
                    handle.bbox.height,
                ))
            });
            // The decode runs ONCE (when the mode asks): its arm feeds
            // both the entry's data and the color-space verification
            // (a decode re-parses /ColorSpace and cannot succeed on the
            // defaulted dictionary).
            let data = match decode {
                ImageDecode::None => ImageBytes::NotRequested,
                ImageDecode::Container | ImageDecode::Pixels => {
                    image_bytes_for(handle, doc, decode, max_image_bytes, spent)
                }
            };
            let color_space_declared = if handle.color_space != ColorSpace::DeviceRGB {
                // The engine's fallback can produce nothing else: any
                // other space came from a parsed declaration.
                true
            } else {
                match &data {
                    // A successful decode verifies the declaration. The
                    // sniff path's Jp2/J2K container is read from the raw
                    // stream bytes with the decode FAILED — the space is
                    // unverified there; so is every NotRequested/Error
                    // arm (conservative false).
                    ImageBytes::Container {
                        container: ContainerFormat::Jpeg,
                        ..
                    }
                    | ImageBytes::Raw { .. } => true,
                    _ => false,
                }
            };
            PageImageEntry {
                bbox,
                width_px: handle.width,
                height_px: handle.height,
                rotation_degrees: handle.rotation_degrees,
                paint_order: u32::try_from(handle.paint_order).unwrap_or(u32::MAX),
                color_space: color_space_name(&handle.color_space),
                color_space_declared,
                indexed_base: handle.indexed_base().map(|base| color_space_name(&base)),
                bits_per_component: handle.bits_per_component,
                byte_size_compressed: handle.byte_size_compressed,
                filters: handle.filter_chain.iter().map(filter_name).collect(),
                is_inline: handle.is_inline,
                data,
            }
        })
        .collect();

    Ok(PageImagesData {
        page_index: page,
        format: format.to_string(),
        geometry,
        images,
    })
}

// --- page_text_chars (char-level boxes from cached spans, unmapped for rotated pages) ---

/// One `page_text_chars` char: the advance box from the baseline, in the
/// page's DECLARED RENDER SPACE, with the span back-ref that makes it
/// addressable ([`PageCharsData`]).
#[derive(Clone, Debug, PartialEq)]
pub struct TextCharBox {
    /// The character (one Unicode scalar — `span.text.chars()`, so the
    /// Python-side indices are CODE-POINT indices: `text[i:j]` slicing
    /// aligns; a caller slicing bytes or UTF-16 must convert).
    pub ch: char,
    /// `(x, y, w, h)`, y-up: y is the BASELINE (the em-box law, the span
    /// surface's own: the box extends one font-size upward from it;
    /// descenders extend BELOW the box's bottom edge), h = the span's
    /// font size, w = the char's advance (the same y-up baseline-origin
    /// convention as the span surface).
    pub bbox: (f32, f32, f32, f32),
    /// The owning span's index in `page_layout`'s `spans` list for this
    /// page (the same `extract_spans` order — deterministic per content
    /// stream; the pairing law is test-pinned: the join law holds
    /// EXACTLY, both sides iterating `span.text.chars()` over the same
    /// parse).
    pub span_index: usize,
    /// The char's index WITHIN its span, in code points — the sub-span
    /// grounding key: chars `[i, j)` of span s occupy the union of the
    /// boxes with `span_index == s` and `i <= index_in_span < j` (the
    /// single-baseline LTR closed form `x = c[i0].x, w = Σ w` is exact on
    /// the prefix-sum and uniform paths and on the measured path wherever
    /// every width came from the next-origin gap; the WHOLE-span case is
    /// the span's own mapped box, never the char union).
    pub index_in_span: usize,
    /// The span's writing mode (0 horizontal, 1 vertical) — the WMode-1
    /// honesty field. Load-bearing: the WMode-1 char boxes are
    /// DISPLACED one advance LEFT of their origin and stacked on x, not
    /// down y (`to_chars` prefix-sums along the flattened negative-x axis;
    /// `Rect::new` normalizes the negative widths, so the boxes are
    /// positive-width and wrong — a consumer may not treat `wmode: 1`
    /// chars as highlight-able).
    pub wmode: u8,
    /// How the char's x was derived — SPAN-CONSTANT (to_chars branches
    /// once per span; pinned): `true` = measured origins (the engine's
    /// `char_x_offsets` path — drift ≈ the 0.5 pt tolerance + sub-point
    /// interpolation), `false` = prefix-sum over `char_widths` or uniform
    /// division (the TJ-kerning drift class — bounded only by
    /// measurement; the engine folds Tc/Tw/Tz/TJ into the widths, so
    /// measured drift on kerning fixtures is 0.000, and the analytic
    /// bound is `|Σ TJ adjustments before i| × font_size/1000` pt).
    /// Mirrors `to_chars`'s own predicate — `char_x_offsets.len() ==
    /// char_count` AND every offset finite AND inside
    /// `bbox.x - 0.5 … bbox.x + bbox.width + 0.5` (text_block.rs:326-331)
    /// evaluated against the bbox `to_chars` sees — NOT
    /// `!char_x_offsets.is_empty()`: a stamped span whose offsets fall
    /// outside the box silently degrades to the prefix-sum path and
    /// would otherwise be reported as measured.
    pub x_measured: bool,
}

/// One `page_text_chars` entry: the page's chars from the cached span
/// parse, reading order (span order × in-span order).
#[derive(Clone, Debug, PartialEq)]
pub struct PageCharsData {
    /// The 0-based page this entry describes (the pages= parallel-output
    /// law).
    pub page_index: usize,
    /// The resolved format's vocabulary name (provenance; PDF-only
    /// content — office rows carry `chars: []`).
    pub format: String,
    /// The page's declared render box (`None` when the box cannot be read
    /// or declares no positive finite extent: no frame → no mapped boxes →
    /// `chars: []`).
    pub geometry: Option<PageBox>,
    /// The page's chars, reading order (span order × in-span order).
    pub chars: Vec<TextCharBox>,
}

/// The mirrored `to_chars` measured-path gate: the predicate
/// `TextSpan::to_chars` itself branches on (layout/text_block.rs:325-331,
/// `OFFSET_BBOX_TOLERANCE = 0.5`), evaluated against the bbox `to_chars`
/// SEES (the unmapped span's, for an engine-premapped span) — never
/// `!char_x_offsets.is_empty()`.
fn span_x_measured(span: &pdf_oxide::layout::TextSpan) -> bool {
    const OFFSET_BBOX_TOLERANCE: f32 = 0.5;
    let char_count = span.text.chars().count();
    if span.char_x_offsets.len() != char_count {
        return false;
    }
    span.char_x_offsets.iter().all(|&x| {
        x.is_finite()
            && x >= span.bbox.x - OFFSET_BBOX_TOLERANCE
            && x <= span.bbox.x + span.bbox.width + OFFSET_BBOX_TOLERANCE
    })
}

/// The char-boxes query: one open, and per requested page the page's
/// characters from the CACHED SPAN PARSE ONLY (`extract_spans` →
/// `TextSpan::to_chars()` per span) — never `extract_chars` as the
/// surface's source (raw-only; it includes content the span path drops
/// at the form-/BBox clip — e.g. 13 chars vs 6 spans — and the chars must
/// be the SAME parse the span surface serves or the join law is unsound;
/// the span parse already runs `extract_chars` under the stamping, so
/// this is a consistency choice, not a parse-independence one).
///
/// The char box is the ADVANCE box from the baseline (the anchor law):
/// `y` is the baseline, height is the font size, descenders hang BELOW
/// the box. `to_chars` puts every glyph at `span.bbox.y` and ignores
/// `text_rise`, so a super/sub span's ink is NOT inside its char boxes —
/// the render-anchored oracle pins plain fixtures only.
///
/// Engine-premapped spans: on a page whose rotation the engine applied to
/// a span (`page_rotation_applied == rotation`, non-zero — all spans at
/// 180, rotated-content spans at 90/270), `to_chars` derives char x FROM
/// THE SPAN'S bbox — the engine's MAPPED frame, whose glyph order runs
/// right-to-left while the prefix sums left-to-right — so every char box
/// would land mirrored (~35 pt off: span (479.568, 68, 60.432, 24), 'W'
/// box x 479.568, 'W' ink x 514.464). For such spans the pass resets the
/// owned span's bbox to [`unmap_engine_box`]'s output (raw user space),
/// runs `to_chars()`, then maps each char box forward through
/// [`map_box_forward`] — exact for the prefix-sum chars (advance-based;
/// the bbox only anchors the origin). The stamped path never sees a
/// mapped span (the stamping skips 180° pages wholesale and
/// `rotation_degrees != 0` spans everywhere — the skip set coincides with
/// the mapped set), so a mapped span's chars are always the prefix-sum
/// arm and `x_measured: false`.
///
/// WMode-1 handling: a vertical run's chars report `wmode: 1` and
/// carry the engine's flattened fiction UNCHANGED — prefix-summed along
/// the negative-x axis, `Rect::new`-normalized to positive widths
/// displaced one advance LEFT of their origins, stacked on x. The surface
/// does not fix, skip, or re-derive any of it; it reports `wmode: 1` and
/// `x_measured: false` (`char_x_offsets` empty, `char_widths == [-24, -24]`)
/// — never silently absent.
///
/// Failure semantics: a page whose box read fails or declares a degenerate
/// extent is `geometry: None` + `chars: []` (no frame to map into); a
/// content parse failure is `chars: []`, geometry intact (best-effort
/// empty-on-error on this surface); `pages=` is `page_layout`'s exact rule
/// and error strings; encrypted documents fail closed at the
/// [`PdfDocumentHandle::open`] door
/// check.
/// Cost is ≈ `page_layout`'s span leg (the span postprocess already runs
/// the char extractor under the stamp).
///
/// Runs under [`with_depth_headroom`], like every entry point.
pub fn page_text_chars(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    format: &'static str,
) -> Result<Vec<PageCharsData>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)
                .map_err(PagesError::Pdf)?
                .into_counted()
                .map_err(PagesError::Pdf)?;
            page_text_chars_pass(&doc, page_count, pages, format)
        },
        PagesError::Pdf,
    )
}

/// Shared open-document pass for [`page_text_chars`] and
/// [`PdfDocumentHandle::page_text_chars`]: resolves `pages` against the
/// already checked `page_count` ([`resolve_selection_for_count`]) and folds
/// each selected page. Callers own parser-stack containment
/// ([`with_depth_headroom`]).
fn page_text_chars_pass(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
    format: &str,
) -> Result<Vec<PageCharsData>, PagesError> {
    let selected = resolve_selection_for_count(page_count, pages)?;
    Ok(selected
        .iter()
        .map(|&page| page_text_chars_one(doc, page, format))
        .collect())
}

/// The per-entry None-geometry shape ([`empty_entry`]'s chars twin):
/// geometry `None` (no frame — the render space is defined by the box) with
/// no chars, the entry's `page_index` still carried.
fn empty_chars_entry(page: usize, format: &str) -> PageCharsData {
    PageCharsData {
        page_index: page,
        format: format.to_string(),
        geometry: None,
        chars: Vec::new(),
    }
}

/// One page's chars ([`page_text_chars_pass`]'s per-page step): reads the
/// same page frame inputs as [`page_layout_one`] (tolerant here — returning
/// [`empty_chars_entry`] on frame-read errors rather than failing closed),
/// the same span parse (`extract_spans`), and per span the `to_chars()`
/// decomposition — after resetting an engine-premapped span's bbox to raw
/// space, each char box mapped forward through the one rule.
fn page_text_chars_one(doc: &PdfDocument, page: usize, format: &str) -> PageCharsData {
    // The frame: any error or degenerate extent here (the page's own
    // get_page walk included) is the per-entry None rule — no frame, so the
    // chars have no render space to be mapped into and stay empty.
    let Some(RenderFrame {
        media,
        visible,
        rotation,
        geometry,
    }) = read_page_frame(doc, page).ok().flatten()
    else {
        return empty_chars_entry(page, format);
    };

    // The same span parse page_layout serves (the join law's basis). A
    // content parse failure is the engine's empty-on-error law: `chars:
    // []`, geometry intact, never an error.
    let spans = doc.extract_spans(page).unwrap_or_default();
    let mut chars = Vec::new();
    // The spans are owned and never reused after this loop, so each is
    // consumed in place — no `TextSpan` clone (its heap `String`s included).
    for (span_index, mut span) in spans.into_iter().enumerate() {
        // Unmap engine-premapped spans: when `page_rotation_applied == rotation`
        // (non-zero), `to_chars` derives char x from the MAPPED bbox — unmap
        // the span's bbox back to raw user space first, then map each char box
        // forward with the one rule.
        let mapped = rotation != 0 && span.page_rotation_applied == rotation;
        if mapped {
            let raw = unmap_engine_box(
                (span.bbox.x, span.bbox.y, span.bbox.width, span.bbox.height),
                media,
                rotation,
            );
            span.bbox = pdf_oxide::geometry::Rect::new(raw.0, raw.1, raw.2, raw.3);
        }
        // The measured flag: `to_chars`'s own gate, evaluated against the bbox
        // `to_chars` sees (unmapped where mapped).
        let x_measured = span_x_measured(&span);
        for (index_in_span, text_char) in span.to_chars().into_iter().enumerate() {
            let bbox = map_box_forward(
                (
                    text_char.bbox.x,
                    text_char.bbox.y,
                    text_char.bbox.width,
                    text_char.bbox.height,
                ),
                visible,
                rotation,
            );
            chars.push(TextCharBox {
                ch: text_char.char,
                bbox,
                span_index,
                index_in_span,
                wmode: span.wmode,
                x_measured,
            });
        }
    }

    PageCharsData {
        page_index: page,
        format: format.to_string(),
        geometry: Some(geometry),
        chars,
    }
}

/// The `/Annots` link-annotation walk: for every page, the URIs of its
/// `/Subtype /Link` annotations whose action is a URI (`/A << /S /URI /URI
/// (...) >>`), in annotation order: one `Vec<String>` per page, page
/// order, empty vecs for pages without link annotations.
///
/// Why this surface exists alongside the markdown's inline
/// `[text](uri)` links: the two answer different questions. The markdown
/// carries links whose visible text is worth keeping in prose; this walk
/// carries the raw URI list: including URIs behind link rectangles whose
/// text is not itself a link (a "click here" button, an image, a bare
/// rectangle) which no text-oriented rendering surfaces at all. The caller
/// that motivated it measured the difference on real resumes (their
/// `annotations.py`: 60 documents; text-layer extraction surfaced 16
/// links, the annotation walk 34; a quarter of candidates gained a
/// LinkedIn/GitHub URL no text shape would show). Deduplication and
/// canonicalization are deliberately not done here: the verbatim
/// engine-read list is the honest output, and every caller canonicalizes
/// differently (per-page review panels vs whole-document projections).
///
/// Scope, narrow: URI actions only. `GoTo` (an in-document
/// destination) and `GoToR` (a remote file) are navigation, not web
/// URIs: they contribute nothing here and are not fabricated into
/// `file://` shapes. Non-link annotations (widgets, stamps, notes) are
/// skipped by the subtype filter; pdf_oxide tolerates malformed annotation
/// dictionaries (its parse skips them) rather than poisoning the page.
pub fn link_uris(bytes: Vec<u8>, password: Option<&str>) -> Result<Vec<Vec<String>>, PdfError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)?.into_counted()?;
            link_uris_pass(&doc, page_count, None).map_err(pages_into_pdf)
        },
        pdf_error_identity,
    )
}

/// [`link_uris`] with a caller-level page ceiling.
///
/// Like [`page_geometry_with_max_pages`], this surface has no `pages=`
/// selection, so the ceiling is charged against the document's TOTAL page
/// count ([`enforce_extraction_count`]), not a selected subset. The check
/// runs after the page tree is counted and before the output vector is
/// sized or the first page's annotations are read, so an over-limit call
/// never pays for a page it will refuse.
///
/// Returns `PagesError`, not the [`PdfError`] its selection-free sibling
/// returns, so the caller ceiling reaches Python as a plain `ValueError`
/// with the shared message rather than through pdf_oxide's
/// `"Invalid PDF: "` framing. `None` is [`link_uris`] exactly.
pub fn link_uris_with_max_pages(
    bytes: Vec<u8>,
    password: Option<&str>,
    max_pages: Option<usize>,
) -> Result<Vec<Vec<String>>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)
                .map_err(PagesError::Pdf)?
                .into_counted()
                .map_err(PagesError::Pdf)?;
            link_uris_pass(&doc, page_count, max_pages)
        },
        PagesError::Pdf,
    )
}

/// Shared open-document pass for [`link_uris`],
/// [`link_uris_with_max_pages`], and [`PdfDocumentHandle::link_uris`]:
/// enforces `max_pages` against the already checked `page_count`, then
/// walks `/Link` URI annotations across `0..page_count`.
fn link_uris_pass(
    doc: &PdfDocument,
    page_count: usize,
    max_pages: Option<usize>,
) -> Result<Vec<Vec<String>>, PagesError> {
    enforce_extraction_count(page_count, max_pages)?;
    let mut out = Vec::with_capacity(page_count);
    for page in 0..page_count {
        let mut uris = Vec::new();
        for annotation in doc.get_annotations(page).map_err(PagesError::Pdf)? {
            if annotation.subtype_enum != AnnotationSubtype::Link {
                continue;
            }
            if let Some(LinkAction::Uri(uri)) = annotation.action {
                uris.push(uri);
            }
        }
        out.push(uris);
    }
    Ok(out)
}

/// Every bookmark in the document's `/Outlines` tree, flat preorder: the
/// bounded replacement for the engine's unsafe high-level outline reader.
///
/// `/Title` decodes with the exact ISO 32000-1 text-string decoder (`""`
/// when absent or non-string); `/Dest` takes precedence over `/A`; only
/// local destinations (an explicit page reference or a named destination in
/// `/Dests` or `/Names -> /Dests`) resolve to `page_index`; only
/// `/A << /S /URI /URI (...) >>` populates `uri`; remote and other actions
/// are isolated. Cyclic or shared outline nodes, name-tree cycles/DAGs,
/// and graph/text budget breaches fail closed with `PdfError::InvalidPdf`
/// and no partial output. Runs under [`with_depth_headroom`].
pub fn outlines(bytes: Vec<u8>, password: Option<&str>) -> Result<Vec<PdfOutlineItem>, PdfError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)?.into_counted()?;
            outlines_pass(&doc, page_count, None).map_err(pages_into_pdf)
        },
        pdf_error_identity,
    )
}

/// [`outlines`] with a caller-level page ceiling.
///
/// Like [`link_uris_with_max_pages`], the ceiling is charged against the
/// document's TOTAL page count and enforced after the page tree is counted
/// and before any outline work runs. Returns `PagesError`, so the caller
/// ceiling reaches Python as a plain `ValueError` with the shared message
/// and `.kind == "page_limit_exceeded"` rather than through pdf_oxide's
/// `"Invalid PDF: "` framing. `None` is [`outlines`] exactly.
pub fn outlines_with_max_pages(
    bytes: Vec<u8>,
    password: Option<&str>,
    max_pages: Option<usize>,
) -> Result<Vec<PdfOutlineItem>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)
                .map_err(PagesError::Pdf)?
                .into_counted()
                .map_err(PagesError::Pdf)?;
            outlines_pass(&doc, page_count, max_pages)
        },
        PagesError::Pdf,
    )
}

/// Shared open-document pass for [`outlines`], [`outlines_with_max_pages`],
/// and [`PdfDocumentHandle::outlines`]: enforces `max_pages` against the
/// already checked `page_count`, then walks the outline tree.
fn outlines_pass(
    doc: &PdfDocument,
    page_count: usize,
    max_pages: Option<usize>,
) -> Result<Vec<PdfOutlineItem>, PagesError> {
    enforce_extraction_count(page_count, max_pages)?;
    crate::pdf_outlines_impl::extract_outlines(doc, page_count).map_err(PagesError::Pdf)
}

/// Every AcroForm terminal field in document preorder with all its visual
/// widgets: the bounded replacement for the engine's unsafe high-level form
/// extractors.
///
/// Propagates `/FT`/`/Ff`/`/V` down `/Kids` (an absent `/Ff` inherits from
/// its parent and defaults to `0` at root, while a present `null` `/Ff`
/// overrides inherited flags to `0`), composes `/T` by dot-join, keeps
/// `/TU` and choice `/Opt` local, classifies every `/FT` (including checkbox
/// `/No -> True`, stream `/V -> None`, signature presence-only), transforms
/// widget `/Rect` through the page render frame, and isolates unplaced
/// widgets as `page_index = None`, `bbox = None`. Cyclic or shared field
/// references, contradictory radio+pushbutton `/Btn` flags, every other
/// non-integer, negative, or `> u32::MAX` `/Ff` value, and graph/text budget
/// breaches fail closed with `PdfError::InvalidPdf` and no partial output.
/// Runs under [`with_depth_headroom`].
pub fn form_fields(bytes: Vec<u8>, password: Option<&str>) -> Result<Vec<PdfFormField>, PdfError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)?.into_counted()?;
            form_fields_pass(&doc, page_count, None).map_err(pages_into_pdf)
        },
        pdf_error_identity,
    )
}

/// [`form_fields`] with a caller-level page ceiling.
///
/// Like [`outlines_with_max_pages`], the ceiling is charged against the
/// document's TOTAL page count and enforced after the page tree is counted
/// and before any form work runs. Returns `PagesError`, so the caller ceiling
/// reaches Python as a plain `ValueError` with `.kind == "page_limit_exceeded"`.
/// `None` is [`form_fields`] exactly.
pub fn form_fields_with_max_pages(
    bytes: Vec<u8>,
    password: Option<&str>,
    max_pages: Option<usize>,
) -> Result<Vec<PdfFormField>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count) = ValidatedPdfDocument::open(bytes, password)
                .map_err(PagesError::Pdf)?
                .into_counted()
                .map_err(PagesError::Pdf)?;
            form_fields_pass(&doc, page_count, max_pages)
        },
        PagesError::Pdf,
    )
}

/// Shared open-document pass for [`form_fields`],
/// [`form_fields_with_max_pages`], and [`PdfDocumentHandle::form_fields`]:
/// enforces `max_pages` against the already checked `page_count`, then walks
/// the AcroForm field tree.
fn form_fields_pass(
    doc: &PdfDocument,
    page_count: usize,
    max_pages: Option<usize>,
) -> Result<Vec<PdfFormField>, PagesError> {
    enforce_extraction_count(page_count, max_pages)?;
    crate::pdf_forms_impl::extract_form_fields(doc, page_count).map_err(PagesError::Pdf)
}

/// The caller `max_pages=` ceiling's message, formatted once for every lane
/// that reports it: [`PagesError::PageLimitExceeded`]'s `Display` here and
/// [`crate::documents_impl::DocumentError::PageLimitExceeded`]'s in the
/// shared documents error, so the byte-pinned Python text cannot drift
/// between the direct PDF lane and the format-aware probes.
pub(crate) fn fmt_page_limit_exceeded(
    f: &mut std::fmt::Formatter<'_>,
    count: usize,
    limit: usize,
) -> std::fmt::Result {
    write!(
        f,
        "PDF extraction count {count} exceeds the max_pages ceiling of {limit}"
    )
}

/// Every `pages=`-taking probe's error (classify_pages, markdown_pages,
/// page_markdown, page_text, and the per-page layout/tables/images/chars probes),
/// plus the caller-level extraction and inspection ceiling:
/// pdf_oxide's own parse/conversion failures, or the `pages=` selection validation (an
/// out-of-range index, an empty selection), or the caller's `max_pages=`
/// ceiling. The binding layer maps them to the Python side's taxonomy: the
/// selection and the ceiling are `ValueError`s (the ceiling tagged
/// `.kind = "page_limit_exceeded"`), `Pdf` follows `pdf_extract`'s mapping.
///
/// The ceiling is its own variant, not a `Pages` string, so a caller
/// distinguishes a policy refusal from a malformed selection without
/// matching message text. `#[non_exhaustive]` keeps matches inside this
/// crate exhaustive while downstream crates match with a wildcard, making
/// future variants SemVer-additive downstream and falling back to an
/// untagged `ValueError` in the binding crate.
#[derive(Debug)]
#[non_exhaustive]
pub enum PagesError {
    Pdf(PdfError),
    Pages(String),
    /// The document (or the normalized `pages=` selection) has more pages
    /// than the caller's `max_pages=` ceiling allows. `count` is the
    /// effective count charged and `limit` the caller's ceiling.
    PageLimitExceeded {
        count: usize,
        limit: usize,
    },
}

/// The error text: the payload of whichever arm failed, verbatim, so a
/// Rust caller `?`-ing into `Box<dyn Error>`/anyhow reads the same
/// message the Python side raises (the binding maps `Pages` to
/// `ValueError(what)`, `PageLimitExceeded` to the same `ValueError` with
/// `.kind` attached, and `Pdf` through pdf_oxide's own `to_string`).
impl std::fmt::Display for PagesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PagesError::Pdf(err) => write!(f, "{err}"),
            PagesError::Pages(what) => write!(f, "{what}"),
            PagesError::PageLimitExceeded { count, limit } => {
                fmt_page_limit_exceeded(f, *count, *limit)
            }
        }
    }
}

impl std::error::Error for PagesError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            PagesError::Pdf(err) => Some(err),
            PagesError::Pages(_) | PagesError::PageLimitExceeded { .. } => None,
        }
    }
}

/// pdf_oxide's own inter-page separator in `to_markdown_all` (measured:
/// joining the per-page conversions with exactly this string reproduces the
/// whole-document output byte-for-byte). Public so the payload's `pages=`
/// contract can cite it, and so the crate-side separator pin test has one
/// constant to defend.
pub const PAGE_SEPARATOR: &str = "\n---\n\n";

/// The `pages=` selection's shape normalization, shared by every
/// `pages=`-taking probe: refuse an empty selection, then borrow an already
/// ordered selection or sort + dedup it into document order. A strictly
/// increasing selection borrows as [`Cow::Borrowed`] (no copy); anything
/// else returns the sorted + deduped [`Cow::Owned`]. The range check is
/// [`validate_selection_range`], composed with this helper in
/// [`resolve_selection_for_count`]. The one-shot shape-first lanes
/// ([`classify_pages`], [`markdown_pages`], [`page_markdown`], [`page_text`])
/// call this via [`open_with_shape_first_selection`] before counting the page
/// tree, whereas the four geometry probes count first via
/// [`ValidatedPdfDocument::into_counted`]. The error strings are byte-pinned
/// (the binding layer's Python tests assert them verbatim), which is why the
/// probes share these functions rather than re-spelling the checks: the
/// messages cannot drift apart.
fn normalize_selection(pages: &[usize]) -> Result<Cow<'_, [usize]>, PagesError> {
    // The empty-selection refusal (byte-pinned) first, then the cheap path:
    // an already strictly increasing selection is document order as-is, so
    // it borrows without a copy. Anything else (unsorted, duplicated) gets
    // the sort + dedup: duplicates would repeat a page, an unsorted one
    // would join out of document order.
    if pages.is_empty() {
        return Err(PagesError::Pages(
            "pages= selected no pages: pass None for the whole document".into(),
        ));
    }
    if pages.windows(2).all(|pair| pair[0] < pair[1]) {
        return Ok(Cow::Borrowed(pages));
    }
    let mut selected = pages.to_vec();
    selected.sort_unstable();
    selected.dedup();
    Ok(Cow::Owned(selected))
}

/// The range half of the shared `pages=` normalization: every selected
/// index must be inside the page count the document itself reported. The
/// refusal names the index and the count, byte-pinned.
fn validate_selection_range(selected: &[usize], count: usize) -> Result<(), PagesError> {
    if let Some(out_of_range) = selected.iter().find(|page| **page >= count) {
        return Err(PagesError::Pages(format!(
            "page index {out_of_range} is out of range for a {count}-page document (pages= is 0-based)"
        )));
    }
    Ok(())
}

/// Resolve a `pages=` selection against an already checked `page_count`:
/// `None` expands to `0..page_count`, and `Some(pages)` is normalized into
/// document order ([`normalize_selection`], borrowing already-sorted slices)
/// and range-checked against `page_count` ([`validate_selection_range`]).
/// Shared across every open-document pass so selection validation and refusal
/// wording never drift and never re-walk the page tree.
fn resolve_selection_for_count<'a>(
    page_count: usize,
    pages: Option<&'a [usize]>,
) -> Result<Cow<'a, [usize]>, PagesError> {
    Ok(match pages {
        None => Cow::Owned((0..page_count).collect()),
        Some(pages) => {
            let selected = normalize_selection(pages)?;
            validate_selection_range(&selected, page_count)?;
            selected
        }
    })
}

/// The caller-level page ceiling for the extraction and inspection surfaces:
/// compared against the effective page count (the document's total for
/// [`extract_with_options_and_max_pages`],
/// [`page_geometry_with_max_pages`], and [`link_uris_with_max_pages`], or the
/// normalized selection's length in
/// [`per_page_pass`], [`classify_pages_with_max_pages`], and
/// [`page_layout_fold`]) before any selected page is read, so an over-limit
/// call never pays for page 0 and never reports a per-page failure instead.
/// `None` leaves the document's own 50,000-page cap ([`MAX_PAGES`]) as the
/// only limit. The refusal is [`PagesError::PageLimitExceeded`], a typed
/// policy answer rather than a message, whose `Display` is the byte-pinned
/// Python text (plain `ValueError`, no engine prefix).
fn enforce_extraction_count(
    effective_count: usize,
    max_pages: Option<usize>,
) -> Result<(), PagesError> {
    let Some(limit) = max_pages else {
        return Ok(());
    };
    if effective_count > limit {
        return Err(PagesError::PageLimitExceeded {
            count: effective_count,
            limit,
        });
    }
    Ok(())
}

/// One selected page's GFM markdown: the per-page conversion both markdown
/// surfaces make ([`markdown_pages`] joins the results, [`page_markdown`]
/// returns them). The error mapping lives here so the two cannot report
/// different failures for the same page.
fn page_markdown_at(
    doc: &PdfDocument,
    page: usize,
    options: &ConversionOptions,
) -> Result<String, PagesError> {
    doc.to_markdown(page, options).map_err(PagesError::Pdf)
}

/// The selection-and-convert engine both per-page surfaces share
/// ([`page_markdown_pass`] and [`page_text_pass`]): resolve the caller's
/// `pages=` against the already checked `page_count`
/// ([`resolve_selection_for_count`]: normalized into document order,
/// range-checked), enforce the caller-level `max_pages` ceiling against that
/// selection, and convert every selected page with `convert`, one open and one
/// parse serving them all. `None` is the whole document, parallel to the page
/// count (`[]` for a zero-page document); the index list is bounded by
/// [`MAX_PAGES`] (400 KiB of usize at the cap), a fraction of the per-page
/// output it feeds.
fn per_page_pass<T>(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
    max_pages: Option<usize>,
    convert: impl Fn(&PdfDocument, usize) -> Result<T, PagesError>,
) -> Result<Vec<T>, PagesError> {
    let selected = resolve_selection_for_count(page_count, pages)?;
    // The ceiling is checked before the first page is allocated or converted,
    // so an over-limit call never pays for content it will refuse.
    enforce_extraction_count(selected.len(), max_pages)?;
    let mut out = Vec::with_capacity(selected.len());
    for &page in selected.iter() {
        out.push(convert(doc, page)?);
    }
    Ok(out)
}

/// Convert in-memory PDF bytes to markdown over a page subset. `None` is
/// the whole document (`to_markdown_all`); `Some(pages)`: normalized
/// here (sorted, deduped) into document order, so a Rust caller's
/// arbitrary `&[1, 0]` joins as document order rather than a silently
/// out-of-order concatenation; the binding layer already delivers
/// normalized selections, this makes the core self-sufficient: converts
/// each selected page with `to_markdown(page)` and joins with
/// [`PAGE_SEPARATOR`], so `Some(&(0..n).collect::<Vec<_>>())` is
/// byte-identical to `None` (the crate-side test pins this).
pub fn markdown_pages(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
) -> Result<String, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count, selected) =
                open_with_shape_first_selection(bytes, password, pages)?;
            markdown_pages_pass(&doc, page_count, selected.as_deref())
        },
        PagesError::Pdf,
    )
}

/// Shared open-document pass for [`markdown_pages`] and
/// [`PdfDocumentHandle::to_markdown`]. Callers own parser-stack containment
/// ([`with_depth_headroom`]) and pass the already checked `page_count`.
fn markdown_pages_pass(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
) -> Result<String, PagesError> {
    let options = ConversionOptions::default();
    let Some(pages) = pages else {
        // Intentionally delegate the whole-document branch to upstream's
        // `to_markdown_all` rather than reusing the local per-page join:
        // the separator, Python cross-surface, and fuzz differential tests
        // use this branch as their independent oracle against `extract` and
        // `page_markdown`. Replacing it with the local join would make those
        // checks self-referential.
        return doc.to_markdown_all(&options).map_err(PagesError::Pdf);
    };
    let selected = resolve_selection_for_count(page_count, Some(pages))?;
    let mut out = String::new();
    for (position, page) in selected.iter().enumerate() {
        if position > 0 {
            out.push_str(PAGE_SEPARATOR);
        }
        out.push_str(&page_markdown_at(doc, *page, &options)?);
    }
    Ok(out)
}

/// Convert in-memory PDF bytes to one GFM markdown string per selected page,
/// in document order: the per-page surface whose join is
/// [`markdown_pages`]' output. One open and one parse serve every selected
/// page, so a caller that needs each page separately pays the same document
/// cost once instead of reopening it per page (the repeated-open loop), and
/// needs no assumption that [`PAGE_SEPARATOR`] never occurs inside a page's
/// own markdown (a literal `---` line does).
///
/// `None` is the whole document: the result is parallel to the page count,
/// one string per physical page (`[]` for a zero-page document), and a blank
/// or image-only page stays `""` at its own index rather than being omitted.
/// `Some(pages)` is normalized exactly as [`markdown_pages`] normalizes it
/// (sorted, deduped, document order) and the result is parallel to that
/// normalized selection, so a caller can skip a page it cannot read (a scan);
/// the normalized physical indices map the subset back to the full document.
/// Every selection refusal is
/// [`PagesError::Pages`]; the byte-for-byte join oracle is
/// `page_markdown(bytes, pages, password)?.join(PAGE_SEPARATOR)` ==
/// `markdown_pages(bytes, pages, password)?`.
///
/// The whole pass runs under [`with_depth_headroom`], like every entry point.
pub fn page_markdown(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
) -> Result<Vec<String>, PagesError> {
    page_markdown_with_max_pages(bytes, pages, password, None)
}

/// [`page_markdown`] with a caller-level page ceiling.
///
/// The ceiling is compared against the normalized selection's length after
/// the selection resolves and strictly before the first selected page is
/// converted, so an over-limit call reports the ceiling even when the first
/// selected page is damaged. `None` is [`page_markdown`] exactly.
pub fn page_markdown_with_max_pages(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    max_pages: Option<usize>,
) -> Result<Vec<String>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count, selected) =
                open_with_shape_first_selection(bytes, password, pages)?;
            page_markdown_pass(&doc, page_count, selected.as_deref(), max_pages)
        },
        PagesError::Pdf,
    )
}

/// Shared open-document pass for [`page_markdown_with_max_pages`] and
/// [`PdfDocumentHandle::page_markdown`]. Callers own parser-stack containment
/// ([`with_depth_headroom`]) and pass the already checked `page_count`.
fn page_markdown_pass(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
    max_pages: Option<usize>,
) -> Result<Vec<String>, PagesError> {
    let options = ConversionOptions::default();
    per_page_pass(doc, page_count, pages, max_pages, |doc, page| {
        page_markdown_at(doc, page, &options)
    })
}

/// Extract in-memory PDF bytes to one plain-text string per selected page, in
/// document order: pdf_oxide's per-page `extract_text` (the glyph-walk
/// text-layer surface), from one open and one parse. The standalone form of
/// the per-page text `extract` returns as its first element, for a caller that
/// wants the text and nothing else: no reopen per page, and no whole-document
/// markdown paid for alongside it.
///
/// `None` is the whole document: the result is parallel to the page count ([]
/// for a zero-page document), and a blank or image-only page stays `""` at its
/// own index rather than being omitted. `Some(pages)` is normalized exactly as
/// [`page_markdown`] normalizes it (sorted, deduped, document order) and the
/// result is parallel to that normalized selection, so a caller can skip a
/// page it cannot read (a scan). Every selection refusal is
/// [`PagesError::Pages`]. The text is byte-identical to the matching entries
/// of `extract`'s `pages` field: both call the same per-page text rule.
///
/// Equivalent to [`page_text_with_options`] with [`PdfTextLayout::Raw`].
///
/// The whole pass runs under [`with_depth_headroom`], like every entry point.
pub fn page_text(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
) -> Result<Vec<String>, PagesError> {
    page_text_with_options(bytes, pages, password, PdfTextOptions::default())
}

/// [`page_text`] with per-page text-layout options.
///
/// Same open, same `pages=` rule, same refusals, and the same `extract_text`
/// fallback as [`page_text`]; the layout only decides how each page's text is
/// ordered. [`PdfTextLayout::Visual`] and [`PdfTextLayout::Paragraphs`] answer
/// each page the way [`extract_with_options`] does with the same option, so the
/// two surfaces stay byte-identical per page in every mode. Runs under
/// [`with_depth_headroom`], like every entry point.
pub fn page_text_with_options(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    options: PdfTextOptions,
) -> Result<Vec<String>, PagesError> {
    page_text_with_options_and_max_pages(bytes, pages, password, options, None)
}

/// [`page_text_with_options`] with a caller-level page ceiling.
///
/// The ceiling is compared against the normalized selection's length after
/// the selection resolves and strictly before the first selected page is
/// converted, so an over-limit call reports the ceiling even when the first
/// selected page is damaged. `None` is [`page_text_with_options`] exactly.
pub fn page_text_with_options_and_max_pages(
    bytes: Vec<u8>,
    pages: Option<&[usize]>,
    password: Option<&str>,
    options: PdfTextOptions,
    max_pages: Option<usize>,
) -> Result<Vec<String>, PagesError> {
    with_depth_headroom(
        move || {
            let (doc, page_count, selected) =
                open_with_shape_first_selection(bytes, password, pages)?;
            page_text_pass(
                &doc,
                page_count,
                selected.as_deref(),
                options.layout,
                max_pages,
            )
        },
        PagesError::Pdf,
    )
}

/// Shared open-document pass for [`page_text_with_options_and_max_pages`] and
/// [`PdfDocumentHandle::page_text`]. Callers own parser-stack containment
/// ([`with_depth_headroom`]) and pass the already checked `page_count`.
fn page_text_pass(
    doc: &PdfDocument,
    page_count: usize,
    pages: Option<&[usize]>,
    layout: PdfTextLayout,
    max_pages: Option<usize>,
) -> Result<Vec<String>, PagesError> {
    per_page_pass(doc, page_count, pages, max_pages, |doc, page| {
        page_text_one(doc, page, layout).map_err(PagesError::Pdf)
    })
}

/// One page's plain text in the requested layout: the guarded reading order
/// when the page has one, and the engine's own assembly everywhere else —
/// always under [`PdfTextLayout::Raw`], and as the documented fallback for a
/// page whose frame or span parse the detector cannot use.
///
/// The match is exhaustive on purpose: a later layout mode has to decide here
/// how it reads a page rather than inheriting `Raw` by falling through.
fn page_text_one(
    doc: &PdfDocument,
    page: usize,
    layout: PdfTextLayout,
) -> Result<String, PdfError> {
    match layout {
        PdfTextLayout::Raw => doc.extract_text(page),
        PdfTextLayout::Visual => match visual_page_text(doc, page) {
            Some(text) => Ok(text),
            None => doc.extract_text(page),
        },
        PdfTextLayout::Paragraphs => match paragraph_page_text(doc, page) {
            Some(text) => Ok(text),
            None => doc.extract_text(page),
        },
    }
}

/// The page's guarded visual-mode text, best-effort exactly as
/// [`page_column_layout`] is: the frame and span parse are additive evidence
/// over a page the caller can still read the engine's way, so a failure here
/// falls back to [`PdfTextLayout::Raw`] rather than inventing a half-read page.
/// The text comes from the span parse alone: no link-annotation action or URI
/// is read, so no link URI can reach it.
fn visual_page_text(doc: &PdfDocument, page: usize) -> Option<String> {
    let frame = RenderFrame::read(doc, page).ok().flatten()?;
    let spans = doc.extract_spans(page).ok()?;
    render_visual_page_text(&detector_frame(&frame), &span_inputs(&frame, &spans))
}

/// The page's paragraph-mode text, over the same span parse and separation rule
/// as [`visual_page_text`] and with the same fallback: the paragraph rules only
/// add block breaks between lines the visual order already fixed. Like the
/// visual renderer it reads no link annotation, so no `/Link` URI can reach it.
fn paragraph_page_text(doc: &PdfDocument, page: usize) -> Option<String> {
    let frame = RenderFrame::read(doc, page).ok().flatten()?;
    let spans = doc.extract_spans(page).ok()?;
    render_paragraph_page_text(&detector_frame(&frame), &span_inputs(&frame, &spans))
}

#[cfg(all(test, feature = "documents"))]
mod tests {
    use super::*;

    /// The hand-built byte-deterministic PDF writer (the same object-graph
    /// pattern as the Python suite's fixtures): correct offsets, xref,
    /// trailer.
    fn objects_pdf(objects: &[&[u8]]) -> Vec<u8> {
        objects_pdf_with_trailer(objects, "")
    }

    fn objects_pdf_with_trailer(objects: &[&[u8]], trailer_extra: &str) -> Vec<u8> {
        let mut out = bytearray_header();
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
        let extra = if trailer_extra.is_empty() {
            String::new()
        } else {
            format!(" {trailer_extra}")
        };
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R{extra} >>\nstartxref\n{xref_at}\n%%EOF",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    fn bytearray_header() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n");
        out
    }

    fn content_stream(text: &str) -> Vec<u8> {
        format!("BT /F1 12 Tf 50 700 Td ({text}) Tj ET").into_bytes()
    }

    /// Two single-line pages: the `pages=` semantics' minimal honest case.
    fn two_page_pdf(first: &str, second: &str) -> Vec<u8> {
        let c1 = content_stream(first);
        let c2 = content_stream(second);
        let stream = |c: &[u8]| -> Vec<u8> {
            let mut v = format!("<< /Length {} >>\nstream\n", c.len()).into_bytes();
            v.extend_from_slice(c);
            v.extend_from_slice(b"\nendstream");
            v
        };
        let s1 = stream(&c1);
        let s2 = stream(&c2);
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &s1,
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 7 0 R >>",
            &s2,
        ])
    }

    /// The mixed document an OCR-routing caller sees: born-digital text on
    /// page 0, an image-only XObject page on page 1 (a 64x64 grayscale
    /// raster, no text operators: the scanned shape, not a blank page).
    fn text_then_scanned_pdf() -> Vec<u8> {
        let text = content_stream("born-digital line");
        let text_stream = {
            let mut v = format!("<< /Length {} >>\nstream\n", text.len()).into_bytes();
            v.extend_from_slice(&text);
            v.extend_from_slice(b"\nendstream");
            v
        };
        let mut image = b"<< /Type /XObject /Subtype /Image /Width 64 /Height 64 \
             /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 4096 >>\nstream\n"
            .to_vec();
        image.extend_from_slice(&[0u8; 4096]);
        image.extend_from_slice(b"\nendstream");
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &text_stream,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 7 0 R >> >> /Contents 8 0 R >>",
            &image,
            b"<< /Length 30 >>\nstream\nq 612 0 0 792 0 0 cm /Im0 Do Q\nendstream",
        ])
    }

    #[test]
    fn a_full_page_range_reproduces_the_whole_document_byte_for_byte() {
        let bytes = two_page_pdf("Alpha page text", "Beta page text");
        let whole = markdown_pages(bytes.clone(), None, None).unwrap();
        let full_range = markdown_pages(bytes.clone(), Some(&[0, 1]), None).unwrap();
        assert_eq!(whole, full_range, "the separator contract is broken");
        // And a subset really is a subset: page 1 alone is the tail of the
        // whole document's join.
        let only_second = markdown_pages(bytes, Some(&[1]), None).unwrap();
        assert_eq!(
            only_second,
            full_range.rsplit_once(PAGE_SEPARATOR).unwrap().1
        );
    }

    #[test]
    fn out_of_range_and_empty_selections_fail_loudly() {
        let bytes = two_page_pdf("Alpha", "Beta");
        assert!(matches!(
            markdown_pages(bytes.clone(), Some(&[2]), None),
            Err(PagesError::Pages(_))
        ));
        assert!(matches!(
            markdown_pages(bytes, Some(&[]), None),
            Err(PagesError::Pages(_))
        ));
    }

    #[test]
    fn empty_selection_refusal_precedes_page_count_damage() {
        let bytes = objects_pdf(&[b"<< /Type /Catalog >>"]);
        let options = ClassifyOptions::new(InvisibleTextPolicy::UseExisting);
        let results = [
            markdown_pages(bytes.clone(), Some(&[]), None).map(|_| ()),
            page_markdown(bytes.clone(), Some(&[]), None).map(|_| ()),
            page_text(bytes.clone(), Some(&[]), None).map(|_| ()),
            classify_pages(bytes, Some(&[]), None, options).map(|_| ()),
        ];

        for result in results {
            assert!(
                matches!(
                    result,
                    Err(PagesError::Pages(ref what))
                        if what == "pages= selected no pages: pass None for the whole document"
                ),
                "the selection shape must be refused before the damaged page tree is counted: {result:?}"
            );
        }
    }

    #[test]
    fn open_door_precedes_empty_selection_refusal() {
        let bytes = encrypted_pdf("torque", "owner-pw");
        let options = ClassifyOptions::new(InvisibleTextPolicy::UseExisting);
        let results = [
            markdown_pages(bytes.clone(), Some(&[]), None).map(|_| ()),
            page_markdown(bytes.clone(), Some(&[]), None).map(|_| ()),
            page_text(bytes.clone(), Some(&[]), None).map(|_| ()),
            classify_pages(bytes, Some(&[]), None, options).map(|_| ()),
        ];

        for result in results {
            assert!(
                matches!(result, Err(PagesError::Pdf(PdfError::EncryptedPdf))),
                "opening and authenticating must precede selection normalization: {result:?}"
            );
        }
    }

    #[test]
    fn with_depth_headroom_catches_borrowed_panics_and_reuses_thread_on_reentry() {
        let caller_tid = std::thread::current().id();
        let detail = String::from("borrowed panic detail");
        let detail_ref = detail.as_str();

        // Scoped closure borrows non-'static data and panics: must return
        // InvalidPdf rather than unwinding out of std::thread::scope.
        let panicked: Result<(), PdfError> = with_depth_headroom(
            || {
                panic!("{detail_ref}");
            },
            pdf_error_identity,
        );
        assert!(
            matches!(
                panicked,
                Err(PdfError::InvalidPdf(ref msg)) if msg.contains("borrowed panic detail")
            ),
            "expected borrowed panic to become PdfError::InvalidPdf, got {panicked:?}"
        );

        // Outer call runs on a fresh worker thread; nested re-entrant call
        // must reuse that same thread rather than spawning a second one.
        let (outer_tid, inner_tid) = with_depth_headroom(
            || {
                let outer = std::thread::current().id();
                let inner = with_depth_headroom(
                    || Ok::<_, PdfError>(std::thread::current().id()),
                    pdf_error_identity,
                )?;
                Ok::<_, PdfError>((outer, inner))
            },
            pdf_error_identity,
        )
        .unwrap();
        assert_ne!(
            outer_tid, caller_tid,
            "outer with_depth_headroom must spawn a dedicated headroom worker"
        );
        assert_eq!(
            outer_tid, inner_tid,
            "re-entrant with_depth_headroom must not spawn a second thread"
        );

        // A panic inside a re-entrant call still unwinds to the outer join and
        // converts cleanly to InvalidPdf without poisoning subsequent calls.
        let nested_panic: Result<(), PdfError> = with_depth_headroom(
            || with_depth_headroom(|| panic!("nested {detail_ref}"), pdf_error_identity),
            pdf_error_identity,
        );
        assert!(
            matches!(
                nested_panic,
                Err(PdfError::InvalidPdf(ref msg)) if msg.contains("nested borrowed panic detail")
            ),
            "expected nested panic to become PdfError::InvalidPdf, got {nested_panic:?}"
        );
        assert!(!IN_PARSER_HEADROOM.with(std::cell::Cell::get));
    }

    #[test]
    fn the_selection_is_normalized_into_document_order() {
        // The core does not trust the caller's deduped/order contract: a
        // Rust-side `&[1, 0]` joins in document order (byte-identical to
        // the sorted selection and to the whole-document tail), and a
        // duplicated index converts its page once: never a repeated or
        // out-of-order concatenation. The binding layer already delivers
        // normalized selections; this makes the core self-sufficient.
        let bytes = two_page_pdf("Alpha page text", "Beta page text");
        let sorted = markdown_pages(bytes.clone(), Some(&[0, 1]), None).unwrap();
        assert_eq!(
            markdown_pages(bytes.clone(), Some(&[1, 0]), None).unwrap(),
            sorted
        );
        assert_eq!(
            markdown_pages(bytes.clone(), Some(&[0, 0, 1, 1]), None).unwrap(),
            sorted
        );
        // a normalized subset still behaves: page 1 alone, however spelled
        let only_second = markdown_pages(bytes.clone(), Some(&[1]), None).unwrap();
        assert_eq!(
            markdown_pages(bytes, Some(&[1, 1, 1]), None).unwrap(),
            only_second
        );
    }

    /// The borrow fast path: `normalize_selection` hands a strictly
    /// increasing selection straight back as [`Cow::Borrowed`] (no copy),
    /// and only pays the sort + dedup allocation (`Cow::Owned`) when the
    /// caller's slice actually needs it. The empty slice refuses before
    /// either arm, byte-pinned like every selection refusal.
    #[test]
    fn normalize_selection_borrows_strictly_increasing_slices_and_owns_the_rest() {
        // Strictly increasing: document order as-is, borrowed.
        for already_sorted in [&[1][..], &[0, 1, 2], &(0..500).collect::<Vec<usize>>()] {
            match normalize_selection(already_sorted) {
                Ok(Cow::Borrowed(borrowed)) => assert_eq!(borrowed, already_sorted),
                other => panic!("strictly increasing selection must borrow, got {other:?}"),
            }
        }

        // Unsorted or duplicated: same normalized values, but owned —
        // the allocation is the sort + dedup, not a redundant copy.
        for needs_work in [&[2, 1, 0][..], &[0, 0, 1, 1], &[1, 0, 1]] {
            match normalize_selection(needs_work) {
                Ok(Cow::Owned(owned)) => {
                    let mut expected = needs_work.to_vec();
                    expected.sort_unstable();
                    expected.dedup();
                    assert_eq!(owned, expected);
                }
                other => panic!("unsorted/duplicated selection must own, got {other:?}"),
            }
        }

        // The empty selection refuses before either arm, byte-pinned.
        assert!(matches!(
            normalize_selection(&[]),
            Err(PagesError::Pages(what)) if what == "pages= selected no pages: pass None for the whole document"
        ));
    }

    /// The per-page surface's exact join oracle: whatever the selection
    /// spelling (whole document, one page, unsorted, duplicated), the list
    /// joins with [`PAGE_SEPARATOR`] back to the byte-identical
    /// `markdown_pages` answer, and the whole document is parallel to the
    /// page count.
    #[test]
    fn page_markdown_joins_byte_for_byte_to_the_whole_document_conversion() {
        let bytes = two_page_pdf("Alpha page text", "Beta page text");
        let selections: [Option<&[usize]>; 5] = [
            None,
            Some(&[0, 1]),
            Some(&[1, 0]),
            Some(&[0, 0, 1, 1]),
            Some(&[1]),
        ];
        for selection in selections {
            let pages = page_markdown(bytes.clone(), selection, None).unwrap();
            assert_eq!(
                pages.join(PAGE_SEPARATOR),
                markdown_pages(bytes.clone(), selection, None).unwrap(),
                "selection {selection:?}"
            );
        }
        let whole = page_markdown(bytes, None, None).unwrap();
        assert_eq!(whole.len(), 2, "one entry per physical page");
        assert!(whole[0].contains("Alpha page text"));
        assert!(whole[1].contains("Beta page text"));
    }

    /// A page whose own markdown is a literal `---` line stays one page:
    /// the page boundary is the list position, so a rule a page's content
    /// carries is content, never a boundary.
    #[test]
    fn page_markdown_keeps_a_literal_separator_line_inside_its_page() {
        let bytes = two_page_pdf("Alpha page text", "---");
        let pages = page_markdown(bytes.clone(), None, None).unwrap();
        assert_eq!(pages.len(), 2);
        assert_eq!(pages[1].lines().collect::<Vec<_>>(), vec!["---"]);
        assert_eq!(
            pages.join(PAGE_SEPARATOR),
            markdown_pages(bytes, None, None).unwrap()
        );
    }

    /// A zero-page document has no pages to convert: the per-page answer is
    /// the empty list (the joined form the empty string), not an error.
    #[test]
    fn page_markdown_of_a_zero_page_document_is_empty() {
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [] /Count 0 >>",
        ]);
        assert_eq!(
            page_markdown(bytes.clone(), None, None).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(markdown_pages(bytes, None, None).unwrap(), "");
    }

    /// Contentless blank and image-only XObject pages stay `""` at their
    /// own index (never omitted), and selecting the born-digital page alone
    /// skips the scan cleanly: the selection is a page-index set, not a
    /// join whose positions shift.
    #[test]
    fn page_markdown_preserves_empty_pages_and_can_skip_a_scanned_one() {
        let blank = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        assert_eq!(
            page_markdown(blank.clone(), None, None).unwrap(),
            vec![String::new()]
        );
        assert_eq!(markdown_pages(blank, None, None).unwrap(), "");

        let mixed = text_then_scanned_pdf();
        let pages = page_markdown(mixed.clone(), None, None).unwrap();
        assert_eq!(pages.len(), 2);
        assert!(pages[0].contains("born-digital line"));
        assert_eq!(pages[1], "");
        assert_eq!(
            pages.join(PAGE_SEPARATOR),
            markdown_pages(mixed.clone(), None, None).unwrap()
        );
        let only_text = page_markdown(mixed.clone(), Some(&[0]), None).unwrap();
        assert_eq!(only_text, vec![pages[0].clone()]);
        assert_eq!(
            only_text.join(PAGE_SEPARATOR),
            markdown_pages(mixed, Some(&[0]), None).unwrap()
        );
    }

    /// The encrypted door governs the per-page surface unchanged: a locked
    /// document refuses, a wrong password refuses in its own words, and the
    /// right password unlocks into the contentless page's empty string.
    #[test]
    fn page_markdown_keeps_the_fail_closed_encryption_door() {
        let locked = encrypted_pdf("torque", "owner-pw");
        assert!(matches!(
            page_markdown(locked.clone(), None, None),
            Err(PagesError::Pdf(PdfError::EncryptedPdf))
        ));
        let err = page_markdown(locked.clone(), None, Some("not-the-password")).unwrap_err();
        assert!(err.to_string().contains("did not unlock"), "{err}");
        assert_eq!(
            page_markdown(locked, None, Some("torque")).unwrap(),
            vec![String::new()]
        );
    }

    /// The selection refusals are the same bytes as `markdown_pages`': one
    /// shared normalization owns them, so the per-page surface cannot drift
    /// into its own wording or precedence.
    #[test]
    fn page_markdown_reports_the_shared_selection_refusals() {
        let bytes = two_page_pdf("Alpha", "Beta");
        for selection in [Vec::new(), vec![2]] {
            let per_page = page_markdown(bytes.clone(), Some(&selection), None).unwrap_err();
            let joined = markdown_pages(bytes.clone(), Some(&selection), None).unwrap_err();
            assert!(matches!(per_page, PagesError::Pages(_)), "{per_page:?}");
            assert_eq!(per_page.to_string(), joined.to_string());
        }
    }

    /// A two-page text document whose second page is a null object: opening
    /// and counting the document succeed, while classifying that page fails
    /// closed.
    fn damaged_second_page_pdf() -> Vec<u8> {
        let s0 = stream_object(b"", &content_stream("Page zero text"));
        let s1 = stream_object(b"", &content_stream("Page one text"));
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
              /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &s0,
            b"null",
            &s1,
        ])
    }

    /// A two-page document whose page entries are null objects: opening and
    /// counting the document succeed (page count 2), reading page 0 fails with
    /// a PDF error, and an over-limit call must refuse before reaching page 0.
    fn damaged_first_page_pdf() -> Vec<u8> {
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
            b"null",
            b"null",
        ])
    }

    /// The caller-ceiling refusal's one shape on every budgeted entry: the
    /// typed variant carrying both counts, and the byte-pinned message the
    /// Python side raises (a plain `ValueError`, no engine prefix).
    fn assert_page_limit_refusal(err: PagesError, count: usize, limit: usize) {
        assert!(
            matches!(
                err,
                PagesError::PageLimitExceeded {
                    count: found_count,
                    limit: found_limit,
                } if found_count == count && found_limit == limit
            ),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!("PDF extraction count {count} exceeds the max_pages ceiling of {limit}")
        );
        assert!(
            std::error::Error::source(&err).is_none(),
            "the ceiling is the leaf error, with no underlying source"
        );
    }

    /// `classify_pages` reports the document's total page count while every
    /// verdict, kind rollup, and OCR index describes only the normalized
    /// selection. The indices stay physical (gaps included), so a subset maps
    /// back to the full document.
    #[test]
    fn classify_pages_scopes_verdicts_to_the_selection_and_keeps_the_total_count() {
        let bytes = pages_pdf(&[
            SamplePage::Text("born digital text page"),
            SamplePage::Scanned,
            SamplePage::Blank,
        ]);
        let options = ClassifyOptions::new(InvisibleTextPolicy::UseExisting);

        let whole = classify_pages(bytes.clone(), None, None, options).unwrap();
        assert_eq!(whole.page_count, 3);
        assert_eq!(
            whole.page_kinds,
            vec![PageKind::TextLayer, PageKind::Scanned, PageKind::Empty]
        );
        assert_eq!(whole.pages_needing_ocr, vec![1]);

        // A selection of text + blank pages skips the scan: the scan's index
        // is absent from every rollup, and the blank stays Empty (not OCR).
        let quiet = classify_pages(bytes.clone(), Some(&[2, 0, 2]), None, options).unwrap();
        assert_eq!(quiet.page_count, 3);
        assert_eq!(quiet.page_kinds, vec![PageKind::TextLayer, PageKind::Empty]);
        assert_eq!(quiet.pages_needing_ocr, Vec::<usize>::new());
        assert_eq!(
            quiet
                .pages
                .iter()
                .map(|page| page.page_index)
                .collect::<Vec<_>>(),
            vec![0, 2]
        );

        // A selection of the scan alone reports its physical index, not an
        // offset into the subset.
        let scan = classify_pages(bytes, Some(&[1]), None, options).unwrap();
        assert_eq!(scan.page_count, 3);
        assert_eq!(scan.page_kinds, vec![PageKind::Scanned]);
        assert_eq!(scan.pages_needing_ocr, vec![1]);
    }

    /// An unselected damaged page never reaches `classify_one_page`: the
    /// selection succeeds cleanly, while the whole-document call still fails
    /// closed naming that page.
    #[test]
    fn classify_pages_never_inspects_an_unselected_damaged_page() {
        let bytes = damaged_second_page_pdf();
        let options = ClassifyOptions::new(InvisibleTextPolicy::UseExisting);

        let selected = classify_pages(bytes.clone(), Some(&[0]), None, options).unwrap();
        assert_eq!(selected.page_count, 2);
        assert_eq!(selected.page_kinds, vec![PageKind::TextLayer]);
        assert_eq!(selected.pages[0].page_index, 0);

        let whole = classify(bytes, None)
            .err()
            .expect("the whole-document call must reach the damaged page");
        assert!(
            whole.to_string().contains("page 1"),
            "the unselected-damage case must not hide the whole-document failure: {whole}"
        );
    }

    /// The caller ceiling is enforced before any page content is read: an
    /// over-limit call reports the ceiling even when page 0 is damage the
    /// content pass would trip over.
    #[test]
    fn max_pages_refuses_before_the_first_page_is_read() {
        let bytes = damaged_first_page_pdf();

        // Structural control: the PDF opens cleanly and its page tree counts
        // cleanly to 2, so the extraction failure below comes from reading
        // page 0 rather than a broken header, xref table, or catalog.
        assert_eq!(page_count(bytes.clone(), None).unwrap(), 2);

        // Selecting page 0 alone fits max_pages=1 and fails in the engine,
        // confirming page 0 itself is unrecoverable when reached.
        let page0_damage = page_text_with_options_and_max_pages(
            bytes.clone(),
            Some(&[0]),
            None,
            PdfTextOptions::default(),
            Some(1),
        )
        .expect_err("reading damaged page 0 within budget must fail in the engine");
        assert!(
            matches!(page0_damage, PagesError::Pdf(_)),
            "{page0_damage:?}"
        );

        let refusal = extract_with_options_and_max_pages(
            bytes.clone(),
            None,
            PdfTextOptions::default(),
            Some(1),
        )
        .err()
        .expect("a budget below the two-page document must refuse");
        assert_page_limit_refusal(refusal, 2, 1);

        // Without the ceiling the whole-document call reaches damaged page 0
        // and fails with a PDF error: the ceiling really did pre-empt reading it.
        let damage =
            extract_with_options_and_max_pages(bytes, None, PdfTextOptions::default(), None)
                .err()
                .expect("without a ceiling the whole-document walk reaches damaged page 0");
        assert!(matches!(damage, PagesError::Pdf(_)), "{damage:?}");
    }

    /// The ceiling counts the normalized selection, not the document: repeats
    /// and caller order collapse first, so `[0, 0, 1]` is two pages against a
    /// budget of two, and a single-page selection fits a budget of one inside
    /// a larger document.
    #[test]
    fn max_pages_counts_the_normalized_selection() {
        let bytes = two_page_pdf("Alpha", "Beta");
        assert_eq!(
            page_markdown_with_max_pages(bytes.clone(), Some(&[0, 0, 1]), None, Some(2))
                .unwrap()
                .len(),
            2
        );
        let refusal = page_markdown_with_max_pages(bytes.clone(), Some(&[0, 0, 1]), None, Some(1))
            .unwrap_err();
        assert_page_limit_refusal(refusal, 2, 1);
        assert_eq!(
            page_text_with_options_and_max_pages(
                bytes.clone(),
                Some(&[1]),
                None,
                PdfTextOptions::default(),
                Some(1),
            )
            .unwrap(),
            vec!["Beta"]
        );
        // A zero-page document is inside every positive budget.
        let zero = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [] /Count 0 >>",
        ]);
        assert!(
            page_markdown_with_max_pages(zero.clone(), None, None, Some(1))
                .unwrap()
                .is_empty()
        );
        assert!(
            page_text_with_options_and_max_pages(
                zero.clone(),
                None,
                None,
                PdfTextOptions::default(),
                Some(1),
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            extract_with_options_and_max_pages(zero, None, PdfTextOptions::default(), Some(1))
                .unwrap()
                .pages
                .is_empty()
        );
    }

    /// The selection-taking inspection surfaces and the geometry sibling
    /// carry the extraction family's caller ceiling: charged against the
    /// normalized selection for classify and layout (so `[0, 0, 1]` is two
    /// pages), against the document's total count for geometry (which has no
    /// `pages=` at all), and always before the first page is read. The
    /// geometry sibling reports it as [`PagesError::PageLimitExceeded`], not
    /// the [`PdfError`] its selection-free sibling returns, so the binding can
    /// raise the shared plain message with the ceiling's `.kind`. The link
    /// walk's own ceiling is pinned by
    /// [`link_uris_charges_the_document_page_count_before_reading_annotations`]
    /// below.
    #[test]
    fn max_pages_ceiling_covers_the_inspection_surfaces() {
        let bytes = two_page_pdf("Alpha", "Beta");
        let options = ClassifyOptions::new(InvisibleTextPolicy::UseExisting);

        assert_eq!(
            classify_pages_with_max_pages(bytes.clone(), Some(&[0, 0, 1]), None, options, Some(2))
                .unwrap()
                .page_kinds
                .len(),
            2
        );
        assert_eq!(
            page_layout_with_max_pages(bytes.clone(), Some(&[0, 0, 1]), None, "pdf", Some(2))
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            page_layout_with_analysis_and_max_pages(
                bytes.clone(),
                Some(&[1]),
                None,
                "pdf",
                Some(1),
            )
            .unwrap()
            .len(),
            1
        );
        assert_eq!(
            page_geometry_with_max_pages(bytes.clone(), None, Some(2))
                .unwrap()
                .len(),
            2
        );

        for refusal in [
            classify_pages_with_max_pages(bytes.clone(), Some(&[0, 0, 1]), None, options, Some(1))
                .err(),
            page_layout_with_max_pages(bytes.clone(), Some(&[0, 0, 1]), None, "pdf", Some(1)).err(),
            page_layout_with_analysis_and_max_pages(bytes.clone(), None, None, "pdf", Some(1))
                .err(),
            page_geometry_with_max_pages(bytes.clone(), None, Some(1)).err(),
        ] {
            let refusal = refusal.expect("an over-limit call must refuse");
            assert_page_limit_refusal(refusal, 2, 1);
        }

        // `None` is exactly the unbudgeted sibling.
        assert_eq!(
            classify_pages_with_max_pages(bytes.clone(), Some(&[0]), None, options, None)
                .unwrap()
                .page_kinds,
            classify_pages(bytes.clone(), Some(&[0]), None, options)
                .unwrap()
                .page_kinds
        );
        assert_eq!(
            page_geometry_with_max_pages(bytes.clone(), None, None).unwrap(),
            page_geometry(bytes, None).unwrap()
        );

        // A zero-page document sits inside every positive budget.
        let zero = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [] /Count 0 >>",
        ]);
        assert!(
            classify_pages_with_max_pages(zero.clone(), None, None, options, Some(1))
                .unwrap()
                .page_kinds
                .is_empty()
        );
        assert!(
            page_layout_with_max_pages(zero.clone(), None, None, "pdf", Some(1))
                .unwrap()
                .is_empty()
        );
        assert!(
            page_geometry_with_max_pages(zero, None, Some(1))
                .unwrap()
                .is_empty()
        );
    }

    /// The plain-text surface's differential oracle: whatever the selection
    /// spelling (whole document, one page, unsorted, duplicated), the list is
    /// byte-identical to the per-page text `extract` returns over the same
    /// page range, and the whole document is parallel to the page count: both
    /// surfaces call `extract_text(page)` over the same pages, so they cannot
    /// drift.
    #[test]
    fn page_text_matches_the_extracted_per_page_text_for_every_selection() {
        let bytes = two_page_pdf("Alpha page text", "Beta page text");
        let extracted = extract(bytes.clone(), None).unwrap().pages;
        assert_eq!(extracted, vec!["Alpha page text", "Beta page text"]);
        assert_eq!(
            page_text(bytes.clone(), None, None).unwrap(),
            extracted,
            "the whole document"
        );
        // Normalized selections map into the same full extraction: page
        // order, each selected page once, however the caller spelled it.
        assert_eq!(
            page_text(bytes.clone(), Some(&[1, 0, 1]), None).unwrap(),
            vec![extracted[0].clone(), extracted[1].clone()]
        );
        assert_eq!(
            page_text(bytes, Some(&[1]), None).unwrap(),
            vec![extracted[1].clone()]
        );
    }

    /// Contentless blank and image-only XObject pages stay `""` at their own
    /// index (never omitted), and selecting the born-digital page alone skips
    /// the scan cleanly: the selection is a page-index set, not a list whose
    /// positions shift.
    #[test]
    fn page_text_preserves_empty_pages_and_can_skip_a_scanned_one() {
        let blank = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        assert_eq!(page_text(blank, None, None).unwrap(), vec![String::new()]);

        let mixed = text_then_scanned_pdf();
        let pages = page_text(mixed.clone(), None, None).unwrap();
        assert_eq!(pages.len(), 2);
        assert!(pages[0].contains("born-digital line"));
        assert_eq!(pages[1], "");
        assert_eq!(
            page_text(mixed, Some(&[0]), None).unwrap(),
            vec![pages[0].clone()]
        );
    }

    /// A zero-page document has no text to extract: the answer is the empty
    /// list, not an error.
    #[test]
    fn page_text_of_a_zero_page_document_is_empty() {
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [] /Count 0 >>",
        ]);
        assert_eq!(page_text(bytes, None, None).unwrap(), Vec::<String>::new());
    }

    /// The encrypted door governs the plain-text surface unchanged: a locked
    /// document refuses, a wrong password refuses in its own words, and the
    /// right password unlocks into the contentless page's empty string.
    #[test]
    fn page_text_keeps_the_fail_closed_encryption_door() {
        let locked = encrypted_pdf("torque", "owner-pw");
        assert!(matches!(
            page_text(locked.clone(), None, None),
            Err(PagesError::Pdf(PdfError::EncryptedPdf))
        ));
        let err = page_text(locked.clone(), None, Some("not-the-password")).unwrap_err();
        assert!(err.to_string().contains("did not unlock"), "{err}");
        assert_eq!(
            page_text(locked, None, Some("torque")).unwrap(),
            vec![String::new()]
        );
    }

    /// The selection refusals are the same bytes as `page_markdown`'s: one
    /// shared normalization owns them, so the plain-text surface cannot drift
    /// into its own wording or precedence.
    #[test]
    fn page_text_reports_the_shared_selection_refusals() {
        let bytes = two_page_pdf("Alpha", "Beta");
        for selection in [Vec::new(), vec![2]] {
            let text = page_text(bytes.clone(), Some(&selection), None).unwrap_err();
            let markdown = page_markdown(bytes.clone(), Some(&selection), None).unwrap_err();
            assert!(matches!(text, PagesError::Pages(_)), "{text:?}");
            assert_eq!(text.to_string(), markdown.to_string());
        }
    }

    #[test]
    fn pages_error_forwards_underlying_pdf_error_as_source() {
        use std::error::Error as _;

        let pdf_err = PagesError::Pdf(PdfError::EncryptedPdf);
        let source = pdf_err
            .source()
            .expect("PagesError::Pdf must expose the wrapped PdfError as source()");
        assert!(
            matches!(
                source.downcast_ref::<PdfError>(),
                Some(PdfError::EncryptedPdf)
            ),
            "source() must forward the wrapped PdfError"
        );

        let selection_err = PagesError::Pages("empty selection".into());
        assert!(
            selection_err.source().is_none(),
            "PagesError::Pages has no underlying source error"
        );
    }

    #[test]
    fn classify_names_the_image_only_pages() {
        // A contentless page (no content stream) is image-only by the
        // preflight's definition; the text page is not.
        let text_stream = {
            let c = content_stream("text page");
            let mut v = format!("<< /Length {} >>\nstream\n", c.len()).into_bytes();
            v.extend_from_slice(&c);
            v.extend_from_slice(b"\nendstream");
            v
        };
        let objects: Vec<&[u8]> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &text_stream,
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ];
        let classification = classify(objects_pdf(&objects), None).unwrap();
        assert_eq!(classification.page_count, 2);
        // A text page and a blank page: the blank page is Empty, which is
        // distinct from Scanned, so the OCR list is empty (a blank page is
        // not an image to recover; pdf_oxide's rule, mapped faithfully).
        assert_eq!(
            classification.page_kinds,
            vec![PageKind::TextLayer, PageKind::Empty]
        );
        assert_eq!(classification.pages_needing_ocr, Vec::<usize>::new());
    }

    /// A page whose only content is an image XObject (an uncompressed
    /// 64x64 grayscale raster, no /Filter, valid PDF, no compressor
    /// needed): the scanned shape, which must land in pages_needing_ocr
    /// (unlike blank, and unlike the 1x1 near-empty case the classifier
    /// legitimately reads as blank).
    #[test]
    fn classify_names_an_image_only_page_scanned_and_lists_it_for_ocr() {
        let mut image_object: Vec<u8> = b"<< /Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 4096 >>\nstream\n".to_vec();
        image_object.extend_from_slice(&vec![0u8; 4096]);
        image_object.extend_from_slice(b"\nendstream");
        let objects: Vec<&[u8]> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 5 0 R >> >> /Contents 4 0 R >>",
            b"<< /Length 30 >>\nstream\nq 612 0 0 792 0 0 cm /Im0 Do Q\nendstream",
            &image_object,
        ];
        let bytes = objects_pdf(&objects);
        let classification = classify(bytes.clone(), None).unwrap();
        assert_eq!(classification.page_kinds, vec![PageKind::Scanned]);
        assert_eq!(classification.pages_needing_ocr, vec![0]);
        // Nothing local can read a scan: the extract probe agrees (empty
        // text) without fabricating content.
        let extracted = extract(bytes, None).unwrap();
        assert_eq!(extracted.pages, vec![String::new()]);
    }

    #[test]
    fn classify_reason_and_page_kind_mappings_cover_all_engine_variants() {
        use pdf_oxide::extractors::auto::{PageKind as EngineKind, ReasonCode as EngineReason};

        let kind_cases = [
            (
                EngineKind::TextLayer,
                PageKind::TextLayer,
                "text",
                true,
                false,
            ),
            (
                EngineKind::Scanned,
                PageKind::Scanned,
                "scanned",
                false,
                true,
            ),
            (
                EngineKind::ImageText,
                PageKind::ImageText,
                "image_text",
                true,
                true,
            ),
            (EngineKind::Mixed, PageKind::Mixed, "mixed", true, true),
            (EngineKind::Empty, PageKind::Empty, "empty", false, false),
        ];
        for (engine, expected, name, has_text, needs_ocr) in kind_cases {
            let mapped = PageKind::try_from_engine(engine).unwrap();
            assert_eq!(mapped, expected);
            assert_eq!(mapped.name(), name);
            assert_eq!(mapped.has_text(), has_text);
            assert_eq!(mapped.needs_ocr(), needs_ocr);
        }

        let reason_cases = [
            (EngineReason::Ok, ClassifyReason::Ok, "ok"),
            (
                EngineReason::NativeTextHighConfidence,
                ClassifyReason::NativeTextHighConfidence,
                "native_text_high_confidence",
            ),
            (
                EngineReason::NoTextLayerPresent,
                ClassifyReason::NoTextLayerPresent,
                "no_text_layer_present",
            ),
            (
                EngineReason::TextLayerBelowThreshold,
                ClassifyReason::TextLayerBelowThreshold,
                "text_layer_below_threshold",
            ),
            (
                EngineReason::GlyphMappingMissing,
                ClassifyReason::GlyphMappingMissing,
                "glyph_mapping_missing",
            ),
            (
                EngineReason::EncryptedNoExtractPermission,
                ClassifyReason::EncryptedNoExtractPermission,
                "encrypted_no_extract_permission",
            ),
            (
                EngineReason::ImageTableReconstructed,
                ClassifyReason::ImageTableReconstructed,
                "image_table_reconstructed",
            ),
            (
                EngineReason::ImageTableNoStructure,
                ClassifyReason::ImageTableNoStructure,
                "image_table_no_structure",
            ),
            (
                EngineReason::ChartNotTranscribed,
                ClassifyReason::ChartNotTranscribed,
                "chart_not_transcribed",
            ),
            (
                EngineReason::OcrRequestedButUnavailable,
                ClassifyReason::OcrRequestedButUnavailable,
                "ocr_requested_but_unavailable",
            ),
            (
                EngineReason::OcrLowConfidenceFallback,
                ClassifyReason::OcrLowConfidenceFallback,
                "ocr_low_confidence_fallback",
            ),
            (EngineReason::Empty, ClassifyReason::Empty, "empty"),
        ];
        for (engine, expected, name) in reason_cases {
            let mapped = ClassifyReason::from_engine(engine);
            assert_eq!(mapped, expected);
            assert_eq!(mapped.name(), name);
        }
        assert_eq!(ClassifyReason::Unrecognized.name(), "unrecognized");
    }

    #[test]
    fn classify_fails_closed_on_per_page_errors_with_page_index() {
        let c0 = stream_object(b"", &content_stream("Page zero succeeds"));

        // Missing /MediaBox on page 1 of a 2-page PDF.
        let missing_mediabox = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &c0,
            b"<< /Type /Page /Parent 2 0 R >>",
        ]);
        let err = classify(missing_mediabox, None)
            .err()
            .expect("missing MediaBox on page 1 must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("page 1"),
            "missing MediaBox error must name 0-based page 1, got: {msg}"
        );

        // Null page object on page 1 of a 2-page PDF.
        let null_page = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &c0,
            b"null",
        ]);
        let err = classify(null_page, None)
            .err()
            .expect("null page object on page 1 must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("page 1"),
            "null page object error must name 0-based page 1, got: {msg}"
        );

        // /Count 3 over 1 /Kids entry: page 0 succeeds, page 1 fails.
        let truncated_kids = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 3 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &c0,
        ]);
        let err = classify(truncated_kids, None)
            .err()
            .expect("/Count 3 over 1 /Kids entry must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("page 1"),
            "truncated /Kids error must name 0-based page 1, got: {msg}"
        );
    }

    #[test]
    fn classify_zero_page_pdf_returns_empty_lists() {
        let zero_pages = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [] /Count 0 >>",
        ]);
        let cls = classify(zero_pages, None).unwrap();
        assert_eq!(cls.page_count, 0);
        assert!(cls.page_kinds.is_empty());
        assert!(cls.pages_needing_ocr.is_empty());
        assert!(cls.pages.is_empty());
    }

    #[test]
    fn classify_exposes_per_page_signals_and_image_text_hybrid_rule() {
        let pixels = vec![0u8; 64 * 64];
        let image_obj = stream_object(
            b"/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray /BitsPerComponent 8",
            &pixels,
        );
        // Page 0: born-digital text.
        let text_stream = stream_object(
            b"",
            b"BT /F1 12 Tf 50 700 Td (Quarterly engineering report with clean native text.) Tj ET",
        );
        // Page 1: scanned full-page image-only.
        let scan_stream = stream_object(b"", b"q 612 0 0 792 0 0 cm /Im0 Do Q");
        // Page 2: hybrid ImageText (clean >=24 char text + sub-page image with 0.05 < area < 0.80).
        let hybrid_stream = stream_object(
            b"",
            b"q 200 0 0 250 50 50 cm /Im0 Do Q\nBT /F1 12 Tf 50 700 Td (Quarterly financial report with embedded chart figure.) Tj ET",
        );
        // Page 3: OCR-sidecar invisible 3 Tr text over a full-page scan.
        let sidecar_stream = stream_object(
            b"",
            b"q 612 0 0 792 0 0 cm /Im0 Do Q\nBT /F1 12 Tf 3 Tr 50 700 Td (Searchable invisible OCR text layer over scanned page.) Tj ET",
        );
        // Page 4: vector-path page (two stroked paths, no text, no image).
        let vector_stream = stream_object(b"", b"50 50 200 100 re S\n100 200 m 300 400 l S");

        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [5 0 R 6 0 R 7 0 R 8 0 R 9 0 R 10 0 R] /Count 6 >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &image_obj,
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> /MediaBox [0 0 612 792] /Contents 11 0 R >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im0 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 12 0 R >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> /XObject << /Im0 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 13 0 R >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> /XObject << /Im0 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 14 0 R >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 15 0 R >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            &text_stream,
            &scan_stream,
            &hybrid_stream,
            &sidecar_stream,
            &vector_stream,
        ]);

        let cls = classify(bytes, None).unwrap();
        assert_eq!(cls.page_count, 6);
        assert_eq!(cls.pages.len(), 6);
        assert_eq!(
            cls.page_kinds,
            vec![
                PageKind::TextLayer,
                PageKind::Scanned,
                PageKind::ImageText,
                PageKind::TextLayer,
                PageKind::Empty,
                PageKind::Empty,
            ]
        );
        assert_eq!(cls.pages_needing_ocr, vec![1, 2]);
        for (idx, page) in cls.pages.iter().enumerate() {
            assert_eq!(page.page_index, idx);
            assert_eq!(page.kind, cls.page_kinds[idx]);
        }

        // Page 0: born-digital text.
        assert_eq!(
            cls.pages[0].reason,
            ClassifyReason::NativeTextHighConfidence
        );
        assert!(cls.pages[0].text_char_count >= 24);
        assert!(cls.pages[0].text_area_ratio > 0.0);
        assert_eq!(cls.pages[0].image_area_ratio, 0.0);
        assert_eq!(cls.pages[0].invisible_text_ratio, 0.0);
        assert_eq!(cls.pages[0].garbled_ratio, 0.0);

        // Page 1: scanned image-only.
        assert_eq!(cls.pages[1].reason, ClassifyReason::NoTextLayerPresent);
        assert_eq!(cls.pages[1].text_char_count, 0);
        assert!(cls.pages[1].image_area_ratio >= 0.99);

        // Page 2: ImageText hybrid.
        assert_eq!(cls.pages[2].reason, ClassifyReason::Ok);
        assert!(cls.pages[2].text_char_count >= 24);
        assert!(cls.pages[2].image_area_ratio > 0.05 && cls.pages[2].image_area_ratio < 0.80);

        // Page 3: OCR-sidecar 3 Tr invisible text over full-page scan.
        assert_eq!(
            cls.pages[3].reason,
            ClassifyReason::NativeTextHighConfidence
        );
        assert!(cls.pages[3].invisible_text_ratio >= 0.99);
        assert!(cls.pages[3].image_area_ratio >= 0.99);

        // Page 4: vector paths.
        assert!(cls.pages[4].vector_path_count > 0);
        assert_eq!(cls.pages[4].text_char_count, 0);

        // Page 5: blank page.
        assert_eq!(cls.pages[5].reason, ClassifyReason::Empty);
        assert_eq!(cls.pages[5].text_char_count, 0);
        assert_eq!(cls.pages[5].image_area_ratio, 0.0);
        assert_eq!(cls.pages[5].vector_path_count, 0);
    }

    #[test]
    fn contextualize_classify_page_error_preserves_contract_variants() {
        let io_err = contextualize_classify_page_error(
            3,
            PdfError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated stream",
            )),
        );
        match io_err {
            PdfError::Io(io) => {
                assert_eq!(io.kind(), std::io::ErrorKind::UnexpectedEof);
                let msg = io.to_string();
                assert!(
                    msg.contains("page 3"),
                    "expected page 3 context, got: {msg}"
                );
                assert!(
                    msg.contains("truncated stream"),
                    "expected original io detail, got: {msg}"
                );
            }
            other => panic!("expected PdfError::Io, got {other:?}"),
        }

        let enc_err = contextualize_classify_page_error(2, PdfError::EncryptedPdf);
        assert!(
            matches!(enc_err, PdfError::EncryptedPdf),
            "expected PdfError::EncryptedPdf, got {enc_err:?}"
        );

        let unsup_err =
            contextualize_classify_page_error(4, PdfError::Unsupported("unrecognized kind".into()));
        match unsup_err {
            PdfError::Unsupported(msg) => {
                assert!(
                    msg.contains("page 4"),
                    "expected page 4 context, got: {msg}"
                );
                assert!(
                    msg.contains("unrecognized kind"),
                    "expected original unsupported detail, got: {msg}"
                );
            }
            other => panic!("expected PdfError::Unsupported, got {other:?}"),
        }

        let invalid_err =
            contextualize_classify_page_error(1, PdfError::InvalidPdf("missing MediaBox".into()));
        match invalid_err {
            PdfError::InvalidPdf(msg) => {
                assert!(
                    msg.contains("page 1"),
                    "expected page 1 context, got: {msg}"
                );
                assert!(
                    msg.contains("missing MediaBox"),
                    "expected original invalid detail, got: {msg}"
                );
            }
            other => panic!("expected PdfError::InvalidPdf, got {other:?}"),
        }

        let guard_err = contextualize_classify_page_error(0, form_visits_refusal(0));
        assert_eq!(
            guard_err.to_string(),
            format!(
                "Invalid PDF: PDF page 0 exceeds Form XObject expansion visit ceiling ({MAX_FORM_XOBJECT_VISITS})"
            )
        );
        let layout_guard_err = page_layout_error(0, "images", form_visits_refusal(0));
        assert_eq!(
            layout_guard_err.to_string(),
            format!(
                "Invalid PDF: page 0 (images): exceeds Form XObject expansion visit ceiling ({MAX_FORM_XOBJECT_VISITS})"
            )
        );
    }

    #[test]
    fn classify_recovers_a_corrupt_flate_scan_the_engine_could_not_decode() {
        use std::io::Write as _;

        let pixels = vec![0u8; 64 * 64];
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&pixels).unwrap();
        let healthy_flate = encoder.finish().unwrap();

        let make_single_image_pdf = |image_stream: &[u8]| {
            let image_obj = stream_object(
                b"/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode",
                image_stream,
            );
            let scan_stream = stream_object(b"", b"q 612 0 0 792 0 0 cm /Im0 Do Q");
            objects_pdf(&[
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im0 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
                &image_obj,
                &scan_stream,
            ])
        };

        // Healthy Flate-compressed full-page image classifies as Scanned and needs OCR.
        let healthy = classify(make_single_image_pdf(&healthy_flate), None).unwrap();
        assert_eq!(healthy.page_kinds, vec![PageKind::Scanned]);
        assert_eq!(healthy.pages_needing_ocr, vec![0]);
        assert_eq!(healthy.pages[0].reason, ClassifyReason::NoTextLayerPresent);
        assert!(healthy.pages[0].image_area_ratio >= 0.99);

        // Corrupt Flate payload on the identical full-page image: the decode
        // failure inside `pdf_oxide 0.3.78`'s best-effort `gather_page_signals`
        // (`extract_images(page).unwrap_or_default()`) is swallowed rather than
        // returned as `Err`, so the engine reaches its verdict with zero
        // measured coverage. The drawn image box is what recovers the page,
        // and the measured coverage keeps reporting the failed decode.
        let corrupt = classify_recovered_scan(make_single_image_pdf(
            b"\xff\xfe\xfd\xfcnot-valid-zlib-stream",
        ));
        assert_eq!(corrupt.page_kinds, vec![PageKind::Scanned]);
        assert_eq!(corrupt.pages_needing_ocr, vec![0]);
        assert_eq!(corrupt.pages[0].reason, ClassifyReason::NoTextLayerPresent);
        assert_eq!(corrupt.pages[0].image_area_ratio, 0.0);
    }

    /// The per-page probe + whole-document markdown, on a two-page
    /// born-digital document: page order, per-page text, and the markdown
    /// carrying both lines.
    #[test]
    fn extract_returns_per_page_text_and_whole_document_markdown() {
        let bytes = two_page_pdf("Alpha page text", "Beta page text");
        let extracted = extract(bytes, None).unwrap();
        assert_eq!(extracted.pages, vec!["Alpha page text", "Beta page text"]);
        assert!(extracted.markdown.contains("Alpha page text"));
        assert!(extracted.markdown.contains("Beta page text"));
    }

    enum SamplePage<'a> {
        Text(&'a str),
        Blank,
        Scanned,
    }

    /// Build a byte-deterministic N-page PDF containing any mix of text,
    /// blank, and scanned (64x64 grayscale image-only) pages.
    fn pages_pdf(pages: &[SamplePage<'_>]) -> Vec<u8> {
        let has_scanned = pages.iter().any(|page| matches!(page, SamplePage::Scanned));
        let mut objs: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            Vec::new(), // slot 2: filled once page object IDs are known
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        ];
        if has_scanned {
            let pixels = vec![0u8; 64 * 64];
            objs.push(stream_object(
                b"/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray /BitsPerComponent 8",
                &pixels,
            ));
            objs.push(stream_object(b"", b"q 612 0 0 792 0 0 cm /Im0 Do Q"));
        }

        let mut kids: Vec<String> = Vec::with_capacity(pages.len());
        for page in pages {
            let page_id = objs.len() + 1;
            kids.push(format!("{page_id} 0 R"));
            match page {
                SamplePage::Text(text) => {
                    let stream_id = page_id + 1;
                    objs.push(
                        format!(
                            "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> /MediaBox [0 0 612 792] /Contents {stream_id} 0 R >>"
                        )
                        .into_bytes(),
                    );
                    objs.push(stream_object(b"", &content_stream(text)));
                }
                SamplePage::Blank => {
                    objs.push(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec());
                }
                SamplePage::Scanned => {
                    objs.push(
                        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /XObject << /Im0 4 0 R >> >> /Contents 5 0 R >>"
                            .to_vec(),
                    );
                }
            }
        }

        objs[1] = format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            pages.len()
        )
        .into_bytes();
        let refs: Vec<&[u8]> = objs.iter().map(Vec::as_slice).collect();
        objects_pdf(&refs)
    }

    /// Build a byte-deterministic N-page PDF from optional text per page
    /// (`None` emits a contentless blank page).
    fn multi_page_pdf(pages: &[Option<&str>]) -> Vec<u8> {
        let specs: Vec<SamplePage<'_>> = pages
            .iter()
            .map(|page| match page {
                Some(text) => SamplePage::Text(text),
                None => SamplePage::Blank,
            })
            .collect();
        pages_pdf(&specs)
    }

    /// Two-pass reference oracle (`extract_text` over all pages followed by
    /// `to_markdown_all`) for differential checks against interleaved `extract`.
    fn two_pass_extract_oracle(bytes: Vec<u8>) -> PdfExtract {
        let doc = PdfDocumentHandle::open(bytes, None).unwrap().doc;
        let count = checked_page_count(&doc, MAX_PAGES).unwrap();
        let mut pages = Vec::with_capacity(count);
        for page in 0..count {
            pages.push(doc.extract_text(page).unwrap());
        }
        let markdown = doc.to_markdown_all(&ConversionOptions::default()).unwrap();
        PdfExtract { pages, markdown }
    }

    #[test]
    fn extract_and_page_text_match_two_pass_oracle_across_cache_boundaries() {
        // Exercise 0/1-page edge cases and cross both pdf_oxide's 8-entry
        // `page_spans_cache` and 64-entry `page_content_cache`.
        for count in [0usize, 1, 8, 9, 12, 65] {
            let labels: Vec<String> = (0..count)
                .map(|idx| format!("Page {idx} body line"))
                .collect();
            let page_refs: Vec<Option<&str>> = labels.iter().map(|s| Some(s.as_str())).collect();
            let bytes = multi_page_pdf(&page_refs);

            let extracted = extract(bytes.clone(), None).unwrap();
            let standalone_text = page_text(bytes.clone(), None, None).unwrap();
            let oracle = two_pass_extract_oracle(bytes.clone());
            let whole_md = markdown_pages(bytes, None, None).unwrap();

            assert_eq!(extracted.pages.len(), count, "count={count}");
            assert_eq!(
                standalone_text, extracted.pages,
                "standalone text drift at count={count}"
            );
            assert_eq!(
                extracted.pages, oracle.pages,
                "pages drift at count={count}"
            );
            assert_eq!(
                extracted.markdown, oracle.markdown,
                "markdown drift vs two-pass oracle at count={count}"
            );
            assert_eq!(
                extracted.markdown, whole_md,
                "markdown drift vs markdown_pages(None) at count={count}"
            );
        }
    }

    #[test]
    fn extract_preserves_literal_separator_text_on_multi_page_pdf() {
        let labels: Vec<String> = (0..10)
            .map(|idx| {
                if idx == 4 {
                    "---".to_string()
                } else {
                    format!("Section {idx} content")
                }
            })
            .collect();
        let page_refs: Vec<Option<&str>> = labels.iter().map(|s| Some(s.as_str())).collect();
        let bytes = multi_page_pdf(&page_refs);

        let extracted = extract(bytes.clone(), None).unwrap();
        let oracle = two_pass_extract_oracle(bytes.clone());
        let whole_md = markdown_pages(bytes, None, None).unwrap();

        assert_eq!(extracted.pages.len(), 10);
        assert_eq!(extracted.pages[4], "---");
        assert_eq!(extracted.pages, oracle.pages);
        assert_eq!(extracted.markdown, oracle.markdown);
        assert_eq!(extracted.markdown, whole_md);
    }

    #[test]
    fn extract_matches_oracle_on_blank_and_scanned_pages() {
        // 0-page and 1-page blank documents.
        for (label, bytes, expected_pages) in [
            ("zero-page", multi_page_pdf(&[]), Vec::<String>::new()),
            ("one-blank", multi_page_pdf(&[None]), vec![String::new()]),
        ] {
            let extracted = extract(bytes.clone(), None).unwrap();
            let oracle = two_pass_extract_oracle(bytes.clone());
            let whole_md = markdown_pages(bytes, None, None).unwrap();

            assert_eq!(extracted.pages, expected_pages, "{label}");
            assert_eq!(extracted.pages, oracle.pages, "{label}");
            assert_eq!(extracted.markdown, oracle.markdown, "{label}");
            assert_eq!(extracted.markdown, whole_md, "{label}");
            assert!(extracted.markdown.is_empty(), "{label}");
        }

        // 10-page document with interleaved blank pages.
        let interleaved_blanks = multi_page_pdf(&[
            None,
            Some("Page 1 text"),
            Some("Page 2 text"),
            None,
            Some("Page 4 text"),
            None,
            Some("Page 6 text"),
            Some("Page 7 text"),
            Some("Page 8 text"),
            None,
        ]);
        let extracted = extract(interleaved_blanks.clone(), None).unwrap();
        let oracle = two_pass_extract_oracle(interleaved_blanks.clone());
        let whole_md = markdown_pages(interleaved_blanks, None, None).unwrap();
        for idx in [0, 3, 5, 9] {
            assert!(
                extracted.pages[idx].is_empty(),
                "interleaved-blanks: blank page {idx}"
            );
        }
        assert_eq!(extracted.pages, oracle.pages, "interleaved-blanks: pages");
        assert_eq!(
            extracted.markdown, oracle.markdown,
            "interleaved-blanks: oracle markdown"
        );
        assert_eq!(extracted.markdown, whole_md, "interleaved-blanks: whole_md");

        // 2-page text-then-scanned document.
        let text_then_scanned = pages_pdf(&[SamplePage::Text("Born digital"), SamplePage::Scanned]);
        let extracted = extract(text_then_scanned.clone(), None).unwrap();
        let oracle = two_pass_extract_oracle(text_then_scanned.clone());
        let whole_md = markdown_pages(text_then_scanned, None, None).unwrap();
        assert_eq!(
            extracted.pages,
            vec!["Born digital", ""],
            "text-then-scanned: pages"
        );
        assert_eq!(extracted.pages, oracle.pages, "text-then-scanned: oracle");
        assert_eq!(
            extracted.markdown, oracle.markdown,
            "text-then-scanned: oracle markdown"
        );
        assert_eq!(extracted.markdown, whole_md, "text-then-scanned: whole_md");

        // 10-page mixed text + scanned + blank document crossing the 8-entry cache.
        let mixed_ten = pages_pdf(&[
            SamplePage::Text("Alpha 0"),
            SamplePage::Scanned,
            SamplePage::Blank,
            SamplePage::Text("Delta 3"),
            SamplePage::Scanned,
            SamplePage::Text("Foxtrot 5"),
            SamplePage::Blank,
            SamplePage::Text("Hotel 7"),
            SamplePage::Scanned,
            SamplePage::Text("Juliet 9"),
        ]);
        let extracted = extract(mixed_ten.clone(), None).unwrap();
        let oracle = two_pass_extract_oracle(mixed_ten.clone());
        let whole_md = markdown_pages(mixed_ten, None, None).unwrap();
        for idx in [1, 2, 4, 6, 8] {
            assert!(
                extracted.pages[idx].is_empty(),
                "mixed-ten: blank/scanned page {idx} must yield empty text"
            );
        }
        assert_eq!(extracted.pages, oracle.pages, "mixed-ten: pages");
        assert_eq!(
            extracted.markdown, oracle.markdown,
            "mixed-ten: oracle markdown"
        );
        assert_eq!(extracted.markdown, whole_md, "mixed-ten: whole_md");
    }

    #[test]
    fn per_page_extraction_fails_closed_on_mid_loop_page_error() {
        // Page 0 is a valid text page; page 1's target object is `null` instead
        // of a page dictionary so `open` and page 0 succeed while page 1 errors
        // inside the loop.
        let c0 = stream_object(b"", &content_stream("Page zero succeeds"));
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &c0,
            b"null",
        ]);
        assert!(
            extract(bytes.clone(), None).is_err(),
            "mid-loop malformed page must fail closed"
        );
        assert!(
            page_text(bytes.clone(), None, None).is_err(),
            "standalone per-page text must fail on the same malformed page"
        );
        assert!(
            page_markdown(bytes.clone(), None, None).is_err(),
            "per-page markdown must fail on the same malformed page"
        );
        assert!(
            markdown_pages(bytes.clone(), None, None).is_err(),
            "whole-document markdown must fail on the same malformed page"
        );
        assert_eq!(
            page_text(bytes, Some(&[0]), None).unwrap(),
            vec!["Page zero succeeds"],
            "selecting the healthy page must not evaluate the malformed one"
        );
    }

    #[test]
    fn extract_blank_pages_do_not_overallocate_markdown_buffer() {
        // 65 blank pages produce only 64 inter-page separators; delegating to
        // `to_markdown_all` would eagerly reserve 65 * 4096 = 266,240 bytes.
        let bytes = multi_page_pdf(&vec![None; 65]);
        let extracted = extract(bytes, None).unwrap();

        assert_eq!(extracted.pages.len(), 65);
        assert!(extracted.pages.iter().all(String::is_empty));
        assert_eq!(extracted.markdown.len(), 64 * PAGE_SEPARATOR.len());
        let cap_ceiling = 4 * extracted.markdown.len().max(1);
        assert!(
            extracted.markdown.capacity() <= cap_ceiling,
            "markdown capacity {} exceeded {} for len {}",
            extracted.markdown.capacity(),
            cap_ceiling,
            extracted.markdown.len()
        );
    }

    /// The /Annots link walk: URI actions surface per page in annotation
    /// order; GoTo destinations (navigation, not web URIs) and pages
    /// without annotations contribute nothing, and the whole-document
    /// projection is just the per-page lists flattened.
    #[test]
    fn link_uris_walk_the_annotations_per_page() {
        let c1 = content_stream("Alpha page text");
        let c2 = content_stream("Beta page text");
        let stream = |c: &[u8]| -> Vec<u8> {
            let mut v = format!("<< /Length {} >>\nstream\n", c.len()).into_bytes();
            v.extend_from_slice(c);
            v.extend_from_slice(b"\nendstream");
            v
        };
        let s1 = stream(&c1);
        let s2 = stream(&c2);
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 7 0 R] /Count 2 >>",
            // page 1 carries two link annotations: a URI action, then a
            // GoTo destination (no /A at all)
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R /Annots [8 0 R 9 0 R] >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &s1,
            &s2,
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 6 0 R >>",
            b"<< /Type /Annot /Subtype /Link /Rect [50 700 200 720] /A << /S /URI /URI (https://example.com/handbook) >> >>",
            b"<< /Type /Annot /Subtype /Link /Rect [50 650 200 670] /Dest [3 0 R /Fit] >>",
        ]);
        let uris = link_uris(bytes, None).unwrap();
        assert_eq!(
            uris,
            vec![
                vec!["https://example.com/handbook".to_string()],
                Vec::<String>::new(),
            ]
        );
        // and a document with no annotations at all: empty lists per page
        let plain = two_page_pdf("Alpha", "Beta");
        assert_eq!(
            link_uris(plain, None).unwrap(),
            vec![Vec::<String>::new(), Vec::<String>::new()]
        );
    }

    /// The public outline entry points share one walk: the flat preorder
    /// contract, the handle parity, and the caller ceiling refusal.
    #[test]
    fn outlines_walk_and_charge_the_document_page_count() {
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Outlines /First 6 0 R >>",
            b"<< /Title (Alpha) /Dest [4 0 R /Fit] >>",
        ]);
        let expected = outlines(bytes.clone(), None).unwrap();
        assert_eq!(expected.len(), 1);
        assert_eq!(expected[0].title, "Alpha");
        assert_eq!(expected[0].page_index, Some(1));
        assert_eq!(expected[0].level, 0);
        assert_eq!(expected[0].parent, None);
        assert_eq!(expected[0].uri, None);

        let handle = PdfDocumentHandle::open(bytes.clone(), None).unwrap();
        assert_eq!(handle.outlines(None).unwrap(), expected);
        assert_eq!(
            outlines_with_max_pages(bytes.clone(), None, Some(2)).unwrap(),
            expected
        );
        assert_page_limit_refusal(
            outlines_with_max_pages(bytes.clone(), None, Some(1)).unwrap_err(),
            2,
            1,
        );
        assert_page_limit_refusal(handle.outlines(Some(1)).unwrap_err(), 2, 1);
    }

    /// The link walk's caller ceiling: charged against the document's total
    /// page count (the surface has no `pages=` selection), `None` is exactly
    /// the unbudgeted walk, and the refusal runs before the output vector is
    /// sized and before the first annotation is read: on a two-page document
    /// whose page 0 the annotation walk would trip over, the over-limit call
    /// reports the ceiling while the unbudgeted call reaches the damage.
    #[test]
    fn link_uris_charges_the_document_page_count_before_reading_annotations() {
        let bytes = two_page_pdf("Alpha", "Beta");
        let unbudgeted = link_uris(bytes.clone(), None).unwrap();
        for budget in [2, 3, 50_000, 100_000] {
            assert_eq!(
                link_uris_with_max_pages(bytes.clone(), None, Some(budget)).unwrap(),
                unbudgeted,
                "a budget at or above the count changes nothing"
            );
        }
        assert_eq!(
            link_uris_with_max_pages(bytes.clone(), None, None).unwrap(),
            unbudgeted,
            "`None` is the unbudgeted sibling"
        );
        let refusal = link_uris_with_max_pages(bytes, None, Some(1)).unwrap_err();
        assert_page_limit_refusal(refusal, 2, 1);

        // A zero-page document sits inside every positive budget.
        let zero = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [] /Count 0 >>",
        ]);
        assert!(
            link_uris_with_max_pages(zero, None, Some(1))
                .unwrap()
                .is_empty()
        );

        // Pre-read proof: the page tree counts cleanly to 2 while page 0 is
        // unrecoverable, so the budgeted refusal must have run before it.
        let damaged = damaged_first_page_pdf();
        assert_eq!(page_count(damaged.clone(), None).unwrap(), 2);
        let damage = link_uris(damaged.clone(), None).unwrap_err();
        assert!(matches!(damage, PdfError::InvalidPdf(_)), "{damage:?}");
        let refusal = link_uris_with_max_pages(damaged, None, Some(1)).unwrap_err();
        assert_page_limit_refusal(refusal, 2, 1);
    }

    /// The reusable handle applies the same ceiling without reopening the
    /// document: exact and roomy budgets preserve the unbudgeted answer, an
    /// over-limit call refuses before a damaged page can mask the ceiling.
    #[test]
    fn pdf_document_handle_link_uris_enforces_the_page_ceiling_before_reading() {
        let handle = PdfDocumentHandle::open(two_page_pdf("Alpha", "Beta"), None).unwrap();
        let unbudgeted = handle.link_uris(None).unwrap();
        for budget in [2, 3, 50_000, 100_000] {
            assert_eq!(handle.link_uris(Some(budget)).unwrap(), unbudgeted);
        }
        let refusal = handle.link_uris(Some(1)).unwrap_err();
        assert_page_limit_refusal(refusal, 2, 1);

        let damaged = PdfDocumentHandle::open(damaged_first_page_pdf(), None).unwrap();
        let damage = damaged.link_uris(None).unwrap_err();
        assert!(
            matches!(damage, PagesError::Pdf(PdfError::InvalidPdf(_))),
            "{damage:?}"
        );
        let refusal = damaged.link_uris(Some(1)).unwrap_err();
        assert_page_limit_refusal(refusal, 2, 1);
    }

    // --- the depth pre-scan: raw walk, then compressed-object scan ----------

    /// One stream object's bytes: dict pairs + payload, the shape the walk's
    /// stream collection keys on (dict close, `stream`, EOL, payload,
    /// `endstream`).
    fn stream_object(dict: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "<< {} /Length {} >>\nstream\n",
            String::from_utf8_lossy(dict),
            payload.len()
        )
        .into_bytes();
        out.extend_from_slice(payload);
        out.extend_from_slice(b"\nendstream");
        out
    }

    fn zlib_flow(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    /// Legit documents never trip the scan: the hand-built two-pager (real
    /// dicts, arrays, strings, streams) survives the walk and the full
    /// open() door with it in place.
    #[test]
    fn benign_documents_pass_the_pre_scan() {
        let bytes = two_page_pdf("Alpha page text", "Beta page text");
        scan_document(&bytes).unwrap();
        extract(bytes, None).unwrap();
    }

    /// The regions pdf_oxide's parser never recurses through must not count
    /// depth: a stream payload full of unbalanced `[`, a literal string's
    /// parens (nested and escaped), a comment's `<<`s, and a `<`-hex-string
    /// holding 0x3c bytes (`<<` spelled in hex), none of it moves the
    /// counter. The negative control re-runs the same brackets OUTSIDE the
    /// skipped regions: they do count there.
    #[test]
    fn regions_the_parser_never_recurses_through_are_skipped() {
        let payload = b"[[[[[[[ unbalanced, no closes";
        let doc = stream_object(b"/Type /Extra", payload);
        scan_document(&doc).unwrap();

        scan_document(b"( nested ( parens ) and \\( escaped \\) opens [ and << )").unwrap();

        scan_document(b"% a comment full of [[[[ << << <<").unwrap();

        // 0x3c is '<': a hex string spelling << << << must not nest.
        scan_document(b"<< /K < 3c 3c 3c 3c > >> ").unwrap();

        // The same brackets outside the skipped regions do count.
        assert!(scan_document(&b"[[[[[[[ unbalanced".repeat(30)).is_err());
    }

    /// The counter is exact, not a heuristic: exactly 100 levels (the cap,
    /// pdf_oxide's own dead-config value) passes, 101 refuses (arrays,
    /// keyed dictionaries, and a mix), and stray closes floor at zero so a
    /// binary region cannot manufacture depth below it.
    #[test]
    fn depth_counting_is_exact() {
        assert!(scan_walk(&b"[".repeat(100), None).is_ok());
        assert!(scan_walk(&b"[".repeat(101), None).is_err());
        let open_dict = b"<< /K ".repeat(100);
        assert!(scan_walk(&open_dict, None).is_ok());
        let open_dict_over = b"<< /K ".repeat(101);
        assert!(scan_walk(&open_dict_over, None).is_err());
        // Mixed: each (array + keyed dict) pair is two levels.
        let mut mixed = Vec::new();
        for _ in 0..50 {
            mixed.extend_from_slice(b"[ << /K ");
        }
        assert!(scan_walk(&mixed, None).is_ok());
        mixed.extend_from_slice(b"[ << /K ");
        assert!(scan_walk(&mixed, None).is_err());
        // Floor: a pile of stray closes cannot go negative, so what
        // follows is judged at its own depth, not an inherited one:
        // 101 opens after 200 junk closes still refuse, 100 still pass.
        let mut floored = b"]]] ".repeat(200);
        floored.extend_from_slice(&b"[".repeat(101));
        assert!(scan_walk(&floored, None).is_err());
        let mut shallow = b"]]] ".repeat(200);
        shallow.extend_from_slice(&b"[".repeat(100));
        assert!(scan_walk(&shallow, None).is_ok());
    }

    /// The refusal's message names the ceiling and the why (the same text
    /// the Python probes surface as their ValueError).
    #[test]
    fn over_depth_refusal_names_the_ceiling_and_the_reason() {
        let err = scan_walk(&b"[".repeat(101), None).unwrap_err();
        let message = err.to_string();
        assert!(message.contains("100"), "{message}");
        assert!(message.contains("depth cap"), "{message}");
        assert!(matches!(err, PdfError::InvalidPdf(_)));
    }

    /// `]` retires an array only and `>>` a dictionary only, so the two
    /// nesting kinds cannot borrow each other's closes: a mismatched `<<]`
    /// leaves the dictionary open and the ceiling still fires.
    #[test]
    fn mismatched_array_closes_cannot_unbind_dictionary_nesting() {
        assert!(scan_walk(&b"<<]".repeat(MAX_OBJECT_NESTING), None).is_ok());
        let over = b"<<]".repeat(MAX_OBJECT_NESTING + 1);
        let err = scan_walk(&over, None).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string().contains("nests arrays/dictionaries"),
            "{err}"
        );
    }

    /// Nested dictionaries have overlapping byte ranges, so closing each with
    /// `>>stream` rescans their shared prefixes repeatedly. The pass refuses
    /// once its cumulative rescans pass twice its own length; a short run of
    /// the identical shape stays inside that ceiling.
    #[test]
    fn repeated_stream_dictionary_rescans_are_bounded() {
        let rescans = |count: usize| {
            let mut doc = b"<<]".repeat(MAX_OBJECT_NESTING);
            doc.extend_from_slice(&b">>streamendstream".repeat(count));
            doc
        };

        scan_walk(&rescans(3), None).unwrap();

        let err = scan_walk(&rescans(100), None).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string().contains("cumulative dictionary bytes"),
            "{err}"
        );
    }

    fn direct_length_shared_suffix_document(count: usize, suffix_len: usize) -> Vec<u8> {
        const LEN_WIDTH: usize = 10;
        let mut doc = b"%PDF-1.7\n".to_vec();
        let mut fields: Vec<(usize, usize, usize)> = Vec::new();
        for _ in 0..count {
            doc.extend_from_slice(b"<< /Length ");
            let field_start = doc.len();
            doc.extend(std::iter::repeat_n(b' ', LEN_WIDTH));
            let field_end = doc.len();
            doc.extend_from_slice(b" >>\nstream\nX\nendstream\n");
            fields.push((field_start, field_end, field_end + b" >>\nstream\n".len()));
        }
        let suffix_start = doc.len();
        doc.extend(std::iter::repeat_n(b' ', suffix_len));
        // Point every declared end one byte into the shared run; each stream's
        // real payload still ends at its immediate `endstream`, so the
        // fallback is cheap and the walk reaches the next stream.
        for (field_start, field_end, payload_start) in fields {
            let len = suffix_start + 1 - payload_start;
            let digits = format!("{len:0width$}", width = LEN_WIDTH);
            assert!(digits.len() <= field_end - field_start);
            doc[field_start..field_start + digits.len()].copy_from_slice(digits.as_bytes());
        }
        doc
    }

    /// A mismatched direct `/Length` whose end lands in a shared whitespace
    /// run is skipped to the next token before the walk falls back to the
    /// stream's own immediate `endstream`. Many streams can point at one run,
    /// so the pass caps the cumulative skip at twice its own length.
    #[test]
    fn direct_length_checks_share_one_skip_budget() {
        // A short run stays well inside the budget and is accepted.
        scan_walk(&direct_length_shared_suffix_document(3, 64), None).unwrap();

        // Every stream re-walks the shared run before falling back, so the
        // cumulative skip passes twice the document and the pass refuses.
        let err =
            scan_walk(&direct_length_shared_suffix_document(100, 4 * 1024), None).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string().contains("cumulative bytes skipped"),
            "{err}"
        );
    }

    /// A valid direct `/Length` that ends before a long whitespace gap is
    /// charged once and the walk jumps past it, so the new budget never
    /// refuses a legal long gap.
    #[test]
    fn a_valid_length_over_a_long_whitespace_gap_is_accepted() {
        let mut doc = b"%PDF-1.7\n<< /Length 1 >>\nstream\nX".to_vec();
        doc.extend(std::iter::repeat_n(b' ', 32 * 1024));
        doc.extend_from_slice(b"endstream\n");
        scan_document(&doc).unwrap();
    }

    /// Length validation inside an inflated payload uses that payload's size
    /// and a fresh counter, independently of the outer document and sibling
    /// payloads.
    #[test]
    fn inflated_payload_length_checks_use_independent_budgets() {
        let object_stream = |payload: &[u8]| {
            stream_object(
                b"/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode",
                &zlib_flow(payload),
            )
        };

        // The large outer buffer must not raise the inner payload's ceiling.
        let mut doc = vec![b' '; 256 * 1024];
        doc.extend_from_slice(&object_stream(&direct_length_shared_suffix_document(
            100,
            4 * 1024,
        )));
        let err = scan_document(&doc).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string().contains("cumulative bytes skipped"),
            "{err}"
        );

        // Each small payload fits its own ceiling; their combined charge does
        // not, so a counter shared between payloads would refuse the second.
        let mut two_payloads = b"%PDF-1.7\n".to_vec();
        for _ in 0..2 {
            two_payloads.extend_from_slice(&object_stream(&direct_length_shared_suffix_document(
                3, 256,
            )));
        }
        scan_document(&two_payloads).unwrap();
    }

    /// The pass over an inflated stream payload owns its own
    /// rescanned-dictionary ceiling: a shared one derived from the outer
    /// document would let a large file pay for an inner payload whose rescan
    /// work is heavy relative to its own length.
    #[test]
    fn an_inflated_payload_rescans_under_its_own_dictionary_budget() {
        let payload = |count: usize| {
            let mut payload = b"<<]".repeat(MAX_OBJECT_NESTING);
            payload.extend_from_slice(&b">>streamendstream".repeat(count));
            payload
        };
        let document = |payload: &[u8]| {
            let objstm = stream_object(
                b"/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode",
                &zlib_flow(payload),
            );
            let mut doc = b"%PDF-1.7\n".to_vec();
            // Padding far past the inflated payload's size: a ceiling shared
            // with the outer walk would let the inner rescans through.
            doc.extend_from_slice(&vec![b' '; 64 * 1024]);
            doc.extend_from_slice(&objstm);
            doc
        };

        scan_document(&document(&payload(3))).unwrap();

        // Nine closes fit one payload's own ceiling, but two such payloads
        // exceed it if either one inherits the other's accumulated charge.
        let mut two_payloads = b"%PDF-1.7\n".to_vec();
        for _ in 0..2 {
            two_payloads.extend_from_slice(&stream_object(
                b"/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode",
                &zlib_flow(&payload(9)),
            ));
        }
        scan_document(&two_payloads).unwrap();

        let err = scan_document(&document(&payload(100))).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string().contains("cumulative dictionary bytes"),
            "{err}"
        );
    }

    /// Layer 2: a bomb hidden inside a FlateDecode object stream (the
    /// shape the raw walk cannot see and pdf_oxide's objstm.rs:168 feeds
    /// to the same uncapped parse_object; measured SIGSEGV at
    /// raw-equivalent N=12,000 pre-scan) is inflated and scanned.
    /// Unfiltered object streams (legal: /Filter is optional) are scanned
    /// as-is, and a benign object stream still passes.
    #[test]
    fn compressed_object_stream_hiding_a_bomb_is_scanned() {
        let mut bomb = b"1 0\n<< /Type /Catalog /X ".to_vec();
        bomb.extend_from_slice(&b"[".repeat(201));
        bomb.extend_from_slice(&b"]".repeat(201));
        bomb.extend_from_slice(b" >>");
        let compressed = stream_object(
            b"/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode",
            &zlib_flow(&bomb),
        );
        assert!(scan_document(&compressed).is_err());

        let raw_objstm = stream_object(b"/Type /ObjStm /N 1 /First 4", &bomb);
        assert!(scan_document(&raw_objstm).is_err());

        let benign = stream_object(
            b"/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode",
            &zlib_flow(b"1 0\n<< /Type /Catalog /Pages 2 0 R >>"),
        );
        scan_document(&benign).unwrap();
    }

    /// A compressed xref stream's inflated data carrying the bomb bytes:
    /// pdf_oxide reads that data as packed binary rows and never recurses
    /// (measured: it converts, pre-scan, at any depth), so the scan here is
    /// containment for attacker-shaped junk, and the junk refuses
    /// catchably.
    #[test]
    fn compressed_xref_stream_junk_is_scanned() {
        let mut rows = vec![0u8; 5 * 7]; // five valid /W [1 4 2] rows
        rows.extend_from_slice(&b"[".repeat(201));
        let xref = stream_object(
            b"/Type /XRef /Size 5 /W [1 4 2] /Filter /FlateDecode",
            &zlib_flow(&rows),
        );
        assert!(scan_document(&xref).is_err());
    }

    /// The pdfium-hazard property, as a Rust test: pdfium is not thread-safe
    /// (downstream users serialize it behind a global lock); pdf_oxide's
    /// documents are `Send + Sync`, so N threads opening their own document
    /// over the same bytes must all succeed with byte-identical results:
    /// real parallelism, not GIL-serialized turns (the payload's py.detach
    /// gives Python threads this same parallelism; the core proves it
    /// without any binding).
    #[test]
    fn concurrent_extractions_are_byte_identical() {
        let bytes = std::sync::Arc::new(two_page_pdf("Alpha page text", "Beta page text"));
        let expected = extract((*bytes).clone(), None)
            .map(|out| (out.pages, out.markdown))
            .unwrap();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let bytes = std::sync::Arc::clone(&bytes);
            handles.push(std::thread::spawn(move || {
                extract((*bytes).clone(), None).map(|out| (out.pages, out.markdown))
            }));
        }
        for handle in handles {
            assert_eq!(handle.join().unwrap().unwrap(), expected);
        }
    }

    // --- page_layout tests (render-space transform, inverse map,
    // --- handles-based images, render-anchored oracle) ---------------------

    /// A one-page PDF with a font, a content stream, and page-dict
    /// `page_extras` (the /Rotate//CropBox fragments): the layout
    /// fixtures' base.
    fn layout_pdf(content: &str, page_extras: &str) -> Vec<u8> {
        let stream = format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            content.len(),
            content
        );
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            format!(
                "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
                 /MediaBox [0 0 612 792] {page_extras} /Contents 5 0 R >>"
            )
            .as_bytes(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            stream.as_bytes(),
        ])
    }

    /// Red 1×1 image XObject (ASCIIHexDecode, 7-byte payload — small enough
    /// that `extract_images`' silent <8×8 filter would drop it, which is the
    /// point of pinning the HANDLES-based path).
    fn red_1x1_image() -> Vec<u8> {
        b"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB \
           /BitsPerComponent 8 /Filter /ASCIIHexDecode /Length 7 >>\nstream\nFF0000>\nendstream"
            .to_vec()
    }

    /// An image-page PDF: the 1×1 red image painted by `image_ops` at the
    /// given page extras. Object numbering: catalog 1, pages 2, page 3,
    /// content stream 4, image 5.
    fn image_pdf(image_ops: &str, page_extras: &str) -> Vec<u8> {
        let content = format!("q {image_ops} cm /Im1 Do Q");
        let stream = format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            content.len(),
            content
        );
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            format!(
                "<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 5 0 R >> >> \
                 /MediaBox [0 0 612 792] {page_extras} /Contents 4 0 R >>"
            )
            .as_bytes(),
            stream.as_bytes(),
            &red_1x1_image(),
        ])
    }

    /// A bold font object (the base-14 bold face — the engine's weight
    /// resolution keys on the name).
    fn bold_mid_line_pdf() -> Vec<u8> {
        let content = "BT /F1 24 Tf 72 700 Td (Hello) Tj ET\nBT /F2 24 Tf 140 700 Td (World) Tj ET";
        let stream = format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            content.len(),
            content
        );
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R /F2 6 0 R >> >> \
                 /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            stream.as_bytes(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
        ])
    }

    fn near(a: f32, b: f32, tol: f32) -> bool {
        (a - b).abs() <= tol
    }

    fn assert_box_near(
        bbox: (f32, f32, f32, f32),
        expected: (f32, f32, f32, f32),
        tol: f32,
        what: &str,
    ) {
        assert!(
            near(bbox.0, expected.0, tol)
                && near(bbox.1, expected.1, tol)
                && near(bbox.2, expected.2, tol)
                && near(bbox.3, expected.3, tol),
            "{what}: expected ({:?}), got ({:?})",
            expected,
            bbox
        );
    }

    /// The rot-0 identity pin: the run at Td(72,700), 24pt, lands at
    /// (72, 700, 54.67±0.01, 24) at every granularity — span, line, word —
    /// with NO y-flip anywhere.
    #[test]
    fn layout_rotation_0_is_the_identity_no_y_flip() {
        let bytes = layout_pdf("BT /F1 24 Tf 72 700 Td (Hello) Tj ET", "");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert!(page.geometry.is_some());
        let geometry = page.geometry.unwrap();
        assert_eq!(
            (geometry.width_pt, geometry.height_pt, geometry.rotation),
            (612.0, 792.0, 0)
        );
        assert_eq!(page.spans.len(), 1);
        let span = &page.spans[0];
        assert_eq!(span.text, "Hello");
        assert_box_near(span.bbox, (72.0, 700.0, 54.67, 24.0), 0.01, "span");
        assert_eq!(
            (span.font_size, span.font_name.as_str()),
            (24.0, "Helvetica")
        );
        assert!(!span.is_bold && !span.is_italic && !span.is_artifact);
        assert_eq!(span.rotation_degrees, 0.0);
        // the same golden at line and word granularity
        assert_eq!(page.lines.len(), 1);
        let line = &page.lines[0];
        assert_box_near(line.bbox, (72.0, 700.0, 54.67, 24.0), 0.01, "line");
        assert_eq!(line.words.len(), 1);
        assert_box_near(line.words[0].bbox, (72.0, 700.0, 54.67, 24.0), 0.01, "word");
        assert_eq!(
            (line.words[0].text.as_str(), line.text.as_str()),
            ("Hello", "Hello")
        );
    }

    /// The `/Rotate 90` golden: the horizontal run maps through
    /// the forward rule to (700, 612−72−54.67, 24, 54.67) = (700, 485.33,
    /// 24, 54.67), and the page's render extent swaps to 792×612.
    #[test]
    fn layout_rotation_90_forward_rule_golden() {
        let bytes = layout_pdf("BT /F1 24 Tf 72 700 Td (Hello) Tj ET", "/Rotate 90");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        let geometry = page.geometry.unwrap();
        assert_eq!(
            (geometry.width_pt, geometry.height_pt, geometry.rotation),
            (792.0, 612.0, 90)
        );
        assert_box_near(
            page.spans[0].bbox,
            (700.0, 485.33, 24.0, 54.67),
            0.01,
            "span at 90",
        );
        assert_box_near(
            page.lines[0].bbox,
            (700.0, 485.33, 24.0, 54.67),
            0.01,
            "line at 90",
        );
        assert_box_near(
            page.lines[0].words[0].bbox,
            (700.0, 485.33, 24.0, 54.67),
            0.01,
            "word at 90",
        );
    }

    /// The /Rotate 180 golden: (W−x−w, H−y−h) = (485.33, 68, 54.67, 24) —
    /// the engine maps everything at 180, and the inverse+forward round
    /// trip reproduces it exactly (no crop: tors's frame IS the engine's).
    #[test]
    fn layout_rotation_180_forward_rule_golden() {
        let bytes = layout_pdf("BT /F1 24 Tf 72 700 Td (Hello) Tj ET", "/Rotate 180");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_eq!(page.geometry.unwrap().rotation, 180);
        assert_box_near(
            page.spans[0].bbox,
            (485.33, 68.0, 54.67, 24.0),
            0.01,
            "span at 180",
        );
        assert_box_near(
            page.lines[0].bbox,
            (485.33, 68.0, 54.67, 24.0),
            0.01,
            "line at 180",
        );
    }

    /// The crop-subset golden: on the [100 100 500 700] crop the Inside run
    /// at (150,600) lands at (50, 500, 64.03, 24) — translated away from the
    /// crop origin — the fully-outside run is ABSENT (the engine's drop law),
    /// the page is 400×600, and the crop provenance is Some((100,100,500,700)).
    #[test]
    fn layout_crop_subset_golden_inside_mapped_outside_dropped() {
        let bytes = layout_pdf(
            "BT /F1 24 Tf 150 600 Td (Inside) Tj ET\nBT /F1 24 Tf 30 30 Td (Outside) Tj ET",
            "/CropBox [100 100 500 700]",
        );
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        let geometry = page.geometry.unwrap();
        assert_eq!((geometry.width_pt, geometry.height_pt), (400.0, 600.0));
        assert_eq!(geometry.crop, Some((100.0, 100.0, 500.0, 700.0)));
        assert_eq!(
            page.spans.len(),
            1,
            "the fully-outside span is dropped, not returned"
        );
        assert_eq!(page.spans[0].text, "Inside");
        assert_box_near(
            page.spans[0].bbox,
            (50.0, 500.0, 64.03, 24.0),
            0.01,
            "Inside span",
        );
        assert_eq!(page.lines.len(), 1);
        assert_box_near(
            page.lines[0].bbox,
            (50.0, 500.0, 64.03, 24.0),
            0.01,
            "Inside line",
        );
    }

    /// The partial-overlap pin: a span that hangs PAST
    /// the crop edge is kept (the 2pt tolerance only drops FULLY-outside
    /// spans) and its box comes back UNCLIPPED — it extends beyond the
    /// page's own render extent ("boxes are unclipped; the page box is
    /// the consumer's clip").
    #[test]
    fn layout_partial_overlap_span_is_kept_and_unclipped() {
        // Crop [100 100 500 700]; the run starts at x=480 and advances
        // ~54.67pt, ending at ~534.67 — past the crop's right edge (500).
        let bytes = layout_pdf(
            "BT /F1 24 Tf 480 600 Td (Hang) Tj ET",
            "/CropBox [100 100 500 700]",
        );
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_eq!(
            page.spans.len(),
            1,
            "the partially-overlapping span is kept"
        );
        let bbox = page.spans[0].bbox;
        assert_box_near(bbox, (380.0, 500.0, 57.36, 24.0), 0.01, "kept span");
        assert!(
            bbox.0 + bbox.2 > 400.0,
            "the box must extend past the 400pt-wide render page, unclipped: {bbox:?}"
        );
    }

    /// The origin law: on a [50 50 662 842] MediaBox a run at
    /// the box's own origin comes back with bbox.x/y ≈ 0 — the source
    /// origin is translated away, never re-added (and a run at user-space
    /// (100,700) lands at (50, 650)).
    #[test]
    fn layout_nonzero_media_box_origin_is_translated_away() {
        // A run at the MediaBox's own origin (50, 50) — the translated box
        // lands at (0, 0). (layout_pdf pins /MediaBox [0 0 612 792]; the
        // nonzero-origin shapes build their objects directly.)
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
                 /MediaBox [50 50 662 842] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Length 36 >>\nstream\nBT /F1 12 Tf 50 50 Td (Origin) Tj ET\nendstream",
        ]);
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert!(page.geometry.is_some());
        let bbox = page.spans[0].bbox;
        assert!(
            near(bbox.0, 0.0, 0.01) && near(bbox.1, 0.0, 0.01),
            "a run at the MediaBox origin lands at (0, 0) in render space: {bbox:?}"
        );
        // And a nonzero-origin run: user-space (100,700) → (50, 650).
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
                 /MediaBox [50 50 662 842] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Length 37 >>\nstream\nBT /F1 24 Tf 100 700 Td (Hello) Tj ET\nendstream",
        ]);
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_box_near(
            page.spans[0].bbox,
            (50.0, 650.0, 54.67, 24.0),
            0.01,
            "P4 shape",
        );
    }

    /// Non-right-angle `/Rotate` on the layout surface: `/Rotate 45`
    /// reports rotation 0 and the boxes stay in the honest unrotated
    /// frame (the engine never tells tors about 45°, so nothing maps).
    #[test]
    fn layout_non_right_angle_rotate_is_the_unrotated_frame() {
        let bytes = layout_pdf("BT /F1 24 Tf 72 700 Td (Hello) Tj ET", "/Rotate 45");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        let geometry = page.geometry.unwrap();
        assert_eq!(
            (geometry.rotation, geometry.width_pt, geometry.height_pt),
            (0, 612.0, 792.0)
        );
        assert_box_near(
            page.spans[0].bbox,
            (72.0, 700.0, 54.67, 24.0),
            0.01,
            "span at /Rotate 45",
        );
    }

    /// The INVERSE-MAP pins: on a /Rotate 90 page the
    /// engine pre-maps rotated-content spans about the MediaBox; tors
    /// inverse-maps them back to raw and carries them through the one
    /// forward rule, so they land in the SAME frame as the horizontal
    /// runs. Measured numbers, pinned here:
    ///
    /// - the horizontal run (72,700) → (700, 485.33, 24, 54.67);
    /// - the rotated run `Tm [0 1 -1 0 300 300]` "Side" comes back from
    ///   the engine as (300, 263.98, 24, 48.02) (already mapped,
    ///   `page_rotation_applied=90`) → inverse → raw (300, 300, 48.02,
    ///   24) → forward → (300, 263.98, 24, 48.02): the round trip through
    ///   the two MediaBox-relative maps is exact (no crop: the frames
    ///   coincide);
    /// - the "Side" LINE box is the engine's degraded 48.02×48.02 SQUARE
    ///   (to_chars re-lays the run's glyphs horizontally over the mapped
    ///   box) — the flattened approximation, carried honestly by the span's
    ///   `rotation_degrees = 90`, never re-derived;
    /// - and on a CROPPED rotated page (the decisive case) the inverse is
    ///   load-bearing: the engine mapped about the MEDIA box, tors maps
    ///   about the VISIBLE box, so the rotated run at raw (250, 350) —
    ///   reported by the engine at (350, 313.98, 24, 48.02) — must land
    ///   at (250, 201.98, 24, 48.02), NOT the engine's verbatim number.
    #[test]
    fn layout_rotated_run_on_rotated_page_is_inverse_mapped_into_one_frame() {
        let bytes = layout_pdf(
            "BT /F1 24 Tf 72 700 Td (Hello) Tj ET\nBT /F1 24 Tf 0 1 -1 0 300 300 Tm (Side) Tj ET",
            "/Rotate 90",
        );
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_eq!(page.spans.len(), 2);
        let hello = page.spans.iter().find(|s| s.text == "Hello").unwrap();
        let side = page.spans.iter().find(|s| s.text == "Side").unwrap();
        assert_box_near(
            hello.bbox,
            (700.0, 485.33, 24.0, 54.67),
            0.01,
            "horizontal run",
        );
        assert_box_near(side.bbox, (300.0, 263.98, 24.0, 48.02), 0.01, "rotated run");
        assert_eq!(side.rotation_degrees, 90.0, "the T3 honesty flag");
        assert_eq!(hello.rotation_degrees, 0.0);
        // the lines: the rotated run's own line is the degraded square
        assert_eq!(page.lines.len(), 2);
        let side_line = page.lines.iter().find(|l| l.text == "Side").unwrap();
        assert_box_near(
            side_line.bbox,
            (300.0, 263.98, 48.02, 48.02),
            0.01,
            "the T3 square line box, pinned as measured",
        );

        // The decisive case: the same page WITH a crop. The engine mapped
        // about the MediaBox; tors maps about the visible box.
        let bytes = layout_pdf(
            "BT /F1 24 Tf 200 400 Td (Hello) Tj ET\nBT /F1 24 Tf 0 1 -1 0 250 350 Tm (Side) Tj ET",
            "/Rotate 90 /CropBox [100 100 500 700]",
        );
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        let hello = page.spans.iter().find(|s| s.text == "Hello").unwrap();
        let side = page.spans.iter().find(|s| s.text == "Side").unwrap();
        assert_box_near(
            hello.bbox,
            (300.0, 245.33, 24.0, 54.67),
            0.01,
            "horizontal, cropped",
        );
        assert_box_near(
            side.bbox,
            (250.0, 201.98, 24.0, 48.02),
            0.01,
            "rotated run, cropped: inverse(MediaBox) then forward(visible)",
        );
        assert_eq!(side.rotation_degrees, 90.0);
    }

    /// The 270 inverse-map arm (a distinct branch of [`unmap_engine_box`]):
    /// the rotated-content run whose raw box is (300, 300, 48.02, 24) lands
    /// at (468, 300, 24, 48.02) on a /Rotate 270 page, and the CROPPED
    /// page's visible-box correction lands it at (376, 200, 24, 48.02) — the
    /// inverse is load-bearing there (the engine mapped about the MediaBox,
    /// tors about the visible box).
    #[test]
    fn layout_rotated_run_on_a_270_page_is_inverse_mapped() {
        let bytes = layout_pdf(
            "BT /F1 24 Tf 0 1 -1 0 300 300 Tm (Side) Tj ET",
            "/Rotate 270",
        );
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_eq!(page.spans.len(), 1);
        let side = &page.spans[0];
        assert_box_near(side.bbox, (468.0, 300.0, 24.0, 48.02), 0.01, "the 270 arm");
        assert_eq!(side.rotation_degrees, 90.0, "the T3 honesty flag");

        // the decisive cropped case: the same content under the
        // [100 100 500 700] crop — the correction is visible in the answer.
        let bytes = layout_pdf(
            "BT /F1 24 Tf 0 1 -1 0 300 300 Tm (Side) Tj ET",
            "/Rotate 270 /CropBox [100 100 500 700]",
        );
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        let side = &page.spans[0];
        assert_box_near(
            side.bbox,
            (376.0, 200.0, 24.0, 48.02),
            0.01,
            "the 270 arm, cropped: inverse(MediaBox) then forward(visible)",
        );
    }

    /// The 180+crop golden (rotation × crop): the
    /// crop-subset fixture's run (raw (150, 600, 64.03, 24)) on a
    /// /Rotate 180 page — the engine pre-maps ALL spans at 180, tors
    /// inverse-maps back to raw then forwards through the VISIBLE-box
    /// frame: (400−50−64.03, 600−500−24, 64.03, 24) = (285.97, 76,
    /// 64.03, 24).
    #[test]
    fn layout_rotation_180_with_crop_golden() {
        let bytes = layout_pdf(
            "BT /F1 24 Tf 150 600 Td (Inside) Tj ET",
            "/Rotate 180 /CropBox [100 100 500 700]",
        );
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_eq!(page.spans.len(), 1);
        assert_box_near(
            page.spans[0].bbox,
            (285.97, 76.0, 64.03, 24.0),
            0.01,
            "180+crop: the inverse-then-forward round trip through the visible frame",
        );
    }

    /// Image placement pins: the 1×1 red image is present via
    /// the HANDLES path (extract_images' silent <8×8 filter would return
    /// zero); its box is the forward rule over the always-raw handle
    /// bbox; a rotated CTM reports rotation 90; a /Rotate 90 page
    /// forward-normalizes the raw box ((200,200) → (200, 612−200−100));
    /// and a two-image page pins paint_order to content-stream order.
    #[test]
    fn layout_images_come_from_handles_and_take_the_forward_rule() {
        // Plain page, CTM [100 0 0 100 200 200].
        let bytes = image_pdf("100 0 0 100 200 200", "");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_eq!(
            page.images.len(),
            1,
            "the 1x1 image must surface via handles (T1)"
        );
        let image = &page.images[0];
        assert_box_near(
            image.bbox,
            (200.0, 200.0, 100.0, 100.0),
            0.01,
            "P5 image bbox",
        );
        assert_eq!((image.width_px, image.height_px), (1, 1));
        assert_eq!((image.rotation_degrees, image.paint_order), (0.0, 0));

        // Rotated CTM [0 100 -100 0 400 200] → (300, 200, 100, 100), rot 90.
        let bytes = image_pdf("0 100 -100 0 400 200", "");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        let image = &page.images[0];
        assert_box_near(
            image.bbox,
            (300.0, 200.0, 100.0, 100.0),
            0.01,
            "P6 image bbox",
        );
        assert_eq!(image.rotation_degrees, 90.0);

        // Same placement on a /Rotate 90 page: the handle stays
        // raw; tors forward-normalizes it to (200, 612−200−100, 100, 100).
        let bytes = image_pdf("100 0 0 100 200 200", "/Rotate 90");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        let image = &page.images[0];
        assert_box_near(
            image.bbox,
            (200.0, 312.0, 100.0, 100.0),
            0.01,
            "P7 image bbox",
        );
        assert_eq!(
            image.rotation_degrees, 0.0,
            "the handle's CTM rotation, not the page's"
        );

        // Two images: paint_order is content-stream order (0, 1).
        let content = "q 50 0 0 50 100 100 cm /Im1 Do Q\nq 60 0 0 60 300 400 cm /Im1 Do Q";
        let stream = format!(
            "<< /Length {} >>\nstream\n{content}\nendstream",
            content.len()
        );
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 5 0 R >> >> \
                 /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            stream.as_bytes(),
            &red_1x1_image(),
        ]);
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        let orders: Vec<u32> = page.images.iter().map(|i| i.paint_order).collect();
        assert_eq!(orders, vec![0, 1], "paint_order is content-stream order");
        assert_box_near(
            page.images[0].bbox,
            (100.0, 100.0, 50.0, 50.0),
            0.01,
            "first image",
        );
        assert_box_near(
            page.images[1].bbox,
            (300.0, 400.0, 60.0, 60.0),
            0.01,
            "second image",
        );
    }

    /// Image visibility no-drop pin: the engine's 2 pt visibility-drop law is the
    /// TEXT walk's only — an image wholly outside the visible box is
    /// still RETURNED, with out-of-range coordinates (raw (30, 30,
    /// 100, 100) on the [100 100 500 700] crop → (-70, -70, 100, 100)),
    /// while a text run at the same place is dropped. Pinned so the
    /// asymmetry cannot silently flip: a consumer must clip, and must
    /// not read "image present" as "image visible".
    #[test]
    fn layout_images_are_never_visibility_filtered() {
        let bytes = image_pdf("100 0 0 100 30 30", "/CropBox [100 100 500 700]");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert!(
            page.spans.is_empty(),
            "a text run at (30, 30) is dropped (the TEXT walk's 2 pt law)"
        );
        assert_eq!(
            page.images.len(),
            1,
            "the same-position image is returned — the image walk has no filter"
        );
        assert_box_near(
            page.images[0].bbox,
            (-70.0, -70.0, 100.0, 100.0),
            0.01,
            "the outside image, coordinates out of range, never clipped",
        );
    }

    /// The scanned-page and unparseable-content-stream pins (the
    /// empty-lists-not-errors engine law): a page whose content stream is
    /// junk yields geometry + EMPTY spans/lines/images, never an error;
    /// the image-only page likewise (native text only; OCR out of
    /// scope).
    #[test]
    fn layout_unparseable_or_scanned_pages_yield_empty_lists_not_errors() {
        // A content stream that decodes but parses to nothing usable.
        let bytes = layout_pdf("this is not a content stream, just junk tokens", "");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert!(page.geometry.is_some(), "the page box is intact");
        assert!(page.spans.is_empty() && page.lines.is_empty());
        // The scanned shape: a 64x64 gray image XObject, no text operators.
        let mut image_object: Vec<u8> = b"<< /Type /XObject /Subtype /Image /Width 64 /Height 64 \
             /ColorSpace /DeviceGray /BitsPerComponent 8 /Length 4096 >>\nstream\n"
            .to_vec();
        image_object.extend_from_slice(&vec![0u8; 4096]);
        image_object.extend_from_slice(b"\nendstream");
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
                 /Resources << /XObject << /Im0 5 0 R >> >> /Contents 4 0 R >>",
            b"<< /Length 30 >>\nstream\nq 612 0 0 792 0 0 cm /Im0 Do Q\nendstream",
            &image_object,
        ]);
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert!(
            page.spans.is_empty() && page.lines.is_empty(),
            "a scan has no native text"
        );
        assert_eq!(
            page.images.len(),
            1,
            "the scan's own image surfaces via handles"
        );
    }

    /// Overwrite object `obj_num`'s 10-byte xref offset with an out-of-bounds
    /// offset after verifying that the slot currently holds `obj_num`'s actual
    /// byte offset in `pdf`, so object-numbering shifts cannot silently patch
    /// the wrong entry.
    fn corrupt_xref_entry(pdf: &mut [u8], obj_num: usize) {
        const CORRUPT_OFFSET: usize = 999_999;
        assert!(
            CORRUPT_OFFSET > pdf.len(),
            "corrupt xref offset {CORRUPT_OFFSET} must exceed fixture length {}",
            pdf.len()
        );
        let marker = format!("\n{obj_num} 0 obj\n");
        let obj_offset = pdf
            .windows(marker.len())
            .position(|w| w == marker.as_bytes())
            .expect("object header must exist in fixture")
            + 1;
        let xref_pos = pdf
            .windows(b"0000000000 65535 f \n".len())
            .position(|w| w == b"0000000000 65535 f \n")
            .expect("free xref entry 0 must exist in fixture");
        let entry = xref_pos + obj_num * 20;
        let expected = format!("{obj_offset:010}");
        assert_eq!(
            &pdf[entry..entry + 10],
            expected.as_bytes(),
            "xref slot for object {obj_num} must match its actual byte offset before patching"
        );
        let corrupt = format!("{CORRUPT_OFFSET:010}");
        pdf[entry..entry + 10].copy_from_slice(corrupt.as_bytes());
    }

    /// Single-page fixture with Helvetica as object 4, `content` as object 5,
    /// `xobject_entry` as the `/Resources /XObject` value, and `obj6` as
    /// object 6 (shared by indirect `/XObject` failure and per-`Do` image
    /// tolerance tests).
    fn layout_xobject_page(xobject_entry: &str, content: &[u8], obj6: &[u8]) -> Vec<u8> {
        let page = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
             /Resources << /Font << /F1 4 0 R >> /XObject {xobject_entry} >> /Contents 5 0 R >>"
        );
        let stream = stream_object(b"", content);
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            page.as_bytes(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &stream,
            obj6,
        ])
    }

    /// Broken-Flate `/Contents`, non-stream `/Contents`, and corrupt `/XObject`
    /// dictionary references fail closed with `PagesError::Pdf` carrying
    /// page-index context instead of masquerading as blank pages. A dangling
    /// `/Contents` indirect ref (`99 0 R`) resolves to `Object::Null` inside
    /// `pdf_oxide` per ISO 32000-1 §7.3.9, so `page_layout` matches `extract`
    /// in treating it as a contentless page rather than fabricating an error.
    #[test]
    fn layout_corrupt_content_and_resources_fail_closed() {
        // Broken-Flate stream: /Filter /FlateDecode over non-zlib bytes.
        let junk = b"this is not zlib data, not even close";
        let broken = format!(
            "<< /Length {} /Filter /FlateDecode >>\nstream\n{}\nendstream",
            junk.len(),
            std::str::from_utf8(junk).unwrap()
        );
        let broken_flate = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            broken.as_bytes(),
        ]);
        let err = page_layout(broken_flate, None, None, "pdf").unwrap_err();
        assert!(
            matches!(err, PagesError::Pdf(_)),
            "expected PagesError::Pdf on broken FlateDecode, got {err:?}"
        );
        assert!(
            err.to_string().contains("page 0"),
            "expected page-index context in error: {err}"
        );

        // Non-stream /Contents target: valid object number, wrong object type.
        let non_stream_contents = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            b"123",
        ]);
        let err = page_layout(non_stream_contents, None, None, "pdf").unwrap_err();
        assert!(
            matches!(err, PagesError::Pdf(_)),
            "expected PagesError::Pdf on non-stream /Contents, got {err:?}"
        );
        assert!(
            err.to_string().contains("page 0"),
            "expected page-index context in error: {err}"
        );

        // Corrupt /XObject dictionary indirect ref (xref offset past EOF): spans
        // and lines succeed on the valid text stream, and `page_image_handles`
        // fails closed when resolving `/XObject`.
        let mut corrupt_xobj =
            layout_xobject_page("6 0 R", &content_stream("Valid text"), b"<< >>");
        corrupt_xref_entry(&mut corrupt_xobj, 6);
        let err = page_layout(corrupt_xobj, None, None, "pdf").unwrap_err();
        assert!(
            matches!(err, PagesError::Pdf(_)),
            "expected PagesError::Pdf on corrupt /XObject, got {err:?}"
        );
        assert!(
            err.to_string().contains("page 0 (images)"),
            "expected page-index and images-stage context in error: {err}"
        );

        // Undefined indirect `/Contents 99 0 R`: per ISO 32000-1 §7.3.9,
        // `pdf_oxide` resolves missing indirect references to `null` (optional
        // `/Contents` -> blank page), matching `extract`.
        let dangling = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 99 0 R >>",
        ]);
        let extracted = extract(dangling.clone(), None).unwrap();
        assert_eq!(extracted.pages, vec![String::new()]);
        let page = &page_layout(dangling, None, None, "pdf").unwrap()[0];
        assert!(page.geometry.is_some(), "the page box is intact");
        assert!(page.spans.is_empty() && page.lines.is_empty() && page.images.is_empty());
    }

    /// Pins the surviving upstream `pdf_oxide 0.3.78` tolerance in
    /// `Operator::Do` / `collect_handles_from_do`: while a corrupt indirect
    /// `/XObject` dictionary reference fails closed above, corrupting the xref
    /// entry of an individual drawn image XObject (`/Im1 6 0 R`) currently
    /// returns `Ok` with `images.is_empty()`. Keeping this pinned ensures an
    /// engine upgrade that tightens `collect_handles_from_do` makes the
    /// contract improvement visible.
    #[test]
    fn layout_pins_upstream_per_do_xobject_tolerance() {
        let intact = layout_xobject_page(
            "<< /Im1 6 0 R >>",
            b"BT /F1 12 Tf 50 700 Td (Valid text) Tj ET\nq 100 0 0 100 50 500 cm /Im1 Do Q",
            &red_1x1_image(),
        );

        let intact_page = &page_layout(intact.clone(), None, None, "pdf").unwrap()[0];
        assert_eq!(
            intact_page.images.len(),
            1,
            "intact /Im1 must yield 1 image"
        );
        assert_eq!(intact_page.spans.len(), 1);
        assert_eq!(intact_page.spans[0].text, "Valid text");

        let mut corrupt_drawn = intact;
        corrupt_xref_entry(&mut corrupt_drawn, 6);
        let page = &page_layout(corrupt_drawn, None, None, "pdf").unwrap()[0];
        assert!(
            page.images.is_empty(),
            "pdf_oxide 0.3.78 currently tolerates per-Do XObject load failures and drops the image"
        );
        assert_eq!(page.spans.len(), 1);
        assert_eq!(page.spans[0].text, "Valid text");
    }

    /// Truncated/null page objects and `/Count > /Kids` fail closed on
    /// whole-document layout (matching `extract`), while selecting only the
    /// valid page via `pages=` still succeeds without inspecting the broken
    /// sibling, and selecting the broken page (`pages=[1]`) names absolute
    /// `page 1` (never selection-relative `page 0`).
    #[test]
    fn layout_fails_closed_on_truncated_page_tree_and_preserves_valid_selection() {
        let c0 = stream_object(b"", &content_stream("Page zero succeeds"));

        // Page 0 is valid; page 1's target object is `null`.
        let null_page = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &c0,
            b"null",
        ]);
        let err = page_layout(null_page.clone(), None, None, "pdf").unwrap_err();
        assert!(matches!(err, PagesError::Pdf(_)), "{err:?}");
        assert!(err.to_string().contains("page 1"), "{err}");

        let err_selected = page_layout(null_page.clone(), Some(&[1]), None, "pdf").unwrap_err();
        assert!(
            matches!(err_selected, PagesError::Pdf(_)),
            "{err_selected:?}"
        );
        assert!(
            err_selected.to_string().contains("page 1"),
            "{err_selected}"
        );

        let only_zero = page_layout(null_page, Some(&[0]), None, "pdf").unwrap();
        assert_eq!(only_zero.len(), 1);
        assert_eq!(only_zero[0].page_index, 0);
        assert!(only_zero[0].geometry.is_some());
        assert_eq!(only_zero[0].spans.len(), 1);
        assert_eq!(only_zero[0].spans[0].text, "Page zero succeeds");

        // `/Count 2` with only one entry in `/Kids`.
        let count_exceeds_kids = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &c0,
        ]);
        let err = page_layout(count_exceeds_kids.clone(), None, None, "pdf").unwrap_err();
        assert!(matches!(err, PagesError::Pdf(_)), "{err:?}");
        assert!(err.to_string().contains("page 1"), "{err}");

        let err_selected =
            page_layout(count_exceeds_kids.clone(), Some(&[1]), None, "pdf").unwrap_err();
        assert!(
            matches!(err_selected, PagesError::Pdf(_)),
            "{err_selected:?}"
        );
        assert!(
            err_selected.to_string().contains("page 1"),
            "{err_selected}"
        );

        let only_zero = page_layout(count_exceeds_kids, Some(&[0]), None, "pdf").unwrap();
        assert_eq!(only_zero.len(), 1);
        assert_eq!(only_zero[0].page_index, 0);
        assert_eq!(only_zero[0].spans[0].text, "Page zero succeeds");
    }

    /// Missing `/MediaBox` and dangling indirect `/MediaBox` references fail
    /// closed, whereas a valid page declaring a degenerate `/MediaBox [0 0 0 0]`
    /// still returns `geometry: None` with empty content lists.
    #[test]
    fn layout_fails_closed_on_missing_or_dangling_mediabox_but_keeps_degenerate_box_none() {
        let missing_mediabox = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R >>",
        ]);
        let err = page_layout(missing_mediabox, None, None, "pdf").unwrap_err();
        assert!(matches!(err, PagesError::Pdf(_)), "{err:?}");
        assert!(err.to_string().contains("page 0 (media box)"), "{err}");

        let dangling_mediabox = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox 9 0 R >>",
        ]);
        let err = page_layout(dangling_mediabox, None, None, "pdf").unwrap_err();
        assert!(matches!(err, PagesError::Pdf(_)), "{err:?}");
        assert!(err.to_string().contains("page 0 (media box)"), "{err}");

        let degenerate_mediabox = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 0 0] >>",
        ]);
        let entries = page_layout(degenerate_mediabox, None, None, "pdf").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].page_index, 0);
        assert!(entries[0].geometry.is_none());
        assert!(entries[0].spans.is_empty());
        assert!(entries[0].lines.is_empty());
        assert!(entries[0].images.is_empty());
    }

    /// Artifact marking pin: a span inside a declared `/Artifact`
    /// marked-content sequence reports `is_artifact = true` in the typed
    /// form whose `/Type`/`/Subtype` the engine recognizes; the
    /// body span `false`. This single-page BMC header is pinned FALSE,
    /// deliberately, so the engine limitation cannot be silently "fixed"
    /// without updating the documented contract: the engine's BMC handler sets
    /// its internal inside-artifact bit but leaves the declared
    /// `artifact_type` `None` (extractors/text.rs:6487-6489), and neither this
    /// single-page fixture nor the unrecognized `/Type` below earns a heuristic
    /// stamp because `page_count < 2` (running-artifact detection is inactive)
    /// and the text is non-numeric (no standalone page-number stamp).
    /// `is_artifact == false` is NOT evidence of body text.
    #[test]
    fn layout_declared_artifact_spans_are_flagged() {
        let typed = "/Artifact << /Type /Pagination /Subtype /Header >> BDC\nBT /F1 24 Tf 72 700 Td (Header) Tj ET\nEMC\nBT /F1 12 Tf 72 600 Td (Body) Tj ET";
        let bytes = layout_pdf(typed, "");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_eq!(page.spans.len(), 2);
        let header = page.spans.iter().find(|s| s.text == "Header").unwrap();
        let body = page.spans.iter().find(|s| s.text == "Body").unwrap();
        assert!(
            header.is_artifact,
            "the /Artifact-tagged run is declared furniture"
        );
        assert!(!body.is_artifact);

        // The BMC form: furniture the engine cannot classify on this
        // surface — pinned false (documented engine limitation).
        let bytes = layout_pdf(
            "/Artifact BMC\nBT /F1 24 Tf 72 700 Td (Header) Tj ET\nEMC\nBT /F1 12 Tf 72 600 Td (Body) Tj ET",
            "",
        );
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_eq!(page.spans.len(), 2);
        let header = page.spans.iter().find(|s| s.text == "Header").unwrap();
        assert!(
            !header.is_artifact,
            "this bare /Artifact BMC header is NOT flagged: no declared type \
             or heuristic stamp applies; this limitation is not a bug to fix silently"
        );
        // and the unrecognized /Type: typed form, engine-noisy value — false.
        let bytes = layout_pdf(
            "/Artifact << /Type /Foo >> BDC\nBT /F1 24 Tf 72 700 Td (Header) Tj ET\nEMC\nBT /F1 12 Tf 72 600 Td (Body) Tj ET",
            "",
        );
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        let header = page.spans.iter().find(|s| s.text == "Header").unwrap();
        assert!(!header.is_artifact, "an unrecognized /Type is not flagged");
    }

    /// Bold-mid-line pin: two runs on one baseline — one bold —
    /// merge into ONE line (lines merge where spans split): two spans
    /// with the style evidence split per run, one line whose words join
    /// to its text.
    #[test]
    fn layout_bold_mid_line_spans_split_where_lines_merge() {
        let bytes = bold_mid_line_pdf();
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_eq!(
            page.spans.len(),
            2,
            "the runs stay separate spans (font evidence)"
        );
        let hello = page.spans.iter().find(|s| s.text == "Hello").unwrap();
        let world = page.spans.iter().find(|s| s.text == "World").unwrap();
        assert!(!hello.is_bold);
        assert!(
            world.is_bold,
            "the /Helvetica-Bold run is the bold evidence"
        );
        assert_eq!(page.lines.len(), 1, "the two runs are ONE line");
        let line = &page.lines[0];
        assert_eq!(line.words.len(), 2);
        assert_box_near(
            line.bbox,
            (72.0, 700.0, 135.99, 24.0),
            0.02,
            "the merged line box",
        );
        // the join law: the line text is the words' texts joined with spaces
        let joined = line
            .words
            .iter()
            .map(|w| w.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(joined, line.text);
        // and the invariant that keeps the single-space law true across
        // engine bumps: no word's text carries whitespace (the engine's
        // line builder drops every whitespace character before forming a
        // word), so the separator is always exactly one U+0020
        for word in &line.words {
            assert!(
                !word.text.chars().any(char::is_whitespace),
                "a word's text carries whitespace: {:?}",
                word.text
            );
        }
        // the union law: every word's box is inside the line's box
        for word in &line.words {
            assert!(word.bbox.0 >= line.bbox.0 - 0.01 && word.bbox.1 >= line.bbox.1 - 0.01);
            assert!(word.bbox.0 + word.bbox.2 <= line.bbox.0 + line.bbox.2 + 0.01);
            assert!(word.bbox.1 + word.bbox.3 <= line.bbox.1 + line.bbox.3 + 0.01);
        }
    }

    /// The pages= law on the layout probe: `None` = whole document; a
    /// selection normalizes (sort + dedup) and the output is parallel to
    /// the NORMALIZED selection with every entry carrying its
    /// `page_index`; the empty and out-of-range refusals are
    /// `markdown_pages`' byte-identical strings.
    #[test]
    fn layout_pages_selection_is_normalized_and_parallel() {
        let mut objects = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>".to_vec(),
        ];
        for text in ["one", "two", "three"] {
            let page_number = objects.len() + 1;
            let font_number = page_number + 1;
            let stream_number = page_number + 2;
            let content = format!("BT /F1 12 Tf 50 700 Td ({text}) Tj ET");
            objects.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 {font_number} 0 R >> >> \
                 /MediaBox [0 0 612 792] /Contents {stream_number} 0 R >>"
                )
                .into_bytes(),
            );
            objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec());
            objects.push(
                format!(
                    "<< /Length {} >>\nstream\n{content}\nendstream",
                    content.len()
                )
                .into_bytes(),
            );
        }
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let bytes = objects_pdf(&refs);
        let whole = page_layout(bytes.clone(), None, None, "pdf").unwrap();
        assert_eq!(
            whole.iter().map(|p| p.page_index).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        // [2, 0] normalizes to [0, 2]; every entry carries its page_index.
        let subset = page_layout(bytes.clone(), Some(&[2, 0]), None, "pdf").unwrap();
        assert_eq!(
            subset.iter().map(|p| p.page_index).collect::<Vec<_>>(),
            vec![0, 2]
        );
        assert_eq!(subset[0].spans[0].text, "one");
        assert_eq!(subset[1].spans[0].text, "three");
        // duplicates normalize away
        assert_eq!(
            page_layout(bytes.clone(), Some(&[1, 1]), None, "pdf").unwrap()[0].page_index,
            1
        );
        // the byte-pinned refusals
        let err = page_layout(bytes.clone(), Some(&[]), None, "pdf").unwrap_err();
        assert_eq!(
            err.to_string(),
            "pages= selected no pages: pass None for the whole document"
        );
        let err = page_layout(bytes, Some(&[3]), None, "pdf").unwrap_err();
        assert_eq!(
            err.to_string(),
            "page index 3 is out of range for a 3-page document (pages= is 0-based)"
        );
    }

    /// The composition property at BOX level: the rotate step
    /// composed with its inverse angle — r then (360−r) — is the identity,
    /// where the second application lives in the ROTATED frame's own
    /// extents (the rule's step 3: the frame swaps for odd quarters);
    /// and the canonical pairs agree: 90+270 ≡ 180+180 for every box,
    /// within f32 tolerance.
    #[test]
    fn layout_rotation_composes_with_its_inverse_to_the_identity() {
        let (w, h) = (612.0f32, 792.0f32);
        let boxes = [
            (0.0f32, 0.0f32, 612.0f32, 792.0f32),
            (37.5, 123.25, 61.75, 42.5),
            (72.0, 700.0, 54.67, 24.0),
            // unclipped / negative shapes too: the law is total
            (-30.0, -10.0, 700.0, 900.0),
        ];
        for b in boxes {
            for r in [0, 90, 180, 270] {
                let first = rotate_box_forward(b, (w, h), r);
                let (w2, h2) = if r == 90 || r == 270 { (h, w) } else { (w, h) };
                let second = rotate_box_forward(first, (w2, h2), (360 - r) % 360);
                assert!(
                    near(second.0, b.0, 1e-3)
                        && near(second.1, b.1, 1e-3)
                        && near(second.2, b.2, 1e-3)
                        && near(second.3, b.3, 1e-3),
                    "r={r}, b={b:?}: r then inverse must be the identity, got {second:?}"
                );
            }
        }
        // 90+270 ≡ 180+180 (both compositions are the identity, so they
        // agree with each other for every box).
        for b in boxes {
            let p90 = rotate_box_forward(rotate_box_forward(b, (w, h), 90), (h, w), 270);
            let p180 = rotate_box_forward(rotate_box_forward(b, (w, h), 180), (w, h), 180);
            assert!(
                near(p90.0, p180.0, 1e-3)
                    && near(p90.1, p180.1, 1e-3)
                    && near(p90.2, p180.2, 1e-3)
                    && near(p90.3, p180.3, 1e-3),
                "b={b:?}: 90+270 = {p90:?} must equal 180+180 = {p180:?}"
            );
        }
    }

    // --- the render-anchored oracle: the correctness anchor that
    // --- replaces assay's rotate_bbox. Its raster side (the helpers and
    // --- the arms that call them) needs pdf_oxide's renderer, which only
    // --- the `pdf-render-tests` feature compiles (Cargo.toml's feature
    // --- comment), so those pieces are gated on it and every box-only pin
    // --- stays ungated.

    /// The ink bounding box of a rendered page (raw RGBA8888, top-left
    /// origin), as `Option<corners>` — pixels where the channel test
    /// passes. The oracle's raster side.
    #[cfg(feature = "pdf-render-tests")]
    fn ink_corners(
        image: &pdf_oxide::rendering::RenderedImage,
        channel: impl Fn(u8, u8, u8) -> bool,
    ) -> Option<(f64, f64, f64, f64)> {
        let (mut x0, mut y0, mut x1, mut y1) = (u32::MAX, u32::MAX, 0u32, 0u32);
        for py in 0..image.height {
            for px in 0..image.width {
                let i = ((py * image.width + px) * 4) as usize;
                if channel(image.data[i], image.data[i + 1], image.data[i + 2]) {
                    x0 = x0.min(px);
                    y0 = y0.min(py);
                    x1 = x1.max(px);
                    y1 = y1.max(py);
                }
            }
        }
        if x0 == u32::MAX {
            return None;
        }
        Some((x0 as f64, y0 as f64, (x1 + 1) as f64, (y1 + 1) as f64))
    }

    /// Render page 0 at 72 dpi (1pt = 1px, the known scale) and return
    /// the ink corners in RENDER SPACE (bottom-left origin, y-up) — the
    /// raster's top-left origin flipped.
    #[cfg(feature = "pdf-render-tests")]
    fn render_ink(
        doc: &PdfDocument,
        channel: impl Fn(u8, u8, u8) -> bool,
    ) -> ((u32, u32), (f64, f64, f64, f64)) {
        let image = pdf_oxide::rendering::render_page(
            doc,
            0,
            &pdf_oxide::rendering::RenderOptions::with_dpi(72).as_raw(),
        )
        .unwrap();
        let (width, height) = (image.width, image.height);
        let corners = ink_corners(&image, channel).expect("the oracle page must carry ink");
        (
            (width, height),
            (
                corners.0,
                height as f64 - corners.3,
                corners.2,
                height as f64 - corners.1,
            ),
        )
    }

    /// The wrongness pin the flattened-box oracles share: the box a sideways
    /// or vertical run declares must NOT contain the ink the renderer draws for
    /// it, so an engine that starts mapping such a run truly has to re-open the
    /// documented caveat instead of flipping a green test. A containment
    /// assertion (the sibling oracles' form) would pass by accident on these
    /// legs and hide the wrong transposition.
    #[cfg(feature = "pdf-render-tests")]
    fn assert_box_misses_the_rendered_ink(
        doc: &PdfDocument,
        bbox: (f32, f32, f32, f32),
        what: &str,
    ) {
        let dark = |r: u8, g: u8, b: u8| r < 128 && g < 128 && b < 128;
        let (_, ink) = render_ink(doc, dark);
        let (bx, by, bw, bh) = bbox;
        let contained = ink.0 >= bx as f64 - 1.5
            && ink.1 >= by as f64 - 1.5
            && ink.2 <= (bx + bw) as f64 + 1.5
            && ink.3 <= (by + bh) as f64 + 1.5;
        assert!(
            !contained,
            "{what}: the flattened box ({bx},{by},{bw},{bh}) must NOT contain the render ink \
             {ink:?}; if the engine now maps this run truly, re-open the spec caveat instead of \
             relaxing this pin"
        );
    }

    /// Render-anchored oracle: for each angle × {no crop, crop} ×
    /// {tight glyph, asymmetric marker}, the box the layout surface declares
    /// must land where pdf_oxide's own renderer draws the ink.
    ///
    /// - the **asymmetric marker** (a filled rect, off-center, portrait-
    ///   asymmetric dims 100×60) pins the TRANSFORM independent of any
    ///   span parse: the declared raw rect maps through the forward rule
    ///   and the rendered ink's corners equal the mapped corners to the
    ///   pixel. A mirrored-y mapping (assay's rotate_bbox defect) or a
    ///   transposed one lands the box on the wrong side of the page and
    ///   fails here.
    /// - the **tight glyph** ('H', no descender, cap-height ink) pins the
    ///   SURFACE's span boxes to the render: the em-box returned must
    ///   contain the glyph's ink (the em-box law: baseline at the bottom
    ///   edge, one font-size upward — descenders would extend below, 'H'
    ///   does not).
    ///
    /// This is the test that makes the forward transform's correctness an
    /// empirical fact rather than an internal consistency argument: the
    /// renderer is the one consumer whose output nobody disputes.
    #[cfg(feature = "pdf-render-tests")]
    #[test]
    fn the_render_anchored_oracle_lands_every_mapped_box_where_the_render_draws_it() {
        let dark = |r: u8, g: u8, b: u8| r < 128 && g < 128 && b < 128;
        for angle in [0, 90, 180, 270] {
            for (crop, extras, visible) in [
                (false, "", (0.0f32, 0.0f32, 612.0f32, 792.0f32)),
                (
                    true,
                    "/CropBox [100 100 500 700]",
                    (100.0, 100.0, 500.0, 700.0),
                ),
            ] {
                let rotation = angle;
                // The page's own rotation rides in the page dict.
                let page_extras = match angle {
                    0 => extras.to_string(),
                    a => {
                        if extras.is_empty() {
                            format!("/Rotate {a}")
                        } else {
                            format!("/Rotate {a} {extras}")
                        }
                    }
                };
                // Marker placement: fully inside the crop when cropped
                // (the renderer clips to the visible box; the oracle
                // needs the whole marker visible).
                let (mx, my, mw, mh): (f32, f32, f32, f32) = if crop {
                    (150.0, 500.0, 80.0, 40.0)
                } else {
                    (400.0, 300.0, 100.0, 60.0)
                };
                let (glyph_x, glyph_y): (f32, f32) =
                    if crop { (150.0, 400.0) } else { (72.0, 700.0) };

                // -- the asymmetric marker: `re f` fill, ink corners are
                //    the mapped corners (dpi 72, 1pt = 1px).
                let content = format!("{mx} {my} {mw} {mh} re f");
                let bytes = layout_pdf(&content, &page_extras);
                let doc = PdfDocument::from_bytes(bytes.clone()).unwrap();
                let ((render_w, render_h), ink) = render_ink(&doc, dark);
                let mapped = map_box_forward((mx, my, mw, mh), visible, rotation);
                let geometry = page_geometry(bytes, None).unwrap().remove(0).unwrap();
                assert_eq!(
                    (render_w, render_h),
                    (geometry.width_pt as u32, geometry.height_pt as u32),
                    "angle {angle} crop {crop}: the render's pixel dims are the declared extents"
                );
                assert_box_near(
                    mapped,
                    (
                        ink.0 as f32,
                        ink.1 as f32,
                        (ink.2 - ink.0) as f32,
                        (ink.3 - ink.1) as f32,
                    ),
                    1.0,
                    &format!("angle {angle} crop {crop}: the mapped marker must equal the ink"),
                );

                // -- the tight glyph: the span em-box contains
                //    the glyph's ink (with a 1.5px rounding allowance at
                //    72dpi).
                let content = format!("BT /F1 24 Tf {glyph_x} {glyph_y} Td (H) Tj ET");
                let bytes = layout_pdf(&content, &page_extras);
                let doc = PdfDocument::from_bytes(bytes).unwrap();
                let (_, ink) = render_ink(&doc, dark);
                let page = &page_layout_bytes(&doc).remove(0);
                let span = &page.spans[0];
                let (bx, by, bw, bh) = span.bbox;
                assert!(
                    bx as f64 - 1.5 <= ink.0
                        && by as f64 - 1.5 <= ink.1
                        && ink.2 <= (bx + bw) as f64 + 1.5
                        && ink.3 <= (by + bh) as f64 + 1.5,
                    "angle {angle} crop {crop}: the glyph ink ({ink:?}) must sit inside the \
                     mapped em-box ({bx},{by},{bw},{bh})"
                );
            }
        }
    }

    /// The oracle's image leg: the red 1×1 image's MAPPED box lands where
    /// the render draws the red pixels — the same 4-angle × {no crop,
    /// crop} matrix the text oracle's marker leg runs (the handle is
    /// always raw; the forward rule normalizes; the render verifies each
    /// leg). The raw placement (200, 200, 100, 100) sits fully inside the
    /// visible box on every leg — the [100 100 500 700] crop included —
    /// so the render shows the whole image and the ink comparison is
    /// exact; the /Rotate 90 no-crop leg is the golden
    /// (200, 312, 100, 100), the other angles derived by the forward rule.
    #[cfg(feature = "pdf-render-tests")]
    #[test]
    fn the_render_anchored_oracle_lands_mapped_image_boxes_where_the_render_draws_them() {
        let red = |r: u8, g: u8, b: u8| r > 200 && g < 100 && b < 100;
        for angle in [0, 90, 180, 270] {
            for (crop, extras, visible) in [
                (false, "", (0.0f32, 0.0f32, 612.0f32, 792.0f32)),
                (
                    true,
                    "/CropBox [100 100 500 700]",
                    (100.0, 100.0, 500.0, 700.0),
                ),
            ] {
                let rotation = angle;
                // The page's own rotation rides in the page dict, the
                // crop fragment after it — the text oracle's exact shape.
                let page_extras = match angle {
                    0 => extras.to_string(),
                    a => {
                        if extras.is_empty() {
                            format!("/Rotate {a}")
                        } else {
                            format!("/Rotate {a} {extras}")
                        }
                    }
                };
                let bytes = image_pdf("100 0 0 100 200 200", &page_extras);
                let doc = PdfDocument::from_bytes(bytes.clone()).unwrap();
                let ((render_w, render_h), ink) = render_ink(&doc, red);
                let geometry = page_geometry(bytes, None).unwrap().remove(0).unwrap();
                assert_eq!(
                    (render_w, render_h),
                    (geometry.width_pt as u32, geometry.height_pt as u32),
                    "angle {angle} crop {crop}: the render's pixel dims are the declared extents"
                );
                let image = &page_layout_bytes(&doc).remove(0).images[0];
                // The mapped box must equal the red ink's box, and (the
                // forward-normalization half of the pin) it must NOT be
                // the raw handle box when the page is rotated: the
                // /Rotate 90 no-crop leg's image lands at
                // (200, 612−200−100, 100, 100).
                assert_box_near(
                    image.bbox,
                    (
                        ink.0 as f32,
                        ink.1 as f32,
                        (ink.2 - ink.0) as f32,
                        (ink.3 - ink.1) as f32,
                    ),
                    1.0,
                    &format!(
                        "angle {angle} crop {crop}: the mapped image box must equal the red ink"
                    ),
                );
                let expected = map_box_forward((200.0, 200.0, 100.0, 100.0), visible, rotation);
                assert_box_near(
                    image.bbox,
                    expected,
                    0.01,
                    &format!("angle {angle} crop {crop}: the mapped image box is the forward rule"),
                );
            }
        }
    }

    /// The oracle's sideways-run case: rotated CONTENT on a `/Rotate 90`
    /// page and the `/Rotate 270` arm with a crop, whose declared box is
    /// the 270-inverse-map golden `(376, 200, 24, 48.02)`. The declared
    /// box is pinned to the engine's flattened numbers AND asserted NOT to
    /// contain the render ink — an explicit wrongness pin (the documented
    /// flattened-box mismatch), not a containment assertion, which would
    /// pass by accident and hide a wrong transposition. This is the one
    /// oracle leg that is SUPPOSED to be wrong: `rotation_degrees != 0`
    /// means the box must not be used as a highlight, and this test keeps
    /// that wrongness visible (an engine bump that quietly fixes it must
    /// update the documented caveat, not flip a green test). The ink half
    /// runs with the renderer (`pdf-render-tests`); the box goldens hold in
    /// every configuration.
    #[test]
    fn the_oracle_pins_the_sideways_run_s_documented_mismatch() {
        let bytes = layout_pdf(
            "BT /F1 24 Tf 0 1 -1 0 300 300 Tm (Side) Tj ET",
            "/Rotate 90",
        );
        let doc = PdfDocument::from_bytes(bytes).unwrap();
        let page = page_layout_bytes(&doc).remove(0);
        assert_eq!(page.spans.len(), 1);
        let side = &page.spans[0];
        assert_eq!(side.rotation_degrees, 90.0, "the T3 honesty flag");
        // the pinned flattened numbers (the same golden the inverse-map
        // test pins: the engine's pre-mapped box round-trips exactly)
        assert_box_near(
            side.bbox,
            (300.0, 263.98, 24.0, 48.02),
            0.01,
            "the flattened box, pinned as measured",
        );
        #[cfg(feature = "pdf-render-tests")]
        assert_box_misses_the_rendered_ink(&doc, side.bbox, "/Rotate 90");

        // the 270 arm, with the crop: the sideways run at raw (300, 300)
        // on a /Rotate 270 page under the [100 100 500 700] CropBox — the
        // declared box is the 270 inverse-map golden (376, 200, 24, 48.02)
        // and the render ink (the true perpendicular strip, whole inside
        // the crop) is NOT inside it.
        let bytes = layout_pdf(
            "BT /F1 24 Tf 0 1 -1 0 300 300 Tm (Side) Tj ET",
            "/Rotate 270 /CropBox [100 100 500 700]",
        );
        let doc = PdfDocument::from_bytes(bytes).unwrap();
        let page = page_layout_bytes(&doc).remove(0);
        assert_eq!(page.spans.len(), 1, "/Rotate 270 + crop");
        assert_eq!(
            page.spans[0].rotation_degrees, 90.0,
            "the T3 honesty flag: /Rotate 270 + crop"
        );
        assert_box_near(
            page.spans[0].bbox,
            (376.0, 200.0, 24.0, 48.02),
            0.01,
            "/Rotate 270 + crop: the declared box, pinned as measured",
        );
        #[cfg(feature = "pdf-render-tests")]
        assert_box_misses_the_rendered_ink(&doc, page.spans[0].bbox, "/Rotate 270 + crop");
    }

    /// A WMode-1 (tategaki) fixture: a Type0 font with /Encoding
    /// /Identity-V (the predefined-CMap-name vertical signal), a
    /// non-embedded CIDFontType2 descendant (/DW 1000), and a ToUnicode
    /// CMap mapping CIDs 0x41/0x42 to 'A'/'B'. Object numbering:
    /// catalog 1, pages 2, page 3, Type0 font 4, content 5, CIDFont 6,
    /// ToUnicode 7, the horizontal-control Helvetica font 8.
    fn wmode1_pdf(content: &str, page_extras: &str, control: bool) -> Vec<u8> {
        let page_dict = format!(
            "<< /Type /Page /Parent 2 0 R /Resources \
             << /Font << /F1 4 0 R /F2 8 0 R >> >> \
             /MediaBox [0 0 612 792] {page_extras} /Contents 5 0 R >>"
        );
        let content_stream = format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            content.len(),
            content
        );
        // The ToUnicode CMap's /Length is computed from its own payload, like
        // every other stream here: ISO 32000-1 §7.3.8.2, EOL-exclusive.
        let cmap = "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CMapName /Test-V def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n2 beginbfchar\n<0041> <0041>\n<0042> <0042>\nendbfchar\nendcmap\nend\nend";
        let to_unicode_cmap = format!("<< /Length {} >>\nstream\n{cmap}\nendstream", cmap.len());
        let mut objects: Vec<&[u8]> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            page_dict.as_bytes(),
            b"<< /Type /Font /Subtype /Type0 /BaseFont /TestVert /Encoding /Identity-V \
               /DescendantFonts [6 0 R] /ToUnicode 7 0 R >>",
            content_stream.as_bytes(),
            b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /TestVert /CIDSystemInfo \
               << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 1000 >>",
            to_unicode_cmap.as_bytes(),
        ];
        if control {
            objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
        }
        objects_pdf(&objects)
    }

    /// Vertical writing (WMode-1): `rotation_degrees` does NOT cover
    /// vertical writing. A WMode-1 run —
    /// the engine reads the writing mode from the FONT on Tf
    /// (extractors/text.rs:5307-5319 ← resolve_encoding_writing_mode,
    /// font_dict.rs:2316-2334; a predefined CMap name ending in `-V`
    /// declares vertical, font_dict.rs:355-364) — carries
    /// `rotation_degrees == 0.0` (the angle is the text MATRIX's alone,
    /// snap_run_rotation text.rs:1949-1979; wmode plays no part) while
    /// its box is the flattened fiction at its WORST: the run's vertical
    /// advance (w1y = -1000/1000 em per glyph, the spec /DW2 default,
    /// routed into the y column by advance_text_matrix
    /// graphics_state.rs:449-458) is flattened onto x as a NEGATIVE
    /// width by both flush sites (text.rs:7290-7295, 8900-8906). The
    /// measured pins: a 24pt 2-glyph run at (300, 700) reports span
    /// bbox (300, 700, -48, 24) — the true ink is a vertical column
    /// (the engine's own per-glyph em-boxes step DOWN 24pt per glyph:
    /// 'A' at (300, 700, 24, 24), 'B' at (300, 676, 24, 24); the
    /// renderer's ink: (288, 655, 304, 695) at 72dpi), ZERO overlap
    /// with the declared box; the line surface re-lays the
    /// glyphs over the normalized box and reports the REVERSED text
    /// ("BA" for "AB", box (252, 700, 48, 24)). The engine's span
    /// carries `wmode == 1`, but `wmode` is omitted from this surface.
    /// The render-anchored wrongness arm (the sideways oracle's form):
    /// the declared box must NOT contain the render ink — the renderer
    /// paints vertical writing honestly (its rasterizer branches on
    /// text_wmode, text_rasterizer.rs:1338), so the miss is real, and an
    /// engine bump that starts mapping vertical runs truly must update
    /// the documented caveat, not flip a green test.
    #[test]
    fn t9_vertical_writing_runs_carry_the_flattened_box_and_zero_flag() {
        let bytes = wmode1_pdf("BT /F1 24 Tf 300 700 Td <00410042> Tj ET", "", false);
        let page = &page_layout(bytes.clone(), None, None, "pdf").unwrap()[0];
        assert_eq!(page.spans.len(), 1);
        let span = &page.spans[0];
        assert_eq!(span.text, "AB");
        assert_eq!(
            span.rotation_degrees, 0.0,
            "the T9 gap: the flag does not fire"
        );
        assert_box_near(
            span.bbox,
            (300.0, 700.0, -48.0, 24.0),
            0.01,
            "the flattened vertical box, pinned as measured (NEGATIVE width)",
        );
        // the line surface: the re-laid, normalized, REVERSED shape
        assert_eq!(page.lines.len(), 1);
        assert_eq!(
            page.lines[0].text, "BA",
            "the line's re-lay reverses the run"
        );
        assert_box_near(
            page.lines[0].bbox,
            (252.0, 700.0, 48.0, 24.0),
            0.01,
            "the line box, pinned as measured (normalized, left of the anchor)",
        );

        // the wrongness arm: the render paints the column honestly
        // (glyphs upright, stacked downward from (300, 700)); the
        // declared box must NOT contain it.
        #[cfg(feature = "pdf-render-tests")]
        {
            let doc = PdfDocument::from_bytes(bytes.clone()).unwrap();
            assert_box_misses_the_rendered_ink(&doc, span.bbox, "the T9 vertical run");
        }

        // and on a /Rotate 90 page the vertical run is NOT engine-premapped
        // (page_rotation_applied stays 0 — the mapping keys on
        // rotation_degrees, document.rs:13086-13092), so the same fiction
        // rides the forward map into the rotated frame: (300, 700, -48,
        // 24) → (700, 612-300-(-48), 24, -48).
        let bytes = wmode1_pdf(
            "BT /F1 24 Tf 300 700 Td <00410042> Tj ET",
            "/Rotate 90",
            false,
        );
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        assert_eq!(page.spans[0].rotation_degrees, 0.0);
        assert_box_near(
            page.spans[0].bbox,
            (700.0, 360.0, 24.0, -48.0),
            0.01,
            "/Rotate 90: the flattened fiction forward-mapped, pinned as measured",
        );
    }

    /// The assay `rotate_bbox` differential, pinned as the migration test
    /// it is: xfail at rotation 0 (assay's rotation-0 branch bakes the
    /// mirrored-y defect in), PASSING at 180 (its mirror formula coincides
    /// with the forward rule's 180 arm), where the ONLY expected divergences
    /// are intersection-vs-raw crop handling, normalized-vs-raw crop
    /// corners, and non-negative extents. The test documents the
    /// migration law: tors's goldens are the oracle; assay must adopt
    /// identity-at-0 before its differential can go green.
    #[test]
    fn the_assay_rotate_bbox_differential_is_xfail_at_0_and_green_at_180() {
        let assay_rotate_bbox =
            |x: f32, y: f32, w: f32, h: f32, rotation: i32, page_w: f32, page_h: f32| {
                // assay's formula (pdf_ingest.rotate_bbox): for rotation 0 it
                // mirrors y (the defect); for 180 it mirrors both axes.
                match rotation {
                    0 => (x, page_h - y - h, w, h),
                    180 => (page_w - x - w, page_h - y - h, w, h),
                    _ => unimplemented!("the differential pins 0 and 180 only"),
                }
            };
        // Golden: Td(72,700)/24pt on 612×792 → (72, 700, 54.67, 24).
        let bytes = layout_pdf("BT /F1 24 Tf 72 700 Td (Hello) Tj ET", "");
        let page = &page_layout(bytes, None, None, "pdf").unwrap()[0];
        let tors_bbox = page.spans[0].bbox;
        assert_box_near(tors_bbox, (72.0, 700.0, 54.67, 24.0), 0.01, "tors golden");
        // assay's rotation-0 branch: (72, 792−700−24=68, ...) — mirrored. The
        // expected divergence, pinned: this is WHY the differential is
        // xfail-at-0 and why assay's fix is identity-after-crop-translation.
        let assay = assay_rotate_bbox(72.0, 700.0, 54.67, 24.0, 0, 612.0, 792.0);
        assert_eq!(assay, (72.0, 68.0, 54.67, 24.0));
        assert!(
            !near(assay.1, tors_bbox.1, 0.01),
            "the mirrored-y defect must stay visible here until assay fixes its rotation-0 branch"
        );
        // At 180 the two formulas coincide — the one green leg.
        let assay = assay_rotate_bbox(72.0, 700.0, 54.67, 24.0, 180, 612.0, 792.0);
        assert_box_near(assay, (485.33, 68.0, 54.67, 24.0), 0.01, "180 coincides");
    }

    /// Helper for the oracle tests: lay out every page of an already-open
    /// doc (the probe takes bytes; the oracle needs the doc for the render
    /// and for the layout over the SAME open).
    fn page_layout_bytes(doc: &PdfDocument) -> Vec<PageLayoutData> {
        let mut form_guard = DocumentFormGuard::new();
        (0..doc.page_count().unwrap())
            .map(|page| page_layout_one(doc, page, "pdf", &mut form_guard).unwrap())
            .collect()
    }

    /// A one-page pdf whose page dict carries `page_extras` (the
    /// MediaBox/Rotate/CropBox fragments a geometry fixture needs). No
    /// content stream: the page tree is the whole probe.
    fn geometry_pdf(page_extras: &str) -> Vec<u8> {
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            format!("<< /Type /Page /Parent 2 0 R {page_extras} >>").as_bytes(),
        ])
    }

    /// The plain portrait page's dict fragment (the letter-size default the
    /// other fixtures deviate from).
    const PORTRAIT: &str = "/MediaBox [0 0 612 792]";

    /// Rotation 0 is the identity on this surface (geometry side): the
    /// declared extent verbatim (612×792, never swapped), rotation 0, and —
    /// the no-y-flip half of the pin — a declared CropBox's corners come
    /// back as the y-up source-frame rectangle the writer wrote, never
    /// mirrored about the page.
    #[test]
    fn rotation_0_is_the_identity_and_crop_corners_stay_y_up() {
        let geometry = page_geometry(geometry_pdf(PORTRAIT), None).unwrap();
        assert_eq!(
            geometry,
            vec![Some(PageBox {
                width_pt: 612.0,
                height_pt: 792.0,
                rotation: 0,
                crop: None,
            })]
        );
        let cropped = page_geometry(
            geometry_pdf("/MediaBox [0 0 612 792] /CropBox [100 100 500 700]"),
            None,
        )
        .unwrap();
        assert_eq!(cropped[0].unwrap().crop, Some((100.0, 100.0, 500.0, 700.0)));
    }

    /// The nonzero-MediaBox-origin golden (`[50 50 662 842]`):
    /// the extent is the box's width/height (urx−llx, ury−lly), not the
    /// corners, and the origin is not re-added — 612×792, crop None (a
    /// page with no CropBox has visible == media). With a CropBox too, the
    /// corners survive the nonzero origin verbatim.
    #[test]
    fn the_nonzero_media_box_origin_golden() {
        let geometry = page_geometry(geometry_pdf("/MediaBox [50 50 662 842]"), None).unwrap();
        let entry = geometry[0].unwrap();
        assert_eq!((entry.width_pt, entry.height_pt), (612.0, 792.0));
        assert_eq!(entry.rotation, 0);
        assert_eq!(entry.crop, None);
        let cropped = page_geometry(
            geometry_pdf("/MediaBox [50 50 662 842] /CropBox [100 100 500 700]"),
            None,
        )
        .unwrap();
        let entry = cropped[0].unwrap();
        assert_eq!((entry.width_pt, entry.height_pt), (400.0, 600.0));
        assert_eq!(entry.crop, Some((100.0, 100.0, 500.0, 700.0)));
    }

    /// The crop-subset golden: a CropBox strictly inside the MediaBox crops
    /// the page — the render extent is the CropBox's own extent (400×600)
    /// and the crop provenance is the declared box, resolved and normalized.
    #[test]
    fn the_crop_subset_golden() {
        let geometry = page_geometry(
            geometry_pdf("/MediaBox [0 0 612 792] /CropBox [100 100 500 700]"),
            None,
        )
        .unwrap();
        assert_eq!(
            geometry[0],
            Some(PageBox {
                width_pt: 400.0,
                height_pt: 600.0,
                rotation: 0,
                crop: Some((100.0, 100.0, 500.0, 700.0)),
            })
        );
    }

    /// The partial-overlap golden: a CropBox that HANGS OFF the MediaBox's
    /// edge ([300 300 800 900] on [0 0 612 792]) crops to the INTERSECTION — the engine only exposes the
    /// intersection, so the entry is its extent (312×492) and its
    /// normalized corners as the crop provenance, never the declared
    /// box's own 500×600. The crop wording says "the declared CropBox
    /// reduced to the MediaBox (the effective crop)" for exactly this
    /// shape.
    #[test]
    fn a_partial_overlap_crop_is_the_intersection() {
        let geometry = page_geometry(
            geometry_pdf("/MediaBox [0 0 612 792] /CropBox [300 300 800 900]"),
            None,
        )
        .unwrap();
        assert_eq!(
            geometry[0],
            Some(PageBox {
                width_pt: 312.0,
                height_pt: 492.0,
                rotation: 0,
                crop: Some((300.0, 300.0, 612.0, 792.0)),
            })
        );
    }

    /// A non-right-angle /Rotate reports rotation 0 (the engine's
    /// normalization rule) and the page's box stays the honest
    /// unrotated-extraction frame: nothing swaps, nothing maps.
    #[test]
    fn a_non_right_angle_rotate_reports_rotation_0_unrotated() {
        for declared in ["45", "-45", "135", "91"] {
            let geometry = page_geometry(
                geometry_pdf(&format!("{PORTRAIT} /Rotate {declared}")),
                None,
            )
            .unwrap();
            assert_eq!(
                geometry[0],
                Some(PageBox {
                    width_pt: 612.0,
                    height_pt: 792.0,
                    rotation: 0,
                    crop: None,
                }),
                "a /Rotate {declared} page must report rotation 0, unrotated frame"
            );
        }
    }

    /// The quarter-turn swap goldens: 90 and 270 swap the render extent
    /// (the turn is already applied), 180 does not — including the
    /// landscape-source golden (792×612 at /Rotate 90 → 612×792).
    #[test]
    fn quarter_turns_swap_the_render_extent() {
        let entry = |extras: &str| page_geometry(geometry_pdf(extras), None).unwrap()[0].unwrap();
        let rotated = entry(&format!("{PORTRAIT} /Rotate 90"));
        assert_eq!((rotated.width_pt, rotated.height_pt), (792.0, 612.0));
        assert_eq!(rotated.rotation, 90);
        let rotated = entry(&format!("{PORTRAIT} /Rotate 270"));
        assert_eq!((rotated.width_pt, rotated.height_pt), (792.0, 612.0));
        assert_eq!(rotated.rotation, 270);
        let rotated = entry(&format!("{PORTRAIT} /Rotate 180"));
        assert_eq!((rotated.width_pt, rotated.height_pt), (612.0, 792.0));
        assert_eq!(rotated.rotation, 180);
        // the landscape source: unrotated 792×612, /Rotate 90 renders 612×792
        let landscape = entry("/MediaBox [0 0 792 612] /Rotate 90");
        assert_eq!((landscape.width_pt, landscape.height_pt), (612.0, 792.0));
        assert_eq!(landscape.rotation, 90);
    }

    /// The render-anchored oracle, geometry side: the declared rotation's
    /// render extent is the extent the renderer draws at — pinned through
    /// pdf_oxide's own render box (page_render_box), not just through the
    /// box-reading surfaces that share its inputs. A 90° page renders
    /// 612×792-shaped output for a 612×792 source; the geometry says the
    /// same.
    #[test]
    fn the_render_extent_agrees_with_the_renderer_at_each_quarter_turn() {
        for rotation in [0, 90, 180, 270] {
            let geometry = page_geometry(
                geometry_pdf(&format!("{PORTRAIT} /Rotate {rotation}")),
                None,
            )
            .unwrap();
            let entry = geometry[0].unwrap();
            let (w, h) = (entry.width_pt, entry.height_pt);
            assert_eq!(
                (w, h),
                if rotation == 90 || rotation == 270 {
                    (792.0, 612.0)
                } else {
                    (612.0, 792.0)
                },
                "rotation {rotation}"
            );
        }
    }

    /// The composition law (geometry side): the declared rotation composes
    /// with its inverse angle — r then (360 − r) ≡ identity (the canonical
    /// inverse pairs 90+270 and 180+180 both sum to 360, which the engine
    /// normalizes to rotation 0) — so a page
    /// declared /Rotate 360 (90 then 270) and /Rotate 720 (180 twice)
    /// carry the identity geometry, extents equal within f32 tolerance.
    /// (The box-level forward-rule form of this property is the layout
    /// surface's pin, where the transform exists.)
    #[test]
    fn the_rotation_composes_with_its_inverse_to_the_identity() {
        let entry = |extras: &str| page_geometry(geometry_pdf(extras), None).unwrap()[0].unwrap();
        let identity = entry(PORTRAIT);
        // 90 + 270 and 180 + 180, each composed to the declared angle the
        // engine normalizes back to 0: the identity geometry.
        for composed in [360, 720] {
            let rotated = entry(&format!("{PORTRAIT} /Rotate {composed}"));
            assert_eq!(rotated.rotation, 0, "/Rotate {composed}");
            assert!((rotated.width_pt - identity.width_pt).abs() < f32::EPSILON * 8.0);
            assert!((rotated.height_pt - identity.height_pt).abs() < f32::EPSILON * 8.0);
        }
        // and per angle: the extent at r equals the extent at r+180 (the
        // half-turn is extent-neutral), so the swap composes: applying the
        // declared swap for r and then for (360 − r) returns the unswapped
        // extent — the identity, for every angle.
        for rotation in [0, 90, 180, 270] {
            let direct = entry(&format!("{PORTRAIT} /Rotate {rotation}"));
            let half_turn = entry(&format!("{PORTRAIT} /Rotate {}", (rotation + 180) % 360));
            assert_eq!(
                (direct.width_pt, direct.height_pt),
                (half_turn.width_pt, half_turn.height_pt)
            );
            let inverse = (360 - rotation) % 360;
            let swapped_back = entry(&format!("{PORTRAIT} /Rotate {inverse}"));
            let composed_swapped = match inverse {
                90 | 270 => (swapped_back.height_pt, swapped_back.width_pt),
                _ => (swapped_back.width_pt, swapped_back.height_pt),
            };
            assert!(
                (composed_swapped.0 - identity.width_pt).abs() < f32::EPSILON * 8.0
                    && (composed_swapped.1 - identity.height_pt).abs() < f32::EPSILON * 8.0,
                "r={rotation}: composing the swap with its inverse must return the identity extent"
            );
        }
    }

    /// Degenerate-crop pins: a CropBox that misses the medium entirely,
    /// carries no area, equals the media box, or contains it does not
    /// actually crop — the visible box falls back to the MediaBox silently
    /// (the engine's rule), so the entry is `Some` with the FULL media
    /// extent and `crop = None`. A degenerate CropBox is NOT a None entry.
    #[test]
    fn a_degenerate_crop_is_not_a_none_entry_and_crops_nothing() {
        let entry = |extras: &str| page_geometry(geometry_pdf(extras), None).unwrap()[0].unwrap();
        // out-of-medium: the intersection is empty
        let out_of_medium = entry("/MediaBox [0 0 612 792] /CropBox [700 900 800 1000]");
        assert_eq!(
            (
                out_of_medium.width_pt,
                out_of_medium.height_pt,
                out_of_medium.rotation
            ),
            (612.0, 792.0, 0)
        );
        assert_eq!(out_of_medium.crop, None);
        // zero-area after normalization
        let zero_area = entry("/MediaBox [0 0 612 792] /CropBox [100 100 100 700]");
        assert_eq!((zero_area.width_pt, zero_area.height_pt), (612.0, 792.0));
        assert_eq!(zero_area.crop, None);
        // equal to the media box: declared, but nothing cropped
        let equal = entry("/MediaBox [0 0 612 792] /CropBox [0 0 612 792]");
        assert_eq!(equal.crop, None);
        // containing the media box: the intersection IS the media box
        let superset = entry("/MediaBox [0 0 612 792] /CropBox [-50 -50 662 842]");
        assert_eq!((superset.width_pt, superset.height_pt), (612.0, 792.0));
        assert_eq!(superset.crop, None);
        // the either-diagonal rule: [500 700 100 100] normalizes to the
        // subset crop, not to a degenerate one
        let other_diagonal = entry("/MediaBox [0 0 612 792] /CropBox [500 700 100 100]");
        assert_eq!(other_diagonal.crop, Some((100.0, 100.0, 500.0, 700.0)));
        assert_eq!(
            (other_diagonal.width_pt, other_diagonal.height_pt),
            (400.0, 600.0)
        );
    }

    /// The None-entry rule: a page whose MediaBox is missing, empty,
    /// degenerate ([0 0 0 0]), or non-numeric cannot declare an extent — a
    /// None entry on an index page_count reported, with its siblings
    /// unaffected. The rule is by construction (the loop's per-page Result
    /// fold), never by error-message matching.
    #[test]
    fn undeclarable_pages_are_none_entries_and_siblings_are_unaffected() {
        // page 0: no MediaBox at all (the engine's read errors); page 1: valid.
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let geometry = page_geometry(bytes, None).unwrap();
        assert_eq!(geometry.len(), 2);
        assert_eq!(geometry[0], None, "the MediaBox-less page is a None entry");
        assert_eq!(
            geometry[1].unwrap().width_pt,
            612.0,
            "the sibling is intact"
        );
        // MediaBox [0 0 0 0]: zero extent → None entry (never Some(0, 0))
        let degenerate = page_geometry(geometry_pdf("/MediaBox [0 0 0 0]"), None).unwrap();
        assert_eq!(degenerate, vec![None]);
        // non-numeric corners read as the engine's 0.0 → zero extent → None
        let junk = page_geometry(geometry_pdf("/MediaBox [0 0 612 (junk)]"), None).unwrap();
        assert_eq!(junk, vec![None]);
    }

    /// Zero pages → `[]`: the list length is the page count, and zero is a
    /// count.
    #[test]
    fn a_zero_page_document_yields_an_empty_list() {
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [] /Count 0 >>",
        ]);
        assert_eq!(
            page_geometry(bytes, None).unwrap(),
            Vec::<Option<PageBox>>::new()
        );
    }

    /// Mid-iteration damage pins (per-entry None rule): a page whose
    /// own box read fails on an index `page_count` reported is a None
    /// entry with its siblings intact — an indirect-ref MediaBox naming a
    /// missing object, a /Count over a shorter /Kids tree, and a
    /// mid-document truncation the open survives — while a truncation the
    /// OPEN cannot survive is the whole-call ValueError, never a list.
    #[test]
    fn mid_iteration_page_damage_is_none_entries_not_a_document_failure() {
        // Page 2 of 5 declares its MediaBox as an indirect ref to an
        // object that does not exist (9 0 R; the document ends at 7):
        // the box read fails for that page alone — [Some, None, Some, Some, Some].
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R 6 0 R 7 0 R] /Count 5 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox 9 0 R >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
        ];
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let geometry = page_geometry(objects_pdf(&refs), None).unwrap();
        assert_eq!(geometry.len(), 5);
        assert_eq!(geometry[0].unwrap().width_pt, 612.0);
        assert_eq!(
            geometry[1], None,
            "the missing-object MediaBox is a None entry"
        );
        for entry in geometry.iter().skip(2) {
            assert_eq!(entry.unwrap().width_pt, 612.0, "the siblings are intact");
        }

        // /Count 5 over three kids (and no further objects): the count
        // probe reports 5 (the declared count), pages 3-5 have no page
        // objects to walk — [Some, Some, Some, None, None].
        let geometry = page_geometry(
            objects_pdf(&[
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 5 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            ]),
            None,
        )
        .unwrap();
        assert_eq!(
            geometry.len(),
            5,
            "the length law reports the declared count"
        );
        assert_eq!(
            geometry,
            vec![
                Some(PageBox {
                    width_pt: 612.0,
                    height_pt: 792.0,
                    rotation: 0,
                    crop: None
                }),
                Some(PageBox {
                    width_pt: 612.0,
                    height_pt: 792.0,
                    rotation: 0,
                    crop: None
                }),
                Some(PageBox {
                    width_pt: 612.0,
                    height_pt: 792.0,
                    rotation: 0,
                    crop: None
                }),
                None,
                None,
            ]
        );

        // A 45% truncation: the open survives (the header and page 1's
        // objects are inside the kept prefix and the engine reconstructs
        // the rest), page 2's are gone — [Some, None].
        let full = two_page_pdf("one", "two");
        let truncated = full[..full.len() * 45 / 100].to_vec();
        let geometry = page_geometry(truncated, None).unwrap();
        assert_eq!(
            geometry,
            vec![
                Some(PageBox {
                    width_pt: 612.0,
                    height_pt: 792.0,
                    rotation: 0,
                    crop: None
                }),
                None,
            ]
        );

        // A 5% truncation: nothing left to reconstruct the document from
        // — the open fails and the WHOLE call raises (the typed
        // InvalidPdf shape), never a partial list.
        let truncated = full[..full.len() * 5 / 100].to_vec();
        let err = page_geometry(truncated, None).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
    }

    // --- encrypted door on page_geometry -----------------------------------
    //
    // A real R2/V1 (RC4-40) Standard-security document, built here: the
    // fixture bytes are the pin (pypdf salts per call, so no external
    // encrypted fixture could be one), and the crypto is the spec's own
    // Algorithms 2-4 at 40 bits: MD5 key derivation (md-5, already in the
    // lock as pdf_oxide's legacy-crypto dep) plus a hand-rolled RC4.

    /// The Standard security handler's 32-byte padding string.
    const ENC_PAD: [u8; 32] = [
        0x28, 0xBF, 0x4E, 0x5E, 0x4E, 0x75, 0x8A, 0x41, 0x64, 0x00, 0x4E, 0x56, 0xFF, 0xFA, 0x01,
        0x08, 0x2E, 0x2E, 0x00, 0xB6, 0xD0, 0x68, 0x3E, 0x80, 0x2F, 0x0C, 0xA9, 0xFE, 0x64, 0x53,
        0x69, 0x7A,
    ];

    fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut state: [u8; 256] = core::array::from_fn(|i| i as u8);
        let mut j = 0usize;
        for i in 0..256 {
            j = (j + state[i] as usize + key[i % key.len()] as usize) & 0xFF;
            state.swap(i, j);
        }
        let (mut i, mut j) = (0usize, 0usize);
        data.iter()
            .map(|&byte| {
                i = (i + 1) & 0xFF;
                j = (j + state[i] as usize) & 0xFF;
                state.swap(i, j);
                byte ^ state[(state[i] as usize + state[j] as usize) & 0xFF]
            })
            .collect()
    }

    /// Pad-or-truncate a password to the handler's 32 bytes.
    fn padded_password(password: &[u8]) -> Vec<u8> {
        let mut padded = password[..password.len().min(32)].to_vec();
        padded.extend_from_slice(&ENC_PAD[..32 - padded.len()]);
        padded
    }

    /// Algorithm 3 (R=2, V=1): the /O value — the padding RC4'd under
    /// MD5(padded owner password) truncated to the 5-byte key.
    fn r2_owner_value(owner_pw: &[u8]) -> Vec<u8> {
        use md5::{Digest, Md5};
        let mut hasher = Md5::new();
        hasher.update(padded_password(owner_pw));
        rc4(&hasher.finalize()[..5], &ENC_PAD)
    }

    /// Algorithm 2 (R=2, V=1): the file key — MD5(padded user pw || O ||
    /// P le32 || ID[0]) truncated to 5 bytes.
    fn r2_file_key(user_pw: &[u8], owner_value: &[u8], permissions: i32, id0: &[u8]) -> Vec<u8> {
        use md5::{Digest, Md5};
        let mut hasher = Md5::new();
        hasher.update(padded_password(user_pw));
        hasher.update(owner_value);
        hasher.update(permissions.to_le_bytes());
        hasher.update(id0);
        hasher.finalize()[..5].to_vec()
    }

    /// Algorithm 4 (R=2): the /U value — the padding RC4'd under the file
    /// key (what `authenticate` recomputes and compares).
    fn r2_user_value(user_pw: &[u8], owner_value: &[u8], permissions: i32, id0: &[u8]) -> Vec<u8> {
        rc4(
            &r2_file_key(user_pw, owner_value, permissions, id0),
            &ENC_PAD,
        )
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02X}")).collect()
    }

    /// The hand-rolled RC4 against the standard known-answer vectors (the
    /// two the RC4 literature pins): the encrypted fixtures above are only
    /// as trustworthy as this primitive, so it verifies itself before any
    /// of them leans on it.
    #[test]
    fn rc4_matches_the_standard_known_answer_vectors() {
        assert_eq!(hex(&rc4(b"Key", b"Plaintext")), "BBF316E8D940AF0AD3");
        assert_eq!(hex(&rc4(b"Wiki", b"pedia")), "1021BF0420");
    }

    /// A one-page, R2/V1-encrypted PDF with the given user/owner
    /// passwords (no content stream: the geometry probe needs the page
    /// tree only, and nothing in it is a string or stream that would
    /// itself need encrypting). Fixed /ID, computed /O and /U.
    fn encrypted_pdf(user_pw: &str, owner_pw: &str) -> Vec<u8> {
        const ID0: [u8; 16] = [0x71; 16];
        let owner_value = r2_owner_value(owner_pw.as_bytes());
        let user_value = r2_user_value(user_pw.as_bytes(), &owner_value, -4, &ID0);
        let encrypt_dict = format!(
            "<< /Filter /Standard /V 1 /R 2 /O <{}> /U <{}> /P -4 >>",
            hex(&owner_value),
            hex(&user_value)
        );
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            encrypt_dict.into_bytes(),
        ];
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
                "trailer\n<< /Size {} /Root 1 0 R /Encrypt 4 0 R /ID [<{}> <{}>] >>\n\
                 startxref\n{xref_at}\n%%EOF",
                objects.len() + 1,
                hex(&ID0),
                hex(&ID0)
            )
            .as_bytes(),
        );
        out
    }

    /// An encrypted PDF fails closed on `page_geometry`: the door check
    /// raises before any content walk, the same ValueError-shaped refusal
    /// the other entry points raise. A wrong password is its own error, and
    /// the right one unlocks.
    #[test]
    fn encrypted_documents_fail_closed_on_the_geometry_probe() {
        let locked = encrypted_pdf("torque", "owner-pw");
        let err = page_geometry(locked.clone(), None).unwrap_err();
        assert!(matches!(err, PdfError::EncryptedPdf), "{err}");
        let err = page_geometry(locked.clone(), Some("not-the-password")).unwrap_err();
        assert!(err.to_string().contains("did not unlock"), "{err}");
        // the right password unlocks: the page's geometry comes through
        let geometry = page_geometry(locked, Some("torque")).unwrap();
        assert_eq!(geometry.len(), 1);
        assert_eq!(
            geometry[0].unwrap(),
            PageBox {
                width_pt: 612.0,
                height_pt: 792.0,
                rotation: 0,
                crop: None,
            }
        );
    }

    /// `page_layout`'s same encrypted door, twin of `page_geometry`: the
    /// door check raises before any content walk, a wrong password is its
    /// own error, and the right one unlocks into the entry (the geometry
    /// through, no content — the fixture carries the page tree only).
    #[test]
    fn encrypted_documents_fail_closed_on_the_layout_probe() {
        let locked = encrypted_pdf("torque", "owner-pw");
        let err = page_layout(locked.clone(), None, None, "pdf").unwrap_err();
        assert!(
            matches!(err, PagesError::Pdf(PdfError::EncryptedPdf)),
            "{err}"
        );
        let err = page_layout(locked.clone(), None, Some("not-the-password"), "pdf").unwrap_err();
        assert!(err.to_string().contains("did not unlock"), "{err}");
        // the right password unlocks: the page's geometry comes through
        let pages = page_layout(locked, None, Some("torque"), "pdf").unwrap();
        assert_eq!(pages.len(), 1);
        assert_eq!(
            pages[0].geometry,
            Some(PageBox {
                width_pt: 612.0,
                height_pt: 792.0,
                rotation: 0,
                crop: None,
            })
        );
        assert!(
            pages[0].spans.is_empty() && pages[0].lines.is_empty() && pages[0].images.is_empty()
        );
    }

    /// The owner-password-only shape reads normally with the empty
    /// password (the engine's open law, pinned on this probe): U is
    /// computed for the EMPTY user password (the file is owner-locked
    /// only), so the empty password authenticates at open and the
    /// geometry comes through — never masked as empty output.
    #[test]
    fn the_owner_password_only_document_reads_with_the_empty_password() {
        let locked = encrypted_pdf("", "owner-pw");
        let geometry = page_geometry(locked.clone(), None).unwrap();
        assert_eq!(geometry.len(), 1);
        assert_eq!(geometry[0].unwrap().height_pt, 792.0);
        // and the explicit empty password is the same call
        assert_eq!(page_geometry(locked, Some("")).unwrap(), geometry);
    }

    // --- page_tables tests (frame-coherence gate, primitive cap,
    // --- refused marker) --------------------------------------------------

    /// Ruled 2×2 content stream: three verticals x ∈ {100, 300, 500}
    /// spanning y 600..800, three horizontals y ∈ {600, 700, 800} spanning
    /// x 100..500, and one glyph per cell
    /// (A/B/C/D at (120,750)/(320,750)/(120,650)/(320,650)).
    const RULED_2X2: &str = "0.5 w 100 600 m 100 800 l S\n\
         0.5 w 300 600 m 300 800 l S\n\
         0.5 w 500 600 m 500 800 l S\n\
         0.5 w 100 600 m 500 600 l S\n\
         0.5 w 100 700 m 500 700 l S\n\
         0.5 w 100 800 m 500 800 l S\n\
         BT /F1 12 Tf 120 750 Td (A) Tj ET\n\
         BT /F1 12 Tf 320 750 Td (B) Tj ET\n\
         BT /F1 12 Tf 120 650 Td (C) Tj ET\n\
         BT /F1 12 Tf 320 650 Td (D) Tj ET";

    /// Text-only 4×2 content stream: two x-columns (100/300), four
    /// baselines (700/650/600/550), no rulings anywhere.
    const TEXT_ONLY_4X2: &str = "BT /F1 12 Tf 100 700 Td (Region) Tj ET\n\
         BT /F1 12 Tf 300 700 Td (Value) Tj ET\n\
         BT /F1 12 Tf 100 650 Td (North) Tj ET\n\
         BT /F1 12 Tf 300 650 Td (120) Tj ET\n\
         BT /F1 12 Tf 100 600 Td (South) Tj ET\n\
         BT /F1 12 Tf 300 600 Td (340) Tj ET\n\
         BT /F1 12 Tf 100 550 Td (East) Tj ET\n\
         BT /F1 12 Tf 300 550 Td (560) Tj ET";

    /// 180-symmetric ruled 2×2: the grid centered on (306, 396) is
    /// invariant under (x, y) → (612−x, 792−y), so the /Rotate 180 detector
    /// DOES find a grid — with every cell's text 180°-swapped. The gate's
    /// regression fixture: the refusal is not the vanished-table accident.
    const SYM_GRID_2X2: &str = "0.5 w 206 346 m 206 446 l S\n\
         0.5 w 306 346 m 306 446 l S\n\
         0.5 w 406 346 m 406 446 l S\n\
         0.5 w 206 346 m 406 346 l S\n\
         0.5 w 206 396 m 406 396 l S\n\
         0.5 w 206 446 m 406 446 l S\n\
         BT /F1 12 Tf 220 420 Td (A) Tj ET\n\
         BT /F1 12 Tf 320 420 Td (B) Tj ET\n\
         BT /F1 12 Tf 220 370 Td (C) Tj ET\n\
         BT /F1 12 Tf 320 370 Td (D) Tj ET";

    /// Sideways (rotated-Tm) text inside a ruled 2×2: the
    /// 90/270-with-rulings-and-mapped-spans class — text and rules share no
    /// frame.
    const SIDEWAYS_RULED: &str = "0.5 w 100 600 m 100 800 l S\n\
         0.5 w 300 600 m 300 800 l S\n\
         0.5 w 500 600 m 500 800 l S\n\
         0.5 w 100 600 m 500 600 l S\n\
         0.5 w 100 700 m 500 700 l S\n\
         0.5 w 100 800 m 500 800 l S\n\
         BT /F1 12 Tf 0 1 -1 0 130 610 Tm (A) Tj ET\n\
         BT /F1 12 Tf 0 1 -1 0 330 610 Tm (B) Tj ET\n\
         BT /F1 12 Tf 0 1 -1 0 130 710 Tm (C) Tj ET\n\
         BT /F1 12 Tf 0 1 -1 0 330 710 Tm (D) Tj ET";

    /// Sideways text-only 4×2 (pathless all-mapped class at 90/270): every
    /// span drawn with `Tm [0 1 -1 0 x y]` — engine-mapped on a
    /// 90/270 page (`page_rotation_applied == rotation`), no rulings.
    const SIDEWAYS_TEXT_ONLY: &str = "BT /F1 12 Tf 0 1 -1 0 100 700 Tm (Region) Tj ET\n\
         BT /F1 12 Tf 0 1 -1 0 300 700 Tm (Value) Tj ET\n\
         BT /F1 12 Tf 0 1 -1 0 100 650 Tm (North) Tj ET\n\
         BT /F1 12 Tf 0 1 -1 0 300 650 Tm (120) Tj ET\n\
         BT /F1 12 Tf 0 1 -1 0 100 600 Tm (South) Tj ET\n\
         BT /F1 12 Tf 0 1 -1 0 300 600 Tm (340) Tj ET\n\
         BT /F1 12 Tf 0 1 -1 0 100 550 Tm (East) Tj ET\n\
         BT /F1 12 Tf 0 1 -1 0 300 550 Tm (560) Tj ET";

    /// Two ruled grids stacked with disjoint x-ranges and a 20 pt gap: the
    /// vertical MERGE path's fixture (disjoint-x spelling).
    const STACKED_DISJOINT: &str = "0.5 w 100 600 m 100 800 l S\n\
         0.5 w 200 600 m 200 800 l S\n\
         0.5 w 300 600 m 300 800 l S\n\
         0.5 w 100 600 m 300 600 l S\n\
         0.5 w 100 700 m 300 700 l S\n\
         0.5 w 100 800 m 300 800 l S\n\
         BT /F1 12 Tf 120 750 Td (T1) Tj ET\n\
         BT /F1 12 Tf 220 750 Td (T2) Tj ET\n\
         BT /F1 12 Tf 120 650 Td (T3) Tj ET\n\
         BT /F1 12 Tf 220 650 Td (T4) Tj ET\n\
         0.5 w 350 380 m 350 580 l S\n\
         0.5 w 450 380 m 450 580 l S\n\
         0.5 w 550 380 m 550 580 l S\n\
         0.5 w 350 380 m 550 380 l S\n\
         0.5 w 350 480 m 550 480 l S\n\
         0.5 w 350 580 m 550 580 l S\n\
         BT /F1 12 Tf 370 530 Td (B1) Tj ET\n\
         BT /F1 12 Tf 470 530 Td (B2) Tj ET\n\
         BT /F1 12 Tf 370 430 Td (B3) Tj ET\n\
         BT /F1 12 Tf 470 430 Td (B4) Tj ET";

    /// Two ruled grids stacked with SHARED x and a 20 pt gap, the bottom
    /// one 3-column: the CLUSTER path's fixture (shared-x routes to the
    /// cluster, yielding line-extent bbox, cluster `has_header`, and
    /// `None`-padded rows).
    const STACKED_SHARED_X: &str = "0.5 w 100 600 m 100 800 l S\n\
         0.5 w 300 600 m 300 800 l S\n\
         0.5 w 500 600 m 500 800 l S\n\
         0.5 w 100 600 m 500 600 l S\n\
         0.5 w 100 800 m 500 800 l S\n\
         BT /F1 12 Tf 120 700 Td (T1) Tj ET\n\
         BT /F1 12 Tf 320 700 Td (T2) Tj ET\n\
         0.5 w 100 380 m 100 580 l S\n\
         0.5 w 233 380 m 233 580 l S\n\
         0.5 w 366 380 m 366 580 l S\n\
         0.5 w 500 380 m 500 580 l S\n\
         0.5 w 100 380 m 500 380 l S\n\
         0.5 w 100 580 m 500 580 l S\n\
         BT /F1 12 Tf 120 480 Td (B1) Tj ET\n\
         BT /F1 12 Tf 250 480 Td (B2) Tj ET\n\
         BT /F1 12 Tf 380 480 Td (B3) Tj ET";

    /// The page_tables fixture builder: one page, the given content
    /// stream, `page_extras` (the /Rotate//CropBox fragments) — the
    /// layout fixtures' exact base (`layout_pdf`).
    fn tables_pdf(content: &str, page_extras: &str) -> Vec<u8> {
        layout_pdf(content, page_extras)
    }

    /// A page whose `/Resources` reference resolves through an xref entry
    /// that points at the xref table instead of an object header, so
    /// `extract_paths` fails while the page box and content stream stay
    /// readable and the page still reaches the table gate.
    fn tables_unreadable_paths_pdf(page_extras: &str) -> Vec<u8> {
        let content = "0.5 w 100 600 m 100 800 l S";
        let stream = format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            content.len(),
            content
        );
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            format!(
                "<< /Type /Page /Parent 2 0 R /Resources 9 0 R \
                 /MediaBox [0 0 612 792] {page_extras} /Contents 4 0 R >>"
            )
            .into_bytes(),
            stream.into_bytes(),
        ];
        let mut out = bytearray_header();
        let mut offsets = vec![0usize];
        for (number, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", number + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref_at = out.len();
        out.extend_from_slice(b"xref\n0 10\n");
        out.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets[1..] {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        for _ in 5..=8 {
            out.extend_from_slice(b"0000000000 65535 f \n");
        }
        out.extend_from_slice(format!("{xref_at:010} 00000 n \n").as_bytes());
        out.extend_from_slice(
            format!("trailer\n<< /Size 10 /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF").as_bytes(),
        );
        out
    }

    /// The single-page tables entry (most fixtures are one page).
    fn one_table_page(bytes: Vec<u8>) -> PageTablesData {
        page_tables(bytes, None, None, "pdf").unwrap().remove(0)
    }

    /// The first table's first-row cell texts (the swapped-text pins).
    fn row_texts(page: &PageTablesData, row: usize) -> Vec<&str> {
        page.tables[0].rows[row]
            .cells
            .iter()
            .map(|c| c.text.as_str())
            .collect()
    }

    /// A cell's text and its measured box (the golden pair's type).
    type CellGolden<'a> = (&'a str, (f32, f32, f32, f32));

    /// Whether the rendered page has ink within ±1 px of the render-space
    /// point (the ruling-position oracle's pixel probe; 72 dpi, 1pt = 1px,
    /// the raster's top-left origin flipped to render space first). The
    /// channel test takes the stroke's anti-aliasing into account: a 0.5pt
    /// ruling renders ~25%-coverage gray (~191 on white — measured), so
    /// `ruling` ink is anything clearly off the white paper, while the
    /// solid text/fill ink the sibling oracles use stays `< 128`.
    #[cfg(feature = "pdf-render-tests")]
    fn ink_near(image: &pdf_oxide::rendering::RenderedImage, x: f64, y: f64) -> bool {
        let ruling = |r: u8, _g: u8, _b: u8| r < 220;
        for dy in -1i32..=1 {
            for dx in -1i32..=1 {
                let px = x as i64 + dx as i64;
                let py = image.height as i64 - 1 - (y as i64) + dy as i64;
                if px < 0 || py < 0 || px >= image.width as i64 || py >= image.height as i64 {
                    continue;
                }
                let i = ((py * image.width as i64 + px) * 4) as usize;
                if ruling(image.data[i], image.data[i + 1], image.data[i + 2]) {
                    return true;
                }
            }
        }
        false
    }

    #[cfg(feature = "pdf-render-tests")]
    fn rendered(doc: &PdfDocument) -> pdf_oxide::rendering::RenderedImage {
        pdf_oxide::rendering::render_page(
            doc,
            0,
            &pdf_oxide::rendering::RenderOptions::with_dpi(72).as_raw(),
        )
        .unwrap()
    }

    /// The raster arm of the rot-0 ruled-table golden: the fixture's rulings
    /// are drawn where the cells put their edges, and the negative control
    /// sits on bare paper. The top row's top edge (y=800) is off the 792pt
    /// page: the UNCLIPPED law's own evidence (ruling geometry is not
    /// crop-clipped, and here not even page-clipped in the answer), so it is
    /// pinned off-render. The `pdf-render-tests` feature is the only
    /// configuration that compiles pdf_oxide's renderer.
    #[cfg(feature = "pdf-render-tests")]
    fn assert_ruled_2x2_cells_sit_on_rendered_rulings(doc: &PdfDocument, table: &TableEntry) {
        let image = rendered(doc);
        // the rendered ruling positions: the ON-PAGE points of the grid
        // carry ink (the fixture's y=800 top rule rides above the 792pt
        // render — off-raster, the unclipped law's own evidence below);
        // a point just off the grid does not.
        for x in [100.0, 300.0, 500.0] {
            for y in [600.0, 700.0, 750.0] {
                assert!(ink_near(&image, x, y), "no rendered ruling at ({x}, {y})");
            }
        }
        for x in [150.0, 400.0] {
            assert!(
                ink_near(&image, x, 600.0),
                "no rendered horizontal at ({x}, 600)"
            );
            assert!(
                ink_near(&image, x, 700.0),
                "no rendered horizontal at ({x}, 700)"
            );
        }
        assert!(
            !ink_near(&image, 90.0, 590.0),
            "the oracle's negative control: nothing at (90, 590)"
        );
        for cell in table.rows.iter().flat_map(|row| &row.cells) {
            // Render oracle: every ON-PAGE cell edge is a rendered ruling
            // (the intersection branch's boxes ARE ruling geometry);
            // sample each edge's midpoint.
            let (x, y, w, h) = cell.bbox.unwrap();
            let mid_x = f64::from(x + w / 2.0);
            let mid_y = f64::from(y + h / 2.0);
            let edge = |px: f64, py: f64, name: &str| {
                if (0.0..=612.0).contains(&px) && (0.0..=792.0).contains(&py) {
                    assert!(
                        ink_near(&image, px, py),
                        "cell {}: {name} edge off ruling",
                        cell.text
                    );
                } else {
                    assert!(
                        !ink_near(&image, px, py),
                        "cell {}: {name} edge off the page yet rendered",
                        cell.text
                    );
                }
            };
            edge(f64::from(x), mid_y, "left");
            edge(f64::from(x + w), mid_y, "right");
            edge(mid_x, f64::from(y), "bottom");
            edge(mid_x, f64::from(y + h), "top");
        }
    }

    /// The rot-0 intersection-grid golden: the engine's cell boxes are the
    /// ruling rectangles: A(100,700,200,100) B(300,700,200,100)
    /// C(100,600,200,100) D(300,600,200,100). In the raster arm below,
    /// every cell edge lands on ink the renderer drew. `has_header` is FALSE
    /// (the intersection branch never sets it, the pinned engine
    /// limitation), `col_count == 2`, the table bbox the ruled rectangle
    /// (100,600,400,200), and `tables_refused` false.
    #[test]
    fn tables_ruled_2x2_rot0_cells_match_the_rendered_rulings() {
        let bytes = tables_pdf(RULED_2X2, "");
        #[cfg(feature = "pdf-render-tests")]
        let doc = PdfDocument::from_bytes(bytes.clone()).unwrap();
        let page = one_table_page(bytes);
        assert!(!page.tables_refused);
        assert_eq!(page.page_index, 0);
        assert_eq!(page.format, "pdf");
        let geometry = page.geometry.unwrap();
        assert_eq!(
            (geometry.width_pt, geometry.height_pt, geometry.rotation),
            (612.0, 792.0, 0)
        );
        assert_eq!(page.tables.len(), 1);
        let table = &page.tables[0];
        assert_eq!(
            (table.col_count, table.has_header),
            (2, false),
            "the pinned engine limitation"
        );
        assert_eq!(table.bbox, Some((100.0, 600.0, 400.0, 200.0)));
        assert_eq!(table.rows.len(), 2);
        assert!(!table.rows[0].is_header && !table.rows[1].is_header);
        let expected = [
            ("A", (100.0, 700.0, 200.0, 100.0)),
            ("B", (300.0, 700.0, 200.0, 100.0)),
            ("C", (100.0, 600.0, 200.0, 100.0)),
            ("D", (300.0, 600.0, 200.0, 100.0)),
        ];
        let got: Vec<CellGolden> = table
            .rows
            .iter()
            .flat_map(|r| &r.cells)
            .map(|c| (c.text.as_str(), c.bbox.unwrap()))
            .collect();
        assert_eq!(got.len(), 4);
        for ((text, bbox), (want_text, want_bbox)) in got.iter().zip(expected.iter()) {
            assert_eq!(text, want_text);
            assert_box_near(*bbox, *want_bbox, 0.01, &format!("cell {want_text}"));
        }
        // the top row's boxes ride 100pt past the render page's top edge
        // (measured fixture geometry: rules at y=800 on a 792pt page) —
        // returned unclipped, the cell-boxes-are-geometry law
        assert_eq!(table.rows[0].cells[0].bbox.unwrap().3 + 700.0, 800.0);
        #[cfg(feature = "pdf-render-tests")]
        assert_ruled_2x2_cells_sit_on_rendered_rulings(&doc, table);
    }

    /// Frame-coherence refusal classes (`/Rotate 180` ruled fixtures pin
    /// `tables: []`, NOT mapped boxes):
    ///
    /// - a ruled 2×2 on /Rotate 180 — the engine detects NOTHING (text
    ///   mapped to y≈30/130, rules at y=600..800) — and the surface refuses
    ///   it as frame-incoherent (`tables_refused: true`, geometry intact
    ///   with rotation 180);
    /// - the 180-SYMMETRIC ruled grid on /Rotate 180 — the engine DOES
    ///   detect it and every cell's text comes back 180°-swapped (r0c0 = "D"
    ///   where the raw top-left cell held "A") — the qualitative-failure
    ///   regression that proves the gate is a content law, not the
    ///   vanished-table accident; refused the same way;
    /// - the same symmetric grid at rotation 0 SERVES with the upright
    ///   cells (the control: the fixture is not the problem);
    /// - sideways (rotated-Tm) text under rulings at 90 and 270 — the
    ///   misassignment class — refused.
    #[test]
    fn tables_the_frame_incoherent_classes_are_refused() {
        // ruled 2x2 at 180: the vanished table
        let page = one_table_page(tables_pdf(RULED_2X2, "/Rotate 180"));
        assert!(page.tables.is_empty());
        assert!(
            page.tables_refused,
            "180 + rulings: the frame-incoherent refusal"
        );
        assert_eq!(page.geometry.unwrap().rotation, 180);

        // the 180-symmetric grid at 180: detected-but-swapped upstream,
        // refused here — the regression that proves the gate
        let page = one_table_page(tables_pdf(SYM_GRID_2X2, "/Rotate 180"));
        assert!(page.tables.is_empty());
        assert!(page.tables_refused);
        // ...and the rot-0 control: the same grid serves upright
        let page = one_table_page(tables_pdf(SYM_GRID_2X2, ""));
        assert!(!page.tables_refused);
        assert_eq!(page.tables.len(), 1);
        assert_eq!(row_texts(&page, 0), vec!["A", "B"]);
        assert_eq!(row_texts(&page, 1), vec!["C", "D"]);

        // sideways text under rulings at 90 and 270
        for rotation in ["/Rotate 90", "/Rotate 270"] {
            let page = one_table_page(tables_pdf(SIDEWAYS_RULED, rotation));
            assert!(page.tables.is_empty(), "{rotation}");
            assert!(page.tables_refused, "{rotation}");
        }
    }

    /// The 90/270 coherent class with rulings: upright text, raw frame
    /// throughout — the engine's ruling-rect cells forward-map exactly.
    /// Goldens (rot-0 cells through the forward rule): cell A raw
    /// (100,700,200,100) at 90 → (700, 612−100−200, 100, 200) =
    /// (700, 312, 100, 200).
    #[test]
    fn tables_the_90_270_upright_ruled_class_forward_maps_exactly() {
        let page = one_table_page(tables_pdf(RULED_2X2, "/Rotate 90"));
        assert!(!page.tables_refused);
        assert_eq!(page.tables.len(), 1);
        assert_eq!(page.geometry.unwrap().rotation, 90);
        let table = &page.tables[0];
        assert_eq!(table.bbox, Some((600.0, 112.0, 200.0, 400.0)));
        let a = &table.rows[0].cells[0];
        assert_eq!(a.text, "A");
        assert_box_near(
            a.bbox.unwrap(),
            (700.0, 312.0, 100.0, 200.0),
            0.01,
            "cell A at 90",
        );

        // 270: the other swap arm — A → (792−700−100, 100, 100, 200)
        let page = one_table_page(tables_pdf(RULED_2X2, "/Rotate 270"));
        assert!(!page.tables_refused);
        let table = &page.tables[0];
        assert_box_near(
            table.rows[0].cells[0].bbox.unwrap(),
            (-8.0, 100.0, 100.0, 200.0),
            0.01,
            "cell A at 270",
        );
    }

    /// The 90/270 coherent class without rulings: upright text-only tables
    /// serve with the forward rule over the span-union cells. Raw boxes
    /// (rot 0) forward-mapped: at 90, "Region" (100,700,38.02,12) →
    /// (700, 473.98, 12, 38.02); the table bbox (100,550,230.684,162) →
    /// (550, 281.32, 162, 230.684).
    #[test]
    fn tables_the_90_270_upright_text_only_class_forward_maps_exactly() {
        for rotation in [90, 270] {
            let page = one_table_page(tables_pdf(TEXT_ONLY_4X2, &format!("/Rotate {rotation}")));
            assert!(!page.tables_refused, "{rotation}");
            assert_eq!(page.tables.len(), 1, "{rotation}: the measured detection");
            assert_eq!(page.geometry.unwrap().rotation, rotation);
            let table = &page.tables[0];
            assert_eq!((table.col_count, table.has_header), (2, false));
            let region = &table.rows[0].cells[0];
            assert_eq!(region.text, "Region");
            if rotation == 90 {
                assert_box_near(
                    region.bbox.unwrap(),
                    (700.0, 612.0 - 100.0 - 38.016, 12.0, 38.016),
                    0.01,
                    "Region at 90",
                );
                assert_box_near(
                    table.bbox.unwrap(),
                    (550.0, 612.0 - 100.0 - 230.684, 162.0, 230.684),
                    0.01,
                    "table bbox at 90",
                );
            } else {
                assert_box_near(
                    region.bbox.unwrap(),
                    (792.0 - 700.0 - 12.0, 100.0, 12.0, 38.016),
                    0.01,
                    "Region at 270",
                );
                assert_box_near(
                    table.bbox.unwrap(),
                    (792.0 - 550.0 - 162.0, 100.0, 162.0, 230.684),
                    0.01,
                    "table bbox at 270",
                );
            }
        }
    }

    /// Pathless all-mapped class at 90/270: a PATHLESS page whose every
    /// span is engine-mapped — the sideways text-only table at 270
    /// (detected, 4×4 with None-padded cells) serves through unmap→forward,
    /// which is the identity here (no crop: the frames coincide), so the
    /// boxes are the engine's mapped numbers verbatim. The 90 arm of the
    /// same fixture is coherent too (all mapped) and the detector finds
    /// NOTHING there — served empty, `tables_refused` false (the detector's
    /// sideways limit at 90, not a refusal; the asymmetry is the engine's).
    #[test]
    fn tables_the_sideways_text_only_class_serves_via_unmap_then_forward() {
        // 270: served, the mapped numbers round-trip exactly
        let page = one_table_page(tables_pdf(SIDEWAYS_TEXT_ONLY, "/Rotate 270"));
        assert!(!page.tables_refused);
        assert_eq!(page.geometry.unwrap().rotation, 270);
        assert_eq!(page.tables.len(), 1);
        let table = &page.tables[0];
        assert_eq!((table.col_count, table.has_header), (4, false));
        assert_box_near(
            table.bbox.unwrap(),
            (80.0, 100.0, 174.012, 230.684),
            0.01,
            "T0 bbox",
        );
        // Expected grid: r0 [Value, pad, pad, pad]; the pads
        // are the cluster branch's None cells, INSIDE the table
        let r0 = &table.rows[0];
        assert_eq!(r0.cells[0].text, "Value");
        assert_box_near(
            r0.cells[0].bbox.unwrap(),
            (80.0, 300.0, 30.684, 30.684),
            0.01,
            "Value",
        );
        for pad in &r0.cells[1..] {
            assert_eq!(pad.text, "");
            assert_eq!(
                pad.bbox, None,
                "a pad cell's None bbox is the engine's truth"
            );
        }
        // r1's filled cells (the measured boxes, mapped verbatim)
        let r1 = &table.rows[1];
        assert_eq!(r1.cells[0].text, "");
        assert_eq!(r1.cells[0].bbox, None);
        assert_eq!(r1.cells[1].text, "120");
        assert_box_near(
            r1.cells[1].bbox.unwrap(),
            (130.0, 300.0, 20.016, 20.016),
            0.01,
            "120",
        );
        assert_eq!(r1.cells[3].text, "560");
        assert_box_near(
            r1.cells[3].bbox.unwrap(),
            (230.0, 300.0, 20.016, 20.016),
            0.01,
            "560",
        );

        // 90: coherent, served, the detector declines — empty, not refused
        let page = one_table_page(tables_pdf(SIDEWAYS_TEXT_ONLY, "/Rotate 90"));
        assert!(!page.tables_refused);
        assert!(
            page.tables.is_empty(),
            "measured out3: the 90 detector limit"
        );
    }

    /// Pathless all-mapped class at 180: a PATHLESS page whose every span
    /// is engine-mapped (at 180 the engine maps ALL spans) — the text-only
    /// 4×2 on /Rotate 180 (detected, one table, every cell's bbox the
    /// span's own) serves through unmap→forward, the identity here (no
    /// crop: the frames coincide), so the boxes are the engine's mapped
    /// numbers verbatim. Together with the 270 sideways test above, this
    /// covers `Frame::Mapped` end to end.
    #[test]
    fn tables_the_180_text_only_class_serves_via_unmap_then_forward() {
        let page = one_table_page(tables_pdf(TEXT_ONLY_4X2, "/Rotate 180"));
        assert!(!page.tables_refused, "the served 180 class, not a refusal");
        assert_eq!(page.geometry.unwrap().rotation, 180);
        assert_eq!(page.tables.len(), 1);
        let table = &page.tables[0];
        assert_eq!((table.col_count, table.has_header), (2, false));
        assert_box_near(
            table.bbox.unwrap(),
            (281.316, 80.0, 230.684, 162.0),
            0.01,
            "T0 bbox",
        );
        // Expected grid (mapped verbatim): the rows are the
        // MAPPED frame's y-bands — 560/East on top (the raw bottom row,
        // mapped), the Region/Value column heads last; every cell's bbox
        // is the span's own (the span-union branch's cell == span law).
        let expected = [
            ("560", (291.984, 230.0, 20.016, 12.0)),
            ("East", (487.988, 230.0, 24.012, 12.0)),
            ("340", (291.984, 180.0, 20.016, 12.0)),
            ("South", (480.644, 180.0, 31.356, 12.0)),
            ("120", (291.984, 130.0, 20.016, 12.0)),
            ("North", (482.66, 130.0, 29.34, 12.0)),
            ("Value", (281.316, 80.0, 30.684, 12.0)),
            ("Region", (473.984, 80.0, 38.016, 12.0)),
        ];
        assert_eq!(table.rows.len(), 4);
        let got: Vec<CellGolden> = table
            .rows
            .iter()
            .flat_map(|r| &r.cells)
            .map(|c| (c.text.as_str(), c.bbox.unwrap()))
            .collect();
        assert_eq!(got.len(), 8);
        for ((text, bbox), (want_text, want_bbox)) in got.iter().zip(expected.iter()) {
            assert_eq!(text, want_text);
            assert_box_near(*bbox, *want_bbox, 0.01, want_text);
        }
    }

    /// Mixed-span refusal classes: a pathless page whose spans MIX
    /// engine-mapped (sideways) and raw (upright) runs — the detector
    /// would compare two text frames; refused fail-closed, geometry intact,
    /// at both 90 and 270.
    #[test]
    fn tables_the_mixed_span_classes_are_refused() {
        let mixed = "BT /F1 12 Tf 100 700 Td (up) Tj ET\n\
             BT /F1 12 Tf 0 1 -1 0 300 650 Tm (side) Tj ET\n\
             BT /F1 12 Tf 100 600 Td (raw) Tj ET\n\
             BT /F1 12 Tf 0 1 -1 0 300 550 Tm (flip) Tj ET";
        for rotation in [90, 270] {
            let page = one_table_page(tables_pdf(mixed, &format!("/Rotate {rotation}")));
            assert!(page.tables.is_empty(), "{rotation}");
            assert!(page.tables_refused, "{rotation}: the mixed-span refusal");
            assert_eq!(page.geometry.unwrap().rotation, rotation);
        }
    }

    /// The crop laws on this surface (unclipped ruling geometry + text-side
    /// crop filter asymmetry): under the [110 550 550 800] crop
    /// the ruled grid survives with cells whose boxes lie OUTSIDE the
    /// visible box — cell A raw (100,700,200,100) → (100−110, 700−550,
    /// 200, 100) = (−10, 150, 200, 100), a negative x on a 440-wide page —
    /// returned unclipped, the consumer clips. And under [150 600 550
    /// 800] the crop drops the LEFT column's text (the TEXT side IS
    /// crop-filtered — the 2pt law) and the table VANISHES: `tables: []`
    /// with `tables_refused` FALSE (no tables found ≠ a refusal).
    #[test]
    fn tables_the_crop_laws_out_of_box_cells_and_the_text_side_filter() {
        // the survivor: an out-of-box cell, returned unclipped
        let page = one_table_page(tables_pdf(RULED_2X2, "/CropBox [110 550 550 800]"));
        assert!(!page.tables_refused);
        assert_eq!(
            page.tables.len(),
            1,
            "measured out2: the grid survives this crop"
        );
        let geometry = page.geometry.unwrap();
        // the crop's intersection with the MediaBox: x 110..550, y 550..792
        assert_eq!((geometry.width_pt, geometry.height_pt), (440.0, 242.0));
        let a = &page.tables[0].rows[0].cells[0];
        assert_eq!(a.text, "A");
        assert_box_near(
            a.bbox.unwrap(),
            (-10.0, 150.0, 200.0, 100.0),
            0.01,
            "the unclipped cell",
        );
        assert!(
            a.bbox.unwrap().0 < 0.0,
            "the box lies outside the page box: the consumer clips"
        );

        // the vanish variant: the text side is crop-filtered, the table dies
        let page = one_table_page(tables_pdf(RULED_2X2, "/CropBox [150 600 550 800]"));
        assert!(
            page.tables.is_empty(),
            "measured out2: the crop drops the left column's text"
        );
        assert!(
            !page.tables_refused,
            "a vanished table is the engine's answer, not a refusal"
        );
        assert!(page.geometry.is_some(), "geometry intact");
    }

    /// No rules and no table-shaped text → `tables: []`, refused FALSE —
    /// the no-tables page, never an error (the detector-limit pins: these
    /// two filters are engine heuristics, so the FIXTURE BYTES are
    /// pinned, not the rule): plain prose lines decline; a TOC with INLINE
    /// dot leaders (one span per entry: single-column) declines. (Note: a
    /// TWO-column TOC shape — title + page number spans — IS detected as a
    /// table by the same engine; the heuristic's answer is the fixture's,
    /// and these bytes' answer is [].)
    #[test]
    fn tables_prose_and_toc_pages_serve_empty_not_refused() {
        // the two-page prose fixture: no tables on either page
        let bytes = two_page_pdf("Alpha page text", "Beta page text");
        for (page_index, entry) in page_tables(bytes, None, None, "pdf")
            .unwrap()
            .iter()
            .enumerate()
        {
            assert!(entry.tables.is_empty());
            assert!(!entry.tables_refused);
            assert!(entry.geometry.is_some());
            assert_eq!(entry.page_index, page_index);
        }
        // plain prose: three full-width lines
        let prose = "BT /F1 12 Tf 72 700 Td (It was a dark and stormy night; the rain fell) Tj ET\n\
             BT /F1 12 Tf 72 682 Td (over the plain, and the waves dashed against the rocks.) Tj ET\n\
             BT /F1 12 Tf 72 664 Td (The captain stood at the rail and watched the sea.) Tj ET";
        let page = one_table_page(tables_pdf(prose, ""));
        assert!(page.tables.is_empty());
        assert!(!page.tables_refused);
        // the TOC with inline leaders (tables: 0)
        let toc = "BT /F1 18 Tf 72 720 Td (Contents) Tj ET\n\
             BT /F1 12 Tf 72 680 Td (Introduction . . . . . . . . . . . . 1) Tj ET\n\
             BT /F1 12 Tf 72 656 Td (Methods and materials . . . . . . . . . . . . 9) Tj ET\n\
             BT /F1 12 Tf 72 632 Td (Results of the study . . . . . . . . . . . . 17) Tj ET";
        let page = one_table_page(tables_pdf(toc, ""));
        assert!(
            page.tables.is_empty(),
            "the detector-limit pin: these bytes decline"
        );
        assert!(!page.tables_refused);
    }

    /// Multi-table page: two ruled grids stacked far apart (disjoint x, a
    /// 100pt y gap — past the merge's reach) come back as TWO tables, in
    /// the engine's own order (bottom grid first), each a clean 2×2 of
    /// ruling-rect cells.
    #[test]
    fn tables_a_multi_table_page_returns_two_tables_bottom_first() {
        let far_apart = "0.5 w 100 600 m 100 800 l S\n\
             0.5 w 200 600 m 200 800 l S\n\
             0.5 w 300 600 m 300 800 l S\n\
             0.5 w 100 600 m 300 600 l S\n\
             0.5 w 100 700 m 300 700 l S\n\
             0.5 w 100 800 m 300 800 l S\n\
             BT /F1 12 Tf 120 750 Td (T1) Tj ET\n\
             BT /F1 12 Tf 220 750 Td (T2) Tj ET\n\
             BT /F1 12 Tf 120 650 Td (T3) Tj ET\n\
             BT /F1 12 Tf 220 650 Td (T4) Tj ET\n\
             0.5 w 350 300 m 350 500 l S\n\
             0.5 w 450 300 m 450 500 l S\n\
             0.5 w 550 300 m 550 500 l S\n\
             0.5 w 350 300 m 550 300 l S\n\
             0.5 w 350 400 m 550 400 l S\n\
             0.5 w 350 500 m 550 500 l S\n\
             BT /F1 12 Tf 370 450 Td (B1) Tj ET\n\
             BT /F1 12 Tf 470 450 Td (B2) Tj ET\n\
             BT /F1 12 Tf 370 350 Td (B3) Tj ET\n\
             BT /F1 12 Tf 470 350 Td (B4) Tj ET";
        let page = one_table_page(tables_pdf(far_apart, ""));
        assert!(!page.tables_refused);
        assert_eq!(
            page.tables.len(),
            2,
            "measured out4: two grids far apart = two tables"
        );
        // the engine's order: the bottom grid first (measured)
        assert_eq!(row_texts(&page, 0), vec!["B1", "B2"]); // page.tables[0].rows[0]
        assert_eq!(page.tables[0].bbox, Some((350.0, 300.0, 200.0, 200.0)));
        assert_eq!(page.tables[1].bbox, Some((100.0, 600.0, 200.0, 200.0)));
    }

    /// Vertical MERGE-path fixture: two disjoint-x ruled grids with a
    /// 20pt y gap merge into ONE table whose rows are BOTTOM-GROUP-FIRST
    /// (the merge sorts by top-y ascending and appends; the engine never
    /// re-sorts after merging) with every cell a ruling-rect box.
    /// Branch-deterministic, pinned as documented engine behaviour.
    #[test]
    fn tables_the_disjoint_x_vertical_merge_is_bottom_group_first() {
        let page = one_table_page(tables_pdf(STACKED_DISJOINT, ""));
        assert!(!page.tables_refused);
        assert_eq!(page.tables.len(), 1, "measured out2: the two grids MERGE");
        let table = &page.tables[0];
        assert_eq!(table.col_count, 2);
        assert_eq!(table.bbox, Some((100.0, 380.0, 450.0, 420.0)));
        assert_eq!(table.rows.len(), 4);
        // bottom group first: rows 0-1 are B1..B4 (the y=380..580 grid),
        // rows 2-3 are T1..T4 (the y=600..800 grid)
        assert_eq!(row_texts(&page, 0), vec!["B1", "B2"]);
        assert_box_near(
            table.rows[0].cells[0].bbox.unwrap(),
            (350.0, 480.0, 100.0, 100.0),
            0.01,
            "B1",
        );
        assert_eq!(row_texts(&page, 1), vec!["B3", "B4"]);
        assert_eq!(row_texts(&page, 2), vec!["T1", "T2"]);
        assert_box_near(
            table.rows[2].cells[0].bbox.unwrap(),
            (100.0, 700.0, 100.0, 100.0),
            0.01,
            "T1",
        );
        assert_eq!(row_texts(&page, 3), vec!["T3", "T4"]);
        for row in &table.rows {
            assert!(!row.is_header);
            assert_eq!(row.cells.len(), table.col_count);
        }
    }

    /// CLUSTER-path fixture: two SHARED-x ruled grids (2-col over 3-col,
    /// gap 20) route to the line-cluster branch — one table,
    /// TOP-GROUP-FIRST, `has_header` TRUE (cluster branch header
    /// heuristic), the table bbox the cluster's LINE-EXTENT × ROW-EXTENT
    /// (99.75/400.5 — the 0.5pt stroke widths included, NOT the member-span
    /// union), and the 2-col group's rows padded to the 3-col grid with
    /// `"" None` cells (None cells inside a ruling-ruled page).
    #[test]
    fn tables_the_shared_x_cluster_path_is_top_first_with_none_pads() {
        let page = one_table_page(tables_pdf(STACKED_SHARED_X, ""));
        assert!(!page.tables_refused);
        assert_eq!(page.tables.len(), 1);
        let table = &page.tables[0];
        assert_eq!(
            table.col_count, 3,
            "measured out2: the merged grid is 3 columns"
        );
        assert!(
            table.has_header,
            "the cluster branch's header heuristic, measured"
        );
        // The cluster bbox is the LINE extent × ROW extent (the
        // stroke-width-inclusive 99.75..500.25 x 380..713), pinned by the
        // golden — not the cells' span-union.
        assert_box_near(
            table.bbox.unwrap(),
            (99.75, 380.0, 400.5, 333.0),
            0.01,
            "the cluster bbox",
        );
        assert_eq!(table.rows.len(), 2);
        // top group first, padded to 3 with a None cell
        assert_eq!(row_texts(&page, 0), vec!["T1", "T2", ""]);
        assert_box_near(
            table.rows[0].cells[0].bbox.unwrap(),
            (120.0, 700.0, 14.004, 12.0),
            0.01,
            "T1",
        );
        assert_eq!(table.rows[0].cells[2].text, "");
        assert_eq!(table.rows[0].cells[2].bbox, None, "the None pad, measured");
        assert!(
            table.rows[0].is_header,
            "the header verdict rides the row too"
        );
        assert_eq!(row_texts(&page, 1), vec!["B1", "B2", "B3"]);
        assert_box_near(
            table.rows[1].cells[1].bbox.unwrap(),
            (250.0, 480.0, 14.676, 12.0),
            0.01,
            "B2",
        );
    }

    /// Table shape invariants, swept over every SERVED fixture here:
    /// `col_count` is the grid's column count and a row is never LONGER
    /// than it (merges only shorten — and the pad shape keeps length
    /// equality); every cell carries colspan/rowspan ≥ 1. Visual cell
    /// merging (`colspan > 1` / `rowspan > 1`) is not triggered by any of
    /// these fixtures (the pass-through fields are pinned `== 1` so an
    /// engine bump that starts merging cannot arrive silently).
    #[test]
    fn tables_the_shape_invariants_hold_on_every_served_fixture() {
        let served = [
            (RULED_2X2, "", 1usize),
            (STACKED_DISJOINT, "", 1),
            (STACKED_SHARED_X, "", 1),
            (TEXT_ONLY_4X2, "", 1),
            (TEXT_ONLY_4X2, "/Rotate 90", 1),
            (SIDEWAYS_TEXT_ONLY, "/Rotate 270", 1),
            (RULED_2X2, "/CropBox [110 550 550 800]", 1),
        ];
        for (content, extras, table_count) in served {
            let page = one_table_page(tables_pdf(content, extras));
            assert_eq!(page.tables.len(), table_count, "{extras}");
            for table in &page.tables {
                assert!(table.col_count >= 2, "is_real_grid's own gate");
                assert!(table.bbox.is_some(), "Some on every returned table (A2)");
                for row in &table.rows {
                    assert!(
                        row.cells.len() <= table.col_count,
                        "the ragged law: never longer"
                    );
                    for cell in &row.cells {
                        assert!(cell.colspan >= 1 && cell.rowspan >= 1);
                        // the flagged merge pin: the measured engine never
                        // emits a merge in these fixtures — a drift here
                        // means the detector grew merges and the flagged
                        // fixture question re-opens
                        assert_eq!((cell.colspan, cell.rowspan), (1, 1), "the flagged pin");
                    }
                }
            }
        }
    }

    /// Table-primitive cap: a page with more than the markdown lane's
    /// MAX_TABLE_EDGES (1500) table primitives skips detection —
    /// `tables: []`, `tables_refused: true`, GEOMETRY INTACT (true at
    /// rotation 0 distinguishes the cap from frame incoherence). 751
    /// verticals + 751 horizontals = 1502 primitives; the call completes
    /// (no O(E²) sweep).
    #[test]
    fn tables_above_the_primitive_cap_skip_detection_and_refuse() {
        let mut content = String::new();
        for i in 0..751 {
            let x = 100.0 + i as f32 * 0.5;
            content.push_str(&format!("0.5 w {x} 600 m {x} 800 l S\n"));
        }
        for i in 0..751 {
            let y = 600.0 + i as f32 * 0.25;
            content.push_str(&format!("0.5 w 100 {y} m 500 {y} l S\n"));
        }
        let page = one_table_page(tables_pdf(&content, ""));
        assert!(page.tables.is_empty());
        assert!(page.tables_refused, "the cap refusal: skipped detection");
        assert_eq!(
            page.geometry.unwrap().rotation,
            0,
            "rotation 0 distinguishes the cap (A9)"
        );
        // just under the cap (1499 primitives) the sweep runs — and finds
        // no is_real_grid in these near-degenerate rules, the served-empty
        // shape (the cap is >, per the markdown lane's own bail-out)
        let mut content = String::new();
        for i in 0..749 {
            let x = 100.0 + i as f32 * 0.5;
            content.push_str(&format!("0.5 w {x} 600 m {x} 800 l S\n"));
        }
        for i in 0..750 {
            let y = 600.0 + i as f32 * 0.25;
            content.push_str(&format!("0.5 w 100 {y} m 500 {y} l S\n"));
        }
        let page = one_table_page(tables_pdf(&content, ""));
        assert!(
            !page.tables_refused,
            "1499 < 1500: no cap, the gate decides"
        );
    }

    /// The `pages=` law on the tables probe: `None` = whole document; a
    /// selection normalizes (sort + dedup) and the output is parallel to
    /// the NORMALIZED selection with every entry carrying its
    /// `page_index`; the empty and out-of-range refusals are
    /// `markdown_pages`' byte-identical strings.
    #[test]
    fn tables_pages_selection_is_normalized_and_parallel() {
        let mut objects = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>".to_vec(),
        ];
        for text in ["one", "two", "three"] {
            let page_number = objects.len() + 1;
            let font_number = page_number + 1;
            let stream_number = page_number + 2;
            let content = format!("BT /F1 12 Tf 50 700 Td ({text}) Tj ET");
            objects.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 {font_number} 0 R >> >> \
                 /MediaBox [0 0 612 792] /Contents {stream_number} 0 R >>"
                )
                .into_bytes(),
            );
            objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec());
            objects.push(
                format!(
                    "<< /Length {} >>\nstream\n{content}\nendstream",
                    content.len()
                )
                .into_bytes(),
            );
        }
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let bytes = objects_pdf(&refs);
        let whole = page_tables(bytes.clone(), None, None, "pdf").unwrap();
        assert_eq!(
            whole.iter().map(|p| p.page_index).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        let subset = page_tables(bytes.clone(), Some(&[2, 0]), None, "pdf").unwrap();
        assert_eq!(
            subset.iter().map(|p| p.page_index).collect::<Vec<_>>(),
            vec![0, 2]
        );
        assert_eq!(subset[0].format, "pdf");
        // duplicates normalize away
        assert_eq!(
            page_tables(bytes.clone(), Some(&[1, 1]), None, "pdf").unwrap()[0].page_index,
            1
        );
        // the byte-pinned refusals (markdown_pages' strings, shared rule)
        let err = page_tables(bytes.clone(), Some(&[]), None, "pdf").unwrap_err();
        assert_eq!(
            err.to_string(),
            "pages= selected no pages: pass None for the whole document"
        );
        let err = page_tables(bytes, Some(&[3]), None, "pdf").unwrap_err();
        assert_eq!(
            err.to_string(),
            "page index 3 is out of range for a 3-page document (pages= is 0-based)"
        );
    }

    /// Validation order: `open` (the encrypted door) precedes `pages=`
    /// normalization/validation, so an encrypted document with a MALFORMED
    /// selection answers the encryption refusal first; with the right
    /// password the range error is the answer; and an unlocked document
    /// passes through to the entry (the geometry-only fixture carries no
    /// tables).
    #[test]
    fn tables_the_encrypted_door_precedes_the_pages_validation() {
        let locked = encrypted_pdf("torque", "owner-pw");
        let err = page_tables(locked.clone(), Some(&[99]), None, "pdf").unwrap_err();
        assert!(
            matches!(err, PagesError::Pdf(PdfError::EncryptedPdf)),
            "A10: the door precedes the range check: {err}"
        );
        let err = page_tables(locked.clone(), Some(&[99]), Some("torque"), "pdf").unwrap_err();
        assert!(matches!(err, PagesError::Pages(_)), "{err}");
        let entries = page_tables(locked, Some(&[0]), Some("torque"), "pdf").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].geometry.unwrap().height_pt, 792.0);
        assert!(entries[0].tables.is_empty() && !entries[0].tables_refused);
    }

    /// A failed path walk refuses the page fail-closed at every rotation:
    /// `tables: []`, `tables_refused: true`, geometry intact — no decision
    /// from an input that could not be read (a failed walk is never
    /// collapsed into "no rulings").
    #[test]
    fn tables_an_unreadable_path_walk_refuses_at_every_rotation() {
        for rotation in [0, 90, 180, 270] {
            let extras = if rotation == 0 {
                String::new()
            } else {
                format!("/Rotate {rotation}")
            };
            let bytes = tables_unreadable_paths_pdf(&extras);
            let doc = PdfDocument::from_bytes(bytes.clone()).unwrap();
            assert!(
                doc.extract_paths(0).is_err(),
                "the fixture must fail extract_paths (rotation {rotation})"
            );
            let page = one_table_page(bytes);
            assert_eq!(page.geometry.unwrap().rotation, rotation);
            assert!(page.tables.is_empty(), "rotation {rotation}");
            assert!(
                page.tables_refused,
                "rotation {rotation}: unreadable path input must refuse"
            );
        }
    }

    /// Content-failure policy: a page whose content stream fails to decode
    /// (the broken-Flate fixture) answers `tables: []` with the geometry
    /// INTACT and `tables_refused` FALSE — the failure is UNKNOWABLE
    /// (indistinguishable from a no-tables page, by design): never an
    /// error, never a refusal the page's inputs cannot support.
    #[test]
    fn tables_content_failures_are_empty_not_errors_and_not_refusals() {
        let junk = b"this is not zlib data, not even close";
        let broken = format!(
            "<< /Length {} /Filter /FlateDecode >>\nstream\n{}",
            junk.len(),
            std::str::from_utf8(junk).unwrap()
        );
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            broken.as_bytes(),
        ]);
        let page = one_table_page(bytes);
        assert!(page.geometry.is_some(), "the page box is intact");
        assert!(page.tables.is_empty(), "the empty shape, not an error");
        assert!(
            !page.tables_refused,
            "unknowable: the documented indistinguishability"
        );
    }

    /// Empty-entry law: a page whose box read fails (no MediaBox) or whose
    /// declared extent is degenerate is a `geometry: None` entry with
    /// `tables: []` and `tables_refused` false, its siblings intact.
    #[test]
    fn tables_an_unreadable_page_box_is_the_empty_entry() {
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let entries = page_tables(bytes, None, None, "pdf").unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].geometry, None);
        assert!(entries[0].tables.is_empty() && !entries[0].tables_refused);
        assert_eq!(
            entries[1].geometry.unwrap().width_pt,
            612.0,
            "the sibling is intact"
        );

        let degenerate = one_table_page(objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 0 0] >>",
        ]));
        assert_eq!(degenerate.geometry, None);
        assert!(degenerate.tables.is_empty() && !degenerate.tables_refused);
    }

    /// Zero pages → `[]`.
    #[test]
    fn tables_a_zero_page_document_yields_an_empty_list() {
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [] /Count 0 >>",
        ]);
        assert_eq!(
            page_tables(bytes, None, None, "pdf").unwrap(),
            Vec::<PageTablesData>::new()
        );
    }

    /// Frame-coherence gate at unit level: the full rotation × rulings ×
    /// mappedness × path-readability matrix. Rotation 0 is raw always; a
    /// failed path walk refuses from every rotation (no decision from an
    /// input that could not be read); 90/270/180 follow the mappedness and
    /// ruling rules. The (any=false, all=true) combination is the ZERO-SPAN
    /// vacuity (all ⊆ any for any real span set): a spanless page serves
    /// raw-empty, refused false.
    #[test]
    fn the_frame_gate_matches_the_ruling_table() {
        use Frame::{Incoherent, Mapped, Raw};
        for rotation in [0, 90, 180, 270] {
            for has_rulings in [false, true] {
                for (any_mapped, all_mapped) in
                    [(false, false), (false, true), (true, false), (true, true)]
                {
                    for paths_error in [false, true] {
                        let got = table_frame_gate(rotation, has_rulings, paths_error, || {
                            (any_mapped, all_mapped)
                        });
                        let want = if paths_error {
                            Incoherent
                        } else if rotation == 0 {
                            Raw
                        } else if any_mapped {
                            if !has_rulings && all_mapped {
                                Mapped
                            } else {
                                Incoherent
                            }
                        } else {
                            Raw
                        };
                        assert_eq!(
                            got, want,
                            "rotation={rotation} rulings={has_rulings} \
                             any={any_mapped} all={all_mapped} paths_error={paths_error}"
                        );
                    }
                }
            }
        }
    }

    /// The gate settles rotation-0 and failed-path-walk pages without
    /// reading span mappedness: the caller's lazy span input is never
    /// invoked for those early arms at any rotation or ruling state.
    #[test]
    fn the_frame_gate_skips_span_mappedness_on_its_early_arms() {
        for has_rulings in [false, true] {
            for rotation in [0, 90, 180, 270] {
                let unread = || -> (bool, bool) {
                    panic!("the gate must not read span mappedness on an early arm")
                };
                if rotation == 0 {
                    assert_eq!(
                        table_frame_gate(0, has_rulings, false, unread),
                        Frame::Raw,
                        "rotation 0 rulings={has_rulings}"
                    );
                }
                assert_eq!(
                    table_frame_gate(rotation, has_rulings, true, unread),
                    Frame::Incoherent,
                    "paths_error at rotation {rotation} rulings={has_rulings}"
                );
            }
        }
    }

    /// The pdfium-hazard property, tables side: 8 threads opening their
    /// own document over the same bytes, every answer byte-identical to
    /// the single-threaded one (the pass is `Send` end to end, like every
    /// entry point).
    #[test]
    fn tables_concurrent_calls_are_byte_identical() {
        let bytes = std::sync::Arc::new(tables_pdf(RULED_2X2, ""));
        let expected = page_tables((*bytes).clone(), None, None, "pdf").unwrap();
        let mut handles = Vec::new();
        for _ in 0..8 {
            let bytes = std::sync::Arc::clone(&bytes);
            handles.push(std::thread::spawn(move || {
                page_tables((*bytes).clone(), None, None, "pdf").unwrap()
            }));
        }
        for handle in handles {
            assert_eq!(handle.join().unwrap(), expected);
        }
    }

    // --- page_labels tests (bounded label length, encrypted door) ---------

    /// The labels fixture builder (the Python suite's `pages_doc`
    /// pattern): `count` bare MediaBox-only pages, the catalog carrying
    /// `catalog_extra` verbatim (the `/PageLabels` fragment).
    fn labeled_pdf(count: usize, catalog_extra: &str) -> Vec<u8> {
        let kids = (0..count)
            .map(|page| format!("{} 0 R", 3 + page))
            .collect::<Vec<_>>()
            .join(" ");
        let mut objects: Vec<Vec<u8>> = vec![
            format!("<< /Type /Catalog /Pages 2 0 R{catalog_extra} >>").into_bytes(),
            format!("<< /Type /Pages /Kids [{kids}] /Count {count} >>").into_bytes(),
        ];
        objects.extend(
            (0..count).map(|_| b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec()),
        );
        let refs: Vec<&[u8]> = objects.iter().map(|o| o.as_slice()).collect();
        objects_pdf(&refs)
    }

    /// The full style matrix: the three numbered styles with /St offsets
    /// and prefixes, prefix-only (styleless), an unknown style NAME
    /// (styleless — the same law), a NON-NAME `/S` (keeps the default
    /// Decimal), `/St 0` and `/St -3` (default 1), and a UTF-16BE prefix.
    #[test]
    fn page_labels_serve_the_style_matrix() {
        let cases: Vec<(&str, Vec<Option<&str>>)> = vec![
            // decimal, no tree extras
            (
                " /PageLabels << /Nums [0 << /S /D >>] >>",
                vec![Some("1"), Some("2")],
            ),
            // roman lower from value 3 over a 6-page doc + decimal "A-" + styleless "cover"
            (
                " /PageLabels << /Nums [0 << /S /r /St 3 >> 3 << /S /D /P (A-) >> 5 << /P (cover) >>] >>",
                vec![
                    Some("iii"),
                    Some("iv"),
                    Some("v"),
                    Some("A-1"),
                    Some("A-2"),
                    Some("cover"),
                ],
            ),
            // alpha upper with prefix and offset
            (
                " /PageLabels << /Nums [0 << /S /A /St 4 /P (p) >>] >>",
                vec![Some("pD"), Some("pE")],
            ),
            // alpha lower from 1
            (
                " /PageLabels << /Nums [0 << /S /a >>] >>",
                vec![Some("a"), Some("b"), Some("c")],
            ),
            // prefix-only (/S absent): the constant label, every page
            (
                " /PageLabels << /Nums [0 << /P (App-) >>] >>",
                vec![Some("App-"), Some("App-")],
            ),
            // styleless and prefixless: the DECLARED empty label
            (
                " /PageLabels << /Nums [0 << /S /D >> 1 << >>] >>",
                vec![Some("1"), Some("")],
            ),
            // unknown style NAME: style None (prefix-only), same law
            (
                " /PageLabels << /Nums [0 << /S /X /P (p) >>] >>",
                vec![Some("p"), Some("p")],
            ),
            // /S present but NOT a name: the default Decimal SURVIVES
            (
                " /PageLabels << /Nums [0 << /S 7 /P (p) >>] >>",
                vec![Some("p1"), Some("p2")],
            ),
            // /St 0 and /St -3: not positive, so the default 1
            (
                " /PageLabels << /Nums [0 << /S /D /St 0 >>] >>",
                vec![Some("1"), Some("2")],
            ),
            (
                " /PageLabels << /Nums [0 << /S /D /St -3 >>] >>",
                vec![Some("1"), Some("2")],
            ),
            // UTF-16BE prefix ("Annex " with the BOM)
            (
                " /PageLabels << /Nums [0 << /S /D /P <FEFF0041006E006E006500780020> >>] >>",
                vec![Some("Annex 1"), Some("Annex 2")],
            ),
        ];
        for (fragment, expected) in cases {
            let count = expected.len();
            let labels = page_labels(labeled_pdf(count, fragment), None).unwrap();
            let expected: Vec<Option<String>> = expected
                .into_iter()
                .map(|s| s.map(str::to_string))
                .collect();
            assert_eq!(labels, expected, "fragment:{fragment}");
        }
    }

    /// The render arithmetic is u64 here, never
    /// [`PageLabelRange::format_label`]'s `u32 + u32`: a legal
    /// `/St 4294967294` renders through the wrap point without panic and
    /// without the engine's release-wrap to `"0"` (where `u32 + u32` panics
    /// in debug or wraps to `"0"` in release on these bytes). An over-u32
    /// `/St` is the ENGINE's own
    /// truncation at parse (`as u32`), already applied before any render:
    /// 5000000000 reads back as 705032704, and the rendered numbers carry
    /// that truncated value (the ceiling comment: /St above u32::MAX is
    /// not representable in the engine's range struct, and the label the
    /// reader displays is the truncated one).
    ///
    /// The BOUNDED-LABEL LAW, restated over the old blessing: the u64
    /// render is unbounded only in ARITHMETIC — the STRING render is
    /// bounded at [`MAX_LABEL_CHARS`], and the decimal labels below are
    /// 10-char strings that sail under it. The SAME value under a roman
    /// style is exactly what the bound refuses (4,294,967 chars per page
    /// — the 1.67 GiB-at-200-pages measurement): every page answers
    /// `None`, nothing is built.
    #[test]
    fn page_labels_render_in_u64_no_panic_no_wrap() {
        // /St 4294967294 + 2 pages: u64 render crosses u32::MAX exactly
        let labels = page_labels(
            labeled_pdf(3, " /PageLabels << /Nums [0 << /S /D /St 4294967294 >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(
            labels,
            vec![
                Some("4294967294".to_string()),
                Some("4294967295".to_string()),
                Some("4294967296".to_string()),
            ]
        );
        // /St 5000000000: the engine's u32 truncation (5000000000 mod
        // 2^32 = 705032704), rendered without panic
        let labels = page_labels(
            labeled_pdf(3, " /PageLabels << /Nums [0 << /S /D /St 5000000000 >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(
            labels,
            vec![
                Some("705032704".to_string()),
                Some("705032705".to_string()),
                Some("705032706".to_string()),
            ]
        );
    }

    /// The bounded-label law, pinned on the render the bound exists for:
    /// a roman render past [`MAX_LABEL_CHARS`] (4 KiB) bounds OUT to
    /// `None` for the page — never a truncated numeral, never materializing
    /// an unbounded string (one "m" per thousand of `/St 4294967294` would
    /// materialize 4,294,967 chars PER PAGE — 858,994,700 total chars,
    /// ~1.67 GiB RSS at 200 pages). The boundary is exact: the largest value
    /// the check admits renders in full (the m-run + a ≤12-char tail ≤
    /// the 4 KiB bound), the first refused value above it answers None;
    /// decimal/alpha (O(log n)) can never reach the bound.
    #[test]
    fn page_labels_roman_bounds_out_above_max_label_chars() {
        // The refused value: the same legal /St the old docstring blessed.
        let labels = page_labels(
            labeled_pdf(3, " /PageLabels << /Nums [0 << /S /r /St 4294967294 >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(labels, vec![None, None, None]);

        // The boundary: run ≤ 4080 (MAX_LABEL_CHARS - ROMAN_TAIL_MAX)
        // renders in full; run 4081 is the first bounded out. 4_080_567:
        // run 4080, tail 567 ("dlxvii", 6 chars) → 4086 chars ≤ 4096.
        let labels = page_labels(
            labeled_pdf(1, " /PageLabels << /Nums [0 << /S /r /St 4080567 >>] >>"),
            None,
        )
        .unwrap();
        let Some(label) = labels[0].as_deref() else {
            panic!("the admitted boundary value must render in full")
        };
        assert_eq!(label.len(), 4080 + 6);
        assert!(label.starts_with('m') && label.ends_with("dlxvii"));
        // the m-run is exactly the admitted run: all 'm' until the tail
        assert!(label[..4080].chars().all(|c| c == 'm'));
        let labels = page_labels(
            labeled_pdf(1, " /PageLabels << /Nums [0 << /S /r /St 4081000 >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(labels, vec![None], "run 4081: the first bounded-out value");

        // Decimal at the same value: 7 chars, never bounded.
        let labels = page_labels(
            labeled_pdf(1, " /PageLabels << /Nums [0 << /S /D /St 4081000 >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(labels, vec![Some("4081000".to_string())]);
        // Alpha at the same value: O(log26 n), a handful of chars.
        let labels = page_labels(
            labeled_pdf(1, " /PageLabels << /Nums [0 << /S /a /St 4081000 >>] >>"),
            None,
        )
        .unwrap();
        assert!(labels[0].as_deref().is_some_and(|l| l.len() < 20));
    }

    /// A `/P` hex string of `count` copies of `unit` as UTF-16BE with BOM
    /// (the extractor decodes it): one char here is one label scalar, and
    /// `unit.len_utf8()` bytes of the rendered label.
    fn utf16be_prefix(unit: char, count: usize) -> String {
        let mut hex = String::with_capacity(4 + 4 * count + 1);
        hex.push_str("<FEFF");
        for _ in 0..count {
            hex.push_str(&format!("{:04X}", unit as u32));
        }
        hex.push('>');
        hex
    }

    /// The prefix half of the bounded-label law, on an exact boundary: the
    /// prefix is measured in Unicode SCALAR values against the same 4 KiB
    /// bound as the number render ("é" is 2 UTF-8 bytes, so the boundary
    /// values are 8 KiB of prefix for 4,096 scalars). A prefix past the
    /// bound bounds every page its range covers out to `None` before any
    /// render; a prefix that fits alone but not together with the number's
    /// render does too.
    #[test]
    fn page_labels_prefix_bounds_out_above_max_label_chars() {
        // 4,096 scalars fill the bound exactly: the styleless label is the
        // prefix, in full — never a truncated prefix.
        let labels = page_labels(
            labeled_pdf(
                2,
                &format!(
                    " /PageLabels << /Nums [0 << /P {} >>] >>",
                    utf16be_prefix('é', MAX_LABEL_CHARS)
                ),
            ),
            None,
        )
        .unwrap();
        for label in &labels {
            let label = label.as_deref().expect("4,096 scalars is within the bound");
            assert_eq!(label.chars().count(), MAX_LABEL_CHARS);
            assert_eq!(label.len(), 2 * MAX_LABEL_CHARS, "é is two UTF-8 bytes");
        }
        // One scalar past the bound: still only 8,194 bytes of prefix, and
        // every covered page answers None.
        let labels = page_labels(
            labeled_pdf(
                2,
                &format!(
                    " /PageLabels << /Nums [0 << /P {} >>] >>",
                    utf16be_prefix('é', MAX_LABEL_CHARS + 1)
                ),
            ),
            None,
        )
        .unwrap();
        assert_eq!(labels, vec![None, None]);
        // The prefix shares the bound with the number render: 4,095 scalars
        // plus the decimal "1" is exactly 4,096; 4,096 plus "1" bounds out.
        let labels = page_labels(
            labeled_pdf(
                1,
                &format!(
                    " /PageLabels << /Nums [0 << /S /D /P {} >>] >>",
                    utf16be_prefix('é', MAX_LABEL_CHARS - 1)
                ),
            ),
            None,
        )
        .unwrap();
        let label = labels[0].as_deref().expect("4,095 + 1 scalars fit");
        assert_eq!(label.chars().count(), MAX_LABEL_CHARS);
        assert!(label.ends_with('1'), "{label:?}");
        let labels = page_labels(
            labeled_pdf(
                1,
                &format!(
                    " /PageLabels << /Nums [0 << /S /D /P {} >>] >>",
                    utf16be_prefix('é', MAX_LABEL_CHARS)
                ),
            ),
            None,
        )
        .unwrap();
        assert_eq!(labels, vec![None]);
    }

    /// The document-wide ceiling, on an exact boundary: 2,048 pages covered
    /// by one 4,096-scalar styleless `é` prefix emit exactly
    /// [`MAX_TOTAL_LABEL_BYTES`] (16 MiB) of UTF-8 and succeed; one more page
    /// adds one byte and fails the WHOLE call closed with `InvalidPdf`, never
    /// a partially rendered list. The multibyte prefix also proves that this
    /// ceiling counts UTF-8 bytes, not the per-label bound's Unicode scalars.
    #[test]
    fn page_labels_total_output_ceiling_fails_closed() {
        let prefix = "é".repeat(MAX_LABEL_CHARS);
        let encoded_prefix = utf16be_prefix('é', MAX_LABEL_CHARS);
        let label_count = MAX_TOTAL_LABEL_BYTES / prefix.len();
        let exact = format!(" /PageLabels << /Nums [0 << /P {encoded_prefix} >>] >>");
        let labels = page_labels(labeled_pdf(label_count, &exact), None).unwrap();
        assert_eq!(labels.len(), label_count);
        assert_eq!(labels.len() * prefix.len(), MAX_TOTAL_LABEL_BYTES);
        assert!(
            labels
                .iter()
                .all(|label| label.as_deref() == Some(prefix.as_str())),
            "every page carries the 4,096-scalar prefix in full"
        );

        // The last page's range is one byte long: the total becomes
        // 16 MiB + 1 and the call refuses.
        let over = format!(
            " /PageLabels << /Nums [0 << /P {encoded_prefix} >> {label_count} << /P (b) >>] >>"
        );
        let Err(err) = page_labels(labeled_pdf(label_count + 1, &over), None) else {
            panic!("16 MiB + 1 of page labels must fail closed");
        };
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string().contains(&MAX_TOTAL_LABEL_BYTES.to_string()),
            "the refusal names the ceiling: {err}"
        );
    }

    /// The extraction seam's prefix ceiling: repeated `/Nums` references
    /// to ONE indirect label dictionary make the engine decode a fresh
    /// owned prefix per reference, so the render bounds alone cannot stop
    /// a one-page file retaining R copies of a large `/P`. The guard
    /// refuses the document before extraction with `InvalidPdf` naming the
    /// ceiling — never the extractor's all-`None` masking — while one
    /// reference fewer stays at or under the ceiling and the oversized prefix
    /// then bounds out per page.
    #[test]
    fn page_labels_shared_prefix_references_fail_closed_before_extraction() {
        let chars_per_prefix = 32 * 1024;
        // UTF-16BE: at most three decoded UTF-8 bytes per scalar.
        let cases = [
            (utf16be_prefix('a', chars_per_prefix), 3 * chars_per_prefix),
            (
                // Half PDFDocEncoding 0x80 (U+2022, three UTF-8 bytes),
                // half ASCII: 32 KiB raw charges as exactly 64 KiB decoded.
                format!(
                    "<{}{}>",
                    "80".repeat(chars_per_prefix / 2),
                    "61".repeat(chars_per_prefix / 2)
                ),
                2 * chars_per_prefix,
            ),
        ];
        let shared_prefix_pdf = |references: usize, prefix: &str, nested: bool| {
            let nums = (0..references)
                .map(|start| format!("{start} 4 0 R"))
                .collect::<Vec<_>>()
                .join(" ");
            let (page_labels, extra_objects) = if nested {
                (
                    "/PageLabels 5 0 R".to_string(),
                    vec![
                        b"<< /Kids [6 0 R] >>".to_vec(),
                        format!("<< /Nums [{nums}] >>").into_bytes(),
                    ],
                )
            } else {
                (format!("/PageLabels << /Nums [{nums}] >>"), Vec::new())
            };
            let mut objects: Vec<Vec<u8>> = vec![
                format!("<< /Type /Catalog /Pages 2 0 R {page_labels} >>").into_bytes(),
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
                format!("<< /S /D /P {prefix} >>").into_bytes(),
            ];
            objects.extend(extra_objects);
            let objects: Vec<&[u8]> = objects.iter().map(|object| object.as_slice()).collect();
            objects_pdf(&objects)
        };

        // The same amplification is hostile in a direct root `/Nums` and in
        // the standard indirect `/Kids` form: both must reach the budget.
        for nested in [false, true] {
            for (prefix, decoded_per_prefix) in &cases {
                let references = MAX_PAGE_LABEL_PREFIX_BYTES / decoded_per_prefix + 1;
                let err =
                    page_labels(shared_prefix_pdf(references, prefix, nested), None).unwrap_err();
                assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
                assert!(
                    err.to_string()
                        .contains(&MAX_PAGE_LABEL_PREFIX_BYTES.to_string()),
                    "the refusal names the ceiling: {err}"
                );

                // One reference fewer stays at or under the ceiling (exactly at
                // it for the PDFDocEncoding case): extraction runs, and the
                // 32,768-scalar prefix bounds every page out to None.
                assert_eq!(
                    page_labels(shared_prefix_pdf(references - 1, prefix, nested), None).unwrap(),
                    vec![None]
                );
            }
        }
    }

    /// The forward cursor resolves the covering rule exactly as the naive
    /// per-page reverse scan does — the pre-cursor rule kept here as the
    /// oracle — over every shape a stable-sorted tree can produce:
    /// duplicated start pages (last in traversal order wins), a leading
    /// gap, a range past the last page, adjacent ranges, and no ranges at
    /// all.
    #[test]
    fn page_labels_cursor_matches_the_naive_covering_scan() {
        fn range(start_page: usize, style: PageLabelStyle, prefix: Option<&str>) -> PageLabelRange {
            PageLabelRange {
                start_page,
                style,
                prefix: prefix.map(str::to_string),
                start_value: 1,
            }
        }
        fn naive_label(ranges: &[PageLabelRange], page: usize) -> Option<String> {
            let range = ranges.iter().rev().find(|r| r.start_page <= page)?;
            let number = range.start_value as u64 + (page - range.start_page) as u64;
            let rendered = render_label_number(range.style, number)?;
            Some(match range.prefix.as_deref() {
                Some(prefix) => format!("{prefix}{rendered}"),
                None => rendered,
            })
        }

        let shapes: Vec<(usize, Vec<PageLabelRange>)> = vec![
            (0, vec![range(0, PageLabelStyle::Decimal, None)]),
            (5, Vec::new()),
            (
                6,
                vec![
                    range(0, PageLabelStyle::Decimal, None),
                    range(0, PageLabelStyle::RomanLower, None),
                    range(2, PageLabelStyle::AlphaUpper, Some("p-")),
                    range(2, PageLabelStyle::None, Some("dup")),
                    range(4, PageLabelStyle::None, Some("x")),
                    range(9, PageLabelStyle::Decimal, Some("never")),
                ],
            ),
            (4, vec![range(3, PageLabelStyle::Decimal, Some("late"))]),
            (
                3,
                vec![
                    range(0, PageLabelStyle::AlphaLower, Some("")),
                    range(1, PageLabelStyle::Decimal, None),
                    range(2, PageLabelStyle::RomanUpper, Some("r")),
                ],
            ),
        ];
        for (page_count, ranges) in shapes {
            let expected: Vec<Option<String>> = (0..page_count)
                .map(|page| naive_label(&ranges, page))
                .collect();
            assert_eq!(
                render_page_labels(&ranges, page_count).unwrap(),
                expected,
                "ranges:{ranges:?}"
            );
        }
    }

    /// Large page and range counts complete cleanly, every page answered from
    /// its own range: 2,048 pages declared as 2,048 ranges is the shape that
    /// turned the per-page reverse scan into ~2M range visits across the
    /// document.
    #[test]
    fn page_labels_many_pages_and_ranges_complete_cleanly() {
        let count = 2048;
        let nums: Vec<String> = (0..count)
            .map(|page| format!("{page} << /S /D /St {} /P (p{page}-) >>", page + 1))
            .collect();
        let labels = page_labels(
            labeled_pdf(
                count,
                &format!(" /PageLabels << /Nums [{}] >>", nums.join(" ")),
            ),
            None,
        )
        .unwrap();
        let expected: Vec<Option<String>> = (0..count)
            .map(|page| Some(format!("p{page}-{}", page + 1)))
            .collect();
        assert_eq!(labels, expected);
    }

    /// The alpha style is bijective base-26 (no zero glyph): 26 is "Z",
    /// 27 wraps to "AA". Roman is bounded at [`MAX_LABEL_CHARS`] on the
    /// u64 render: 4000 is "mmmm" (the engine's subtractive table, one "m"
    /// per thousand — values whose run fits the bound render in full; see
    /// the bound's own test), values past it bound out to None.
    #[test]
    fn page_labels_alpha_wraps_z_to_aa_and_roman_fits_the_bound() {
        let labels = page_labels(
            labeled_pdf(3, " /PageLabels << /Nums [0 << /S /A /St 26 >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(
            labels,
            vec![
                Some("Z".to_string()),
                Some("AA".to_string()),
                Some("AB".to_string())
            ]
        );
        let labels = page_labels(
            labeled_pdf(1, " /PageLabels << /Nums [0 << /S /r /St 4000 >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(labels, vec![Some("mmmm".to_string())]);
        let labels = page_labels(
            labeled_pdf(1, " /PageLabels << /Nums [0 << /S /R /St 3999 >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(labels, vec![Some("MMMCMXCIX".to_string())]);
    }

    /// The covering rule is "last in the stable-sorted vec with
    /// start_page ≤ i", so two ranges sharing a start page resolve to the
    /// LAST in traversal order — within one /Nums array ("second" beats
    /// "first") and across a /Kids split ("kid" beats "root"; root /Nums
    /// is traversed before the kids).
    #[test]
    fn page_labels_duplicate_start_page_last_in_traversal_wins() {
        let labels = page_labels(
            labeled_pdf(
                2,
                " /PageLabels << /Nums [0 << /S /D /P (first) >> 0 << /S /D /P (second) >>] >>",
            ),
            None,
        )
        .unwrap();
        assert_eq!(
            labels,
            vec![Some("second1".to_string()), Some("second2".to_string())]
        );
        // across the /Kids split: root /Nums first, then the kid — the
        // kid's range is the last with start_page 0
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums [0 << /S /D /P (root) >>] /Kids [5 0 R] >> >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Nums [0 << /S /D /P (kid) >>] >>".to_vec(),
        ];
        let refs: Vec<&[u8]> = objects.iter().map(|o| o.as_slice()).collect();
        let labels = page_labels(objects_pdf(&refs), None).unwrap();
        assert_eq!(
            labels,
            vec![Some("kid1".to_string()), Some("kid2".to_string())]
        );
    }

    /// The hard-error class maps to all-None (the documented masking —
    /// the content-read-failure law), NOT a raise and NOT a partial list:
    /// a non-dict /PageLabels, a non-dict label entry, and a non-dict
    /// /Kids MEMBER (a hard extract error, not a degrade; the same all-None
    /// list as "no tree" — the indistinguishability is the pinned contract).
    #[test]
    fn page_labels_hard_errors_are_masked_to_all_none() {
        // /PageLabels an integer
        let labels = page_labels(labeled_pdf(2, " /PageLabels 42"), None).unwrap();
        assert_eq!(labels, vec![None, None]);
        // a label entry that is not a dict
        let labels = page_labels(labeled_pdf(2, " /PageLabels << /Nums [0 7] >>"), None).unwrap();
        assert_eq!(labels, vec![None, None]);
        // a non-dict /Kids member: a HARD error (never a ranges-so-far
        // degrade), and the surface still answers all-None
        let labels = page_labels(
            labeled_pdf(2, " /PageLabels << /Kids [7] /Nums [0 << /S /D >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(labels, vec![None, None]);
        // and the no-tree document answers the same list (the caller's
        // fallback is the same ordinal either way — the masking stated)
        let labels = page_labels(labeled_pdf(2, ""), None).unwrap();
        assert_eq!(labels, vec![None, None]);
    }

    /// A prefix that fails to decode is silently lost (unmapped
    /// PDFDocEncoding bytes dropped, invalid UTF-16 → None): with `/S`
    /// absent the page answers `Some("")` (styleless + no prefix), with a
    /// style it answers the bare number.
    #[test]
    fn page_labels_undecodable_prefix_is_silently_lost() {
        // invalid UTF-16: the BOM says UTF-16BE, the units are lone surrogates
        let labels = page_labels(
            labeled_pdf(2, " /PageLabels << /Nums [0 << /P <FEFFD800D800> >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(labels, vec![Some(String::new()), Some(String::new())]);
        // with a style the bare numbers still render
        let labels = page_labels(
            labeled_pdf(
                2,
                " /PageLabels << /Nums [0 << /S /D /P <FEFFD800D800> >>] >>",
            ),
            None,
        )
        .unwrap();
        assert_eq!(labels, vec![Some("1".to_string()), Some("2".to_string())]);
    }

    /// The structural laws: leading gaps (pages before the first range
    /// are None — the ONLY None class a covered tree can produce), a
    /// range past the last page is kept and never covers, the length is
    /// always page_count, a /Kids intermediate works, and zero pages is
    /// an empty vec even with a tree declared.
    #[test]
    fn page_labels_structure_laws() {
        // leading gap: pages 0,1 uncovered
        let labels = page_labels(
            labeled_pdf(4, " /PageLabels << /Nums [2 << /S /D >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(
            labels,
            vec![None, None, Some("1".to_string()), Some("2".to_string())]
        );
        // kept-unused: a range starting past the last page never clips
        let labels = page_labels(
            labeled_pdf(
                3,
                " /PageLabels << /Nums [0 << /S /D >> 10 << /S /r /St 9 >>] >>",
            ),
            None,
        )
        .unwrap();
        assert_eq!(
            labels,
            vec![
                Some("1".to_string()),
                Some("2".to_string()),
                Some("3".to_string())
            ]
        );
        // /Kids intermediate: two leaves, one covering page each
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R /PageLabels 5 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Kids [6 0 R 7 0 R] >>".to_vec(),
            b"<< /Nums [0 << /S /r >>] >>".to_vec(),
            b"<< /Nums [1 << /S /D /P (B-) >>] >>".to_vec(),
        ];
        let refs: Vec<&[u8]> = objects.iter().map(|o| o.as_slice()).collect();
        let labels = page_labels(objects_pdf(&refs), None).unwrap();
        assert_eq!(labels, vec![Some("i".to_string()), Some("B-1".to_string())]);
        // zero pages with a declared tree: [] (length == page_count == 0)
        let labels = page_labels(
            labeled_pdf(0, " /PageLabels << /Nums [0 << /S /D >>] >>"),
            None,
        )
        .unwrap();
        assert_eq!(labels, Vec::<Option<String>>::new());
        // and every fixture above already pinned length == page_count by
        // the full-list asserts.
    }

    /// Page labels are tree data: rotation and crop change nothing (the
    /// rotate/crop irrelevance pin — the same labels on a /Rotate 90 +
    /// /CropBox page and a plain one).
    #[test]
    fn page_labels_ignore_rotation_and_crop() {
        let fragment = " /PageLabels << /Nums [0 << /S /r /St 2 >>] >>";
        let plain = labeled_pdf(2, fragment);
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums [0 << /S /r /St 2 >>] >> >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Rotate 90 /CropBox [50 50 562 742] >>".to_vec(),
        ];
        let refs: Vec<&[u8]> = objects.iter().map(|o| o.as_slice()).collect();
        let rotated = objects_pdf(&refs);
        assert_eq!(
            page_labels(plain, None).unwrap(),
            vec![Some("ii".to_string()), Some("iii".to_string())]
        );
        assert_eq!(
            page_labels(rotated, None).unwrap(),
            vec![Some("ii".to_string())]
        );
    }

    /// An RC4-encrypted string's per-object key (Algorithm 1 over the
    /// fixture's R2 file key): MD5(file_key || obj-num le3 || gen le2),
    /// truncated to n+5 = 10 bytes. RC4 is its own inverse, so the same
    /// call encrypts.
    fn object_string_key(file_key: &[u8], obj: usize) -> Vec<u8> {
        use md5::{Digest, Md5};
        let mut hasher = Md5::new();
        hasher.update(file_key);
        // bound to locals: `update` takes `impl AsRef<[u8]>`, and a
        // temporary's defaulted slice borrow is what clippy flags
        let obj_le = (obj as u32).to_le_bytes();
        let gen_le = 0u16.to_le_bytes();
        hasher.update(&obj_le[..3]);
        hasher.update(&gen_le[..]);
        let digest = hasher.finalize();
        digest[..10].to_vec()
    }

    /// The encrypted-with-`/PageLabels` fixture: a 6-page R2/V1 document
    /// whose catalog carries a numbering tree with two prefixes (`A-`,
    /// `cover`) RC4-encrypted as real string objects under the
    /// (user-password) file key — the three-way door pin's bytes (hand-built
    /// and byte-deterministic like every fixture here).
    fn encrypted_labels_pdf(user_pw: &str, owner_pw: &str) -> Vec<u8> {
        const ID0: [u8; 16] = [0x71; 16];
        let owner_value = r2_owner_value(owner_pw.as_bytes());
        let user_value = r2_user_value(user_pw.as_bytes(), &owner_value, -4, &ID0);
        let file_key = r2_file_key(user_pw.as_bytes(), &owner_value, -4, &ID0);
        // the prefixes live in object 1 (the catalog), so they encrypt
        // under object 1's string key
        let prefix_a = hex(&rc4(&object_string_key(&file_key, 1), b"A-"));
        let prefix_cover = hex(&rc4(&object_string_key(&file_key, 1), b"cover"));
        let catalog = format!(
            "<< /Type /Catalog /Pages 2 0 R /PageLabels << /Nums [0 << /S /r /St 3 >> \
             3 << /S /D /P <{prefix_a}> >> 5 << /P <{prefix_cover}> >>] >> >>"
        );
        let objects: Vec<Vec<u8>> = vec![
            catalog.into_bytes(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R 6 0 R 7 0 R 8 0 R] /Count 6 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            format!(
                "<< /Filter /Standard /V 1 /R 2 /O <{}> /U <{}> /P -4 >>",
                hex(&owner_value),
                hex(&user_value)
            )
            .into_bytes(),
        ];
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
                "trailer\n<< /Size {} /Root 1 0 R /Encrypt 9 0 R /ID [<{}> <{}>] >>\n\
                 startxref\n{xref_at}\n%%EOF",
                objects.len() + 1,
                hex(&ID0),
                hex(&ID0)
            )
            .as_bytes(),
        );
        out
    }

    /// Encrypted-with-labels fixture three ways: a user-locked document
    /// raises the DOOR error (no answer at all — the extractor engine-side
    /// is not auth-gated and would otherwise return ciphertext prefixes
    /// like `Èu1`; `open()` is the ONLY gate, so ciphertext can never
    /// surface here), a wrong password raises its own error, and an
    /// owner-password-only document authenticates at open and renders the
    /// DECRYPTED prefixes.
    #[test]
    fn page_labels_on_the_encrypted_fixture_three_ways() {
        let user_locked = encrypted_labels_pdf("torque", "owner-pw");
        let err = page_labels(user_locked.clone(), None).unwrap_err();
        assert!(matches!(err, PdfError::EncryptedPdf), "{err}");
        let err = page_labels(user_locked, Some("not-the-password")).unwrap_err();
        assert!(err.to_string().contains("did not unlock"), "{err}");
        // owner-only: the empty password authenticates, the decrypted
        // prefixes come through — never ciphertext
        let owner_only = encrypted_labels_pdf("", "owner-pw");
        let labels = page_labels(owner_only.clone(), None).unwrap();
        assert_eq!(
            labels,
            vec![
                Some("iii".to_string()),
                Some("iv".to_string()),
                Some("v".to_string()),
                Some("A-1".to_string()),
                Some("A-2".to_string()),
                Some("cover".to_string()),
            ]
        );
        // the explicit empty password is the same call; and the data=/
        // path= parity is the binding layer's (the core takes bytes)
        assert_eq!(page_labels(owner_only, Some("")).unwrap(), labels);
    }

    // --- pdf_security tests (uniform reporting, empty-password capture,
    // --- door agreement) --------------------------------------------------

    /// The malformed-`/Encrypt` fixture builder: a valid two-page
    /// document whose trailer names an /Encrypt dict of the given
    /// (broken) body, with the /ID the handler needs to try.
    fn malformed_encrypt_pdf(encrypt_body: &str) -> Vec<u8> {
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            encrypt_body.as_bytes().to_vec(),
        ];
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
                "trailer\n<< /Size {} /Root 1 0 R /Encrypt 5 0 R \
                 /ID [<00112233445566778899aabbccddeeff> <00112233445566778899aabbccddeeff>] >>\n\
                 startxref\n{xref_at}\n%%EOF",
                objects.len() + 1
            )
            .as_bytes(),
        );
        out
    }

    /// The four-field matrix over the nine cells: every cell pinned, NONE
    /// raising — a wrong password is reported, a locked document with no
    /// password reports, and the owner-only + wrong password trap cell
    /// (`{true, false, Some, true}`) is covered here.
    #[test]
    fn security_reports_the_nine_cell_matrix() {
        let user_locked = encrypted_pdf("torque", "owner-pw");
        let owner_only = encrypted_pdf("", "owner-pw");
        let unencrypted = two_page_pdf("Alpha", "Beta");
        let perms = |report: &PdfSecurity| report.permissions.unwrap();
        // unencrypted: no /Encrypt, nothing to authenticate, no /P dict
        let report = security(unencrypted.clone(), None).unwrap();
        assert_eq!(
            report,
            PdfSecurity {
                encrypted: false,
                unlocked_with_supplied_password: true,
                permissions: None,
                owner_password_only: false,
            }
        );
        // a password on an UNENCRYPTED document is a no-op (Ok(true)),
        // never an error and never a state flip
        let report = security(unencrypted, Some("anything")).unwrap();
        assert!(report.unlocked_with_supplied_password && !report.encrypted);

        // user-locked, all four password spellings
        let report = security(user_locked.clone(), None).unwrap();
        assert!(report.encrypted);
        assert!(!report.unlocked_with_supplied_password);
        assert!(!report.owner_password_only);
        assert_eq!(perms(&report).raw_p, -4);
        // -4 = all bits set except the low two: every NAMED bit is true
        assert!(perms(&report).print_low_res);
        assert!(perms(&report).modify);
        // the explicit empty string takes the same arm as None (the
        // empty password's authenticate answers false: reported)
        let report = security(user_locked.clone(), Some("")).unwrap();
        assert!(!report.unlocked_with_supplied_password && !report.owner_password_only);
        // the right password unlocks
        let report = security(user_locked.clone(), Some("torque")).unwrap();
        assert_eq!(
            (
                report.encrypted,
                report.unlocked_with_supplied_password,
                report.owner_password_only
            ),
            (true, true, false)
        );
        assert_eq!(perms(&report).raw_p, -4);
        // a wrong password is REPORTED (Ok(false)), not raised
        let report = security(user_locked.clone(), Some("wrong")).unwrap();
        assert_eq!(
            (
                report.encrypted,
                report.unlocked_with_supplied_password,
                report.owner_password_only
            ),
            (true, false, false)
        );

        // owner-password-only: the empty password opens it (None and ""
        // spellings agree), the owner password also authenticates (the
        // engine's Algorithm 5), a wrong one is the TRAP cell —
        // unlocked=false yet owner_password_only=true: the document
        // reads fine with NO password, and page_count(…, "wrong") raises
        // on it (the door is stricter than the reading rule; see the
        // agreement test).
        let report = security(owner_only.clone(), None).unwrap();
        assert_eq!(
            (
                report.encrypted,
                report.unlocked_with_supplied_password,
                report.owner_password_only
            ),
            (true, true, true)
        );
        let report = security(owner_only.clone(), Some("")).unwrap();
        assert_eq!(
            (
                report.encrypted,
                report.unlocked_with_supplied_password,
                report.owner_password_only
            ),
            (true, true, true)
        );
        let report = security(owner_only.clone(), Some("owner-pw")).unwrap();
        assert_eq!(
            (
                report.encrypted,
                report.unlocked_with_supplied_password,
                report.owner_password_only
            ),
            (true, true, true)
        );
        let report = security(owner_only, Some("wrong")).unwrap();
        assert_eq!(
            (
                report.encrypted,
                report.unlocked_with_supplied_password,
                report.owner_password_only
            ),
            (true, false, true)
        );
        assert_eq!(perms(&report).raw_p, -4);
    }

    /// The conflation cells: a malformed `/Encrypt` dict, an unsupported
    /// `/V`, and (child-process) a policy denial all report the SAME
    /// `{true, false, None, false}` — with or without a supplied
    /// password (uniformity: the report must not depend on the caller's
    /// password choice).
    #[test]
    fn security_conflation_cells_report_identically_with_or_without_a_password() {
        // the empty /Encrypt dict (missing /Filter /O /U)
        let empty = malformed_encrypt_pdf("<< >>");
        for password in [None, Some("torque")] {
            let report = security(empty.clone(), password).unwrap();
            assert_eq!(
                report,
                PdfSecurity {
                    encrypted: true,
                    unlocked_with_supplied_password: false,
                    permissions: None,
                    owner_password_only: false,
                },
                "empty /Encrypt with password {password:?}"
            );
        }
        // a bare-integer /Encrypt entry (invalid type)
        let mut int_entry = malformed_encrypt_pdf("<< >>");
        let patched = String::from_utf8(int_entry)
            .unwrap()
            .replace("/Encrypt 5 0 R", "/Encrypt 9")
            .into_bytes();
        int_entry = patched;
        for password in [None, Some("torque")] {
            let report = security(int_entry.clone(), password).unwrap();
            assert_eq!(
                (report.encrypted, report.unlocked_with_supplied_password),
                (true, false),
                "integer /Encrypt"
            );
            assert!(report.permissions.is_none() && !report.owner_password_only);
        }
        // an unsupported /V 99
        let v99 = malformed_encrypt_pdf("<< /Filter /Standard /V 99 /R 9 /O <00> /U <00> /P -4 >>");
        for password in [None, Some("torque")] {
            let report = security(v99.clone(), password).unwrap();
            assert_eq!(
                report,
                PdfSecurity {
                    encrypted: true,
                    unlocked_with_supplied_password: false,
                    permissions: None,
                    owner_password_only: false,
                },
                "/V 99 with password {password:?}"
            );
        }
        // the unsupported-/V shape with a WELL-FORMED dict body reports
        // permissions Some (the /P parses off the dict even though the
        // handler cannot initialize — measured Some(-4) on the R4-bad
        // cell), so the None cells above are specifically the
        // handler-refused ones; the three-way conflation is exactly
        // encrypted && permissions.is_none().
        let r4_bad = malformed_encrypt_pdf(
            "<< /Filter /Standard /V 2 /R 3 /Length 128 \
             /O <0000000000000000000000000000000000000000000000000000000000000000> \
             /U <0000000000000000000000000000000000000000000000000000000000000000> /P -4 >>",
        );
        let report = security(r4_bad, None).unwrap();
        assert!(report.encrypted);
        assert!(!report.unlocked_with_supplied_password);
        assert_eq!(report.permissions.unwrap().raw_p, -4);
    }

    /// The `fips_strict` policy cell: crypto::set_policy is set-once and
    /// process-global, so this cell runs in a CHILD re-execution of this
    /// test binary (the crash suite's disposable-child discipline): with
    /// the policy set, an R≤4/MD5 document is the policy-denial shape —
    /// the SAME `{true, false, None, false}` report with and without a
    /// password (the guard catches the policy error: encrypted &&
    /// permissions None → reported false, never raised on the caller's
    /// choice to pass one).
    #[test]
    fn the_fips_strict_policy_cell_reports_in_a_child_process() {
        if std::env::var("TORS_PDF_PROBES_FIPS_CHILD").as_deref() == Ok("1") {
            pdf_oxide::crypto::set_policy(pdf_oxide::crypto::SecurityPolicy::fips_strict())
                .expect("the child process sets the policy exactly once");
            let locked = encrypted_pdf("torque", "owner-pw");
            for password in [None, Some("torque")] {
                let report = security(locked.clone(), password).unwrap();
                assert_eq!(
                    report,
                    PdfSecurity {
                        encrypted: true,
                        unlocked_with_supplied_password: false,
                        permissions: None,
                        owner_password_only: false,
                    },
                    "fips_strict R=2 with password {password:?}"
                );
            }
            // the owner-only shape under the policy: the empty password
            // cannot authenticate either (the handler never initialized)
            let owner_only = encrypted_pdf("", "owner-pw");
            let report = security(owner_only, None).unwrap();
            assert_eq!(
                report,
                PdfSecurity {
                    encrypted: true,
                    unlocked_with_supplied_password: false,
                    permissions: None,
                    owner_password_only: false,
                }
            );
            return;
        }
        let exe = std::env::current_exe().expect("the test executable for the fips child");
        let output = std::process::Command::new(exe)
            .arg("the_fips_strict_policy_cell")
            .env("TORS_PDF_PROBES_FIPS_CHILD", "1")
            .output()
            .expect("spawn the fips_strict child process");
        assert!(
            output.status.success(),
            "the fips_strict child failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }

    /// The door-agreement property, scoped to THIS fixture matrix (this
    /// `==` is a claim about these fixtures, not a universal law — a
    /// malformed page tree breaks the converse): `page_geometry` raises
    /// exactly when the security report says the call held no working
    /// credentials. Booleans only, and both password spellings (None and
    /// "") on every cell — "" takes the door's did-not-unlock branch
    /// while None takes the no-password one, and the agreement holds
    /// through both. The malformed-Encrypt cells are included: there the
    /// guard reports and the door raises (both sides agree).
    #[test]
    fn the_security_door_agreement_holds_on_the_fixture_matrix() {
        let fixtures: Vec<(&str, Vec<u8>)> = vec![
            ("unencrypted", two_page_pdf("Alpha", "Beta")),
            ("user-locked", encrypted_pdf("torque", "owner-pw")),
            ("owner-only", encrypted_pdf("", "owner-pw")),
            ("malformed /Encrypt", malformed_encrypt_pdf("<< >>")),
            (
                "unsupported /V",
                malformed_encrypt_pdf("<< /Filter /Standard /V 99 /R 9 /O <00> /U <00> /P -4 >>"),
            ),
        ];
        for (name, bytes) in fixtures {
            for password in [None, Some(""), Some("torque"), Some("wrong")] {
                let report = security(bytes.clone(), password).unwrap();
                let door_raises = page_geometry(bytes.clone(), password).is_err();
                assert_eq!(
                    door_raises,
                    report.encrypted && !report.unlocked_with_supplied_password,
                    "{name} with password {password:?}: door {door_raises} vs report"
                );
            }
        }
    }

    /// The shared open/parse/auth prologue keeps each caller's policy:
    /// [`PdfDocumentHandle::open`] fails closed on wrong or missing
    /// credentials with the established refusals, while [`security`] reports
    /// the same document's state — including the owner-only wrong-password
    /// trap and malformed `/Encrypt` cells — and a successful open's cached
    /// snapshot matches `security()` exactly.
    #[test]
    fn open_and_security_keep_their_distinct_policies_over_the_shared_prologue() {
        let unencrypted = two_page_pdf("Alpha", "Beta");
        let user_locked = encrypted_pdf("torque", "owner-pw");
        let owner_only = encrypted_pdf("", "owner-pw");
        let malformed = malformed_encrypt_pdf("<< >>");

        for (label, bytes, password) in [
            ("unencrypted", unencrypted.clone(), None),
            ("unencrypted + password", unencrypted, Some("anything")),
            ("user-locked unlocked", user_locked.clone(), Some("torque")),
            ("owner-only no password", owner_only.clone(), None),
            ("owner-only empty password", owner_only.clone(), Some("")),
            (
                "owner-only owner password",
                owner_only.clone(),
                Some("owner-pw"),
            ),
        ] {
            let report = security(bytes.clone(), password).unwrap();
            let handle = PdfDocumentHandle::open(bytes, password)
                .unwrap_or_else(|err| panic!("{label}: open must succeed: {err}"));
            assert_eq!(handle.security(), report, "{label}");
            assert!(report.unlocked_with_supplied_password, "{label}");
        }

        assert!(matches!(
            PdfDocumentHandle::open(user_locked.clone(), None),
            Err(PdfError::EncryptedPdf)
        ));
        let wrong_password_message =
            "the password did not unlock this PDF (authenticate() returned false)";
        for password in [Some(""), Some("wrong")] {
            let err = PdfDocumentHandle::open(user_locked.clone(), password)
                .err()
                .expect("user-locked open must refuse");
            assert!(
                matches!(
                    &err,
                    PdfError::InvalidPdf(message) if message == wrong_password_message
                ),
                "user-locked with {password:?}: {err:?}"
            );
        }
        // Owner-only + wrong password: the door is stricter than the report.
        let err = PdfDocumentHandle::open(owner_only.clone(), Some("wrong"))
            .err()
            .expect("owner-only open with a wrong password must refuse");
        assert!(
            matches!(
                &err,
                PdfError::InvalidPdf(message) if message == wrong_password_message
            ),
            "{err:?}"
        );
        let report = security(owner_only, Some("wrong")).unwrap();
        assert_eq!(
            (
                report.encrypted,
                report.unlocked_with_supplied_password,
                report.owner_password_only
            ),
            (true, false, true)
        );

        // Malformed /Encrypt: the door fails closed however the caller chose
        // a password; the report is the same {true, false, None, false} cell.
        assert!(matches!(
            PdfDocumentHandle::open(malformed.clone(), None),
            Err(PdfError::EncryptedPdf)
        ));
        assert!(PdfDocumentHandle::open(malformed.clone(), Some("torque")).is_err());
        for password in [None, Some("torque")] {
            assert_eq!(
                security(malformed.clone(), password).unwrap(),
                PdfSecurity {
                    encrypted: true,
                    unlocked_with_supplied_password: false,
                    permissions: None,
                    owner_password_only: false,
                },
                "malformed /Encrypt with password {password:?}"
            );
        }
    }

    // --- page_images tests (byte sources, size caps, honesty laws) --------

    /// An image XObject stream object: the caller's dict fragment after
    /// /Length, and the payload bytes.
    fn image_xobject(dict: &str, data: &[u8]) -> Vec<u8> {
        let mut v = format!("<< /Length {} {dict} >>\nstream\n", data.len()).into_bytes();
        v.extend_from_slice(data);
        v.extend_from_slice(b"\nendstream");
        v
    }

    /// An image-page PDF: `content` draws the images (it spells its own
    /// /Im1, /Im2… references), the XObjects land in order. Object
    /// numbering: catalog 1, pages 2, page 3, content 4, images 5…
    fn images_pdf(content: &str, page_extras: &str, images: &[Vec<u8>]) -> Vec<u8> {
        let stream = format!(
            "<< /Length {} >>\nstream\n{}\nendstream",
            content.len(),
            content
        );
        let xobjects = if images.is_empty() {
            String::new()
        } else {
            let entries: Vec<String> = (0..images.len())
                .map(|i| format!("/Im{} {} 0 R", i + 1, 5 + i))
                .collect();
            format!(" /XObject << {} >>", entries.join(" "))
        };
        let mut objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            format!(
                "<< /Type /Page /Parent 2 0 R /Resources <<{xobjects} >> \
                 /MediaBox [0 0 612 792] {page_extras} /Contents 4 0 R >>"
            )
            .into_bytes(),
            stream.into_bytes(),
        ];
        objects.extend(images.iter().cloned());
        let refs: Vec<&[u8]> = objects.iter().map(|v| v.as_slice()).collect();
        objects_pdf(&refs)
    }

    /// A 2×2 RGB FlateDecode fixture (all-black samples): plain 8-bpc image
    /// where `samples_are_raw` stays TRUE (nothing transformed the buffer)
    /// and the decode yields 12 bytes.
    fn flate_2x2_rgb() -> Vec<u8> {
        images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 2 /Height 2 \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode",
                &zlib_flow(&[0u8; 12]),
            )],
        )
    }

    /// The red 1×1 image drawn at CTM [100 0 0 100 200 200] (`image_pdf`,
    /// reused): sub-8px, so `extract_images` would silently drop it.
    fn red_1x1_pdf(page_extras: &str) -> Vec<u8> {
        images_pdf(
            "q 100 0 0 100 200 200 cm /Im1 Do Q",
            page_extras,
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 1 /Height 1 \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /ASCIIHexDecode",
                b"FF0000>",
            )],
        )
    }

    /// Synthetic JPEG 2000 codestream: the 12-byte JP2 signature box plus
    /// junk (a "file" no tool can decode — the container bytes are the
    /// point, not the pixels).
    fn jp2_signature_bytes() -> Vec<u8> {
        let mut v = JP2_SIGNATURE_BOX.to_vec();
        v.extend_from_slice(b"junk-that-is-not-a-real-codestream");
        v
    }

    /// An R2/V1-encrypted one-page PDF carrying an image XObject
    /// (`image_dict` after /Length, `image_data` plaintext) and a content
    /// stream that draws it. Both streams are RC4-encrypted with their
    /// per-object keys (ISO 32000-1 §7.6.3.2's one-pass key derivation:
    /// MD5(file_key ‖ obj# 3LE ‖ gen# 2LE), truncated to min(n+5, 16) =
    /// 10 bytes at RC4-40's n=5) — the shape pdf_oxide's own decrypt
    /// undoes (`decode()` returns plaintext `ff d8 ff e0` where
    /// `raw_compressed_bytes` returns ciphertext). Object numbering:
    /// catalog 1, pages 2, page 3, image 4, content 5, /Encrypt 6.
    fn encrypt_r2_stream(file_key: &[u8], obj_num: u32, data: &[u8]) -> Vec<u8> {
        use md5::Digest;
        let mut hasher = md5::Md5::new();
        let mut mixing = [0u8; 5];
        mixing[..3].copy_from_slice(&obj_num.to_le_bytes()[..3]);
        hasher.update(file_key);
        hasher.update(mixing);
        let key_len = (file_key.len() + 5).min(16);
        rc4(&hasher.finalize()[..key_len], data)
    }

    fn encrypted_image_pdf(
        user_pw: &str,
        owner_pw: &str,
        image_dict: &str,
        image_data: &[u8],
    ) -> Vec<u8> {
        const ID0: [u8; 16] = [0x71; 16];
        let owner_value = r2_owner_value(owner_pw.as_bytes());
        let user_value = r2_user_value(user_pw.as_bytes(), &owner_value, -4, &ID0);
        let file_key = r2_file_key(user_pw.as_bytes(), &owner_value, -4, &ID0);
        let content = b"q 100 0 0 100 50 600 cm /Im1 Do Q";
        let encrypted_content = encrypt_r2_stream(&file_key, 5, content);
        let encrypted_image = encrypt_r2_stream(&file_key, 4, image_data);
        let encrypt_dict = format!(
            "<< /Filter /Standard /V 1 /R 2 /O <{}> /U <{}> /P -4 >>",
            hex(&owner_value),
            hex(&user_value)
        );
        let image_object = image_xobject(image_dict, &encrypted_image);
        let content_object = stream_object(b"", &encrypted_content);
        let objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 4 0 R >> >> \
               /MediaBox [0 0 612 792] /Contents 5 0 R >>"
                .to_vec(),
            image_object,
            content_object,
            encrypt_dict.into_bytes(),
        ];
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        objects_pdf_with_trailer(
            &refs,
            &format!("/Encrypt 6 0 R /ID [<{}> <{}>]", hex(&ID0), hex(&ID0)),
        )
    }

    /// The one-image fixtures' accessor: the first (only) image entry.
    fn first_image(bytes: Vec<u8>, decode: ImageDecode) -> PageImageEntry {
        page_images(bytes, None, None, "pdf", decode, None)
            .unwrap()
            .remove(0)
            .images
            .remove(0)
    }

    /// Unfiltered handles preserved for bytes (anti-`extract_images` pin,
    /// `samples_are_raw` flag included): the 1×1 red image the handle
    /// listed DECODES — in both decode modes — to `Raw { pixels: [255, 0,
    /// 0], RGB, samples_are_raw: true }` (true: nothing transformed this
    /// buffer — 8 bpc, no /Decode, a representable space; the COMMON case).
    #[test]
    fn images_the_one_by_one_image_decodes_in_both_modes() {
        for decode in [ImageDecode::Container, ImageDecode::Pixels] {
            let entry = first_image(red_1x1_pdf(""), decode);
            assert_eq!(entry.width_px, 1);
            assert_eq!(entry.height_px, 1);
            assert_eq!(entry.filters, ["ASCIIHexDecode"]);
            assert_eq!(entry.color_space, "DeviceRGB");
            assert_eq!(entry.indexed_base, None);
            assert_eq!(entry.byte_size_compressed, 7);
            // container mode: ASCIIHex is not a standalone container
            // format — NotRequested (the filters list says why); pixels
            // mode: the 3 sample bytes.
            match decode {
                ImageDecode::Container => {
                    assert_eq!(entry.data, ImageBytes::NotRequested);
                }
                ImageDecode::Pixels => match entry.data {
                    ImageBytes::Raw {
                        ref pixels,
                        pixel_format,
                        components,
                        bits_per_component,
                        samples_are_raw,
                        decode_folded_in,
                        ..
                    } => {
                        assert_eq!(pixels.as_slice(), [255, 0, 0]);
                        assert_eq!(pixel_format, PixelFormat::RGB);
                        assert_eq!((components, bits_per_component), (3, 8));
                        assert!(samples_are_raw, "R25: nothing transformed this buffer");
                        assert!(!decode_folded_in);
                    }
                    other => panic!("expected Raw, got {other:?}"),
                },
                ImageDecode::None => unreachable!(),
            }
        }
    }

    /// The identity pairing (the two-image pin): both images listed in
    /// paint order with their mapped boxes — and the SAME enumeration
    /// page_layout lists (same boxes, same rotations, elementwise).
    #[test]
    fn images_pair_with_page_layout_by_page_index_and_paint_order() {
        let bytes = images_pdf(
            "q 50 0 0 50 100 100 cm /Im1 Do Q\nq 60 0 0 60 300 400 cm /Im1 Do Q",
            "",
            &[red_1x1_image()],
        );
        let images = page_images(bytes.clone(), None, None, "pdf", ImageDecode::None, None)
            .unwrap()
            .remove(0);
        let layout = page_layout(bytes, None, None, "pdf").unwrap().remove(0);
        assert_eq!(images.images.len(), 2);
        assert_eq!(layout.images.len(), 2);
        for (entry, handle) in images.images.iter().zip(layout.images.iter()) {
            assert_eq!(entry.paint_order, handle.paint_order);
            assert_eq!(entry.bbox, Some(handle.bbox));
            assert_eq!((entry.width_px, entry.height_px), (1, 1));
            assert_eq!(entry.rotation_degrees, handle.rotation_degrees);
            assert_eq!(entry.data, ImageBytes::NotRequested);
        }
        assert_eq!(images.images[0].paint_order, 0);
        assert_eq!(images.images[1].paint_order, 1);
    }

    /// Paint-order stability across opens: two separate opens reproduce the
    /// same `(page_index, paint_order)` sequence — the identity key is a
    /// function of `(bytes, page)`.
    #[test]
    fn images_paint_order_is_stable_across_opens() {
        let bytes = images_pdf(
            "q 50 0 0 50 100 100 cm /Im1 Do Q\nq 60 0 0 60 300 400 cm /Im1 Do Q",
            "",
            &[red_1x1_image()],
        );
        let identity = |decode: ImageDecode| {
            page_images(bytes.clone(), None, None, "pdf", decode, None)
                .unwrap()
                .remove(0)
                .images
                .iter()
                .map(|entry| entry.paint_order)
                .collect::<Vec<u32>>()
        };
        assert_eq!(identity(ImageDecode::None), [0, 1]);
        assert_eq!(identity(ImageDecode::Pixels), [0, 1]);
    }

    /// The DCT container passthrough: a garbage `/DCTDecode` payload (byte
    /// identity cannot prove "never parsed", but a PARSED four-byte JPEG
    /// would error) comes back as `Container { Jpeg }` with the stream's
    /// own bytes, in both decode modes; and for a bare DCT chain the
    /// container bytes are byte-identical to `raw_compressed_bytes()` on an
    /// unencrypted file (`decode()` never parsing the JPEG).
    #[test]
    fn images_dct_container_is_the_stream_bytes_verbatim() {
        let payload: &[u8] = b"\xFF\xD8\xFF\xE0";
        let bytes = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8 \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode",
                payload,
            )],
        );
        for decode in [ImageDecode::Container, ImageDecode::Pixels] {
            let entry = first_image(bytes.clone(), decode);
            match &entry.data {
                ImageBytes::Container { bytes, container } => {
                    assert_eq!(
                        bytes,
                        &payload.to_vec(),
                        "the container is the stream's own bytes"
                    );
                    assert_eq!(*container, ContainerFormat::Jpeg);
                }
                other => panic!("expected Container(Jpeg), got {other:?}"),
            }
            assert_eq!(entry.byte_size_compressed, payload.len() as u64);
            assert_eq!(entry.filters, ["DCTDecode"]);
        }
        // Byte identity with raw_compressed_bytes at the same cost —
        // unencrypted only (on an encrypted PDF that path serves
        // ciphertext; see the encrypted pin below).
        let doc = PdfDocument::from_bytes(bytes).unwrap();
        let handle = &doc.page_image_handles(0).unwrap()[0];
        assert_eq!(handle.raw_compressed_bytes().unwrap(), payload.to_vec());
        let decoded = handle.decode().unwrap();
        match decoded.data() {
            ImageData::Jpeg(container) => assert_eq!(container, &payload.to_vec()),
            other => panic!("expected Jpeg, got {other:?}"),
        }
    }

    /// Encrypted DCT pin: an unlocked RC4-40 PDF's DCT container comes from
    /// `decode()` DECRYPTED — `ff d8`, the real JPEG's own bytes — never
    /// the ciphertext `raw_compressed_bytes()` serves.
    #[test]
    fn images_encrypted_dct_container_is_decrypted() {
        let jpeg: &[u8] = b"\xFF\xD8\xFF\xE0rest-of-a-notional-jpeg";
        let bytes = encrypted_image_pdf(
            "user",
            "owner-pw",
            "/Type /XObject /Subtype /Image /Width 8 /Height 8 \
             /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode",
            jpeg,
        );
        // the door: fail closed without the password, open with it
        assert!(matches!(
            page_images(bytes.clone(), None, None, "pdf", ImageDecode::None, None),
            Err(PagesError::Pdf(PdfError::EncryptedPdf))
        ));
        let entry = page_images(
            bytes,
            None,
            Some("user"),
            "pdf",
            ImageDecode::Container,
            None,
        )
        .unwrap()
        .remove(0)
        .images
        .remove(0);
        match &entry.data {
            ImageBytes::Container { bytes, container } => {
                assert_eq!(bytes, &jpeg.to_vec(), "decode() decrypted the container");
                assert_eq!(*container, ContainerFormat::Jpeg);
                assert_eq!(&bytes[..2], b"\xFF\xD8");
            }
            other => panic!("expected the decrypted Container, got {other:?}"),
        }
    }

    /// Encrypted-JPX refusal: a bare `[/JPXDecode]` image in an encrypted
    /// PDF — its raw stream bytes would be CIPHERTEXT and the shipped build
    /// cannot decode the filter — is refused with the typed `Unsupported`
    /// arm that carries the engine's feature-naming string verbatim AND
    /// names the encrypted-document cause. The refusal IS the ciphertext
    /// pin: no raw bytes ride the surface.
    #[test]
    fn images_encrypted_jpx_container_is_refused_naming_the_cause() {
        let bytes = encrypted_image_pdf(
            "user",
            "owner-pw",
            "/Type /XObject /Subtype /Image /Width 8 /Height 8 \
             /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /JPXDecode",
            &jp2_signature_bytes(),
        );
        let entry = page_images(
            bytes,
            None,
            Some("user"),
            "pdf",
            ImageDecode::Container,
            None,
        )
        .unwrap()
        .remove(0)
        .images
        .remove(0);
        match &entry.data {
            ImageBytes::Error(ImageDataError::Unsupported(message)) => {
                // Build-conditional: the SHIPPED build refuses
                // with the engine's feature-naming string verbatim (the
                // Python suite pins it against the built wheel); a
                // feature build reaching this branch carries its own
                // decode error. Either way the encrypted-document cause
                // is named and the refusal is typed, never silent.
                if !message.contains("rebuild with the `jpeg2000` feature to decode") {
                    assert!(!message.is_empty(), "{message}");
                }
                assert!(
                    message.contains("encrypted"),
                    "the encrypted-document cause named: {message}"
                );
            }
            other => panic!("expected the F1 refusal, got {other:?}"),
        }
    }

    /// JP2/J2K sniff discrimination: a bare `[/JPXDecode]` stream on an
    /// UNENCRYPTED document serves its container — the 12-byte JP2
    /// signature box → `Jp2`, the SOC marker → `J2kCodestream`, neither →
    /// the typed `Decode` error (never a file no tool can open). In Pixels
    /// mode the same image is the engine's own classification: the shipped
    /// build's `Unsupported` verbatim (the sniff is the CONTAINER mode's
    /// path).
    #[test]
    fn images_bare_jpx_serves_its_container_by_sniff() {
        let jpx_dict = "/Type /XObject /Subtype /Image /Width 8 /Height 8 \
                        /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /JPXDecode";
        // JP2 signature box → Jp2
        let entry = first_image(
            images_pdf(
                "q 100 0 0 100 50 600 cm /Im1 Do Q",
                "",
                &[image_xobject(jpx_dict, &jp2_signature_bytes())],
            ),
            ImageDecode::Container,
        );
        match &entry.data {
            ImageBytes::Container { bytes, container } => {
                assert_eq!(*container, ContainerFormat::Jp2);
                assert_eq!(bytes[..12], JP2_SIGNATURE_BOX);
            }
            other => panic!("expected Container(Jp2), got {other:?}"),
        }
        // SOC marker → J2kCodestream
        let entry = first_image(
            images_pdf(
                "q 100 0 0 100 50 600 cm /Im1 Do Q",
                "",
                &[image_xobject(jpx_dict, b"\xFF\x4F\x00\x01\x02")],
            ),
            ImageDecode::Container,
        );
        match &entry.data {
            ImageBytes::Container { container, .. } => {
                assert_eq!(*container, ContainerFormat::J2kCodestream)
            }
            other => panic!("expected Container(J2kCodestream), got {other:?}"),
        }
        // Neither → the typed Decode error.
        let entry = first_image(
            images_pdf(
                "q 100 0 0 100 50 600 cm /Im1 Do Q",
                "",
                &[image_xobject(jpx_dict, b"\x00\x01\x02\x03")],
            ),
            ImageDecode::Container,
        );
        match &entry.data {
            ImageBytes::Error(ImageDataError::Decode(message)) => {
                assert!(message.contains("neither a JP2 file"), "{message}")
            }
            other => panic!("expected the sniff's Decode error, got {other:?}"),
        }
        // Pixels mode: the engine's own classification — on the SHIPPED
        // build the Unsupported verbatim (feature-gated), on a
        // `jpeg2000`-feature build the decode attempt's own answer (a
        // valid codestream would be Raw; this fake's is the engine's
        // decode error). Either way TYPED, never silent.
        let entry = first_image(
            images_pdf(
                "q 100 0 0 100 50 600 cm /Im1 Do Q",
                "",
                &[image_xobject(jpx_dict, &jp2_signature_bytes())],
            ),
            ImageDecode::Pixels,
        );
        match &entry.data {
            ImageBytes::Error(ImageDataError::Unsupported(message)) => assert!(
                message.contains("JPEG 2000"),
                "the shipped arm names the feature, the feature build its decode: {message}"
            ),
            ImageBytes::Error(ImageDataError::Decode(message)) => {
                assert!(message.contains("JPEG 2000"), "{message}")
            }
            other => panic!("expected a typed decode error, got {other:?}"),
        }
    }

    /// Size caps: the 20000×20000 estimate (1.2 GB RGB) refuses
    /// BEFORE the decode with `SizeCap{scope: Image, …}` — the corrupt
    /// deflate body is the discriminator that needs no timing (a fired
    /// arithmetic check answers SizeCap; a labouring engine would answer
    /// Decode); the per-image override lifts it (and the corrupt body's
    /// own Decode error shows the labour was then spent); the CALL
    /// budget refuses the second image after the first decoded (the
    /// first stands, the second typed); and a 100 MP JPEG whose
    /// container is small is SERVED (using the container size rather than
    /// `w×h×components`).
    #[test]
    fn images_caps_refuse_as_typed_entries_before_the_labour() {
        let huge = image_xobject(
            "/Type /XObject /Subtype /Image /Width 20000 /Height 20000 \
             /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode",
            b"\x00\x01\x02", // a corrupt deflate body: the engine would answer Decode
        );
        let needed = 20_000u64 * 20_000 * 3;
        assert!(needed > DEFAULT_MAX_IMAGE_BYTES);

        // Per-image cap, before the labour.
        let bytes = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            std::slice::from_ref(&huge),
        );
        let entry = first_image(bytes.clone(), ImageDecode::Pixels);
        match &entry.data {
            ImageBytes::Error(ImageDataError::SizeCap {
                scope,
                limit_bytes,
                needed_bytes,
            }) => {
                assert_eq!(*scope, CapScope::Image);
                assert_eq!(*limit_bytes, DEFAULT_MAX_IMAGE_BYTES);
                assert_eq!(*needed_bytes, needed);
            }
            other => panic!("expected the pre-decode SizeCap, got {other:?}"),
        }
        // The override lifts the per-image cap: the estimate sits between
        // the default (256 MiB) and the call budget (512 MiB) — a 381 MiB
        // gray stream — so the default refuses it per-image and the
        // override lets the labour run (the corrupt body's own Decode
        // error shows it was spent).
        let huge_gray = image_xobject(
            "/Type /XObject /Subtype /Image /Width 20000 /Height 20000 \
             /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode",
            b"\x00\x01\x02", // a corrupt deflate body: the engine would answer Decode
        );
        let gray_needed = 20_000u64 * 20_000;
        assert!(gray_needed > DEFAULT_MAX_IMAGE_BYTES && gray_needed < MAX_CALL_IMAGE_BYTES);
        let bytes = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            std::slice::from_ref(&huge_gray),
        );
        let entry = first_image(bytes.clone(), ImageDecode::Pixels);
        match &entry.data {
            ImageBytes::Error(ImageDataError::SizeCap {
                scope,
                limit_bytes,
                needed_bytes,
            }) => {
                assert_eq!(*scope, CapScope::Image);
                assert_eq!(*limit_bytes, DEFAULT_MAX_IMAGE_BYTES);
                assert_eq!(*needed_bytes, gray_needed);
            }
            other => panic!("expected the pre-decode SizeCap, got {other:?}"),
        }
        let entry = page_images(
            bytes,
            None,
            None,
            "pdf",
            ImageDecode::Pixels,
            Some(gray_needed),
        )
        .unwrap()
        .remove(0)
        .images
        .remove(0);
        match &entry.data {
            ImageBytes::Error(ImageDataError::Decode(message)) => {
                assert!(!message.is_empty(), "{message}")
            }
            other => panic!("expected the engine's Decode error under the override, got {other:?}"),
        }

        // Both entries present: the first decodes and stands, the second
        // (over the per-image cap) is typed — neighbors intact.
        let bytes = images_pdf(
            "q 50 0 0 50 100 100 cm /Im1 Do Q\nq 50 0 0 50 300 400 cm /Im2 Do Q",
            "",
            &[red_1x1_image(), huge],
        );
        let page = page_images(bytes, None, None, "pdf", ImageDecode::Pixels, None)
            .unwrap()
            .remove(0);
        assert_eq!(page.images.len(), 2, "both entries present");
        assert!(matches!(page.images[0].data, ImageBytes::Raw { .. }));
        assert!(matches!(
            page.images[1].data,
            ImageBytes::Error(ImageDataError::SizeCap {
                scope: CapScope::Image,
                ..
            })
        ));

        // A 100 MP DCT whose container is small: SERVED as a container —
        // the estimate is the container's own size (a naive
        // w×h×components formula would have refused it).
        let megapix = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 10000 /Height 10000 \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode",
                b"\xFF\xD8\xFF\xE0",
            )],
        );
        let entry = first_image(megapix, ImageDecode::Pixels);
        assert!(matches!(
            entry.data,
            ImageBytes::Container {
                container: ContainerFormat::Jpeg,
                ..
            }
        ));
    }

    /// The caps bind on ACTUAL bytes (the estimate is advisory): a
    /// Flate→DCT chain is applied innermost-first, so the container the
    /// DCT arm returns is the INFLATED stream (e.g. a few KB stored →
    /// 4,000,000 container bytes). The estimate reads the STORED size and
    /// sails under `max_image_bytes=1_000_000`; the post-decode actual
    /// check refuses the RESULT as `SizeCap{scope: Image, needed: actual}`
    /// before the bytes enter the payload (without the post-decode check,
    /// the 4 MB container — and multiple inflating images past the 512 MiB
    /// call budget — would be served unchecked).
    #[test]
    fn images_the_actual_bytes_refuse_when_the_estimate_under_estimates() {
        // A 4,000,000-byte JPEG-shaped container (magic + filler),
        // deflated to a few KB of stored stream.
        let mut container = Vec::with_capacity(4_000_000);
        container.extend_from_slice(b"\xff\xd8\xff\xe0");
        container.resize(4_000_000, 0x42);
        let stored = zlib_flow(&container);
        assert!(stored.len() < 100_000, "the fixture must compress");
        let bytes = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8 \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 \
                 /Filter [/FlateDecode /DCTDecode]",
                &stored,
            )],
        );
        // The container mode: the inflated container is refused on ACTUAL
        // (the estimate read the stored bytes and passed; cap 1,000,000).
        let entry = page_images(
            bytes.clone(),
            None,
            None,
            "pdf",
            ImageDecode::Container,
            Some(1_000_000),
        )
        .unwrap()
        .remove(0)
        .images
        .remove(0);
        match &entry.data {
            ImageBytes::Error(ImageDataError::SizeCap {
                scope,
                limit_bytes,
                needed_bytes,
            }) => {
                assert_eq!(*scope, CapScope::Image);
                assert_eq!(*limit_bytes, 1_000_000);
                assert_eq!(
                    *needed_bytes, 4_000_000,
                    "the ACTUAL bytes, not the estimate"
                );
            }
            other => panic!("expected the post-decode SizeCap, got {other:?}"),
        }
        // Pixels mode: the chain ends in DCT, so the decode is the same
        // container arm — the same refusal on actuals.
        let entry = page_images(
            bytes,
            None,
            None,
            "pdf",
            ImageDecode::Pixels,
            Some(1_000_000),
        )
        .unwrap()
        .remove(0)
        .images
        .remove(0);
        assert!(matches!(
            entry.data,
            ImageBytes::Error(ImageDataError::SizeCap {
                scope: CapScope::Image,
                ..
            })
        ));
    }

    /// The chain classification routes on the TYPED `PdfFilter` variants
    /// (no name strings built), and the output `filters` list keeps the
    /// single `filter_name` pass's spelled names — per chain shape:
    /// a DCT filter anywhere (bare, behind Flate, or spelled with the
    /// `/DCT` abbreviation) is the engine's container with the STORED
    /// bytes' estimate; a bare JPX stream is the sniffed container; a
    /// JPX filter behind Flate is NOT a container (`not_requested` —
    /// the chain is not bare); a CCITT filter stays packed (the
    /// dims÷8 estimate); an unknown filter is no container and follows
    /// the generic component arithmetic. Every chain's output list is
    /// pinned verbatim.
    #[test]
    fn images_filter_chain_classification_matches_typed_variants() {
        // DCT: the container arm; the estimate is the STORED size —
        // /Length 4 refuses (pre-decode) with needed 4 under an override
        // below it.
        let dct_dict = "/Type /XObject /Subtype /Image /Width 8 /Height 8 \
         /ColorSpace /DeviceRGB /BitsPerComponent 8";
        let container = b"\xFF\xD8\xFF\xE0";
        let dct_pdf = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                &format!("{dct_dict} /Filter /DCTDecode"),
                container,
            )],
        );
        let entry = first_image(dct_pdf.clone(), ImageDecode::Container);
        assert_eq!(entry.filters, ["DCTDecode"]);
        assert!(matches!(
            entry.data,
            ImageBytes::Container {
                container: ContainerFormat::Jpeg,
                ..
            }
        ));
        let entry = page_images(dct_pdf, None, None, "pdf", ImageDecode::Container, Some(3))
            .unwrap()
            .remove(0)
            .images
            .remove(0);
        match &entry.data {
            ImageBytes::Error(ImageDataError::SizeCap {
                scope,
                limit_bytes,
                needed_bytes,
            }) => {
                assert_eq!(*scope, CapScope::Image);
                assert_eq!(*limit_bytes, 3);
                assert_eq!(*needed_bytes, 4, "the STORED size, the DCT arm's estimate");
            }
            other => panic!("expected the DCT estimate's SizeCap, got {other:?}"),
        }
        // The /DCT abbreviation normalizes into the typed variant: the
        // output list spells the canonical name (a known filter never
        // arrives as `Other`), and the container selection admits the
        // chain (has_dct via the typed variant). The SERVED arm is the
        // engine's own decode answer: pdf_oxide's extractor has_dct reads
        // the RAW /Filter names while only the handle chain normalizes,
        // so an abbreviated stream is not the engine's container
        // shortcut — this pinned build's decode answers Raw.
        let entry = first_image(
            images_pdf(
                "q 100 0 0 100 50 600 cm /Im1 Do Q",
                "",
                &[image_xobject(
                    &format!("{dct_dict} /Filter /DCT"),
                    container,
                )],
            ),
            ImageDecode::Container,
        );
        assert_eq!(entry.filters, ["DCTDecode"], "the canonical spelling");
        assert!(matches!(entry.data, ImageBytes::Raw { .. }));
        // Flate→DCT: still the DCT-anywhere container arm, the chain
        // spelled in order.
        let entry = first_image(
            images_pdf(
                "q 100 0 0 100 50 600 cm /Im1 Do Q",
                "",
                &[image_xobject(
                    &format!("{dct_dict} /Filter [/FlateDecode /DCTDecode]"),
                    &zlib_flow(container),
                )],
            ),
            ImageDecode::Container,
        );
        assert_eq!(entry.filters, ["FlateDecode", "DCTDecode"]);
        assert!(matches!(
            entry.data,
            ImageBytes::Container {
                container: ContainerFormat::Jpeg,
                ..
            }
        ));
        // Bare JPX: the sniffed container arm.
        let entry = first_image(
            images_pdf(
                "q 100 0 0 100 50 600 cm /Im1 Do Q",
                "",
                &[image_xobject(
                    &format!("{dct_dict} /Filter /JPXDecode"),
                    &jp2_signature_bytes(),
                )],
            ),
            ImageDecode::Container,
        );
        assert_eq!(entry.filters, ["JPXDecode"]);
        assert!(matches!(
            entry.data,
            ImageBytes::Container {
                container: ContainerFormat::Jp2,
                ..
            }
        ));
        // JPX behind Flate: NOT a container (the chain is not bare) —
        // `not_requested`, the filters list saying why.
        let entry = first_image(
            images_pdf(
                "q 100 0 0 100 50 600 cm /Im1 Do Q",
                "",
                &[image_xobject(
                    &format!("{dct_dict} /Filter [/FlateDecode /JPXDecode]"),
                    &zlib_flow(&jp2_signature_bytes()),
                )],
            ),
            ImageDecode::Container,
        );
        assert_eq!(entry.filters, ["FlateDecode", "JPXDecode"]);
        assert_eq!(entry.data, ImageBytes::NotRequested);
        // CCITT: no container arm at all — `not_requested` in container
        // mode; in pixels mode the packed-bit estimate (64 bits ÷ 8 = 8)
        // refuses BEFORE the labour under an override below it.
        let ccitt_dict = "/Type /XObject /Subtype /Image /Width 8 /Height 8 \
         /ColorSpace /DeviceGray /BitsPerComponent 1 \
         /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 8 /Rows 8 >>";
        let ccitt_payload: &[u8] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08";
        let ccitt_pdf = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(ccitt_dict, ccitt_payload)],
        );
        let entry = first_image(ccitt_pdf.clone(), ImageDecode::Container);
        assert_eq!(entry.filters, ["CCITTFaxDecode"]);
        assert_eq!(entry.data, ImageBytes::NotRequested);
        let entry = page_images(
            ccitt_pdf.clone(),
            None,
            None,
            "pdf",
            ImageDecode::Pixels,
            Some(7),
        )
        .unwrap()
        .remove(0)
        .images
        .remove(0);
        match &entry.data {
            ImageBytes::Error(ImageDataError::SizeCap {
                scope,
                limit_bytes,
                needed_bytes,
            }) => {
                assert_eq!(*scope, CapScope::Image);
                assert_eq!(*limit_bytes, 7);
                assert_eq!(*needed_bytes, 8, "the packed-bit estimate, dims ÷ 8");
            }
            other => panic!("expected the CCITT estimate's SizeCap, got {other:?}"),
        }
        // The override AT the estimate (8) admits the pre-decode check;
        // the decode returns the packed stream VERBATIM (9 bytes) and
        // the post-decode ACTUAL check refuses BEFORE the buffer copy —
        // the over-cap decode's bytes never enter the payload.
        let entry = page_images(ccitt_pdf, None, None, "pdf", ImageDecode::Pixels, Some(8))
            .unwrap()
            .remove(0)
            .images
            .remove(0);
        match &entry.data {
            ImageBytes::Error(ImageDataError::SizeCap {
                scope,
                limit_bytes,
                needed_bytes,
            }) => {
                assert_eq!(*scope, CapScope::Image);
                assert_eq!(*limit_bytes, 8);
                assert_eq!(*needed_bytes, 9, "the ACTUAL packed bytes, post-decode");
            }
            other => panic!("expected the post-decode actual's SizeCap, got {other:?}"),
        }
        // An unknown filter: no container arm, the raw spelling kept for
        // the output list, and the generic component arithmetic's exact
        // product (20000² × 3) refused — not a DCT/JPX/CCITT estimate.
        let unknown_pdf = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 20000 /Height 20000 \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FooBarDecode",
                b"\x00\x01\x02",
            )],
        );
        let entry = first_image(unknown_pdf.clone(), ImageDecode::Container);
        assert_eq!(entry.filters, ["FooBarDecode"]);
        assert_eq!(entry.data, ImageBytes::NotRequested);
        let entry = first_image(unknown_pdf, ImageDecode::Pixels);
        match &entry.data {
            ImageBytes::Error(ImageDataError::SizeCap {
                scope,
                limit_bytes,
                needed_bytes,
            }) => {
                assert_eq!(*scope, CapScope::Image);
                assert_eq!(*limit_bytes, DEFAULT_MAX_IMAGE_BYTES);
                assert_eq!(*needed_bytes, 20_000u64 * 20_000 * 3);
            }
            other => panic!("expected the generic arithmetic's SizeCap, got {other:?}"),
        }
    }

    /// The call budget is a decode-time budget on ACTUALS: the pure
    /// refusal arithmetic (`actual_size_cap`) — over the per-image cap →
    /// Image scope; over the call budget once spent accumulates → Call
    /// scope naming `spent + actual`. (The end-to-end cumulative check —
    /// three inflating images from one small PDF — lives in
    /// `test_documents_hardening.py`.)
    #[test]
    fn images_the_call_budget_refuses_on_actuals() {
        // Per-image: the actual over the cap wins the scope.
        let cap = actual_size_cap(4_000_000, 1_000_000, 0);
        assert!(matches!(
            cap,
            Some(ImageDataError::SizeCap {
                scope: CapScope::Image,
                limit_bytes: 1_000_000,
                needed_bytes: 4_000_000,
            })
        ));
        // Call: the actual fits per-image, spent + actual passes budget.
        let cap = actual_size_cap(200_000_000, 256 * 1024 * 1024, MAX_CALL_IMAGE_BYTES - 100);
        assert!(matches!(
            cap,
            Some(ImageDataError::SizeCap {
                scope: CapScope::Call,
                limit_bytes: MAX_CALL_IMAGE_BYTES,
                ..
            })
        ));
        // Under both: no refusal.
        assert!(actual_size_cap(1_000, 1_000_000, 0).is_none());
    }

    /// Estimate multiplication is saturating: `2^31 × 2^31` dims on
    /// `DeviceCMYK` (×4 components) would overflow `u64` under unchecked
    /// multiplication (wrapping to ≈0 so no `SizeCap` fires in release, or
    /// panicking in debug). Saturating multiplication clamps to `u64::MAX`,
    /// which no cap can admit: the typed Image-scope `SizeCap` with
    /// `needed_bytes = u64::MAX`. The RGB twin (×3) does not overflow and
    /// pins the exact product.
    #[test]
    fn images_estimate_multiplication_saturates_never_wraps() {
        let cmyk = image_xobject(
            "/Type /XObject /Subtype /Image /Width 2147483648 /Height 2147483648 \
             /ColorSpace /DeviceCMYK /BitsPerComponent 8 /Filter /FlateDecode",
            b"\x00\x01\x02",
        );
        let bytes = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            std::slice::from_ref(&cmyk),
        );
        let entry = first_image(bytes, ImageDecode::Pixels);
        match &entry.data {
            ImageBytes::Error(ImageDataError::SizeCap {
                scope,
                limit_bytes,
                needed_bytes,
            }) => {
                assert_eq!(*scope, CapScope::Image);
                assert_eq!(*limit_bytes, DEFAULT_MAX_IMAGE_BYTES);
                assert_eq!(*needed_bytes, u64::MAX, "the saturated product");
            }
            other => panic!("expected the saturation SizeCap, got {other:?}"),
        }
        // The RGB twin: 2^62 × 3 fits u64 — the exact product, refused.
        let rgb = image_xobject(
            "/Type /XObject /Subtype /Image /Width 2147483648 /Height 2147483648 \
             /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode",
            b"\x00\x01\x02",
        );
        let bytes = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            std::slice::from_ref(&rgb),
        );
        let entry = first_image(bytes, ImageDecode::Pixels);
        match &entry.data {
            ImageBytes::Error(ImageDataError::SizeCap {
                scope: CapScope::Image,
                needed_bytes,
                ..
            }) => assert_eq!(*needed_bytes, 3u64 << 62, "the exact product"),
            other => panic!("expected the RGB twin's SizeCap, got {other:?}"),
        }
    }

    /// The ~96 MiB 600-dpi letter-size RGB scan (5100×6600×3 =
    /// 100,980,000 bytes) is SERVED under the 256 MiB cap — the samples
    /// are zeros, so the fixture is small and the decode's 96 MiB buffer is
    /// the point.
    #[test]
    fn images_a_six_hundred_dpi_letter_scan_estimate_is_served() {
        use std::io::Write as _;
        let samples = vec![0u8; 5_100 * 6_600 * 3];
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&samples).unwrap();
        let compressed = encoder.finish().unwrap();
        let bytes = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 5100 /Height 6600 \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode",
                &compressed,
            )],
        );
        let entry = first_image(bytes, ImageDecode::Pixels);
        match &entry.data {
            ImageBytes::Raw { pixels, .. } => assert_eq!(pixels.len(), 100_980_000),
            other => panic!("expected the 96 MiB scan served, got {other:?}"),
        }
    }

    /// The decode-failure visibility law: a truncated FlateDecode stream
    /// is a VISIBLE TYPED ENTRY (`Decode`) with every handle field
    /// intact, its sibling intact, the paint_order sequence complete.
    #[test]
    fn images_a_decode_failure_is_a_typed_entry_with_siblings_intact() {
        let bytes = images_pdf(
            "q 50 0 0 50 100 100 cm /Im1 Do Q\nq 50 0 0 50 300 400 cm /Im2 Do Q",
            "",
            &[
                red_1x1_image(),
                image_xobject(
                    "/Type /XObject /Subtype /Image /Width 2 /Height 2 \
                     /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode",
                    b"\x78\x01\x01truncated",
                ),
            ],
        );
        let page = page_images(bytes, None, None, "pdf", ImageDecode::Pixels, None)
            .unwrap()
            .remove(0);
        assert_eq!(page.images.len(), 2, "the failed image stays listed");
        assert_eq!(page.images[0].paint_order, 0);
        assert_eq!(page.images[1].paint_order, 1);
        assert!(matches!(page.images[0].data, ImageBytes::Raw { .. }));
        match &page.images[1].data {
            ImageBytes::Error(ImageDataError::Decode(message)) => {
                assert!(!message.is_empty(), "the engine's Display rides the entry")
            }
            other => panic!("expected the typed Decode entry, got {other:?}"),
        }
        // the failed entry's handle evidence stays intact
        assert_eq!((page.images[1].width_px, page.images[1].height_px), (2, 2));
        assert_eq!(page.images[1].filters, ["FlateDecode"]);
    }

    /// CCITT honesty law: the packed codestream is served VERBATIM
    /// (`decode()` returns the input bytes, in == out), `samples_are_raw`
    /// true (the buffer was never touched), and the payload carries ALL
    /// SEVEN `CcittParams` fields — without them the consumer could not
    /// decode the packed stream at all (no PDF to read `/DecodeParms` from;
    /// a G4 vs G3 stream is not even tellable apart).
    #[test]
    fn images_ccitt_serves_the_packed_stream_and_all_seven_params() {
        let payload: &[u8] = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08";
        let bytes = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8 \
                 /ColorSpace /DeviceGray /BitsPerComponent 1 \
                 /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 8 /Rows 8 >>",
                payload,
            )],
        );
        let entry = first_image(bytes, ImageDecode::Pixels);
        assert_eq!(entry.filters, ["CCITTFaxDecode"]);
        match &entry.data {
            ImageBytes::Raw {
                pixels,
                bits_per_component,
                samples_are_raw,
                decode_folded_in,
                ccitt,
                ..
            } => {
                assert_eq!(pixels, &payload.to_vec(), "the packed stream verbatim");
                assert_eq!(*bits_per_component, 1, "the buffer stayed packed");
                assert!(samples_are_raw);
                assert!(
                    !decode_folded_in,
                    "the /Decode polarity rides ccitt, never folded"
                );
                let ccitt = ccitt.as_ref().expect("the seven fields the consumer needs");
                assert_eq!(ccitt.k, -1, "G4");
                assert_eq!(ccitt.columns, 8);
                assert_eq!(ccitt.rows, Some(8));
                assert!(!ccitt.black_is_1);
                assert!(!ccitt.end_of_line);
                assert!(!ccitt.encoded_byte_align);
                assert!(ccitt.end_of_block, "the engine's RTC default");
            }
            other => panic!("expected the packed Raw arm, got {other:?}"),
        }
    }

    /// Self-describing payload laws (raw 8-bpc / Indexed / 16-bit): the
    /// 2×2 RGB Flate image keeps `samples_are_raw: true` (12 bytes); an
    /// Indexed image's buffer is the EXPANDED palette RGB (192 bytes from
    /// 64 index samples, `samples_are_raw: false`, the entry's dictionary
    /// bpc stays 8); a 16-bit image's buffer is the REDUCED 8-bit one (4
    /// bytes, the payload's bpc 8 where the entry's dictionary says 16).
    #[test]
    fn images_the_payload_describes_itself() {
        // plain 8-bpc: the common raw-samples case
        let entry = first_image(flate_2x2_rgb(), ImageDecode::Pixels);
        match &entry.data {
            ImageBytes::Raw {
                pixels,
                components,
                bits_per_component,
                samples_are_raw,
                icc,
                ..
            } => {
                assert_eq!(pixels.len(), 12);
                assert_eq!((*components, *bits_per_component), (3, 8));
                assert!(samples_are_raw);
                assert!(!icc);
            }
            other => panic!("expected Raw, got {other:?}"),
        }

        // Indexed: expanded to the base's RGB — a 64-byte index stream
        // (8×8 one sample per pixel) into a 4-entry palette.
        let indexed = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8 \
                 /ColorSpace [/Indexed /DeviceRGB 3 <FF0000 00FF00 0000FF 000000>] \
                 /BitsPerComponent 8 /Filter /FlateDecode",
                &zlib_flow(&[0u8; 64]),
            )],
        );
        let entry = first_image(indexed, ImageDecode::Pixels);
        assert_eq!(entry.color_space, "Indexed");
        assert_eq!(entry.indexed_base.as_deref(), Some("DeviceRGB"));
        assert_eq!(entry.bits_per_component, 8, "the DICTIONARY's (R22)");
        match &entry.data {
            ImageBytes::Raw {
                pixels,
                components,
                bits_per_component,
                samples_are_raw,
                ..
            } => {
                assert_eq!(pixels.len(), 192, "the expansion, measured");
                assert_eq!((*components, *bits_per_component), (3, 8), "the buffer's");
                assert!(!samples_are_raw, "the palette lookup left the raw space");
            }
            other => panic!("expected the expanded Raw arm, got {other:?}"),
        }

        // 16-bit: reduced to 8
        let gray16 = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 2 /Height 2 \
                 /ColorSpace /DeviceGray /BitsPerComponent 16 /Filter /FlateDecode",
                &zlib_flow(&[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]),
            )],
        );
        let entry = first_image(gray16, ImageDecode::Pixels);
        assert_eq!(entry.bits_per_component, 16, "the DICTIONARY's (R22)");
        match &entry.data {
            ImageBytes::Raw {
                pixels,
                bits_per_component,
                samples_are_raw,
                ..
            } => {
                assert_eq!(pixels.len(), 4, "the reduction, measured");
                assert_eq!(*bits_per_component, 8, "the buffer's");
                assert!(!samples_are_raw);
            }
            other => panic!("expected the reduced Raw arm, got {other:?}"),
        }
    }

    /// Color-space verification honesty: a missing `/ColorSpace` reports
    /// the engine's `DeviceRGB` DEFAULT with `color_space_declared: false`
    /// (unverified — the decode fails on that same dictionary), and a
    /// declared `DeviceRGB` verifies true on a decoded entry (a decode
    /// re-parses `/ColorSpace` and cannot succeed on the defaulted
    /// dictionary).
    #[test]
    fn images_the_device_rgb_fallback_is_flagged() {
        let missing = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 8 /Height 8 \
                 /BitsPerComponent 8 /Filter /DCTDecode",
                b"\xFF\xD8\xFF\xE0",
            )],
        );
        // Handles mode: the guess is visible as false (nothing can verify it).
        let entry = first_image(missing.clone(), ImageDecode::None);
        assert_eq!(entry.color_space, "DeviceRGB");
        assert!(!entry.color_space_declared);
        // Pixels mode: the decode fails on the missing dictionary, the
        // typed Decode entry rides, and the guess stays marked false.
        let entry = first_image(missing, ImageDecode::Pixels);
        assert!(!entry.color_space_declared);
        assert!(matches!(
            entry.data,
            ImageBytes::Error(ImageDataError::Decode(_))
        ));

        // A declared DeviceRGB: unverified (false) in Handles mode, true
        // on a decoded entry.
        let declared = first_image(flate_2x2_rgb(), ImageDecode::None);
        assert_eq!(declared.color_space, "DeviceRGB");
        assert!(!declared.color_space_declared);
        let decoded = first_image(flate_2x2_rgb(), ImageDecode::Pixels);
        assert!(decoded.color_space_declared);
    }

    /// Transform consistency: `page_images`'s bbox == `page_layout`'s
    /// images' bbox elementwise across the 4-angle × crop matrix — the
    /// same enumeration through the same one forward rule.
    #[test]
    fn images_bbox_matches_page_layout_across_the_angle_crop_matrix() {
        for angle in [0, 90, 180, 270] {
            for extras in ["".to_string(), "/CropBox [100 100 500 700]".to_string()] {
                let page_extras = match angle {
                    0 => extras.clone(),
                    a if extras.is_empty() => format!("/Rotate {a}"),
                    a => format!("/Rotate {a} {extras}"),
                };
                let bytes = red_1x1_pdf(&page_extras);
                let images = page_images(bytes.clone(), None, None, "pdf", ImageDecode::None, None)
                    .unwrap()
                    .remove(0);
                let layout = page_layout(bytes, None, None, "pdf").unwrap().remove(0);
                assert_eq!(images.images.len(), layout.images.len());
                for (entry, handle) in images.images.iter().zip(layout.images.iter()) {
                    assert_eq!(
                        entry.bbox,
                        Some(handle.bbox),
                        "angle {angle} extras {extras}"
                    );
                }
            }
        }
    }

    /// Empty and selection laws: a content-parse-failure page is
    /// `images: []` with the geometry intact (the engine's
    /// empty-on-error law — never an error), and the `pages=`
    /// normalization's parallel-output law: `pages=[1, 0]` reorders the
    /// OUTPUT to the normalized selection, `page_index` on every entry,
    /// the refusals byte-identical to page_layout's.
    #[test]
    fn images_the_empty_and_selection_laws() {
        // A page whose content stream is a corrupt FlateDecode: the
        // engine's image walk returns empty (document.rs:23771-23774).
        let content = stream_object(b"/Filter /FlateDecode", b"\x78\x01\x01broken-flate-body");
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 5 0 R >> >> \
               /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            &content,
            &red_1x1_image(),
        ]);
        let page = page_images(bytes, None, None, "pdf", ImageDecode::None, None)
            .unwrap()
            .remove(0);
        assert_eq!(page.images, Vec::new(), "the engine's empty-on-error law");
        assert!(page.geometry.is_some(), "the geometry stays intact");

        // pages=[1, 0]: the output parallel to the NORMALIZED selection.
        let bytes = two_page_pdf("Alpha page text", "Beta page text");
        let pages = page_images(
            bytes.clone(),
            Some(&[1, 0]),
            None,
            "pdf",
            ImageDecode::None,
            None,
        )
        .unwrap();
        assert_eq!(
            pages.iter().map(|p| p.page_index).collect::<Vec<_>>(),
            [0, 1],
            "normalized (sorted, deduped), output parallel to it"
        );
        // The selection refusals: byte-identical to page_layout's.
        assert!(matches!(
            page_images(
                bytes.clone(),
                Some(&[]),
                None,
                "pdf",
                ImageDecode::None,
                None
            ),
            Err(PagesError::Pages(_))
        ));
        assert!(matches!(
            page_images(bytes, Some(&[9]), None, "pdf", ImageDecode::None, None),
            Err(PagesError::Pages(_))
        ));
    }

    /// One-page image PDF whose page dictionary carries `page_extras`
    /// instead of `images_pdf`'s fixed MediaBox, so tests can omit the box
    /// or declare a degenerate extent while the image still paints.
    fn image_page_without_frame(page_extras: &str) -> Vec<u8> {
        let content = "q 100 0 0 100 200 200 cm /Im1 Do Q";
        let stream = stream_object(b"", content.as_bytes());
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            format!(
                "<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im1 5 0 R >> >> \
                 {page_extras} /Contents 4 0 R >>"
            )
            .as_bytes(),
            &stream,
            &red_1x1_image(),
        ])
    }

    /// The images surface keeps enumerating when the page frame is
    /// unreadable or degenerate: `geometry: None` and every entry's `bbox:
    /// None`, while the handles and their bytes are still served.
    #[test]
    fn images_keep_enumerating_when_the_page_frame_is_unreadable_or_degenerate() {
        for (label, extras) in [
            ("missing MediaBox", ""),
            ("dangling MediaBox", "/MediaBox 9 0 R"),
            ("degenerate MediaBox", "/MediaBox [0 0 0 0]"),
        ] {
            let page = page_images(
                image_page_without_frame(extras),
                None,
                None,
                "pdf",
                ImageDecode::Pixels,
                None,
            )
            .unwrap()
            .remove(0);
            assert_eq!(page.geometry, None, "{label}");
            assert_eq!(page.images.len(), 1, "{label}: enumeration continues");
            let entry = &page.images[0];
            assert_eq!(entry.bbox, None, "{label}: no frame to map into");
            match &entry.data {
                ImageBytes::Raw { pixels, .. } => {
                    assert_eq!(
                        pixels.as_slice(),
                        [255, 0, 0],
                        "{label}: bytes still served"
                    )
                }
                other => panic!("{label}: expected Raw pixels, got {other:?}"),
            }
        }
    }

    /// The Handles-mode cheap law: with `decode` off, every entry's data
    /// is `NotRequested` and the caps never run (nothing decoded).
    #[test]
    fn images_handles_mode_decodes_nothing() {
        let bytes = images_pdf(
            "q 100 0 0 100 50 600 cm /Im1 Do Q",
            "",
            &[image_xobject(
                "/Type /XObject /Subtype /Image /Width 20000 /Height 20000 \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode",
                b"\x00\x01\x02",
            )],
        );
        let entry = first_image(bytes, ImageDecode::None);
        assert_eq!(entry.data, ImageBytes::NotRequested);
    }

    // --- page_text_chars tests (rotated-span unmapping, measured-flag
    // --- predicate, differential oracle) ----------------------------------

    /// TJ-kerning fixture: 24pt "Wide" drawn as `[(W) -120 (i) -120 (de)]`
    /// at (72, 700) — the kerning rides `char_widths`, the stamping aligns,
    /// so the chars take the MEASURED arm.
    fn tj_wide_pdf(page_extras: &str) -> Vec<u8> {
        layout_pdf(
            "BT /F1 24 Tf 72 700 Td [(W) -120 (i) -120 (de)] TJ ET",
            page_extras,
        )
    }

    /// Differential harness: the surface's chars against `extract_chars`'
    /// origins — the same ISO 32000 §9.4.4 model on an unrotated,
    /// uncropped, single-line fixture (sound as a measurement oracle here,
    /// never as the surface's basis). The measured arm pins BIT-EQUAL (the
    /// stamped offsets ARE the oracle's `origin_x` by construction); the
    /// unmeasured arm accumulates drift for the zero-drift guard (0.000 on
    /// these fixtures — the engine folds Tc/Tw/Tz/TJ into `char_widths`).
    fn drift_against_oracle(bytes: Vec<u8>) -> (usize, usize, f32) {
        // (surface chars, measured chars, max unmeasured drift)
        let doc = PdfDocument::from_bytes(bytes.clone()).unwrap();
        let oracle = doc.extract_chars(0).unwrap();
        let page = page_text_chars(bytes, None, None, "pdf").unwrap().remove(0);
        assert_eq!(
            page.chars.len(),
            oracle.len(),
            "on an unrotated, uncropped, single-line fixture the counts align"
        );
        let mut measured = 0;
        let mut drift = 0.0f32;
        for (ch, oracle_char) in page.chars.iter().zip(oracle.iter()) {
            if ch.x_measured {
                measured += 1;
                assert_eq!(
                    ch.bbox.0.to_bits(),
                    oracle_char.origin_x.to_bits(),
                    "the measured arm is bit-equal to the oracle's origin_x"
                );
            } else {
                drift = drift.max((ch.bbox.0 - oracle_char.origin_x).abs());
            }
            assert_eq!(ch.bbox.3, oracle_char.bbox.height, "the D2 pin, per char");
        }
        (page.chars.len(), measured, drift)
    }

    /// Differential oracle pins, swept over the width-bookkeeping fixtures
    /// (TJ kerning, Tc 5, Tw 10, Tz 150, a Tm jump — all rotation-0,
    /// no crop): the measured arm bit-equal, the unmeasured arm's
    /// zero-drift guard (the engine folds the adjustments into
    /// char_widths, so the prefix-sum reproduces the origins exactly;
    /// the analytic bound `|Σ TJ adjustments before i| × Tfs/1000` pt is
    /// the docstring's, for the pathological width-bookkeeping-mismatch
    /// class no fixture here produces).
    #[test]
    fn chars_measured_arm_bit_equal_and_the_unmeasured_arm_zero_drift() {
        let fixtures = [
            "BT /F1 24 Tf 72 700 Td [(W) -120 (i) -120 (de)] TJ ET",
            "BT /F1 24 Tf 72 700 Td 5 Tc (Wide) Tj ET",
            "BT /F1 24 Tf 72 700 Td 10 Tw (W i de) Tj ET",
            "BT /F1 24 Tf 72 700 Td 150 Tz (Wide) Tj ET",
            "BT /F1 24 Tf 72 700 Td (Wide) Tj 1 0 0 1 300 700 Tm (More) Tj ET",
        ];
        for content in fixtures {
            let (count, measured, drift) = drift_against_oracle(layout_pdf(content, ""));
            assert!(count >= 4, "{content}");
            assert!(measured > 0 || drift == 0.0, "{content}: drift {drift}");
            assert_eq!(drift, 0.0, "{content}: the zero-drift guard");
        }
        // The TJ fixture specifically takes the measured (stamped offsets) arm.
        let (_, measured, _) = drift_against_oracle(tj_wide_pdf(""));
        assert_eq!(measured, 4, "the TJ fixture's span is stamped");
    }

    /// The TJ golden, in full: the four chars' boxes at the stamped
    /// origins (72.0, 97.536, 105.744, 119.088), each box's height 24
    /// (the font size, per char), y the baseline.
    #[test]
    fn chars_the_tj_fixture_golden() {
        let page = page_text_chars(tj_wide_pdf(""), None, None, "pdf")
            .unwrap()
            .remove(0);
        assert_eq!(page.chars.len(), 4);
        let expected = [
            ('W', 72.0, 25.536),
            ('i', 97.536, 8.208),
            ('d', 105.744, 13.344),
            ('e', 119.088, 13.344),
        ];
        for (char_box, (ch, x, w)) in page.chars.iter().zip(expected) {
            assert_eq!(char_box.ch, ch);
            assert_box_near(char_box.bbox, (x, 700.0, w, 24.0), 0.001, "TJ char");
            assert!(char_box.x_measured);
            assert_eq!(char_box.wmode, 0);
        }
        // every box height == the font size, per char
        assert!(page.chars.iter().all(|c| c.bbox.3 == 24.0));
    }

    /// The join law: for every span, the chars' concat IS the span's text
    /// — EXACTLY, across two opens (both sides iterate `span.text.chars()`
    /// over the same deterministic parse) — and the span-constant flags
    /// hold per span, with `index_in_span` in code-point order.
    #[test]
    fn chars_join_the_span_texts_exactly_across_two_opens() {
        let bytes = layout_pdf(
            "BT /F1 24 Tf 72 700 Td (Hello) Tj ET\nBT /F1 12 Tf 72 100 Td (Wörld) Tj ET",
            "",
        );
        let chars = page_text_chars(bytes.clone(), None, None, "pdf").unwrap();
        let layout = page_layout(bytes, None, None, "pdf").unwrap();
        assert_eq!(chars.len(), layout.len());
        for (page_chars, page_layout) in chars.iter().zip(layout.iter()) {
            assert_eq!(page_chars.page_index, page_layout.page_index);
            assert_eq!(page_chars.format, page_layout.format);
            assert_eq!(page_chars.geometry, page_layout.geometry);
            for (span_index, span) in page_layout.spans.iter().enumerate() {
                let mine: Vec<&TextCharBox> = page_chars
                    .chars
                    .iter()
                    .filter(|c| c.span_index == span_index)
                    .collect();
                let joined: String = mine.iter().map(|c| c.ch).collect();
                assert_eq!(joined, span.text, "span {span_index}: the join law");
                // span-constant flags + code-point indexing
                for (i, c) in mine.iter().enumerate() {
                    assert_eq!(c.index_in_span, i);
                    assert_eq!(
                        (c.x_measured, c.wmode),
                        (mine[0].x_measured, mine[0].wmode),
                        "the flags are span-constant (R9)"
                    );
                }
            }
        }
    }

    /// Helper: the chars probe over an already-open doc (the oracle
    /// tests' shape, `page_layout_bytes`' twin).
    fn page_text_chars_bytes(doc: &PdfDocument) -> Vec<PageCharsData> {
        (0..doc.page_count().unwrap())
            .map(|page| page_text_chars_one(doc, page, "pdf"))
            .collect()
    }

    /// Helper: the union law's box — the smallest `(x, y, w, h)` holding
    /// every char box, which a span's chars must reproduce as the span's
    /// own mapped box.
    fn char_union(chars: &[TextCharBox]) -> (f32, f32, f32, f32) {
        let left = chars.iter().map(|c| c.bbox.0).fold(f32::INFINITY, f32::min);
        let bottom = chars.iter().map(|c| c.bbox.1).fold(f32::INFINITY, f32::min);
        let right = chars
            .iter()
            .map(|c| c.bbox.0 + c.bbox.2)
            .fold(f32::NEG_INFINITY, f32::max);
        let top = chars
            .iter()
            .map(|c| c.bbox.1 + c.bbox.3)
            .fold(f32::NEG_INFINITY, f32::max);
        (left, bottom, right - left, top - bottom)
    }

    /// Render-anchored CHAR oracle: a plain fixture (no `text_rise` —
    /// `to_chars` puts every glyph at `span.bbox.y`, so a super/sub span's
    /// ink is not in its char boxes), cap-height glyphs ('H', no
    /// descender/italic overhang), 72 dpi. For each angle × {no crop,
    /// crop}, the single char's advance box contains the rendered ink; the
    /// (72, 700) "Hello" baseline pins 'H''s box x at 72.0 ± 0.5 and every
    /// box's height at 24.0 per char.
    ///
    /// The ink containment arm needs pdf_oxide's renderer, so it rides the
    /// `pdf-render-tests` feature; the advance-box goldens below the loop
    /// hold in every configuration.
    #[test]
    fn chars_land_where_the_render_draws_the_ink_across_the_angle_crop_matrix() {
        for angle in [0, 90, 180, 270] {
            for (crop, raw_extras) in [(false, ""), (true, "/CropBox [100 100 500 700]")] {
                let page_extras = match angle {
                    0 => raw_extras.to_string(),
                    a if raw_extras.is_empty() => format!("/Rotate {a}"),
                    a => format!("/Rotate {a} {raw_extras}"),
                };
                // Marker placement inside the crop when cropped (the
                // render clips to the visible box).
                let (glyph_x, glyph_y): (f32, f32) =
                    if crop { (150.0, 400.0) } else { (72.0, 700.0) };
                let content = format!("BT /F1 24 Tf {glyph_x} {glyph_y} Td (H) Tj ET");
                let bytes = layout_pdf(&content, &page_extras);
                let doc = PdfDocument::from_bytes(bytes).unwrap();
                let page = page_text_chars_bytes(&doc).remove(0);
                assert_eq!(page.chars.len(), 1, "angle {angle} crop {crop}");
                #[cfg(feature = "pdf-render-tests")]
                {
                    let dark = |r: u8, g: u8, b: u8| r < 128 && g < 128 && b < 128;
                    let (_, ink) = render_ink(&doc, dark);
                    let (bx, by, bw, bh) = page.chars[0].bbox;
                    assert!(
                        bx as f64 - 1.5 <= ink.0
                            && by as f64 - 1.5 <= ink.1
                            && ink.2 <= (bx + bw) as f64 + 1.5
                            && ink.3 <= (by + bh) as f64 + 1.5,
                        "angle {angle} crop {crop}: the glyph ink ({ink:?}) must sit inside the \
                         char's advance box ({bx},{by},{bw},{bh})"
                    );
                }
            }
        }
        // The (72, 700) "Hello" golden: 'H' box x starts at 72.0 ± 0.5,
        // every box's height == 24.0 (font size, per char).
        let bytes = layout_pdf("BT /F1 24 Tf 72 700 Td (Hello) Tj ET", "");
        let page = page_text_chars(bytes, None, None, "pdf").unwrap().remove(0);
        assert_eq!(page.chars.len(), 5);
        assert!(near(page.chars[0].bbox.0, 72.0, 0.5), "{:?}", page.chars[0]);
        assert!(page.chars.iter().all(|c| c.bbox.3 == 24.0));
    }

    /// Rotated-span unmapping per-char ink pin (the 180 page — the union
    /// pin cannot see mirroring): on a `/Rotate 180` page the glyph order
    /// runs right-to-left in the displayed frame, so the unmapped-then-
    /// forward-mapped char boxes strictly DECREASE in x along the run, the
    /// whole-word ink's RIGHT edge lands in the FIRST char's box ('W' —
    /// without unmapping it would sit at the LEFT edge, ~35 pt displaced:
    /// span (479.568, 68, 60.432, 24), 'W' box x 479.568 vs ink x 514.464),
    /// and the union of the char boxes still equals the mapped span box. The
    /// ink-edge half needs pdf_oxide's renderer, so it rides the
    /// `pdf-render-tests` feature; the box-order and union pins hold in every
    /// configuration.
    #[test]
    fn chars_on_a_180_page_run_right_to_left_with_the_first_char_at_the_ink_right_edge() {
        let bytes = tj_wide_pdf("/Rotate 180");
        #[cfg(feature = "pdf-render-tests")]
        let doc = PdfDocument::from_bytes(bytes.clone()).unwrap();
        let page = page_text_chars(bytes.clone(), None, None, "pdf")
            .unwrap()
            .remove(0);
        assert_eq!(page.chars.len(), 4);
        // glyph order runs right-to-left: strictly decreasing x
        for pair in page.chars.windows(2) {
            assert!(
                pair[0].bbox.0 > pair[1].bbox.0,
                "the mirror fix: char boxes descend in x on a 180 page ({} vs {})",
                pair[0].bbox.0,
                pair[1].bbox.0
            );
        }
        // the ink's right edge is in the FIRST char's box ('W'), the left
        // edge in the LAST's ('e') — the per-char pin
        #[cfg(feature = "pdf-render-tests")]
        {
            let dark = |r: u8, g: u8, b: u8| r < 128 && g < 128 && b < 128;
            let (_, ink) = render_ink(&doc, dark);
            let first = &page.chars[0];
            assert!(
                ink.2 <= (first.bbox.0 + first.bbox.2) as f64 + 1.5
                    && ink.2 >= first.bbox.0 as f64 - 1.5,
                "the first char's box ({:?}) must contain the ink's right edge ({})",
                first.bbox,
                ink.2
            );
            let last = page.chars.last().unwrap();
            assert!(
                ink.0 >= last.bbox.0 as f64 - 1.5
                    && ink.0 <= (last.bbox.0 + last.bbox.2) as f64 + 1.5,
                "the last char's box ({:?}) must contain the ink's left edge ({})",
                last.bbox,
                ink.0
            );
        }
        // the union law survives: the union of the char boxes == the
        // mapped span box (page_layout's)
        let layout = page_layout(bytes, None, None, "pdf").unwrap().remove(0);
        let span_box = layout.spans[0].bbox;
        assert_box_near(
            char_union(&page.chars),
            span_box,
            0.01,
            "the union law on the 180 page",
        );
        // and every char is the prefix-sum arm (the stamping skips 180
        // wholesale — the skip set coincides with the mapped set)
        assert!(page.chars.iter().all(|c| !c.x_measured));
    }

    /// The mapped arm at the quarter angles (the 180 pin's sibling): a
    /// rotated-content run on a `/Rotate 90`/`270` page is engine-premapped
    /// (`page_rotation_applied == rotation`), so its chars ride the unmap →
    /// `to_chars` → forward-map path. Pinned against `page_layout`'s own
    /// unmap → forward path for the same run: the char boxes tile ONE
    /// advance-axis strip (one font-size wide perpendicular, contiguous
    /// along the advance) whose union IS the span box `page_layout`
    /// declares. Skipping the unmap breaks both halves — measured at 90°,
    /// the boxes land 36 pt off and twice as wide (x 263.976, w 48.024
    /// instead of x 300.0, w 24.0). The render is NOT the oracle here: a
    /// rotated-content run's declared box is the documented flattened-box
    /// mismatch, pinned as deliberately wrong against the ink by
    /// `the_oracle_pins_the_sideways_run_s_documented_mismatch`, so the
    /// cross-surface union law is this arm's honest check.
    #[test]
    fn chars_a_rotated_run_on_a_quarter_angle_page_unmaps_onto_the_span_box() {
        let sideways = "BT /F1 24 Tf 0 1 -1 0 300 300 Tm (Side) Tj ET";
        for rotation in [90, 270] {
            let bytes = layout_pdf(sideways, &format!("/Rotate {rotation}"));
            let doc = PdfDocument::from_bytes(bytes.clone()).unwrap();
            let page = page_text_chars_bytes(&doc).remove(0);
            assert_eq!(
                page.chars.iter().map(|c| c.ch).collect::<String>(),
                "Side",
                "rotation {rotation}"
            );
            // a mapped span is never stamped: its chars are the prefix-sum arm
            assert!(
                page.chars.iter().all(|c| !c.x_measured),
                "rotation {rotation}: a mapped span's chars are the prefix-sum arm"
            );
            // the boxes tile one strip: a shared perpendicular origin and
            // extent (the font size), contiguous along the advance axis
            for pair in page.chars.windows(2) {
                let (first, next) = (pair[0].bbox, pair[1].bbox);
                assert!(
                    near(first.0, next.0, 0.001) && near(first.2, next.2, 0.001),
                    "rotation {rotation}: one strip, {first:?} then {next:?}"
                );
                assert!(
                    near(first.1 + first.3, next.1, 0.001) || near(next.1 + next.3, first.1, 0.001),
                    "rotation {rotation}: contiguous advances, {first:?} then {next:?}"
                );
            }
            // the union law: the strip IS the span box page_layout declares
            // for the same run (its own unmap → forward path)
            let layout = page_layout(bytes, None, None, "pdf").unwrap().remove(0);
            assert_box_near(
                char_union(&page.chars),
                layout.spans[0].bbox,
                0.01,
                &format!("rotation {rotation}: the union law on a mapped run"),
            );
        }
    }

    /// WMode-1 pin: every char carries `wmode: 1`, `x_measured: false`
    /// (the offsets empty, the widths `[-24, -24]`), and the boxes are the
    /// normalized flattened shape — 'A' (276, 700, 24, 24), 'B' (252, 700,
    /// 24, 24): positive widths, displaced one advance LEFT of their
    /// origins, stacked along x — NOT "negative widths preserved"
    /// (`Rect::new` makes that impossible). The divergence from the true
    /// vertical ink column at (300, 652, 24, 72) is pinned too: an engine
    /// bump that starts flattening honestly must update the documented
    /// caveat instead of flipping a green test.
    #[test]
    fn chars_wmode1_carries_the_flattened_fiction_flagged() {
        let bytes = wmode1_pdf("BT /F1 24 Tf 300 700 Td <00410042> Tj ET", "", false);
        let page = page_text_chars(bytes, None, None, "pdf").unwrap().remove(0);
        assert_eq!(page.chars.len(), 2);
        let a = &page.chars[0];
        let b = &page.chars[1];
        assert_eq!((a.ch, b.ch), ('A', 'B'));
        assert_eq!((a.wmode, b.wmode), (1, 1), "the load-bearing honesty flag");
        assert!(
            !a.x_measured && !b.x_measured,
            "the offsets are empty (measured)"
        );
        assert_box_near(a.bbox, (276.0, 700.0, 24.0, 24.0), 0.001, "the 'A' fiction");
        assert_box_near(b.bbox, (252.0, 700.0, 24.0, 24.0), 0.001, "the 'B' fiction");
        // the divergence from the truth: the true ink column (300, 652,
        // 24, 72) — no char box may contain it (an engine bump that
        // starts flattening honestly flips this pin and re-opens the
        // caveat)
        for c in &page.chars {
            let (bx, by, bw, bh) = c.bbox;
            let ink_inside = 300.0 >= bx - 0.5
                && 652.0 >= by - 0.5
                && 300.0 + 24.0 <= bx + bw + 0.5
                && 652.0 + 72.0 <= by + bh + 0.5;
            assert!(
                !ink_inside,
                "the wmode-1 fiction must stay visible: the char box ({bx},{by},{bw},{bh}) \
                 must not contain the true ink column (300, 652, 24, 72)"
            );
        }
    }

    /// Sub-span grounding pins: the closed form == the general union on
    /// the LTR fixture (a telescoping identity); `[0, len)` == the span's
    /// mapped box on a plain LTR fixture ONLY; a mid-span `[1:3]` against
    /// the hand-computed union; and the wmode-1 case where the closed form
    /// does NOT hold (the general union is the law there).
    #[test]
    fn chars_sub_span_grounding_arithmetic() {
        let bytes = layout_pdf("BT /F1 24 Tf 72 700 Td (Hello) Tj ET", "");
        let page = page_text_chars(bytes.clone(), None, None, "pdf")
            .unwrap()
            .remove(0);
        let chars = &page.chars;

        // union over a range, the general form
        let union = |range: std::ops::Range<usize>| char_union(&chars[range]);
        // closed form == union on the LTR fixture (consecutive boxes)
        let closed_form = |range: std::ops::Range<usize>| {
            let slice = &chars[range];
            (
                slice[0].bbox.0,
                slice[0].bbox.1,
                slice[0].bbox.3,
                slice.iter().map(|c| c.bbox.2).sum::<f32>(),
            )
        };
        for range in [0..1, 1..3, 0..5] {
            let u = union(range.clone());
            let f = closed_form(range.clone());
            assert!(
                near(u.0, f.0, 0.01)
                    && near(u.1, f.1, 0.01)
                    && near(u.2, f.3, 0.01)
                    && near(u.3, f.2, 0.01),
                "{range:?}: the closed form is the union's telescoping: {f:?} vs {u:?}"
            );
        }
        // the mid-span hand golden: chars[1..3] of "Hello" — the union of
        // 'e' and 'l'
        let mid = union(1..3);
        assert_box_near(
            mid,
            (
                chars[1].bbox.0,
                700.0,
                chars[1].bbox.2 + chars[2].bbox.2,
                24.0,
            ),
            0.001,
            "the [1:3] union",
        );
        // [0, len) == the span's own mapped box (plain LTR only)
        let layout = page_layout(bytes, None, None, "pdf").unwrap().remove(0);
        let whole = union(0..5);
        assert_box_near(
            whole,
            layout.spans[0].bbox,
            0.01,
            "the whole-span union == the span's mapped box (LTR)",
        );

        // The wmode-1 case: the closed form does NOT hold — 'A'+'B' stack
        // BACKWARD along x (276 then 252), so the closed form's
        // left-edge-first-x + positive-sum-width answer is wrong; the
        // general union is the law.
        let bytes = wmode1_pdf("BT /F1 24 Tf 300 700 Td <00410042> Tj ET", "", false);
        let page = page_text_chars(bytes, None, None, "pdf").unwrap().remove(0);
        let wchars = &page.chars;
        let w_union = (
            wchars
                .iter()
                .map(|c| c.bbox.0)
                .fold(f32::INFINITY, f32::min),
            wchars
                .iter()
                .map(|c| c.bbox.0 + c.bbox.2)
                .fold(f32::NEG_INFINITY, f32::max),
        );
        let w_closed = (
            wchars[0].bbox.0,
            wchars[0].bbox.0 + wchars.iter().map(|c| c.bbox.2).sum::<f32>(),
        );
        assert!(
            !near(w_union.0, w_closed.0, 0.01) || !near(w_union.1, w_closed.1, 0.01),
            "the closed form must fail on wmode-1: closed {w_closed:?} vs union {w_union:?}"
        );
    }

    /// Empty and selection laws: a content-parse-failure page is
    /// `chars: []` with the geometry intact; a geometry-failure page is
    /// `chars: []` with geometry None (no frame to map into); the crop
    /// never ADDS content beyond the span parse (the chars are the SAME
    /// parse the span surface serves); and the `pages=` selection laws
    /// hold byte-pinned, the encrypted door first.
    #[test]
    fn chars_the_empty_and_selection_laws() {
        // content-parse failure: the engine's empty-on-error law
        let content = stream_object(b"/Filter /FlateDecode", b"\x78\x01\x01broken-flate-body");
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
               /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &content,
        ]);
        let page = page_text_chars(bytes, None, None, "pdf").unwrap().remove(0);
        assert_eq!(page.chars, Vec::new());
        assert!(page.geometry.is_some(), "the geometry stays intact");

        // geometry failure: a degenerate or unreadable MediaBox is
        // undeclarable — chars empty, geometry None
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 0 0] /Contents 4 0 R >>",
            b"<< /Length 32 >>\nstream\nBT /F1 12 Tf 50 50 Td (Hi) Tj ET\nendstream",
        ]);
        let page = page_text_chars(bytes, None, None, "pdf").unwrap().remove(0);
        assert_eq!(page.chars, Vec::new());
        assert_eq!(page.geometry, None);
        let unreadable = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R >>",
        ]);
        let page = page_text_chars(unreadable, None, None, "pdf")
            .unwrap()
            .remove(0);
        assert_eq!(page.chars, Vec::new());
        assert_eq!(page.geometry, None);

        // the chars never exceed the span parse (the crop's 13-vs-6
        // divergence stays on extract_chars' side of the line)
        let bytes = layout_pdf(
            "BT /F1 24 Tf 150 600 Td (Inside) Tj ET\nBT /F1 24 Tf 30 30 Td (Outside) Tj ET",
            "/CropBox [100 100 500 700]",
        );
        let doc = PdfDocument::from_bytes(bytes.clone()).unwrap();
        let raw_chars = doc.extract_chars(0).unwrap();
        let page = page_text_chars(bytes, None, None, "pdf").unwrap().remove(0);
        assert!(
            page.chars.len() < raw_chars.len(),
            "the crop-dropped run is beyond the span parse: {} chars vs {} raw",
            page.chars.len(),
            raw_chars.len()
        );

        // Every selection spelling projects the whole-document output:
        // ascending and unsorted forms, duplicates, and one page.
        let bytes = two_page_pdf("Alpha page text", "Beta page text");
        let whole = page_text_chars(bytes.clone(), None, None, "pdf").unwrap();
        for selection in [&[0, 1][..], &[1, 0], &[0, 0, 1, 1]] {
            assert_eq!(
                page_text_chars(bytes.clone(), Some(selection), None, "pdf").unwrap(),
                whole,
                "selection {selection:?}"
            );
        }
        assert_eq!(
            page_text_chars(bytes.clone(), Some(&[1]), None, "pdf").unwrap(),
            vec![whole[1].clone()]
        );
        let empty = page_text_chars(bytes.clone(), Some(&[]), None, "pdf").unwrap_err();
        assert_eq!(
            empty.to_string(),
            "pages= selected no pages: pass None for the whole document"
        );
        let out_of_range = page_text_chars(bytes, Some(&[9]), None, "pdf").unwrap_err();
        assert_eq!(
            out_of_range.to_string(),
            "page index 9 is out of range for a 2-page document (pages= is 0-based)"
        );
        // the encrypted door: fail closed, before any content walk
        let locked = encrypted_pdf("torque", "owner-pw");
        assert!(matches!(
            page_text_chars(locked, None, None, "pdf"),
            Err(PagesError::Pdf(PdfError::EncryptedPdf))
        ));
    }

    /// Stamping skip pin: stamping skips `rotation_degrees != 0` on EVERY
    /// page rotation — a 90°-drawn run on a /Rotate 0 page also comes
    /// back unstamped (`x_measured: false`).
    #[test]
    fn chars_a_rotated_run_on_a_zero_rotation_page_is_unstamped() {
        let bytes = layout_pdf("BT /F1 24 Tf 0 1 -1 0 300 300 Tm (Side) Tj ET", "");
        let page = page_text_chars(bytes, None, None, "pdf").unwrap().remove(0);
        assert_eq!(page.chars.len(), 4);
        assert!(page.chars.iter().all(|c| !c.x_measured), "R15: not stamped");
        assert!(page.chars.iter().all(|c| c.wmode == 0));
    }

    /// Measured-flag mirrored-predicate law: a stamped span whose offsets
    /// do NOT fit its bbox degrades to the prefix-sum arm and must be
    /// REPORTED as unmeasured — the flag mirrors `to_chars`'s gate
    /// (`len == count && finite && within bbox ± 0.5`), never
    /// `!offsets.is_empty()`. Real fixture spans carry in-box offsets, so
    /// the gate's FIT half is pinned against a synthetic span: a span whose
    /// offsets cover every glyph but fall outside the box is the degraded
    /// shape.
    #[test]
    fn chars_the_measured_flag_mirrors_the_gate_not_emptiness() {
        // A real span, then synthetic offsets covering both glyphs but
        // the second outside the box (the degraded shape to_chars itself
        // refuses).
        let bytes = layout_pdf("BT /F1 24 Tf 72 700 Td (Hi) Tj ET", "");
        let doc = PdfDocument::from_bytes(bytes).unwrap();
        let mut span = doc.extract_spans(0).unwrap().remove(0);
        span.char_x_offsets = vec![span.bbox.x, span.bbox.x + span.bbox.width + 5.0];
        assert!(
            !span_x_measured(&span),
            "the fit half: an offset outside bbox ± 0.5 degrades the arm"
        );
        // and the same offsets INSIDE the box light it up
        span.char_x_offsets = vec![span.bbox.x, span.bbox.x + 10.0];
        assert!(span_x_measured(&span), "the covered arm");
        // the length half: one offset short is unmeasured
        span.char_x_offsets = vec![span.bbox.x];
        assert!(!span_x_measured(&span));
        // a non-finite offset is unmeasured
        span.char_x_offsets = vec![span.bbox.x, f32::NAN];
        assert!(!span_x_measured(&span));
    }

    /// Helper: build a valid PDF 1.7 document whose `/Root` catalog lives inside
    /// an object stream (object 3), parameterized over the `/Type` spelling,
    /// `/Filter` spelling, dictionary-to-`stream` separator, and compression
    /// layer count.
    fn custom_objstm_pdf(
        catalog_body: &[u8],
        type_bytes: &[u8],
        filter_bytes: Option<&[u8]>,
        separator: &[u8],
        flate_layers: usize,
    ) -> Vec<u8> {
        let pairs = b"1 0\n";
        let mut payload = Vec::with_capacity(pairs.len() + catalog_body.len());
        payload.extend_from_slice(pairs);
        payload.extend_from_slice(catalog_body);
        for _ in 0..flate_layers {
            payload = zlib_flow(&payload);
        }

        let mut out = b"%PDF-1.7\n".to_vec();
        let off2 = out.len();
        out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n");
        let off3 = out.len();
        out.extend_from_slice(b"3 0 obj\n<< /Type ");
        out.extend_from_slice(type_bytes);
        out.extend_from_slice(format!(" /N 1 /First {}", pairs.len()).as_bytes());
        if let Some(filter) = filter_bytes {
            out.extend_from_slice(b" /Filter ");
            out.extend_from_slice(filter);
        }
        out.extend_from_slice(format!(" /Length {}", payload.len()).as_bytes());
        out.extend_from_slice(separator);
        out.extend_from_slice(&payload);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        let row = |kind: u8, a: usize, b: u16| -> [u8; 7] {
            let a = (a as u32).to_be_bytes();
            let b = b.to_be_bytes();
            [kind, a[0], a[1], a[2], a[3], b[0], b[1]]
        };
        let xref_at = out.len();
        let mut rows = Vec::new();
        rows.extend_from_slice(&row(0, 0, 65535));
        rows.extend_from_slice(&row(2, 3, 0));
        rows.extend_from_slice(&row(1, off2, 0));
        rows.extend_from_slice(&row(1, off3, 0));
        rows.extend_from_slice(&row(1, xref_at, 0));
        let xref_data = zlib_flow(&rows);

        out.extend_from_slice(
            format!(
                "4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 2] /Root 1 0 R \
                 /Filter /FlateDecode /Length {} >>\nstream\n",
                xref_data.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&xref_data);
        out.extend_from_slice(
            format!("\nendstream\nendobj\nstartxref\n{xref_at}\n%%EOF\n").as_bytes(),
        );
        out
    }

    #[test]
    fn prescan_decodes_hex_name_escapes_comments_and_chained_flate_filters() {
        let mut bomb = b"<< /Type /Catalog /X ".to_vec();
        bomb.extend_from_slice(&b"[".repeat(200));
        bomb.extend_from_slice(&b"]".repeat(200));
        bomb.extend_from_slice(b" >>");

        // Escaped /ObjStm type name.
        let escaped_type = custom_objstm_pdf(
            &bomb,
            b"/Obj#53tm",
            Some(b"/FlateDecode"),
            b" >>\nstream\n",
            1,
        );
        assert!(scan_document(&escaped_type).is_err());

        // Escaped /FlateDecode and /Fl filter names.
        for filter in [
            &b"/Flate#44ecode"[..],
            &b"/F#6c"[..],
            &b"/flate#64ecode"[..],
        ] {
            let doc = custom_objstm_pdf(&bomb, b"/ObjStm", Some(filter), b" >>\nstream\n", 1);
            assert!(
                scan_document(&doc).is_err(),
                "escaped filter {:?} must be inflated and rejected",
                std::str::from_utf8(filter)
            );
        }

        // Comment between `>>` and `stream`.
        let commented = custom_objstm_pdf(
            &bomb,
            b"/ObjStm",
            Some(b"/FlateDecode"),
            b" >> %comment\nstream\n",
            1,
        );
        assert!(scan_document(&commented).is_err());

        // Repeated/chained FlateDecode filters (2 layers).
        let double_flate = custom_objstm_pdf(
            &bomb,
            b"/ObjStm",
            Some(b"[/FlateDecode /FlateDecode]"),
            b" >>\nstream\n",
            2,
        );
        assert!(scan_document(&double_flate).is_err());

        // Mixed abbreviation + escaped filter chain.
        let mixed_chain = custom_objstm_pdf(
            &bomb,
            b"/Obj#53tm",
            Some(b"[/F#6c /Flate#44ecode]"),
            b" >> %c\r\nstream\n",
            2,
        );
        assert!(scan_document(&mixed_chain).is_err());

        // Escaped undecodable filters fail closed naming the canonical filter.
        for (filter, expected) in [
            (&b"/ASCII#48exDecode"[..], "ASCIIHexDecode"),
            (&b"/A#48x"[..], "ASCIIHexDecode"),
            (&b"[/FlateDecode /L#5aW]"[..], "LZWDecode"),
        ] {
            let doc = custom_objstm_pdf(&bomb, b"/ObjStm", Some(filter), b" >>\nstream\n", 0);
            let err = scan_document(&doc).unwrap_err().to_string();
            assert!(err.contains(expected), "{err}");
        }

        // Over-long filter chain fails closed before inflating.
        let over_chain = custom_objstm_pdf(
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"/ObjStm",
            Some(b"[/Fl /Fl /Fl /Fl /Fl /Fl /Fl /Fl /Fl]"),
            b" >>\nstream\n",
            0,
        );
        assert!(scan_document(&over_chain).is_err());

        // Benign documents with escaped names, comments before `stream`, and
        // double FlateDecode still open and parse cleanly.
        let benign_catalog = b"<< /Type /Catalog /Pages 2 0 R >>";
        for (ty, flt, sep, layers) in [
            (
                &b"/Obj#53tm"[..],
                &b"/Flate#44ecode"[..],
                &b" >>\nstream\n"[..],
                1,
            ),
            (&b"/ObjStm"[..], &b"/F#6c"[..], &b" >> %ok\nstream\n"[..], 1),
            (
                &b"/ObjStm"[..],
                &b"[/FlateDecode /FlateDecode]"[..],
                &b" >>\nstream\n"[..],
                2,
            ),
        ] {
            let doc = custom_objstm_pdf(benign_catalog, ty, Some(flt), sep, layers);
            assert_eq!(page_count(doc, None).unwrap(), 0);
        }
    }

    /// Helper: build a valid PDF 1.7 document whose `/Root` catalog lives inside
    /// object 3's stream with an optional `/Type` entry and caller-supplied raw
    /// stream payload bytes (allowing malformed Flate payloads and untyped or
    /// non-name-typed object streams).
    fn raw_objstm_pdf(type_entry: Option<&[u8]>, payload: &[u8]) -> Vec<u8> {
        let pairs = b"1 0\n";
        let mut out = b"%PDF-1.7\n".to_vec();
        let off2 = out.len();
        out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n");
        let off3 = out.len();
        out.extend_from_slice(b"3 0 obj\n<< ");
        if let Some(ty) = type_entry {
            out.extend_from_slice(b"/Type ");
            out.extend_from_slice(ty);
            out.push(b' ');
        }
        out.extend_from_slice(format!("/N 1 /First {}", pairs.len()).as_bytes());
        out.extend_from_slice(b" /Filter /FlateDecode");
        out.extend_from_slice(format!(" /Length {}", payload.len()).as_bytes());
        out.extend_from_slice(b" >>\nstream\n");
        out.extend_from_slice(payload);
        out.extend_from_slice(b"\nendstream\nendobj\n");

        let row = |kind: u8, a: usize, b: u16| -> [u8; 7] {
            let a = (a as u32).to_be_bytes();
            let b = b.to_be_bytes();
            [kind, a[0], a[1], a[2], a[3], b[0], b[1]]
        };
        let xref_at = out.len();
        let mut rows = Vec::new();
        rows.extend_from_slice(&row(0, 0, 65535));
        rows.extend_from_slice(&row(2, 3, 0));
        rows.extend_from_slice(&row(1, off2, 0));
        rows.extend_from_slice(&row(1, off3, 0));
        rows.extend_from_slice(&row(1, xref_at, 0));
        let xref_data = zlib_flow(&rows);

        out.extend_from_slice(
            format!(
                "4 0 obj\n<< /Type /XRef /Size 5 /W [1 4 2] /Root 1 0 R \
                 /Filter /FlateDecode /Length {} >>\nstream\n",
                xref_data.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(&xref_data);
        out.extend_from_slice(
            format!("\nendstream\nendobj\nstartxref\n{xref_at}\n%%EOF\n").as_bytes(),
        );
        out
    }

    #[test]
    fn prescan_catches_string_typed_untyped_and_undecodable_flate_object_streams() {
        // Catalog body with 200 nested arrays (above MAX_OBJECT_NESTING = 100)
        // plus a `/M (BT)` marker so pdf_oxide's brute-force deflate recovery
        // would accept a junk-prefixed stream if the pre-scan failed open.
        let mut bomb_catalog = b"1 0\n<< /Type /Catalog /Pages 2 0 R /M (BT) /X ".to_vec();
        bomb_catalog.extend_from_slice(&b"[".repeat(200));
        bomb_catalog.extend_from_slice(&b"]".repeat(200));
        bomb_catalog.extend_from_slice(b" >>");
        let compressed_bomb = zlib_flow(&bomb_catalog);

        // Control: standard `/Type /ObjStm` is refused.
        let typed = raw_objstm_pdf(Some(b"/ObjStm"), &compressed_bomb);
        assert!(
            page_count(typed, None).is_err(),
            "typed /ObjStm nesting bomb must be refused"
        );

        // String-typed `/Type (ObjStm)`: pdf_oxide only checks `/Type` when
        // `as_name()` succeeds, so the pre-scan must still inflate and refuse.
        let string_typed = raw_objstm_pdf(Some(b"(ObjStm)"), &compressed_bomb);
        assert!(
            page_count(string_typed, None).is_err(),
            "string-typed /Type (ObjStm) nesting bomb must be refused"
        );

        // Untyped object stream (absent `/Type`, carrying `/N` and `/First`):
        // pdf_oxide parses it as an object stream, so the pre-scan must too.
        let untyped = raw_objstm_pdf(None, &compressed_bomb);
        assert!(
            page_count(untyped, None).is_err(),
            "untyped /N + /First object stream nesting bomb must be refused"
        );

        // Undecodable Flate payloads must fail closed rather than returning an
        // empty buffer and skipping the nesting scan:
        // 1) Three junk prefix bytes before raw deflate data (recoverable by
        //    pdf_oxide's brute-force offset scan).
        let mut prefixed = vec![0u8, 0, 0];
        prefixed.extend_from_slice(&compressed_bomb[2..]);
        let junk_prefixed = raw_objstm_pdf(Some(b"/ObjStm"), &prefixed);
        assert!(
            page_count(junk_prefixed, None).is_err(),
            "3-byte-prefixed Flate object stream must fail closed"
        );

        // 2) Corrupt zlib compression-method nibble (recoverable by pdf_oxide's
        //    header-byte correction strategy).
        let mut bad_header = compressed_bomb.clone();
        bad_header[0] = (bad_header[0] & 0xF0) | 0x07;
        let header_corrupt = raw_objstm_pdf(Some(b"/ObjStm"), &bad_header);
        assert!(
            page_count(header_corrupt, None).is_err(),
            "corrupt-header Flate object stream must fail closed"
        );

        // Benign controls: valid untyped and string-typed object streams still
        // scan and parse cleanly, and a non-object stream carrying only `/N`
        // (such as an ICCBased color profile) is not misclassified as an ObjStm.
        let benign_payload = zlib_flow(b"1 0\n<< /Type /Catalog /Pages 2 0 R >>");
        assert_eq!(
            page_count(raw_objstm_pdf(None, &benign_payload), None).unwrap(),
            0
        );
        assert_eq!(
            page_count(raw_objstm_pdf(Some(b"(ObjStm)"), &benign_payload), None).unwrap(),
            0
        );

        let icc_like = stream_object(
            b"/N 3 /Alternate /DeviceRGB /Filter /FlateDecode",
            b"not-zlib",
        );
        scan_document(&icc_like).unwrap();
    }

    #[test]
    fn prescan_honors_stream_length_for_literal_endstream_and_fake_markers() {
        // Valid content stream containing literal `endstream` followed by 200 `[`
        // bytes and a fake ObjStm marker: honoring `/Length` skips the whole
        // payload cleanly, so extraction succeeds with no false rejection and no
        // fake-stream inflation.
        let mut content = b"BT /F1 12 Tf 50 700 Td (Hello world) Tj ET\nendstream".to_vec();
        content.extend_from_slice(&b"[".repeat(200));
        content.extend_from_slice(
            b"\n10 0 obj\n<< /Type /ObjStm /Filter /ASCIIHexDecode /Length 4 >>\nstream\nAAAA\nendstream\n",
        );
        let stream_obj = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        let mut full_stream = stream_obj;
        full_stream.extend_from_slice(&content);
        full_stream.extend_from_slice(b"\nendstream");

        let pdf = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
               /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &full_stream,
        ]);
        let extracted = extract(pdf, None).unwrap();
        assert_eq!(extracted.pages, vec!["Hello world".to_string()]);
        assert!(extracted.markdown.contains("Hello world"));
    }

    #[test]
    fn prescan_falls_back_to_endstream_when_length_overruns_the_payload() {
        // A malformed stream can declare bytes beyond its real terminator.
        // The scan must recover at `endstream`, not trust that length and
        // skip the nested object that follows it.
        let payload = b"BT /F1 12 Tf 50 700 Td (Hello world) Tj ET";
        let nested = format!(
            "{}{}",
            "[".repeat(MAX_OBJECT_NESTING + 1),
            "]".repeat(MAX_OBJECT_NESTING + 1)
        );
        let declared_length = payload.len() + b"\nendstream\n".len() + nested.len();
        let mut pdf =
            format!("%PDF-1.7\n1 0 obj\n<< /Length {declared_length} >>\nstream\n").into_bytes();
        pdf.extend_from_slice(payload);
        pdf.extend_from_slice(b"\nendstream\n");
        pdf.extend_from_slice(nested.as_bytes());
        pdf.extend_from_slice(b"\nendobj\n%%EOF");

        let err = scan_document(&pdf).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string().contains("nests arrays/dictionaries"),
            "{err}"
        );
    }

    #[test]
    fn prescan_falls_back_to_endstream_when_length_is_indirect() {
        // An indirect `/Length` is unresolvable to the byte walk, so the stream
        // extent comes from `endstream`; the engine resolves the reference, so
        // a document using one still opens and extracts.
        let content = b"BT /F1 12 Tf 50 700 Td (Indirect length) Tj ET";
        let mut stream = b"<< /Length 6 0 R >>\nstream\n".to_vec();
        stream.extend_from_slice(content);
        stream.extend_from_slice(b"\nendstream");
        let length_object = content.len().to_string().into_bytes();
        let pdf = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
               /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &stream,
            &length_object,
        ]);

        scan_document(&pdf).unwrap();
        assert_eq!(
            extract(pdf, None).unwrap().pages,
            vec!["Indirect length".to_string()]
        );
    }

    #[test]
    fn prescan_enforces_cumulative_inflation_and_stream_count_budgets() {
        let compressed = zlib_flow(&vec![b' '; 4096]);
        let mut doc = b"%PDF-1.7\n".to_vec();
        for idx in 1..=4 {
            doc.extend_from_slice(
                format!(
                    "{idx} 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /Length {} >>\nstream\n",
                    compressed.len()
                )
                .as_bytes(),
            );
            doc.extend_from_slice(&compressed);
            doc.extend_from_slice(b"\nendstream\nendobj\n");
        }

        // Tight total inflated-byte budget: 3 streams fit (12 KiB), 4th exceeds 14 KiB.
        let mut byte_budget = ScanBudget {
            inflated_bytes_remaining: 14_000,
            streams_remaining: 100,
        };
        let err = scan_walk(&doc, Some(&mut byte_budget)).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");

        // Tight stream-count budget: 3 allowed, 4th refused before inflation.
        let mut count_budget = ScanBudget {
            inflated_bytes_remaining: MAX_INFLATED_BYTES,
            streams_remaining: 3,
        };
        let err = scan_walk(&doc, Some(&mut count_budget)).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");

        // Sufficient budget succeeds.
        let mut ok_budget = ScanBudget {
            inflated_bytes_remaining: 32_768,
            streams_remaining: 4,
        };
        scan_walk(&doc, Some(&mut ok_budget)).unwrap();
    }

    #[test]
    fn malformed_cyclic_and_duplicate_page_trees_fail_consistently_across_all_surfaces() {
        let cyclic_self = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [2 0 R] /Count 1 >>",
        ]);
        let cyclic_two_hop = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Pages /Kids [2 0 R] /Count 1 >>",
        ]);
        let duplicate_two = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 3 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let duplicate_many = {
            let kids = vec!["3 0 R"; 10_000].join(" ");
            let pages_node = format!("<< /Type /Pages /Kids [{kids}] /Count 10000 >>");
            objects_pdf(&[
                b"<< /Type /Catalog /Pages 2 0 R >>",
                pages_node.as_bytes(),
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            ])
        };

        for (label, pdf) in [
            ("self-cycle", cyclic_self),
            ("two-hop-cycle", cyclic_two_hop),
            ("duplicate-two", duplicate_two),
            ("duplicate-10k", duplicate_many),
        ] {
            assert!(
                page_count(pdf.clone(), None).is_err(),
                "{label}: page_count"
            );
            assert!(extract(pdf.clone(), None).is_err(), "{label}: extract");
            assert!(classify(pdf.clone(), None).is_err(), "{label}: classify");
            assert!(
                page_labels(pdf.clone(), None).is_err(),
                "{label}: page_labels"
            );
            assert!(security(pdf.clone(), None).is_err(), "{label}: security");
            assert!(
                page_geometry(pdf.clone(), None).is_err(),
                "{label}: page_geometry"
            );
            assert!(
                page_layout(pdf.clone(), None, None, "pdf").is_err(),
                "{label}: page_layout"
            );
            assert!(
                page_tables(pdf.clone(), None, None, "pdf").is_err(),
                "{label}: page_tables"
            );
            assert!(
                page_images(pdf.clone(), None, None, "pdf", ImageDecode::None, None).is_err(),
                "{label}: page_images"
            );
            assert!(
                page_text_chars(pdf.clone(), None, None, "pdf").is_err(),
                "{label}: page_text_chars"
            );
            assert!(link_uris(pdf.clone(), None).is_err(), "{label}: link_uris");
            assert!(
                markdown_pages(pdf.clone(), None, None).is_err(),
                "{label}: markdown_pages"
            );
            assert!(
                page_markdown(pdf.clone(), None, None).is_err(),
                "{label}: page_markdown"
            );
            assert!(page_text(pdf, None, None).is_err(), "{label}: page_text");
        }
    }

    #[test]
    fn page_tree_depth_and_max_pages_caps_are_enforced() {
        // 5 distinct pages: accepted at limit 5, refused at limit 4.
        let five_pages = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R 6 0 R 7 0 R] /Count 5 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let doc = PdfDocument::from_bytes(five_pages).unwrap();
        validate_page_tree(&doc, 5).unwrap();
        assert_eq!(checked_page_count(&doc, 5).unwrap(), 5);
        let err = validate_page_tree(&doc, 4).unwrap_err().to_string();
        assert!(err.contains("max_pages"), "{err}");
        let err = checked_page_count(&doc, 4).unwrap_err().to_string();
        assert!(err.contains("max_pages"), "{err}");

        // Over-deep `/Pages` chain (> MAX_PAGE_TREE_DEPTH = 50): refused.
        let mut objs: Vec<Vec<u8>> = vec![b"<< /Type /Catalog /Pages 2 0 R >>".to_vec()];
        let depth = MAX_PAGE_TREE_DEPTH + 2;
        for idx in 0..depth {
            let next = idx + 3;
            objs.push(format!("<< /Type /Pages /Kids [{next} 0 R] /Count 1 >>").into_bytes());
        }
        objs.push(b"<< /Type /Page /MediaBox [0 0 612 792] >>".to_vec());
        let refs: Vec<&[u8]> = objs.iter().map(Vec::as_slice).collect();
        let deep_pdf = objects_pdf(&refs);
        assert!(page_count(deep_pdf, None).is_err());
    }

    /// A float signal the engine computed: compared with a tolerance so the
    /// assertion states the derived value, not a bit pattern.
    fn assert_ratio(actual: Option<f32>, expected: f32, label: &str) {
        let actual = actual.unwrap_or_else(|| panic!("{label}: expected {expected}, got None"));
        assert!(
            (actual - expected).abs() < 1e-6,
            "{label}: expected {expected}, got {actual}"
        );
    }

    /// Every signal and evidence field except the verdict itself: what the
    /// invisible-text policy must leave untouched.
    fn assert_signals_unchanged(left: &PageClassification, right: &PageClassification) {
        assert_eq!(left.page_index, right.page_index);
        assert_eq!(left.text_char_count, right.text_char_count);
        assert_eq!(left.text_area_ratio, right.text_area_ratio);
        assert_eq!(left.image_area_ratio, right.image_area_ratio);
        assert_eq!(left.invisible_text_ratio, right.invisible_text_ratio);
        assert_eq!(left.garbled_ratio, right.garbled_ratio);
        assert_eq!(left.vector_path_count, right.vector_path_count);
        assert_eq!(left.fragmented_word_ratio, right.fragmented_word_ratio);
        assert_eq!(
            left.consecutive_repeat_ratio,
            right.consecutive_repeat_ratio
        );
        assert_eq!(left.mean_word_length, right.mean_word_length);
        assert_eq!(left.run_together_ratio, right.run_together_ratio);
        assert_eq!(left.columns, right.columns);
    }

    /// A well-extracted born-digital page: the four evidence fields describe
    /// the page's words and nothing else.
    #[test]
    fn classify_reports_word_shape_evidence_for_a_born_digital_page() {
        let body = "quarterly engineering report classification documentation review \
                    analysis summary of the born digital page body text";
        let classification = classify(pages_pdf(&[SamplePage::Text(body)]), None).unwrap();
        let page = &classification.pages[0];
        assert_eq!(page.kind, PageKind::TextLayer);
        assert_eq!(page.garbled_ratio, 0.0);
        // One two-scalar word ("of") out of fifteen.
        assert_ratio(page.fragmented_word_ratio, 1.0 / 15.0, "fragmented");
        assert_ratio(page.consecutive_repeat_ratio, 0.0, "repeated");
        // 102 alphabetic scalars over fifteen words.
        assert_ratio(page.mean_word_length, 102.0 / 15.0, "mean word length");
        assert_ratio(page.run_together_ratio, 0.0, "run together");
    }

    #[test]
    fn classify_reports_fragmented_and_repeated_word_evidence() {
        // A clean body plus a run of one-glyph words: the broken-CMap shape.
        let fragmented_body = "quarterly engineering report classification documentation \
                               review analysis summary of the born digital page body text \
                               a b c d e f g h i j k l";
        let classification =
            classify(pages_pdf(&[SamplePage::Text(fragmented_body)]), None).unwrap();
        let page = &classification.pages[0];
        assert_eq!(page.kind, PageKind::TextLayer);
        // Twenty-seven words, thirteen of them two scalars or fewer.
        assert_ratio(page.fragmented_word_ratio, 13.0 / 27.0, "fragmented");

        // The same word over and over: the 2-column scramble shape.
        let repeated_body = "report report report report report report report report";
        let classification = classify(pages_pdf(&[SamplePage::Text(repeated_body)]), None).unwrap();
        let page = &classification.pages[0];
        // Seven of the eight adjacent word pairs repeat.
        assert_ratio(page.consecutive_repeat_ratio, 7.0 / 8.0, "repeated");
        assert_ratio(page.fragmented_word_ratio, 0.0, "fragmented");
    }

    #[test]
    fn classify_keeps_kind_and_garbled_ratio_for_run_together_text() {
        // Two long tokens crossing the 20-scalar threshold among short words:
        // exercises `run_together_ratio` while keeping the engine's own
        // garbled verdict and page kind untouched.
        let body = "Rechtsschutzversicherungsgesellschaften \
                    Donaudampfschifffahrtsgesellschaft the and for with from this";
        let classification = classify(pages_pdf(&[SamplePage::Text(body)]), None).unwrap();
        let page = &classification.pages[0];
        assert_eq!(page.kind, PageKind::TextLayer);
        assert_eq!(page.garbled_ratio, 0.0);
        assert_ratio(page.mean_word_length, 11.75, "mean word length");
        assert_ratio(page.run_together_ratio, 73.0 / 94.0, "run together");
    }

    #[test]
    fn classify_keeps_kind_and_garbled_ratio_for_pua_bullets() {
        // A 159-scalar body with two `U+F0B7` bullets: roughly one percent of
        // the page's glyphs are private-use bullet characters, the shape real
        // Word/OCR-sidecar documents carry.
        let body = "The quarterly engineering report covers the classification of \
                    documentation review analysis and summary text for the whole \
                    production corpus under review today";
        let classification = classify(pua_bullet_pdf(body, 2), None).unwrap();
        let page = &classification.pages[0];
        assert_eq!(page.kind, PageKind::TextLayer);
        assert!(
            (0.005..0.02).contains(&page.garbled_ratio),
            "two bullets over a {} scalar body stay a small garbled ratio: got {}",
            page.text_char_count,
            page.garbled_ratio
        );
        // A lone `U+F0B7` glyph is a one-scalar token to the engine, so the
        // passed-through fragmented ratio counts it; the eligibility rules here
        // do not, because a private-use glyph is not alphabetic.
        let without_bullets = classify(pua_bullet_pdf(body, 0), None).unwrap();
        let clean = &without_bullets.pages[0];
        assert_eq!(clean.garbled_ratio, 0.0);
        assert_eq!(page.mean_word_length, clean.mean_word_length);
        assert_ratio(page.run_together_ratio, 0.0, "run together");
    }

    /// A short clean page: few words, no images, no garbled glyphs. The engine
    /// calls such a page a scan because it measures fragmentation without a
    /// word floor; its own quality gate calls the same words clean.
    #[test]
    fn classify_promotes_short_clean_text_the_engine_called_a_scan() {
        let bytes = pages_pdf(&[SamplePage::Text("hi")]);
        let doc = PdfDocument::from_bytes(bytes.clone()).expect("the fixture opens");
        let raw = doc
            .classify_page(0)
            .expect("the engine classifies the fixture");
        assert_eq!(raw.kind, pdf_oxide::extractors::auto::PageKind::Scanned);
        assert_eq!(
            raw.reason,
            pdf_oxide::extractors::auto::ReasonCode::GlyphMappingMissing
        );

        let classification = classify(bytes, None).unwrap();
        let page = &classification.pages[0];
        assert_eq!(page.kind, PageKind::TextLayer);
        assert_eq!(page.reason, ClassifyReason::NativeTextHighConfidence);
        assert_eq!(page.text_char_count, raw.signals.text_glyph_count);
        assert_eq!(page.text_area_ratio, raw.signals.text_area_ratio);
        assert_eq!(page.image_area_ratio, raw.signals.image_area_ratio);
        assert_eq!(page.invisible_text_ratio, raw.signals.invisible_text_ratio);
        assert_eq!(page.garbled_ratio, raw.signals.garbled_ratio);
        assert_eq!(page.vector_path_count, raw.signals.vector_path_count);
        assert_eq!(page.fragmented_word_ratio, None);
        assert_eq!(page.consecutive_repeat_ratio, None);
        assert_eq!(page.mean_word_length, None);
        assert_eq!(page.run_together_ratio, None);
        assert_eq!(page.columns, None);
        assert_eq!(classification.page_kinds, vec![PageKind::TextLayer]);
        assert!(classification.pages_needing_ocr.is_empty());

        // The re-OCR policy runs after the repair and sees no scan: the page
        // carries no image for the sidecar rule to require.
        let reocr = classify_with_options(
            pages_pdf(&[SamplePage::Text("hi")]),
            None,
            ClassifyOptions::new(InvisibleTextPolicy::Reocr),
        )
        .unwrap();
        assert_eq!(reocr.pages[0].kind, PageKind::TextLayer);
        assert_eq!(
            reocr.pages[0].reason,
            ClassifyReason::NativeTextHighConfidence
        );
    }

    #[test]
    fn classify_keeps_short_scans_whose_measurements_argue_for_the_scan() {
        // Eight one-letter words: 15 glyphs, the engine's eight-word floor, so
        // its gate is not enough evidence to call the page clean text.
        let classification = classify(pages_pdf(&[SamplePage::Text("a b c d e f g h")]), None)
            .expect("the fixture classifies");
        let page = &classification.pages[0];
        assert_eq!(page.kind, PageKind::Scanned);
        assert_eq!(page.reason, ClassifyReason::GlyphMappingMissing);
        assert_eq!(classification.pages_needing_ocr, vec![0]);

        // A zero-area raster draw leaves the measured image area at 0.0 yet
        // still sets the page's raster codec, which is the guard that keeps
        // the page on the scan side.
        let image = stream_object(
            b"/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray /BitsPerComponent 8",
            &vec![0u8; 64 * 64],
        );
        let content = stream_object(
            b"",
            b"q 0 0 0 0 cm /Im0 Do Q\nBT /F1 12 Tf 50 400 Td (1) Tj ET",
        );
        let classification = classify(text_and_image_pdf(&[&content], &image), None)
            .expect("the fixture classifies");
        let page = &classification.pages[0];
        assert_eq!(page.image_area_ratio, 0.0);
        assert_eq!(page.kind, PageKind::Scanned);
        assert_eq!(page.reason, ClassifyReason::GlyphMappingMissing);

        // Twenty-four painted paths read as outlined text: the engine's own
        // reason differs, so the repair's first guard never applies.
        let paths: Vec<String> = (0..24)
            .map(|index| format!("{index} 100 m {} 200 l S", index + 20))
            .collect();
        let content = format!("BT /F1 12 Tf 50 400 Td (hi) Tj ET\n{}", paths.join("\n"));
        let classification =
            classify(layout_pdf(&content, ""), None).expect("the fixture classifies");
        let page = &classification.pages[0];
        assert_eq!(page.kind, PageKind::Scanned);
        assert_eq!(page.reason, ClassifyReason::NoTextLayerPresent);
        assert_eq!(page.vector_path_count, 24);
    }

    #[test]
    fn classify_keeps_short_text_over_undecodable_jpx_image_a_scan() {
        // A full-page JPXDecode raster drawn over six short clean words:
        // `extract_images` fails to decode the payload (leaving
        // `image_area_ratio == 0.0` and `codec == None`), yet
        // `page_has_drawn_raster` still sees the painted image handle and keeps
        // the page classified as a scan.
        let content = stream_object(
            b"",
            format!(
                "{}\nBT /F1 12 Tf 50 400 Td (a b c d e f) Tj ET",
                full_page_scan()
            )
            .as_bytes(),
        );
        let bytes = text_and_image_pdf(&[&content], &jpx_image(612, 792));

        let doc = PdfDocument::from_bytes(bytes.clone()).expect("the fixture opens");
        let raw = doc
            .classify_page(0)
            .expect("the engine classifies the fixture");
        assert_eq!(raw.signals.image_area_ratio, 0.0);
        assert_eq!(raw.signals.codec, ImageCodecClass::None);
        assert!(
            page_has_drawn_raster(&doc, 0, &mut DocumentFormGuard::new())
                .expect("the fixture's image handles read")
        );

        let classification = classify(bytes, None).expect("the fixture classifies");
        let page = &classification.pages[0];
        assert_eq!(page.image_area_ratio, 0.0);
        assert_eq!(page.kind, PageKind::Scanned);
        assert_eq!(page.reason, ClassifyReason::GlyphMappingMissing);
        assert_eq!(classification.page_kinds, vec![PageKind::Scanned]);
        assert_eq!(classification.pages_needing_ocr, vec![0]);
    }

    // --- drawn-raster recovery of textless pages --------------------------

    /// A JBIG2 payload no decoder accepts: the same bytes the Python suite
    /// uses, so this fixture exercises the undecodable-codec path with or
    /// without the optional `pdf-render-tests` renderer.
    const JBIG2_JUNK: &[u8] = b"\x00\x00\x00\x01\x30\x00\x01\x00\x00\x00\x13";

    /// An undecodable JBIG2 image XObject, `width` x `height` pixels.
    fn jbig2_image(width: u32, height: u32) -> Vec<u8> {
        stream_object(
            format!(
                "/Type /XObject /Subtype /Image /Width {width} /Height {height} \
                 /ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /JBIG2Decode"
            )
            .as_bytes(),
            JBIG2_JUNK,
        )
    }

    /// An undecodable JPEG 2000 image XObject, `width` x `height` pixels.
    fn jpx_image(width: u32, height: u32) -> Vec<u8> {
        stream_object(
            format!(
                "/Type /XObject /Subtype /Image /Width {width} /Height {height} \
                 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /JPXDecode"
            )
            .as_bytes(),
            &jp2_signature_bytes(),
        )
    }

    /// The `cm` that paints `/Im0` at `(x, y)` across `width` x `height`
    /// user-space points.
    fn placed_image(width: f32, height: f32, x: f32, y: f32) -> String {
        format!("q {width} 0 0 {height} {x} {y} cm /Im0 Do Q")
    }

    /// A full-page scan draw of `/Im0`, the shape a scanned page paints.
    fn full_page_scan() -> String {
        placed_image(612.0, 792.0, 0.0, 0.0)
    }

    /// Classify a one-image fixture, first pinning its upstream precondition:
    /// the engine reported the page `Empty` with no glyphs and no measured
    /// image coverage, and yet the page does paint a raster image.
    fn classify_recovered_scan(bytes: Vec<u8>) -> Classification {
        let doc = PdfDocument::from_bytes(bytes.clone()).expect("the fixture opens");
        let raw = doc
            .classify_page(0)
            .expect("the engine classifies the fixture");
        assert_eq!(
            PageKind::try_from_engine(raw.kind).expect("the engine page kind maps"),
            PageKind::Empty,
            "the fixture must reach the recovery from the engine's empty verdict"
        );
        assert_eq!(
            raw.signals.text_glyph_count, 0,
            "the recovery is only for textless pages"
        );
        assert_eq!(
            raw.signals.image_area_ratio, 0.0,
            "the engine must have measured no image coverage"
        );
        assert!(
            !doc.page_image_handles(0)
                .expect("the fixture's image handles read")
                .is_empty(),
            "the fixture must paint a raster image the engine could not decode"
        );
        classify(bytes, None).expect("the fixture classifies")
    }

    #[test]
    fn textless_pages_whose_scan_codec_cannot_be_decoded_are_recovered_as_scans() {
        for image in [jbig2_image(612, 792), jpx_image(612, 792)] {
            let content = stream_object(b"", full_page_scan().as_bytes());
            let classification = classify_recovered_scan(text_and_image_pdf(&[&content], &image));
            let page = &classification.pages[0];
            assert_eq!(page.kind, PageKind::Scanned);
            assert_eq!(page.reason, ClassifyReason::NoTextLayerPresent);
            // The recovery rewrites the verdict only: the decode-based
            // measurement stays exactly what the engine reported.
            assert_eq!(page.image_area_ratio, 0.0);
            assert_eq!(classification.page_kinds, vec![PageKind::Scanned]);
            assert_eq!(classification.pages_needing_ocr, vec![0]);
        }
    }

    #[test]
    fn drawn_raster_recovery_accepts_cropped_rotated_and_strip_scans() {
        let image = jbig2_image(612, 792);

        // Cropped to its content area: a 500x700 scan on the Letter page.
        let cropped = stream_object(b"", placed_image(500.0, 700.0, 56.0, 46.0).as_bytes());
        let classification = classify_recovered_scan(text_and_image_pdf(&[&cropped], &image));
        assert_eq!(classification.pages[0].kind, PageKind::Scanned);

        // Eight short strips, each its own paint of the same image: no single
        // strip reaches the one-percent floor, so the page is only a scan once
        // the paints are summed.
        let strips_content: Vec<String> = (0..8)
            .map(|strip| placed_image(612.0, 4.0, 0.0, 40.0 * strip as f32))
            .collect();
        let strips = stream_object(b"", strips_content.join("\n").as_bytes());
        let classification = classify_recovered_scan(text_and_image_pdf(&[&strips], &image));
        assert_eq!(classification.pages[0].kind, PageKind::Scanned);

        // A quarter turn: a rotation only swaps the MediaBox sides, so the
        // full-page draw still measures as the whole page.
        let rotated = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im0 4 0 R >> >> \
              /MediaBox [0 0 612 792] /Rotate 90 /Contents 5 0 R >>",
            &image,
            &stream_object(b"", full_page_scan().as_bytes()),
        ]);
        assert_eq!(
            classify_recovered_scan(rotated).pages[0].kind,
            PageKind::Scanned
        );
    }

    fn form_xobject(xobjects: Option<&str>, content: &[u8]) -> Vec<u8> {
        let header = match xobjects {
            Some(entries) => format!(
                "/Type /XObject /Subtype /Form /BBox [0 0 612 792] \
                 /Resources << /XObject << {entries} >> >>"
            ),
            None => "/Type /XObject /Subtype /Form /BBox [0 0 612 792]".to_string(),
        };
        stream_object(header.as_bytes(), content)
    }

    /// Build a one-page Letter PDF where object 4 is the page content stream
    /// and `extra_objects` begin at object 5.
    fn single_page_xobject_pdf(
        page_xobjects: Option<&str>,
        page_content: &[u8],
        extra_objects: &[&[u8]],
    ) -> Vec<u8> {
        let resources = page_xobjects
            .map(|entries| format!(" /Resources << /XObject << {entries} >> >>"))
            .unwrap_or_default();
        let page_dict = format!(
            "<< /Type /Page /Parent 2 0 R{resources} /MediaBox [0 0 612 792] /Contents 4 0 R >>"
        );
        let content_obj = stream_object(b"", page_content);
        let mut refs: Vec<&[u8]> = Vec::with_capacity(4 + extra_objects.len());
        refs.push(b"<< /Type /Catalog /Pages 2 0 R >>");
        refs.push(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
        refs.push(page_dict.as_bytes());
        refs.push(&content_obj);
        refs.extend_from_slice(extra_objects);
        objects_pdf(&refs)
    }

    /// Decodable 8x8 DeviceRGB image at the engine's 8x8 extraction floor so
    /// `extract_images` keeps one image per expansion visit.
    fn tiny_decodable_rgb_image() -> Vec<u8> {
        stream_object(
            b"/Type /XObject /Subtype /Image /Width 8 /Height 8 \
              /ColorSpace /DeviceRGB /BitsPerComponent 8",
            &[0u8; 8 * 8 * 3],
        )
    }

    #[test]
    fn drawn_raster_recovery_reads_inline_images_and_form_xobjects() {
        // An inline image paints through the CTM like any other, so a
        // full-page inline JPX scan is the same recovery.
        let inline = single_page_xobject_pdf(
            None,
            b"q 612 0 0 792 0 0 cm\nBI /W 612 /H 792 /CS /G /BPC 1 /F /JPXDecode ID\n\
              junk-not-a-codestream\nEI\nQ",
            &[],
        );
        assert_eq!(
            classify_recovered_scan(inline).pages[0].kind,
            PageKind::Scanned
        );

        // A Form XObject wrapping the JBIG2 scan: the image handle is reached
        // through the form's own resources and its composed CTM.
        let form = form_xobject(Some("/Im0 6 0 R"), full_page_scan().as_bytes());
        let scan_image = jbig2_image(612, 792);
        let wrapped =
            single_page_xobject_pdf(Some("/Fm0 5 0 R"), b"/Fm0 Do", &[&form, &scan_image]);
        assert_eq!(
            classify_recovered_scan(wrapped).pages[0].kind,
            PageKind::Scanned
        );
    }

    #[test]
    fn a_decoded_logo_stays_empty_alone_and_recovers_beside_a_scan() {
        // A decodable 32x32 raster covers 0.17% of the Letter page, under the
        // engine's one-percent empty-page floor: the page reads `Empty` even
        // though the engine measured the image and its codec.
        let logo = stream_object(
            b"/Type /XObject /Subtype /Image /Width 32 /Height 32 \
              /ColorSpace /DeviceGray /BitsPerComponent 8",
            &[0u8; 32 * 32],
        );
        let logo_only = stream_object(b"", placed_image(32.0, 32.0, 40.0, 40.0).as_bytes());
        let classification = classify(text_and_image_pdf(&[&logo_only], &logo), None)
            .expect("the fixture classifies");
        let page = &classification.pages[0];
        assert_eq!(page.kind, PageKind::Empty);
        assert_eq!(page.reason, ClassifyReason::Empty);
        assert!(
            page.image_area_ratio > 0.0 && page.image_area_ratio < 0.01,
            "a 32x32 logo is measured but under the empty-page floor: got {}",
            page.image_area_ratio
        );

        // The same logo beside a full-page JBIG2 scan wrapped in a Form
        // XObject: the materialised image pass does not reach the form, so the
        // only measured image is the sub-one-percent logo and the engine calls
        // the page `Empty`. The recovery sums every drawn box it can read,
        // through forms as well as page-level draws, so the mixture measures
        // as the page-filling scan it is.
        let scan_image = jbig2_image(612, 792);
        let form = form_xobject(Some("/Im0 6 0 R"), full_page_scan().as_bytes());
        let mixed_content = format!("{}\n/Fm0 Do", placed_image(32.0, 32.0, 40.0, 40.0));
        let mixed = single_page_xobject_pdf(
            Some("/Im0 5 0 R /Fm0 7 0 R"),
            mixed_content.as_bytes(),
            &[&logo, &scan_image, &form],
        );
        let doc = PdfDocument::from_bytes(mixed.clone()).expect("the fixture opens");
        let raw = doc
            .classify_page(0)
            .expect("the engine classifies the fixture");
        assert_eq!(
            PageKind::try_from_engine(raw.kind).unwrap(),
            PageKind::Empty,
            "the mixture must reach the recovery as an engine empty page"
        );
        assert!(raw.signals.image_area_ratio > 0.0);
        assert_ne!(raw.signals.codec, ImageCodecClass::None);
        let classification = classify(mixed, None).expect("the fixture classifies");
        assert_eq!(classification.pages[0].kind, PageKind::Scanned);
        assert_eq!(
            classification.pages[0].reason,
            ClassifyReason::NoTextLayerPresent
        );
        assert_eq!(classification.pages_needing_ocr, vec![0]);
    }

    #[test]
    fn genuine_blanks_and_sub_threshold_draws_stay_empty() {
        // No content stream at all: a blank page with nothing to measure.
        let no_contents = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let blank = classify(no_contents, None).expect("the fixture classifies");
        assert_eq!(blank.pages[0].kind, PageKind::Empty);

        // An image the page carries but never paints.
        let unused = text_and_image_pdf(&[&stream_object(b"", b"")], &jbig2_image(612, 792));
        let unused = classify(unused, None).expect("the fixture classifies");
        assert_eq!(unused.pages[0].kind, PageKind::Empty);

        // Draws the recovery deliberately ignores, each with the page left as
        // the engine reported it.
        let controls: [(&str, Vec<u8>, Vec<u8>); 5] = [
            (
                "a 1x1 stretched background fill",
                jbig2_image(1, 1),
                stream_object(b"", full_page_scan().as_bytes()),
            ),
            (
                "a one-pixel-wide gradient strip",
                jbig2_image(1, 792),
                stream_object(b"", full_page_scan().as_bytes()),
            ),
            (
                "a one-point tracker",
                jbig2_image(100, 100),
                stream_object(b"", placed_image(1.0, 1.0, 20.0, 20.0).as_bytes()),
            ),
            (
                "a zero-CTM draw",
                jbig2_image(612, 792),
                stream_object(b"", b"q 0 0 0 0 cm /Im0 Do Q"),
            ),
            (
                "a draw entirely off the MediaBox",
                jbig2_image(612, 792),
                stream_object(b"", placed_image(612.0, 792.0, 700.0, 900.0).as_bytes()),
            ),
        ];
        for (what, image, content) in controls {
            let classification = classify(text_and_image_pdf(&[&content], &image), None)
                .expect("the control classifies");
            let page = &classification.pages[0];
            assert_eq!(page.kind, PageKind::Empty, "{what} must stay empty");
            assert_eq!(page.reason, ClassifyReason::Empty, "{what}");
            assert!(
                classification.pages_needing_ocr.is_empty(),
                "{what} must not route to OCR"
            );
        }
    }

    #[test]
    fn vector_ink_is_not_a_drawn_raster() {
        let paths =
            "0 100 m 100 200 l S\n50 100 m 150 200 l S\n0 50 m 100 0 l S\n50 50 m 150 0 l S";

        // Four vector paths and no raster: nothing OCR could read, so the
        // page has nothing to recover.
        let vector_only = layout_pdf(paths, "");
        let classification = classify(vector_only, None).expect("the fixture classifies");
        assert_eq!(classification.pages[0].kind, PageKind::Empty);
        assert_eq!(classification.pages[0].vector_path_count, 4);

        // The same ink over a JBIG2 scan: the raster is what recovers it.
        let bordered = stream_object(b"", format!("{paths}\n{}", full_page_scan()).as_bytes());
        let classification =
            classify_recovered_scan(text_and_image_pdf(&[&bordered], &jbig2_image(612, 792)));
        assert_eq!(classification.pages[0].kind, PageKind::Scanned);
        assert_eq!(classification.pages[0].vector_path_count, 4);
    }

    #[test]
    fn recovered_scans_join_the_rollups_of_a_selected_multi_page_document() {
        let pages = [
            stream_object(b"", content_stream("Born digital text page").as_slice()),
            stream_object(b"", full_page_scan().as_bytes()),
            stream_object(b"", b""),
            stream_object(b"", full_page_scan().as_bytes()),
        ];
        let page_refs: Vec<&[u8]> = pages.iter().map(Vec::as_slice).collect();
        let bytes = text_and_image_pdf(&page_refs, &jbig2_image(612, 792));

        let whole = classify(bytes.clone(), None).expect("the fixture classifies");
        assert_eq!(whole.page_count, 4);
        assert_eq!(
            whole.page_kinds,
            vec![
                PageKind::TextLayer,
                PageKind::Scanned,
                PageKind::Empty,
                PageKind::Scanned
            ]
        );
        assert_eq!(whole.pages_needing_ocr, vec![1, 3]);

        // A selection reports the recovered pages it inspected, in document
        // order, against the document's total page count.
        let scans = classify_pages(
            bytes.clone(),
            Some(&[3, 1]),
            None,
            ClassifyOptions::new(InvisibleTextPolicy::UseExisting),
        )
        .expect("the selection classifies");
        assert_eq!(scans.page_count, 4);
        assert_eq!(scans.page_kinds, vec![PageKind::Scanned, PageKind::Scanned]);
        assert_eq!(scans.pages_needing_ocr, vec![1, 3]);

        let quiet = classify_pages(
            bytes,
            Some(&[2, 0]),
            None,
            ClassifyOptions::new(InvisibleTextPolicy::UseExisting),
        )
        .expect("the selection classifies");
        assert_eq!(quiet.page_kinds, vec![PageKind::TextLayer, PageKind::Empty]);
        assert!(quiet.pages_needing_ocr.is_empty());
    }

    #[test]
    fn the_invisible_text_policy_measures_undecodable_scans_from_their_drawn_boxes() {
        const SIDECAR: &str = "BT /F1 12 Tf 3 Tr 50 700 Td \
                              (Searchable invisible OCR text layer over the scanned page) Tj ET";
        for image in [jbig2_image(612, 792), jpx_image(612, 792)] {
            let content = stream_object(b"", format!("{}\n{SIDECAR}", full_page_scan()).as_bytes());
            let bytes = text_and_image_pdf(&[&content], &image);

            let kept = classify(bytes.clone(), None).expect("the fixture classifies");
            assert_eq!(kept.pages[0].kind, PageKind::TextLayer);
            assert_eq!(kept.pages[0].image_area_ratio, 0.0);
            assert!(kept.pages[0].invisible_text_ratio >= 0.5);
            assert!(kept.pages_needing_ocr.is_empty());

            let promoted = classify_with_options(
                bytes,
                None,
                ClassifyOptions::new(InvisibleTextPolicy::Reocr),
            )
            .expect("the fixture classifies");
            assert_eq!(promoted.pages[0].kind, PageKind::Scanned);
            assert_eq!(
                promoted.pages[0].reason,
                ClassifyReason::TextLayerBelowThreshold
            );
            assert_eq!(promoted.pages_needing_ocr, vec![0]);
            // The policy reinterprets the verdict; nothing is re-measured.
            assert_signals_unchanged(&kept.pages[0], &promoted.pages[0]);
        }
    }

    #[test]
    fn the_invisible_text_policy_keeps_sidecars_over_small_images_a_text_layer() {
        const SIDECAR: &str = "BT /F1 12 Tf 3 Tr 50 700 Td \
                              (Searchable invisible OCR text layer over the scanned page) Tj ET";
        let image = jbig2_image(612, 792);

        // A 60x60 pt thumbnail under the sidecar covers 0.7% of the page,
        // nowhere near the half-page bar, and image-free hidden text has no
        // scan to re-OCR at all.
        for draw in [placed_image(60.0, 60.0, 0.0, 0.0), String::new()] {
            let content = stream_object(b"", format!("{draw}\n{SIDECAR}").as_bytes());
            let promoted = classify_with_options(
                text_and_image_pdf(&[&content], &image),
                None,
                ClassifyOptions::new(InvisibleTextPolicy::Reocr),
            )
            .expect("the fixture classifies");
            assert_eq!(
                promoted.pages[0].kind,
                PageKind::TextLayer,
                "draw: {draw:?}"
            );
            assert!(promoted.pages_needing_ocr.is_empty(), "draw: {draw:?}");
        }

        // A 500x700 scan cropped to its content area does cross the bar.
        let cropped = stream_object(
            b"",
            format!("{}\n{SIDECAR}", placed_image(500.0, 700.0, 56.0, 46.0)).as_bytes(),
        );
        let promoted = classify_with_options(
            text_and_image_pdf(&[&cropped], &image),
            None,
            ClassifyOptions::new(InvisibleTextPolicy::Reocr),
        )
        .expect("the fixture classifies");
        assert_eq!(promoted.pages[0].kind, PageKind::Scanned);
        assert_eq!(
            promoted.pages[0].reason,
            ClassifyReason::TextLayerBelowThreshold
        );
    }

    /// Six pages spanning the invisible-text policy's decision boundary.
    fn invisible_text_policy_pdf() -> Vec<u8> {
        let pixels = vec![0u8; 64 * 64];
        let image = stream_object(
            b"/Type /XObject /Subtype /Image /Width 64 /Height 64 /ColorSpace /DeviceGray /BitsPerComponent 8",
            &pixels,
        );
        // A born-digital page: no image to re-OCR.
        let born_digital = stream_object(
            b"",
            b"BT /F1 12 Tf 50 700 Td (Quarterly engineering report with clean native text.) Tj ET",
        );
        // The qualifying shape: a full-page scan whose whole text layer is
        // invisible `3 Tr` OCR sidecar text.
        let invisible_sidecar = stream_object(
            b"",
            b"q 612 0 0 792 0 0 cm /Im0 Do Q\nBT /F1 12 Tf 3 Tr 50 700 Td (Searchable invisible OCR text layer over the scanned page) Tj ET",
        );
        // A full-page image under text that is mostly visible: the engine
        // already routes it to OCR, and the policy must not change that
        // verdict or its reason.
        let visible_text_over_scan = stream_object(
            b"",
            b"q 612 0 0 792 0 0 cm /Im0 Do Q\nBT /F1 12 Tf 3 Tr 50 700 Td (sidecar) Tj ET\nBT /F1 12 Tf 0 Tr 50 650 Td (The visible native text line dominates this page because it carries the whole paragraph of body text a reader actually sees in the document) Tj ET",
        );
        // An image-only page: already a scan, with no text layer to discard.
        let image_only = stream_object(b"", b"q 612 0 0 792 0 0 cm /Im0 Do Q");
        // Invisible text beneath a small image, not a full-page scan.
        let invisible_text_over_thumbnail = stream_object(
            b"",
            b"q 60 0 0 60 0 0 cm /Im0 Do Q\nBT /F1 12 Tf 3 Tr 50 700 Td (Searchable invisible OCR text layer over the scanned page) Tj ET",
        );
        // A forged scan that is not full bleed: a 500x700 image on the Letter
        // page is 72% of it, the shape a scan cropped to its content area has.
        let invisible_text_over_most_of_the_page = stream_object(
            b"",
            b"q 500 0 0 700 56 46 cm /Im0 Do Q\nBT /F1 12 Tf 3 Tr 50 700 Td (Searchable invisible OCR text layer over the scanned page) Tj ET",
        );
        text_and_image_pdf(
            &[
                &born_digital,
                &invisible_sidecar,
                &visible_text_over_scan,
                &image_only,
                &invisible_text_over_thumbnail,
                &invisible_text_over_most_of_the_page,
            ],
            &image,
        )
    }

    #[test]
    fn classify_with_options_promotes_invisible_text_layers_over_scans() {
        let bytes = invisible_text_policy_pdf();
        let kept = classify_with_options(
            bytes.clone(),
            None,
            ClassifyOptions::new(InvisibleTextPolicy::UseExisting),
        )
        .unwrap();
        let reocr = classify_with_options(
            bytes.clone(),
            None,
            ClassifyOptions::new(InvisibleTextPolicy::Reocr),
        )
        .unwrap();

        // `UseExisting` is exactly the default `classify` answer.
        let default = classify(bytes, None).unwrap();
        assert_eq!(default.page_kinds, kept.page_kinds);
        assert_eq!(default.pages_needing_ocr, kept.pages_needing_ocr);

        assert_eq!(
            kept.page_kinds,
            vec![
                PageKind::TextLayer,
                PageKind::TextLayer,
                PageKind::Scanned,
                PageKind::Scanned,
                PageKind::TextLayer,
                PageKind::ImageText,
            ]
        );
        assert_eq!(kept.pages_needing_ocr, vec![2, 3, 5]);

        // The invisible sidecar over a full-page scan changes verdict.
        assert_eq!(
            reocr.page_kinds,
            vec![
                PageKind::TextLayer,
                PageKind::Scanned,
                PageKind::Scanned,
                PageKind::Scanned,
                PageKind::TextLayer,
                PageKind::ImageText,
            ]
        );
        assert_eq!(
            reocr.pages[1].reason,
            ClassifyReason::TextLayerBelowThreshold
        );
        assert_eq!(reocr.pages_needing_ocr, vec![1, 2, 3, 5]);
        // The page nobody can extract from keeps the engine's own reason.
        assert_eq!(reocr.pages[3].reason, ClassifyReason::NoTextLayerPresent);

        // The two promotion controls stay untouched: image-free invisible text
        // has no scan to re-OCR, and neither does invisible text over a
        // thumbnail-sized image.
        assert_eq!(reocr.pages[0].kind, PageKind::TextLayer);
        assert_eq!(reocr.pages[4].kind, PageKind::TextLayer);
        // A forged scan that is not full bleed: pdf_oxide's own scan-cover bar
        // is 0.80, so at 72% coverage the engine reports a hybrid image/text
        // page - already routed to OCR - and the policy leaves it alone. The
        // ratio is asserted so the fixture proves the sub-0.80 shape rather
        // than the trivially-covered 1.0 case.
        let forged = &reocr.pages[5];
        assert!(
            near(forged.image_area_ratio, 0.7221, 0.01),
            "a 500x700 image on a 612x792 page covers 72%: got {}",
            forged.image_area_ratio
        );
        assert!(forged.invisible_text_ratio >= 0.5);
        assert_eq!(forged.reason, ClassifyReason::Ok);

        // Every signal and every word-shape field is the same as before the
        // policy rewrote the verdict: the policy reinterprets, it does not
        // re-measure.
        for (kept_page, reocr_page) in kept.pages.iter().zip(&reocr.pages) {
            assert_signals_unchanged(kept_page, reocr_page);
            let promoted = kept_page.kind != reocr_page.kind;
            if !promoted {
                assert_eq!(kept_page.reason, reocr_page.reason);
            }
        }
    }

    #[test]
    fn a_corrupt_content_stream_fails_closed_with_the_page_index() {
        // A single-stream `/Contents` that cannot be decoded is the fail-closed
        // edge: the recovery re-reads the page's image handles, which re-reads
        // that stream, so the classification reports it with page context
        // instead of guessing that the page has no raster.
        let junk = b"this is not zlib data, not even close";
        let broken = format!(
            "<< /Length {} /Filter /FlateDecode >>\nstream\n{}\nendstream",
            junk.len(),
            std::str::from_utf8(junk).unwrap()
        );
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>",
            broken.as_bytes(),
        ]);

        let doc = PdfDocument::from_bytes(bytes.clone()).expect("the fixture opens");
        assert!(
            doc.extract_spans(0).is_ok_and(|spans| spans.is_empty()),
            "pdf_oxide tolerates this content failure as an empty span parse"
        );
        let Err(err) = classify(bytes, None) else {
            panic!("the damaged content stream must fail closed instead of reporting a verdict");
        };
        assert!(
            err.to_string().contains("page 0"),
            "the error must name the page: {err}"
        );
    }

    #[test]
    fn a_damaged_page_does_not_poison_a_classification_selection() {
        // Page 0 is a healthy text page and page 1 carries the undecodable
        // content stream: the selection boundary keeps the damaged page from
        // reaching the recovery on page 0's behalf.
        let broken = stream_object(b"/Filter /FlateDecode", b"this is not zlib data");
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
              /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &stream_object(b"", content_stream("Page zero text").as_slice()),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 7 0 R >>",
            &broken,
        ]);

        let selected = classify_pages(
            bytes.clone(),
            Some(&[0]),
            None,
            ClassifyOptions::new(InvisibleTextPolicy::UseExisting),
        )
        .expect("the healthy selected page classifies");
        assert_eq!(selected.page_count, 2);
        assert_eq!(selected.page_kinds, vec![PageKind::TextLayer]);

        // Reaching the damaged page still fails closed, whole or selected.
        assert!(
            classify_pages(
                bytes.clone(),
                None,
                None,
                ClassifyOptions::new(InvisibleTextPolicy::UseExisting)
            )
            .is_err()
        );
        assert!(
            classify_pages(
                bytes,
                Some(&[1]),
                None,
                ClassifyOptions::new(InvisibleTextPolicy::UseExisting)
            )
            .is_err()
        );
    }

    /// Build a PDF containing `page_count` pages that share a binary Form
    /// XObject DAG of `depth` levels (`2^(depth + 1) - 1` visits per `/F0 Do`).
    /// Page resources declare both `/F0` (DAG root) and `/Leaf` (DAG leaf).
    /// When `inherit_resources` is true, `/Resources` lives on `/Pages`.
    fn shared_form_dag_pdf_pages(
        page_count: usize,
        depth: usize,
        leaf_content: &[u8],
        leaf_image: Option<Vec<u8>>,
        inherit_resources: bool,
        page_content: &[u8],
    ) -> Vec<u8> {
        let mut objects: Vec<Vec<u8>> = Vec::new();
        let first_page_id = 3usize;
        let first_form_id = first_page_id + page_count;
        let leaf_form_id = first_form_id + depth;
        let (page_content_id, leaf_image_id) = if leaf_image.is_some() {
            (leaf_form_id + 2, Some(leaf_form_id + 1))
        } else {
            (leaf_form_id + 1, None)
        };
        let xobj_entries = format!("/F0 {first_form_id} 0 R /Leaf {leaf_form_id} 0 R");
        let kids: String = (0..page_count)
            .map(|i| format!("{} 0 R", first_page_id + i))
            .collect::<Vec<_>>()
            .join(" ");

        // 1: Catalog
        objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
        // 2: Pages
        if inherit_resources {
            objects.push(
                format!(
                    "<< /Type /Pages /Kids [{kids}] /Count {page_count} \
                     /Resources << /XObject << {xobj_entries} >> >> >>"
                )
                .into_bytes(),
            );
        } else {
            objects.push(
                format!("<< /Type /Pages /Kids [{kids}] /Count {page_count} >>").into_bytes(),
            );
        }

        // 3 .. 3 + page_count: Page dictionaries
        for _ in 0..page_count {
            if inherit_resources {
                objects.push(
                    format!(
                        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
                         /Contents {page_content_id} 0 R >>"
                    )
                    .into_bytes(),
                );
            } else {
                objects.push(
                    format!(
                        "<< /Type /Page /Parent 2 0 R \
                         /Resources << /XObject << {xobj_entries} >> >> \
                         /MediaBox [0 0 612 792] /Contents {page_content_id} 0 R >>"
                    )
                    .into_bytes(),
                );
            }
        }

        // Intermediate Forms, each invoking the next Form twice
        for level in 0..depth {
            let next_id = first_form_id + level + 1;
            objects.push(form_xobject(
                Some(&format!("/Next {next_id} 0 R")),
                b"/Next Do\n/Next Do",
            ));
        }

        // Leaf Form
        let leaf_xobjs = leaf_image_id.map(|img_id| format!("/Im0 {img_id} 0 R"));
        objects.push(form_xobject(leaf_xobjs.as_deref(), leaf_content));

        if let Some(img_obj) = leaf_image {
            objects.push(img_obj);
        }

        objects.push(stream_object(b"", page_content));

        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        objects_pdf(&refs)
    }

    fn shared_form_dag_pdf(
        depth: usize,
        leaf_content: &[u8],
        leaf_image: Option<Vec<u8>>,
        inherit_resources: bool,
    ) -> Vec<u8> {
        shared_form_dag_pdf_pages(
            1,
            depth,
            leaf_content,
            leaf_image,
            inherit_resources,
            b"/F0 Do",
        )
    }

    /// Build a one-page RC4-40 encrypted PDF (`user` / `owner` passwords) with
    /// a Form XObject chain of `depth` levels rooted at `/F0` and arbitrary
    /// page content.
    fn encrypted_form_chain_pdf(depth: usize, page_content: &[u8]) -> Vec<u8> {
        const ID0: [u8; 16] = [0x42; 16];
        let owner_value = r2_owner_value(b"owner");
        let file_key = r2_file_key(b"user", &owner_value, -4, &ID0);
        let user_value = r2_user_value(b"user", &owner_value, -4, &ID0);
        let encrypt_dict = format!(
            "<< /Filter /Standard /V 1 /R 2 /O <{}> /U <{}> /P -4 >>",
            hex(&owner_value),
            hex(&user_value)
        );

        // 1: Catalog, 2: Pages, 3: Page, 4: Encrypt, 5..=5+depth-1: Forms,
        // 5+depth: page Contents.
        let first_form_id = 5usize;
        let content_id = first_form_id + depth;
        let mut objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            format!(
                "<< /Type /Page /Parent 2 0 R \
                 /Resources << /XObject << /F0 {first_form_id} 0 R >> >> \
                 /MediaBox [0 0 612 792] /Contents {content_id} 0 R >>"
            )
            .into_bytes(),
            encrypt_dict.into_bytes(),
        ];

        for level in 0..depth {
            let obj_num = (first_form_id + level) as u32;
            let (xobjs, body): (Option<String>, &[u8]) = if level + 1 < depth {
                let next_id = first_form_id + level + 1;
                (Some(format!("/Next {next_id} 0 R")), b"/Next Do")
            } else {
                (None, b"")
            };
            let enc = encrypt_r2_stream(&file_key, obj_num, body);
            objects.push(form_xobject(xobjs.as_deref(), &enc));
        }

        let enc_page = encrypt_r2_stream(&file_key, content_id as u32, page_content);
        objects.push(stream_object(b"", &enc_page));

        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        objects_pdf_with_trailer(
            &refs,
            &format!("/Encrypt 4 0 R /ID [<{}> <{}>]", hex(&ID0), hex(&ID0)),
        )
    }

    fn assert_form_guard_refusal_across_surfaces(
        label: &str,
        bytes: Vec<u8>,
        password: Option<&str>,
        expected_page: usize,
        expected_reason: &str,
    ) {
        let page_marker = format!("page {expected_page}");

        let err = classify(bytes.clone(), password)
            .err()
            .unwrap_or_else(|| panic!("{label}: classify must fail closed"));
        let msg = err.to_string();
        assert!(
            msg.contains(&page_marker) && msg.contains(expected_reason),
            "{label}: classify error must name {page_marker} and {expected_reason}: {msg}"
        );
        assert!(
            !msg.contains("classification failed: Invalid PDF:"),
            "{label}: classify error must not duplicate Invalid PDF prefix: {msg}"
        );

        let layout_err = page_layout(bytes.clone(), None, password, "pdf")
            .err()
            .unwrap_or_else(|| panic!("{label}: page_layout must fail closed"));
        let layout_msg = layout_err.to_string();
        assert!(
            layout_msg.contains(&page_marker) && layout_msg.contains(expected_reason),
            "{label}: page_layout error must name {page_marker} and {expected_reason}: {layout_msg}"
        );
        assert!(
            !layout_msg.contains(&format!("{page_marker} (images): PDF {page_marker}")),
            "{label}: page_layout error must not duplicate page prefix: {layout_msg}"
        );

        let images_err = page_images(bytes, None, password, "pdf", ImageDecode::None, None)
            .err()
            .unwrap_or_else(|| panic!("{label}: page_images must fail closed"));
        let images_msg = images_err.to_string();
        assert!(
            images_msg.contains(&page_marker) && images_msg.contains(expected_reason),
            "{label}: page_images error must name {page_marker} and {expected_reason}: {images_msg}"
        );
    }

    #[test]
    fn shared_form_xobject_dag_fails_closed_across_surfaces() {
        let empty_leaf = shared_form_dag_pdf(24, b"", None, false);
        let zero_area_leaf = shared_form_dag_pdf(
            24,
            b"q 0 0 0 0 0 0 cm /Im0 Do Q",
            Some(jbig2_image(2, 2)),
            false,
        );
        let inherited_resources_dag = shared_form_dag_pdf(24, b"", None, true);

        for (label, bytes) in [
            ("empty leaf", empty_leaf),
            ("2x2 zero-area image leaf", zero_area_leaf),
            ("inherited /Resources DAG", inherited_resources_dag),
        ] {
            assert_form_guard_refusal_across_surfaces(label, bytes, None, 0, "visit ceiling");
        }
    }

    #[test]
    fn shared_form_dag_with_decodable_leaf_refuses_before_classify_page() {
        // Depth 20 expands 2,097,151 Form visits. With a decodable 8x8 RGB
        // leaf, upstream `classify_page` -> `extract_images` would materialize
        // millions of images and even lift coverage past the empty-page floor
        // if the guard did not run before `classify_page`.
        let full_size_leaf =
            shared_form_dag_pdf(20, b"/Im0 Do", Some(tiny_decodable_rgb_image()), false);
        let sub_threshold_leaf = shared_form_dag_pdf(
            20,
            b"q 0.0001 0 0 0.0001 0 0 cm /Im0 Do Q",
            Some(tiny_decodable_rgb_image()),
            false,
        );

        for (label, bytes) in [
            ("decodable full-size leaf", full_size_leaf),
            ("decodable sub-threshold leaf", sub_threshold_leaf),
        ] {
            assert_form_guard_refusal_across_surfaces(label, bytes, None, 0, "visit ceiling");
        }
    }

    #[test]
    fn benign_repeated_form_paints_within_ceiling_succeed() {
        // 5,000 repeated paints of a non-image Form XObject stay well within
        // the per-page visit ceiling across all guarded surfaces.
        let five_k_dos = ["/F0 Do"; 5_000].join("\n");
        let non_image_form = form_xobject(None, b"");
        let non_image_pdf =
            single_page_xobject_pdf(Some("/F0 5 0 R"), five_k_dos.as_bytes(), &[&non_image_form]);
        assert_eq!(
            classify(non_image_pdf.clone(), None)
                .expect("5,000 non-image Form paints classify")
                .pages[0]
                .kind,
            PageKind::Empty
        );
        assert!(
            page_layout(non_image_pdf.clone(), None, None, "pdf")
                .expect("5,000 non-image Form paints layout")[0]
                .images
                .is_empty()
        );
        assert!(
            page_images(non_image_pdf, None, None, "pdf", ImageDecode::None, None)
                .expect("5,000 non-image Form paints page_images")[0]
                .images
                .is_empty()
        );

        // 4,500 repeated paints of an image Form XObject stay within both the
        // per-page visit ceiling and image-handle ceiling.
        let image_dos = ["/F0 Do"; 4_500].join("\n");
        let image_form = form_xobject(Some("/Im0 6 0 R"), full_page_scan().as_bytes());
        let scan = jbig2_image(612, 792);
        let image_pdf = single_page_xobject_pdf(
            Some("/F0 5 0 R"),
            image_dos.as_bytes(),
            &[&image_form, &scan],
        );
        assert_eq!(
            classify(image_pdf.clone(), None)
                .expect("4,500 image Form paints classify")
                .pages[0]
                .kind,
            PageKind::Scanned
        );
        assert_eq!(
            page_layout(image_pdf.clone(), None, None, "pdf")
                .expect("4,500 image Form paints layout")[0]
                .images
                .len(),
            4_500
        );
        assert_eq!(
            page_images(image_pdf, None, None, "pdf", ImageDecode::None, None)
                .expect("4,500 image Form paints page_images")[0]
                .images
                .len(),
            4_500
        );
    }

    #[test]
    fn form_xobject_visit_ceiling_accepts_at_limit_and_refuses_one_past() {
        // Depth 14 binary DAG = 2^15 - 1 = 32,767 visits. Adding one `/Leaf Do`
        // hits `MAX_FORM_XOBJECT_VISITS` (32,768) exactly; adding two hits
        // 32,769 (ceiling + 1).
        assert_eq!((1usize << 15) - 1 + 1, MAX_FORM_XOBJECT_VISITS);

        let at_limit = shared_form_dag_pdf_pages(1, 14, b"", None, false, b"/F0 Do\n/Leaf Do");
        assert_eq!(
            classify(at_limit.clone(), None)
                .expect("exact visit ceiling classifies")
                .pages[0]
                .kind,
            PageKind::Empty
        );
        assert!(
            page_layout(at_limit.clone(), None, None, "pdf")
                .expect("exact visit ceiling page_layout")[0]
                .images
                .is_empty()
        );
        assert!(
            page_images(at_limit, None, None, "pdf", ImageDecode::None, None)
                .expect("exact visit ceiling page_images")[0]
                .images
                .is_empty()
        );

        let over_limit =
            shared_form_dag_pdf_pages(1, 14, b"", None, false, b"/F0 Do\n/Leaf Do\n/Leaf Do");
        assert_form_guard_refusal_across_surfaces(
            "visit ceiling + 1",
            over_limit,
            None,
            0,
            "visit ceiling",
        );
    }

    #[test]
    fn page_image_handle_ceiling_accepts_at_limit_and_refuses_one_past() {
        // A Form XObject painting `/Im0 Do` 128 times invoked 128 times gives
        // 128 Form visits (well under `MAX_FORM_XOBJECT_VISITS`) and exactly
        // 16,384 image handles (`MAX_PAGE_IMAGE_HANDLES`), while bypassing the
        // zero-Form fast path.
        assert_eq!(128 * 128, MAX_PAGE_IMAGE_HANDLES);

        let form_body = ["q 612 0 0 792 0 0 cm /Im0 Do Q"; 128].join("\n");
        let form = form_xobject(Some("/Im0 6 0 R"), form_body.as_bytes());
        let scan = jbig2_image(612, 792);
        let at_limit_content = ["/F0 Do"; 128].join("\n");
        let at_limit = single_page_xobject_pdf(
            Some("/F0 5 0 R /Im0 6 0 R"),
            at_limit_content.as_bytes(),
            &[&form, &scan],
        );

        assert_eq!(
            classify(at_limit.clone(), None)
                .expect("exact handle ceiling classifies")
                .pages[0]
                .kind,
            PageKind::Scanned
        );
        assert_eq!(
            page_layout(at_limit.clone(), None, None, "pdf")
                .expect("exact handle ceiling page_layout")[0]
                .images
                .len(),
            MAX_PAGE_IMAGE_HANDLES
        );
        assert_eq!(
            page_images(at_limit, None, None, "pdf", ImageDecode::None, None)
                .expect("exact handle ceiling page_images")[0]
                .images
                .len(),
            MAX_PAGE_IMAGE_HANDLES
        );

        let over_limit_content = format!("{at_limit_content}\n/Im0 Do");
        let over_limit = single_page_xobject_pdf(
            Some("/F0 5 0 R /Im0 6 0 R"),
            over_limit_content.as_bytes(),
            &[&form, &scan],
        );
        assert_form_guard_refusal_across_surfaces(
            "handle ceiling + 1",
            over_limit,
            None,
            0,
            "image handle ceiling",
        );
    }

    #[test]
    fn document_form_guard_caches_shared_form_and_bounds_multi_page_visits() {
        // 20 pages sharing a 16 KiB Form XObject with its own `/Resources`
        // decode and evaluate that Form once across the document call, hitting
        // the cross-page memo on pages 1..20.
        let padding = " ".repeat(16 * 1024);
        let form_body = format!("{padding}\n");
        let shared_form = form_xobject(Some(""), form_body.as_bytes());
        let page_count = 20usize;
        let first_page_id = 3usize;
        let form_id = first_page_id + page_count;
        let content_id = form_id + 1;
        let kids: String = (0..page_count)
            .map(|i| format!("{} 0 R", first_page_id + i))
            .collect::<Vec<_>>()
            .join(" ");
        let mut objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            format!("<< /Type /Pages /Kids [{kids}] /Count {page_count} >>").into_bytes(),
        ];
        for _ in 0..page_count {
            objects.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R \
                     /Resources << /XObject << /Bg {form_id} 0 R >> >> \
                     /MediaBox [0 0 612 792] /Contents {content_id} 0 R >>"
                )
                .into_bytes(),
            );
        }
        objects.push(shared_form);
        objects.push(stream_object(b"", b"/Bg Do"));
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let shared_pdf = objects_pdf(&refs);

        let doc = PdfDocument::from_bytes(shared_pdf.clone()).expect("shared Form PDF opens");
        let mut guard = DocumentFormGuard::new();
        for page in 0..page_count {
            guard
                .guard_page(&doc, page)
                .expect("shared Form page passes");
        }
        assert_eq!(guard.decoded_bytes, form_body.len());
        assert_eq!(guard.doc_visits, page_count);
        assert_eq!(guard.node_evals, 1);
        assert_eq!(
            classify(shared_pdf, None)
                .expect("20-page shared Form classifies")
                .pages
                .len(),
            page_count
        );

        // Cross-page resource isolation: a Form without its own `/Resources`
        // inherits each page's `/Resources`, so page 0's benign `/X` binding
        // must never mask page 1's over-budget DAG bound to `/X`.
        let dag_depth = 16usize;
        // 1: Catalog, 2: Pages, 3: Page 0, 4: Page 1, 5: resource-less Form,
        // 6: benign image, 7..=7+dag_depth: DAG Forms, last: page content.
        let first_dag_id = 7usize;
        let content_obj_id = first_dag_id + dag_depth + 1;
        let mut iso_objs: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_vec(),
            format!(
                "<< /Type /Page /Parent 2 0 R \
                 /Resources << /XObject << /Wrap 5 0 R /X 6 0 R >> >> \
                 /MediaBox [0 0 612 792] /Contents {content_obj_id} 0 R >>"
            )
            .into_bytes(),
            format!(
                "<< /Type /Page /Parent 2 0 R \
                 /Resources << /XObject << /Wrap 5 0 R /X {first_dag_id} 0 R >> >> \
                 /MediaBox [0 0 612 792] /Contents {content_obj_id} 0 R >>"
            )
            .into_bytes(),
            form_xobject(None, b"/X Do"),
            jbig2_image(612, 792),
        ];
        for level in 0..dag_depth {
            let next_id = first_dag_id + level + 1;
            iso_objs.push(form_xobject(
                Some(&format!("/Next {next_id} 0 R")),
                b"/Next Do\n/Next Do",
            ));
        }
        iso_objs.push(form_xobject(None, b""));
        iso_objs.push(stream_object(b"", b"/Wrap Do"));
        let iso_refs: Vec<&[u8]> = iso_objs.iter().map(Vec::as_slice).collect();
        let iso_pdf = objects_pdf(&iso_refs);
        assert_form_guard_refusal_across_surfaces(
            "cross-page inherited-resource DAG",
            iso_pdf,
            None,
            1,
            "visit ceiling",
        );

        // Exact cumulative document-call visit ceiling:
        // Depth-14 DAG `/F0` = 2^15 - 1 = 32,767 visits, plus `/Leaf` = 1 visit
        // -> 32,768 visits per page. Eight pages hit `MAX_DOC_FORM_VISITS`
        // (262,144) exactly and succeed; a ninth page adding one `/Leaf Do`
        // hits 262,145 and refuses naming page 8.
        assert_eq!(8 * MAX_FORM_XOBJECT_VISITS, MAX_DOC_FORM_VISITS);
        let depth = 14usize;
        let total_pages = 9usize;
        let first_p_id = 3usize;
        let first_f_id = first_p_id + total_pages;
        let leaf_f_id = first_f_id + depth;
        let full_page_content_id = leaf_f_id + 1;
        let one_visit_content_id = leaf_f_id + 2;
        let xobj_entries = format!("/F0 {first_f_id} 0 R /Leaf {leaf_f_id} 0 R");
        let page_kids: String = (0..total_pages)
            .map(|i| format!("{} 0 R", first_p_id + i))
            .collect::<Vec<_>>()
            .join(" ");
        let mut cap_objs: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            format!(
                "<< /Type /Pages /Kids [{page_kids}] /Count {total_pages} \
                 /Resources << /XObject << {xobj_entries} >> >> >>"
            )
            .into_bytes(),
        ];
        for page_idx in 0..total_pages {
            let cid = if page_idx < 8 {
                full_page_content_id
            } else {
                one_visit_content_id
            };
            cap_objs.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {cid} 0 R >>"
                )
                .into_bytes(),
            );
        }
        for level in 0..depth {
            let next_id = first_f_id + level + 1;
            cap_objs.push(form_xobject(
                Some(&format!("/Next {next_id} 0 R")),
                b"/Next Do\n/Next Do",
            ));
        }
        cap_objs.push(form_xobject(Some(""), b""));
        cap_objs.push(stream_object(b"", b"/F0 Do\n/Leaf Do"));
        cap_objs.push(stream_object(b"", b"/Leaf Do"));
        let cap_refs: Vec<&[u8]> = cap_objs.iter().map(Vec::as_slice).collect();
        let cap_pdf = objects_pdf(&cap_refs);

        let cap_doc = PdfDocument::from_bytes(cap_pdf).expect("cumulative visit PDF opens");
        let mut cap_guard = DocumentFormGuard::new();
        for page in 0..8 {
            cap_guard
                .guard_page(&cap_doc, page)
                .expect("8 pages hit exact MAX_DOC_FORM_VISITS and succeed");
        }
        assert_eq!(cap_guard.doc_visits, MAX_DOC_FORM_VISITS);

        let err = cap_guard
            .guard_page(&cap_doc, 8)
            .expect_err("262,145th cumulative visit refuses on page 8");
        let msg = err.to_string();
        assert!(
            msg.contains("page 8") && msg.contains("document Form XObject expansion visit ceiling"),
            "unexpected cumulative visit refusal: {msg}"
        );
    }

    #[test]
    fn document_form_node_eval_ceiling_accepts_at_limit_and_refuses_one_past() {
        // 256 resource-less Forms invoked across 256 pages perform 256 * 256 =
        // 65,536 distinct evaluations (`MAX_DOC_FORM_NODE_EVALS`) while staying
        // well below `MAX_DOC_FORM_VISITS` (262,144) and `MAX_DOC_FORM_DECODE_BYTES`.
        // Page 256 invoking `/F0 Do` triggers the 65,537th evaluation and refuses.
        const FORMS_PER_PAGE: usize = 256;
        const AT_LIMIT_PAGES: usize = 256;
        assert_eq!(FORMS_PER_PAGE * AT_LIMIT_PAGES, MAX_DOC_FORM_NODE_EVALS);

        let total_pages = AT_LIMIT_PAGES + 1;
        let first_page_id = 3usize;
        let first_form_id = first_page_id + total_pages;
        let full_content_id = first_form_id + FORMS_PER_PAGE;
        let single_content_id = full_content_id + 1;

        let kids: String = (0..total_pages)
            .map(|i| format!("{} 0 R", first_page_id + i))
            .collect::<Vec<_>>()
            .join(" ");
        let xobj_entries: String = (0..FORMS_PER_PAGE)
            .map(|i| format!("/F{i} {} 0 R", first_form_id + i))
            .collect::<Vec<_>>()
            .join(" ");
        let full_page_content: String = (0..FORMS_PER_PAGE)
            .map(|i| format!("/F{i} Do"))
            .collect::<Vec<_>>()
            .join("\n");

        let mut objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            format!(
                "<< /Type /Pages /Kids [{kids}] /Count {total_pages} \
                 /Resources << /XObject << {xobj_entries} >> >> >>"
            )
            .into_bytes(),
        ];
        for page_idx in 0..total_pages {
            let cid = if page_idx < AT_LIMIT_PAGES {
                full_content_id
            } else {
                single_content_id
            };
            objects.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents {cid} 0 R >>"
                )
                .into_bytes(),
            );
        }
        for _ in 0..FORMS_PER_PAGE {
            objects.push(form_xobject(None, b""));
        }
        objects.push(stream_object(b"", full_page_content.as_bytes()));
        objects.push(stream_object(b"", b"/F0 Do"));

        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let pdf = objects_pdf(&refs);
        let doc = PdfDocument::from_bytes(pdf).expect("node-eval boundary PDF opens");
        let mut guard = DocumentFormGuard::new();
        for page in 0..AT_LIMIT_PAGES {
            guard
                .guard_page(&doc, page)
                .expect("65,536 cumulative node evaluations succeed");
        }
        assert_eq!(guard.node_evals, MAX_DOC_FORM_NODE_EVALS);
        assert_eq!(guard.doc_visits, MAX_DOC_FORM_NODE_EVALS);

        let err = guard
            .guard_page(&doc, AT_LIMIT_PAGES)
            .expect_err("65,537th node evaluation refuses on page 256");
        let msg = err.to_string();
        assert!(
            msg.contains("page 256") && msg.contains("evaluation ceiling"),
            "unexpected node-eval refusal: {msg}"
        );
    }

    #[test]
    fn document_form_decode_budget_accepts_at_limit_and_fails_closed_over_limit() {
        use std::io::Write as _;

        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(&vec![b' '; 2 * 1024 * 1024])
            .expect("zlib write");
        let compressed = encoder.finish().expect("zlib finish");
        let form = stream_object(
            b"/Type /XObject /Subtype /Form /BBox [0 0 612 792] /Filter /FlateDecode",
            &compressed,
        );

        let build_pdf = |count: usize| -> Vec<u8> {
            let xobj_entries = (0..count)
                .map(|i| format!("/F{i} {} 0 R", 5 + i))
                .collect::<Vec<_>>()
                .join(" ");
            let page_content = (0..count)
                .map(|i| format!("/F{i} Do"))
                .collect::<Vec<_>>()
                .join("\n");
            let forms: Vec<Vec<u8>> = (0..count).map(|_| form.clone()).collect();
            let form_refs: Vec<&[u8]> = forms.iter().map(Vec::as_slice).collect();
            single_page_xobject_pdf(Some(&xobj_entries), page_content.as_bytes(), &form_refs)
        };

        // 16 distinct Form objects inflating to 2 MiB each land exactly on the
        // 32 MiB per-call decoded Form stream budget (`MAX_DOC_FORM_DECODE_BYTES`).
        assert_eq!(16 * 2 * 1024 * 1024, MAX_DOC_FORM_DECODE_BYTES);
        let at_limit = build_pdf(16);
        let at_limit_doc = PdfDocument::from_bytes(at_limit).expect("exact decode-cap PDF opens");
        let mut guard = DocumentFormGuard::new();
        guard
            .guard_page(&at_limit_doc, 0)
            .expect("exact 32 MiB decoded Form stream budget succeeds");
        assert_eq!(guard.decoded_bytes, MAX_DOC_FORM_DECODE_BYTES);

        // 17 distinct Form objects (34 MiB) exceed the 32 MiB ceiling and fail
        // closed across all three guarded surfaces before upstream expands them.
        let over_decode = build_pdf(17);
        let over_doc =
            PdfDocument::from_bytes(over_decode.clone()).expect("over decode-cap PDF opens");
        let mut over_guard = DocumentFormGuard::new();
        let err = over_guard
            .guard_page(&over_doc, 0)
            .expect_err("34 MiB decoded Form stream budget refuses");
        assert!(err.to_string().contains("decoded stream budget"), "{err}");

        assert_form_guard_refusal_across_surfaces(
            "cumulative Form decoded stream budget",
            over_decode,
            None,
            0,
            "decoded stream budget",
        );
    }

    #[test]
    fn encrypted_form_xobjects_allow_deep_chains_and_enforce_do_visit_ceiling() {
        // Legal depth-10 encrypted Form chain must succeed across all three
        // guarded surfaces without false refusal.
        let deep_chain = encrypted_form_chain_pdf(10, b"/F0 Do");
        let cls = classify(deep_chain.clone(), Some("user"))
            .expect("depth-10 encrypted Form chain classifies");
        assert_eq!(cls.pages[0].kind, PageKind::Empty);
        let layout = page_layout(deep_chain.clone(), None, Some("user"), "pdf")
            .expect("depth-10 encrypted Form chain succeeds in page_layout");
        assert!(layout[0].images.is_empty());
        let images = page_images(
            deep_chain,
            None,
            Some("user"),
            "pdf",
            ImageDecode::None,
            None,
        )
        .expect("depth-10 encrypted Form chain succeeds in page_images");
        assert!(images[0].images.is_empty());

        // Exact encrypted page-level Form `Do` ceiling (32,768) is accepted.
        let at_limit_dos = vec!["/F0 Do"; MAX_FORM_XOBJECT_VISITS].join("\n");
        let at_limit = encrypted_form_chain_pdf(1, at_limit_dos.as_bytes());
        let at_limit_doc =
            PdfDocument::from_bytes(at_limit).expect("encrypted exact-limit PDF opens");
        assert!(
            at_limit_doc
                .authenticate(b"user")
                .expect("encrypted exact-limit authenticate")
        );
        let mut guard = DocumentFormGuard::new();
        let summary = guard
            .guard_page_counts(&at_limit_doc, 0)
            .expect("exact encrypted page-level Do ceiling succeeds");
        assert_eq!(summary.visits, MAX_FORM_XOBJECT_VISITS);
        assert_eq!(guard.doc_visits, MAX_FORM_XOBJECT_VISITS);

        // One past the page-level Form `Do` ceiling (32,769) fails closed
        // naming page 0 in the guard and across classify, page_layout, and
        // page_images.
        let over_dos = vec!["/F0 Do"; MAX_FORM_XOBJECT_VISITS + 1].join("\n");
        let over_budget = encrypted_form_chain_pdf(1, over_dos.as_bytes());
        let over_doc =
            PdfDocument::from_bytes(over_budget.clone()).expect("encrypted over-limit PDF opens");
        assert!(
            over_doc
                .authenticate(b"user")
                .expect("encrypted over-limit authenticate")
        );
        let mut over_guard = DocumentFormGuard::new();
        let err = over_guard
            .guard_page(&over_doc, 0)
            .expect_err("encrypted page-level Do ceiling + 1 refuses");
        assert!(
            err.to_string().contains("page 0") && err.to_string().contains("visit ceiling"),
            "unexpected encrypted visit refusal: {err}"
        );
        assert_form_guard_refusal_across_surfaces(
            "encrypted over-budget Form Do calls",
            over_budget,
            Some("user"),
            0,
            "visit ceiling",
        );
    }

    #[test]
    fn cyclic_form_xobjects_terminate_and_preserve_image_handles() {
        // Form A (obj 5) paints a full-page JBIG2 scan (obj 7) and calls Form B
        // (obj 6); Form B calls Form A back (A -> B -> A).
        let form_a = form_xobject(
            Some("/Im0 7 0 R /B 6 0 R"),
            format!("{}\n/B Do", full_page_scan()).as_bytes(),
        );
        let form_b = form_xobject(Some("/A 5 0 R"), b"/A Do");
        let scan = jbig2_image(612, 792);
        let cyclic =
            single_page_xobject_pdf(Some("/A 5 0 R"), b"/A Do", &[&form_a, &form_b, &scan]);

        let cls = classify(cyclic.clone(), None).expect("cyclic Forms terminate in classify");
        assert_eq!(cls.pages[0].kind, PageKind::Scanned);
        assert_eq!(cls.pages[0].reason, ClassifyReason::NoTextLayerPresent);

        let layout = page_layout(cyclic.clone(), None, None, "pdf")
            .expect("cyclic Forms terminate in page_layout");
        assert_eq!(layout[0].images.len(), 1);

        let images = page_images(cyclic, None, None, "pdf", ImageDecode::None, None)
            .expect("cyclic Forms terminate in page_images");
        assert_eq!(images[0].images.len(), 1);
    }

    #[test]
    fn form_guard_handle_count_matches_engine_page_image_handles() {
        // Below-ceiling DAG + repeated paints + inherited-resource Form +
        // inline image inside a Form: verify the guard's counted handles match
        // `PdfDocument::page_image_handles(0).len()` exactly.
        // 5: root Form (own /Resources: /Mid 6, /Inherit 8)
        // 6: mid Form (own /Resources: /Leaf 7) calling /Leaf twice
        // 7: leaf Form (own /Resources: /Im0 9) painting /Im0 + 1 inline image
        // 8: resource-less Form painting /Im0 (inherits from root Form? No,
        //    called directly from page -> inherits page /Resources /Im0 9)
        // 9: 8x8 decodable RGB image
        let root_form = form_xobject(Some("/Mid 6 0 R"), b"/Mid Do\n/Mid Do");
        let mid_form = form_xobject(Some("/Leaf 7 0 R"), b"/Leaf Do\n/Leaf Do");
        let leaf_form = form_xobject(
            Some("/Im0 9 0 R"),
            b"/Im0 Do\nBI /W 8 /H 8 /CS /G /BPC 8 ID\n\
              0000000000000000000000000000000000000000000000000000000000000000\nEI",
        );
        let inherit_form = form_xobject(None, b"/Im0 Do\n/Im0 Do");
        let img = tiny_decodable_rgb_image();
        let bytes = single_page_xobject_pdf(
            Some("/Root 5 0 R /Inherit 8 0 R /Im0 9 0 R"),
            b"/Root Do\n/Root Do\n/Inherit Do\n/Im0 Do",
            &[&root_form, &mid_form, &leaf_form, &inherit_form, &img],
        );

        let doc = PdfDocument::from_bytes(bytes).expect("parity fixture opens");
        let mut guard = DocumentFormGuard::new();
        let summary = guard
            .guard_page_counts(&doc, 0)
            .expect("below-ceiling parity fixture passes guard");
        let engine_handles = doc
            .page_image_handles(0)
            .expect("engine reads parity fixture handles");
        assert_eq!(summary.handles, engine_handles.len());
        // 2 * (2 * 2 * (1 + 1)) + 2 + 1 = 19 handles.
        assert_eq!(summary.handles, 19);
    }

    #[test]
    fn repeated_form_xobject_paints_within_budget_recover_as_scanned() {
        let repeated_dos = ["/F0 Do"; 20].join("\n");
        let form = form_xobject(Some("/Im0 6 0 R"), full_page_scan().as_bytes());
        let scan = jbig2_image(612, 792);
        let bytes =
            single_page_xobject_pdf(Some("/F0 5 0 R"), repeated_dos.as_bytes(), &[&form, &scan]);

        let classification = classify(bytes.clone(), None).expect("20 form paints stay in budget");
        assert_eq!(classification.pages[0].kind, PageKind::Scanned);
        assert_eq!(
            classification.pages[0].reason,
            ClassifyReason::NoTextLayerPresent
        );
        assert_eq!(classification.pages_needing_ocr, vec![0]);

        let layout = page_layout(bytes.clone(), None, None, "pdf")
            .expect("page_layout accepts 20 form paints");
        assert_eq!(layout[0].images.len(), 20);

        let images = page_images(bytes, None, None, "pdf", ImageDecode::None, None)
            .expect("page_images accepts 20 form paints");
        assert_eq!(images[0].images.len(), 20);
    }

    #[test]
    fn contents_array_skips_corrupt_member_alongside_empty_or_scan_sibling() {
        let broken_flate = stream_object(b"/Filter /FlateDecode", b"this is not zlib data");
        let empty_stream = stream_object(b"", b"");
        let scan_stream = stream_object(b"", full_page_scan().as_bytes());
        let image = jbig2_image(612, 792);

        // `/Contents [empty_stream, broken_flate_stream]` skips the corrupt
        // member in `pdf_oxide` and leaves the page `Empty`.
        let empty_sibling = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
              /Contents [4 0 R 5 0 R] >>",
            &empty_stream,
            &broken_flate,
        ]);
        let empty_cls = classify(empty_sibling, None)
            .expect("corrupt /Contents array member degrades via engine skip");
        assert_eq!(empty_cls.pages[0].kind, PageKind::Empty);
        assert!(empty_cls.pages_needing_ocr.is_empty());

        // `/Contents [broken_flate_stream, valid_scan_stream]` skips the
        // corrupt member and still recovers the valid scan sibling as `Scanned`.
        let scan_sibling = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im0 4 0 R >> >> \
              /MediaBox [0 0 612 792] /Contents [5 0 R 6 0 R] >>",
            &image,
            &broken_flate,
            &scan_stream,
        ]);
        let scan_cls =
            classify(scan_sibling, None).expect("valid scan sibling in /Contents array recovers");
        assert_eq!(scan_cls.pages[0].kind, PageKind::Scanned);
        assert_eq!(scan_cls.pages[0].reason, ClassifyReason::NoTextLayerPresent);
        assert_eq!(scan_cls.pages_needing_ocr, vec![0]);
    }

    #[test]
    fn overlapping_undecodable_draws_sum_areas_across_paints() {
        // On a 612x792 page (area 484,704 sq pt), one 20x20 pt draw covers
        // 400 / 484,704 = 0.0825% (union is always < 1%). Summing across
        // paints crosses the 1% threshold between 12 paints (0.990%) and 13
        // paints (1.073%).
        let image = jbig2_image(20, 20);
        let draw = placed_image(20.0, 20.0, 50.0, 50.0);

        let below_content = stream_object(b"", [draw.as_str(); 12].join("\n").as_bytes());
        let below = classify(text_and_image_pdf(&[&below_content], &image), None)
            .expect("12 stacked draws classify");
        assert_eq!(below.pages[0].kind, PageKind::Empty);
        assert!(below.pages_needing_ocr.is_empty());

        let above_content = stream_object(b"", [draw.as_str(); 13].join("\n").as_bytes());
        let above = classify_recovered_scan(text_and_image_pdf(&[&above_content], &image));
        assert_eq!(above.pages[0].kind, PageKind::Scanned);
        assert_eq!(above.pages[0].reason, ClassifyReason::NoTextLayerPresent);
        assert_eq!(above.pages_needing_ocr, vec![0]);
    }

    #[test]
    fn classify_with_options_keeps_fail_closed_errors_for_each_policy() {
        let locked = encrypted_pdf("torque", "owner-pw");
        let healthy_content = stream_object(b"", &content_stream("Page zero succeeds"));
        let malformed = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &healthy_content,
            b"<< /Type /Page /Parent 2 0 R >>",
        ]);
        for policy in [InvisibleTextPolicy::UseExisting, InvisibleTextPolicy::Reocr] {
            let options = ClassifyOptions::new(policy);
            assert!(matches!(
                classify_with_options(locked.clone(), None, options),
                Err(PdfError::EncryptedPdf)
            ));
            let err = classify_with_options(malformed.clone(), None, options)
                .err()
                .expect("malformed page 1 must fail closed under either policy");
            assert!(
                err.to_string().contains("page 1"),
                "{policy:?}: malformed page error must retain its page context: {err}"
            );
        }
    }

    /// The new evidence and options are additive: `classify` keeps its exact
    /// signature and `PageClassification` keeps its nine original fields with
    /// their types, still `Copy`.
    #[test]
    fn classify_signature_and_page_classification_shape_stay_compatible() {
        const _CLASSIFY: fn(Vec<u8>, Option<&str>) -> Result<Classification, PdfError> = classify;
        fn assert_copy<T: Copy>() {}
        assert_copy::<PageClassification>();

        let classification = classify(
            pages_pdf(&[SamplePage::Text("born digital text page")]),
            None,
        )
        .unwrap();
        let PageClassification {
            page_index,
            kind,
            reason,
            text_char_count,
            text_area_ratio,
            image_area_ratio,
            invisible_text_ratio,
            garbled_ratio,
            vector_path_count,
            fragmented_word_ratio,
            consecutive_repeat_ratio,
            mean_word_length,
            run_together_ratio,
            columns,
        } = classification.pages[0];
        let _: usize = page_index;
        let _: PageKind = kind;
        let _: ClassifyReason = reason;
        let _: usize = text_char_count;
        let _: f32 = text_area_ratio;
        let _: f32 = image_area_ratio;
        let _: f32 = invisible_text_ratio;
        let _: f32 = garbled_ratio;
        let _: usize = vector_path_count;
        let _: Option<f32> = fragmented_word_ratio;
        let _: Option<f32> = consecutive_repeat_ratio;
        let _: Option<f32> = mean_word_length;
        let _: Option<f32> = run_together_ratio;
        let _: Option<ColumnLayout> = columns;
        // And the pinned shape is the shape of a live value, not just a type.
        assert_eq!(page_index, 0);
    }

    /// N pages sharing one font and one image resource; every page keeps the
    /// font and image in scope so a page can use either.
    fn text_and_image_pdf(contents: &[&[u8]], image: &[u8]) -> Vec<u8> {
        let mut objs: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            Vec::new(),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
            image.to_vec(),
        ];
        let mut kids = Vec::with_capacity(contents.len());
        for content in contents {
            let page_id = objs.len() + 1;
            let stream_id = page_id + 1;
            kids.push(format!("{page_id} 0 R"));
            objs.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> /XObject << /Im0 4 0 R >> >> /MediaBox [0 0 612 792] /Contents {stream_id} 0 R >>"
                )
                .into_bytes(),
            );
            objs.push(content.to_vec());
        }
        objs[1] = format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            contents.len()
        )
        .into_bytes();
        let refs: Vec<&[u8]> = objs.iter().map(Vec::as_slice).collect();
        objects_pdf(&refs)
    }

    /// One Helvetica body line plus `bullets` glyphs of `U+F0B7` drawn from a
    /// Type0 `/Identity-H` font whose `/ToUnicode` CMap maps them: the only
    /// way a private-use bullet reaches the extractor from a non-embedded
    /// font.
    fn pua_bullet_pdf(body: &str, bullets: usize) -> Vec<u8> {
        let tounicode = "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n/CMapName /Test-Pua def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n1 beginbfchar\n<0001> <F0B7>\nendbfchar\nendcmap\nCMapName currentdict /CMap defineresource pop\nend\nend";
        let glyphs = "<0001>".repeat(bullets);
        let content =
            format!("BT /F1 12 Tf 50 700 Td ({body}) Tj ET\nBT /F2 12 Tf 50 680 Td {glyphs} Tj ET");
        objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /MediaBox [0 0 612 792] /Contents 8 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Type /Font /Subtype /Type0 /BaseFont /TestPua /Encoding /Identity-H /DescendantFonts [6 0 R] /ToUnicode 7 0 R >>",
            b"<< /Type /Font /Subtype /CIDFontType2 /BaseFont /TestPua /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 1000 >>",
            &stream_object(b"", tounicode.as_bytes()),
            &stream_object(b"", content.as_bytes()),
        ])
    }

    // --- column layout & analyzed page layout -----------------------------

    /// The body line the column fixtures are set in: 26 alphabetic scalars
    /// across three words, past every per-row floor the detector applies.
    const COLUMN_BODY: &str = "quarterly engineering report";

    /// The second run of the fixture's title band.
    const COLUMN_BANNER_TAIL: &str =
        "engineering program across both printed columns and the appendix";

    /// A two-column page body under a full-width title band: six rows of 12 pt
    /// pitch in each column. The title is two runs ~6 pt apart, so the row
    /// merge is what makes one crossing band of them.
    fn two_column_content() -> String {
        let mut content = format!(
            "BT /F1 10 Tf 50 720 Td (annual review of the quarterly) Tj ET\n\
             BT /F1 10 Tf 187 720 Td ({COLUMN_BANNER_TAIL}) Tj ET\n"
        );
        for row in 0..6 {
            let y = 700 - 12 * row;
            content.push_str(&format!("BT /F1 10 Tf 50 {y} Td ({COLUMN_BODY}) Tj ET\n"));
            content.push_str(&format!("BT /F1 10 Tf 320 {y} Td ({COLUMN_BODY}) Tj ET\n"));
        }
        content
    }

    /// The two-column fixture as bytes.
    fn two_column_pdf() -> Vec<u8> {
        layout_pdf(&two_column_content(), "")
    }

    /// A single-column fixture: eight body lines at the left margin.
    fn single_column_content() -> String {
        let mut content = String::new();
        for row in 0..8 {
            let y = 700 - 12 * row;
            content.push_str(&format!("BT /F1 10 Tf 72 {y} Td ({COLUMN_BODY}) Tj ET\n"));
        }
        content
    }

    /// The single-column fixture as bytes.
    fn single_column_pdf() -> Vec<u8> {
        layout_pdf(&single_column_content(), "")
    }

    #[test]
    fn a_two_column_page_agrees_across_classification_and_the_analyzed_layout() {
        let bytes = two_column_pdf();
        let analyzed = page_layout_with_analysis(bytes.clone(), None, None, "pdf")
            .expect("the fixture analyzes")
            .remove(0);

        let columns = analyzed.columns.expect("the fixture is a two-column page");
        assert_eq!(columns.column_count, 2);
        let (gutter_x0, gutter_x1) = columns.gutter.expect("a two-column page has a gutter");
        assert!(
            near(gutter_x0, 172.83, 0.05) && near(gutter_x1, 320.0, 0.05),
            "gutter {gutter_x0}..{gutter_x1}"
        );
        assert_eq!(columns.left_line_count, 6);
        assert_eq!(columns.right_line_count, 6);
        assert_eq!(columns.vertical_overlap_ratio, Some(1.0));
        assert!(
            columns
                .crossing_ratio
                .is_some_and(|ratio| ratio > 0.0 && ratio <= 0.25),
            "{:?}",
            columns.crossing_ratio
        );

        // The layout entry is `page_layout`'s verbatim: the analysis rides
        // beside it, never inside it.
        let plain = page_layout(bytes.clone(), None, None, "pdf").expect("the fixture lays out");
        assert_eq!(
            analyzed.layout, plain[0],
            "the analyzed entry's layout must be page_layout's, byte for byte"
        );

        // The classification reaches the same verdict through the same rule.
        let classification = classify(bytes, None).expect("the fixture classifies");
        assert_eq!(
            classification.pages[0].columns, analyzed.columns,
            "one normalization and one detector must give one answer"
        );
    }

    #[test]
    fn column_analysis_uses_the_same_translated_frame_as_layout() {
        let mut content = String::from(
            "BT /F1 10 Tf 100 720 Td (annual review of the quarterly) Tj ET\n\
             BT /F1 10 Tf 190 720 Td (engineering program across both printed columns and the appendix) Tj ET\n",
        );
        for row in 0..6 {
            let y = 700 - 12 * row;
            content.push_str(&format!("BT /F1 10 Tf 100 {y} Td ({COLUMN_BODY}) Tj ET\n"));
            content.push_str(&format!("BT /F1 10 Tf 320 {y} Td ({COLUMN_BODY}) Tj ET\n"));
        }
        let stream = stream_object(b"", content.as_bytes());
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
               /MediaBox [100 100 712 892] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &stream,
        ]);

        let analyzed = page_layout_with_analysis(bytes.clone(), None, None, "pdf")
            .expect("the nonzero-origin fixture lays out")
            .remove(0);
        let columns = analyzed
            .columns
            .expect("translation must not discard a valid two-column page");
        assert_eq!(columns.column_count, 2);
        assert_eq!(columns.left_line_count, 6);
        assert_eq!(columns.right_line_count, 6);
        let (gutter_x0, gutter_x1) = columns.gutter.expect("a two-column gutter");
        assert!(near(gutter_x0, 122.83, 0.05) && near(gutter_x1, 220.0, 0.05));
        assert!(analyzed.layout.spans.iter().all(|span| span.bbox.0 >= 0.0));
        assert_eq!(
            classify(bytes, None).expect("the fixture classifies").pages[0].columns,
            analyzed.columns,
            "classification and layout must share the translated frame"
        );
    }

    #[test]
    fn a_two_column_page_reads_the_banner_then_each_column_top_to_bottom() {
        let analyzed = page_layout_with_analysis(two_column_pdf(), None, None, "pdf")
            .expect("the fixture analyzes")
            .remove(0);
        let order = analyzed
            .visual_order
            .clone()
            .expect("a verified layout has an order");
        assert_eq!(order.len(), analyzed.layout.spans.len());
        let mut sorted = order.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(
            sorted,
            (0..analyzed.layout.spans.len()).collect::<Vec<_>>(),
            "visual_order is a full permutation of the page's spans"
        );

        let span = |index: usize| &analyzed.layout.spans[index];
        // The title band first, its runs left to right.
        assert_eq!(
            order[..2]
                .iter()
                .map(|&i| span(i).text.as_str())
                .collect::<Vec<_>>(),
            vec!["annual review of the quarterly", COLUMN_BANNER_TAIL]
        );
        // Then column one, then column two, each top to bottom.
        assert!(
            order[2..8].iter().all(|&i| span(i).bbox.0 == 50.0),
            "column one reads before column two"
        );
        assert!(order[8..].iter().all(|&i| span(i).bbox.0 == 320.0));
        for column in [&order[2..8], &order[8..]] {
            let baselines: Vec<f32> = column.iter().map(|&i| span(i).bbox.1).collect();
            assert!(
                baselines.windows(2).all(|pair| pair[0] > pair[1]),
                "each column reads top to bottom: {baselines:?}"
            );
        }
        // The engine's own span order is untouched: the second title run sits
        // at index 7 there, nowhere near its partner.
        assert_eq!(analyzed.layout.spans[1].text, COLUMN_BODY);
        assert_eq!(analyzed.layout.spans[7].text, COLUMN_BANNER_TAIL);
    }

    #[test]
    fn a_single_column_page_reports_one_flow_in_reading_order() {
        let analyzed = page_layout_with_analysis(single_column_pdf(), None, None, "pdf")
            .expect("the fixture analyzes")
            .remove(0);
        let columns = analyzed.columns.expect("a verified single column");
        assert_eq!(columns.column_count, 1);
        assert_eq!(columns.gutter, None);
        assert_eq!(columns.left_line_count, 8);
        assert_eq!(columns.right_line_count, 0);
        assert_eq!(analyzed.visual_order, Some((0..8).collect::<Vec<usize>>()));
    }

    #[test]
    fn a_page_the_detector_cannot_reason_about_reports_no_analysis() {
        // Sideways two-column prose: a quarter turn leaves its gutter with no
        // render-X position to publish, so the page keeps the engine's own order.
        let rotated = page_layout_with_analysis(
            layout_pdf(&two_column_content(), "/Rotate 90"),
            None,
            None,
            "pdf",
        )
        .expect("the fixture lays out");
        assert_eq!(rotated[0].columns, None);
        assert_eq!(rotated[0].visual_order, None);

        // A blank page carries no column evidence either, and is not an error.
        let blank =
            page_layout_with_analysis(layout_pdf("", ""), None, None, "pdf").expect("blank page");
        assert_eq!(blank[0].columns, None);
        assert_eq!(blank[0].visual_order, None);
        assert!(blank[0].layout.spans.is_empty());
    }

    /// The analysis is additive: `page_layout` keeps its exact signature,
    /// `PageLayoutData` keeps its exact field set and types, and the new
    /// analysis surface pairs its fields the way the contract states.
    #[test]
    fn page_layout_signatures_and_entry_shapes_stay_compatible() {
        type LayoutFn<T> =
            fn(Vec<u8>, Option<&[usize]>, Option<&str>, &'static str) -> Result<Vec<T>, PagesError>;
        let _: LayoutFn<PageLayoutData> = page_layout;
        let _: LayoutFn<AnalyzedPageLayout> = page_layout_with_analysis;

        let analyzed = page_layout_with_analysis(two_column_pdf(), None, None, "pdf")
            .expect("the fixture analyzes")
            .remove(0);
        // Exhaustive patterns: a field added, removed, or retyped is a compile
        // error here, which is the SemVer claim.
        let AnalyzedPageLayout {
            layout,
            columns,
            visual_order,
        } = analyzed;
        let PageLayoutData {
            page_index,
            format,
            geometry,
            spans,
            lines,
            images,
        } = layout;
        let _: usize = page_index;
        let _: String = format;
        let _: Option<PageBox> = geometry;
        let _: Vec<LayoutSpan> = spans;
        let _: Vec<LayoutLine> = lines;
        let _: Vec<LayoutImage> = images;
        let _: Option<ColumnLayout> = columns;
        let _: Option<Vec<usize>> = visual_order;
        assert_eq!(page_index, 0);
    }

    // --- text layout: raw vs visual reading order -------------------------

    /// The visual layout option, spelled once.
    fn visual() -> PdfTextOptions {
        PdfTextOptions::new(PdfTextLayout::Visual)
    }

    /// The paragraph layout option, spelled once.
    fn paragraphs() -> PdfTextOptions {
        PdfTextOptions::new(PdfTextLayout::Paragraphs)
    }

    /// The text one page renders in a layout.
    fn page_text_in(bytes: Vec<u8>, layout: PdfTextLayout) -> String {
        page_text_with_options(bytes, None, None, PdfTextOptions::new(layout))
            .expect("the fixture reads")
            .remove(0)
    }

    /// The body rows of a fixture's verified single-column layout.
    ///
    /// A rendering assertion that expected the engine's own row order anyway
    /// would also pass through the raw fallback, so the fixture's layout is
    /// asserted first: the visual path really produced the text.
    fn detected_single_column_rows(bytes: &[u8]) -> usize {
        let analyzed = page_layout_with_analysis(bytes.to_vec(), None, None, "pdf")
            .expect("the fixture lays out")
            .remove(0);
        let columns = analyzed.columns.expect("the fixture has a verified layout");
        assert_eq!(columns.column_count, 1, "the fixture is one text flow");
        columns.left_line_count
    }

    /// A one-font, N-page document from raw content streams: the base the
    /// text-layout parity tests need.
    fn layout_pages_pdf(page_contents: &[String]) -> Vec<u8> {
        let mut objs: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            Vec::new(), // slot 2: filled once page object IDs are known
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
        ];
        let mut kids: Vec<String> = Vec::with_capacity(page_contents.len());
        for content in page_contents {
            let page_id = objs.len() + 1;
            let stream_id = page_id + 1;
            kids.push(format!("{page_id} 0 R"));
            objs.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> \
                     /MediaBox [0 0 612 792] /Contents {stream_id} 0 R >>"
                )
                .into_bytes(),
            );
            objs.push(stream_object(b"", content.as_bytes()));
        }
        objs[1] = format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            page_contents.len()
        )
        .into_bytes();
        let refs: Vec<&[u8]> = objs.iter().map(Vec::as_slice).collect();
        objects_pdf(&refs)
    }

    #[test]
    fn raw_layout_is_the_legacy_text_byte_for_byte() {
        let bytes = two_column_pdf();
        let legacy = extract(bytes.clone(), None).unwrap();
        let raw = PdfTextOptions::new(PdfTextLayout::Raw);

        let with_options = extract_with_options(bytes.clone(), None, raw).unwrap();
        assert_eq!(with_options.pages, legacy.pages);
        assert_eq!(with_options.markdown, legacy.markdown);
        assert_eq!(
            page_text_with_options(bytes.clone(), None, None, raw).unwrap(),
            page_text(bytes.clone(), None, None).unwrap()
        );
        // The default options are `Raw`, so an options-taking call that passes
        // nothing has the legacy answer too.
        assert_eq!(PdfTextOptions::default().layout, PdfTextLayout::Raw);
        assert_eq!(
            extract_with_options(bytes, None, PdfTextOptions::default())
                .unwrap()
                .pages,
            legacy.pages
        );
    }

    #[test]
    fn visual_layout_reads_a_two_column_page_in_column_order() {
        // The two columns' lines differ, so the rendered order - not just the
        // block separation - is what the assertion proves.
        let suffixes = ["one", "two", "three", "four", "five", "six"];
        let mut content = format!(
            "BT /F1 10 Tf 50 720 Td (annual review of the quarterly) Tj ET\n\
             BT /F1 10 Tf 187 720 Td ({COLUMN_BANNER_TAIL}) Tj ET\n"
        );
        for (row, suffix) in suffixes.iter().enumerate() {
            let y = 700 - 12 * row;
            content.push_str(&format!(
                "BT /F1 10 Tf 50 {y} Td (left column body line number {suffix}) Tj ET\n"
            ));
            content.push_str(&format!(
                "BT /F1 10 Tf 250 {y} Td (right column text line number {suffix}) Tj ET\n"
            ));
        }
        let bytes = layout_pdf(&content, "");

        // The fixture really is a tight-gutter page: the columns are close
        // enough that the legacy assembly cannot tell them apart.
        let analyzed = page_layout_with_analysis(bytes.clone(), None, None, "pdf")
            .expect("the fixture analyzes")
            .remove(0);
        let columns = analyzed.columns.expect("the fixture is a two-column page");
        let (gutter_x0, gutter_x1) = columns.gutter.expect("a two-column page has a gutter");
        assert!(
            gutter_x1 - gutter_x0 < 50.0,
            "expected a tight gutter, got {gutter_x0}..{gutter_x1}"
        );

        let banner = format!("annual review of the quarterly {COLUMN_BANNER_TAIL}");
        let left: Vec<String> = suffixes
            .iter()
            .map(|suffix| format!("left column body line number {suffix}"))
            .collect();
        let right: Vec<String> = suffixes
            .iter()
            .map(|suffix| format!("right column text line number {suffix}"))
            .collect();
        assert_eq!(
            page_text_in(bytes.clone(), PdfTextLayout::Visual),
            format!("{banner}\n\n{}\n\n{}", left.join("\n"), right.join("\n")),
            "the banner, then column one top to bottom, then column two"
        );
        assert_ne!(
            page_text_in(bytes.clone(), PdfTextLayout::Raw),
            page_text_in(bytes, PdfTextLayout::Visual),
            "the legacy assembly must not already read this page column by column"
        );
    }

    /// A three-column table whose first description wraps onto a second line.
    fn wrapped_table_content(sideways: bool) -> String {
        let rows: [&[(&str, i32)]; 6] = [
            &[
                ("HVAC Rooftop Unit Replacement and", 50),
                ("12,500", 340),
                ("$450,000", 420),
            ],
            &[("Controls Upgrade Phase 2", 50)],
            &[
                ("Window resealing and glazing works", 50),
                ("3,200", 340),
                ("$180,000", 420),
            ],
            &[
                ("Lobby millwork refinishing works", 50),
                ("1,800", 340),
                ("$96,000", 420),
            ],
            &[
                ("Roof drainage improvement works", 50),
                ("900", 340),
                ("$9,000", 420),
            ],
            &[
                ("Gutter and downpipe renewal works", 50),
                ("2,400", 340),
                ("$12,000", 420),
            ],
        ];
        let mut content = String::new();
        for (row, cells) in rows.iter().enumerate() {
            let baseline = 500 - 12 * row as i32;
            for (text, x) in cells.iter() {
                if sideways {
                    content.push_str(&format!(
                        "BT /F1 10 Tf 0 1 -1 0 {} {x} Tm ({text}) Tj ET\n",
                        612 - baseline
                    ));
                } else {
                    content.push_str(&format!("BT /F1 10 Tf {x} {baseline} Td ({text}) Tj ET\n"));
                }
            }
        }
        content
    }

    #[test]
    fn visual_layout_rebuilds_a_wrapped_table_record() {
        // The description's two lines are one record, and the quantities and
        // prices close it rather than separating it.
        let bytes = layout_pdf(&wrapped_table_content(false), "");

        let analyzed = page_layout_with_analysis(bytes.clone(), None, None, "pdf")
            .expect("the fixture analyzes")
            .remove(0);
        let columns = analyzed.columns.expect("the fixture is a table page");
        assert_eq!(columns.column_count, 1);
        assert_eq!(columns.gutter, None);
        assert_eq!(
            columns.left_line_count, 6,
            "five records, one of them two lines"
        );

        let expected = "HVAC Rooftop Unit Replacement and\n\
                        Controls Upgrade Phase 2 12,500 $450,000\n\n\
                        Window resealing and glazing works 3,200 $180,000\n\n\
                        Lobby millwork refinishing works 1,800 $96,000\n\n\
                        Roof drainage improvement works 900 $9,000\n\n\
                        Gutter and downpipe renewal works 2,400 $12,000";
        assert_eq!(page_text_in(bytes.clone(), PdfTextLayout::Visual), expected);
        assert_eq!(
            page_text_in(bytes, PdfTextLayout::Paragraphs),
            expected,
            "table records take no prose heading, indent, or list rules"
        );
    }

    #[test]
    fn sideways_wrapped_tables_read_through_every_page_turn() {
        let upright = layout_pdf(&wrapped_table_content(false), "");
        let expected = page_text_in(upright, PdfTextLayout::Visual);
        for extras in ["", "/Rotate 90", "/Rotate 180", "/Rotate 270"] {
            let bytes = layout_pdf(&wrapped_table_content(true), extras);
            let analyzed = page_layout_with_analysis(bytes.clone(), None, None, "pdf")
                .unwrap_or_else(|error| panic!("{extras}: layout failed: {error}"))
                .remove(0);
            let columns = analyzed
                .columns
                .unwrap_or_else(|| panic!("{extras}: the sideways table analyzes"));
            assert_eq!(columns.column_count, 1, "{extras}");
            assert_eq!(columns.gutter, None, "{extras}");
            assert_eq!(columns.left_line_count, 6, "{extras}");
            let mut order = analyzed.visual_order.expect("an order for the table");
            order.sort_unstable();
            assert_eq!(
                order,
                (0..analyzed.layout.spans.len()).collect::<Vec<_>>(),
                "{extras}: every span appears exactly once"
            );
            assert_eq!(
                page_text_in(bytes.clone(), PdfTextLayout::Visual),
                expected,
                "{extras}"
            );
            assert_eq!(
                page_text_in(bytes, PdfTextLayout::Paragraphs),
                expected,
                "{extras}"
            );
        }
    }

    #[test]
    fn visual_layout_separates_runs_across_a_font_change() {
        // Helvetica's 10 pt `Hel` is 15 pt wide. The Times run starts 1.2 pt
        // later: inside the same-style 1.5 pt kern window, but outside the
        // 0.5 pt window a font transition permits.
        let mut content = String::from(
            "BT /F1 10 Tf 50 700 Td (Hel) Tj ET\n\
             BT /F2 10 Tf 66.2 700 Td (lo) Tj ET\n",
        );
        for row in 1..8 {
            content.push_str(&format!(
                "BT /F1 10 Tf 50 {} Td ({COLUMN_BODY}) Tj ET\n",
                700 - 12 * row
            ));
        }
        let stream = stream_object(b"", content.as_bytes());
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R /F2 6 0 R >> >> \
               /MediaBox [0 0 612 792] /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &stream,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Times-Roman >>",
        ]);
        assert_eq!(detected_single_column_rows(&bytes), 8);
        let layout = page_layout(bytes.clone(), None, None, "pdf").unwrap();
        let spans = &layout[0].spans;
        assert_eq!(spans[0].font_name, "Helvetica");
        assert_eq!(spans[1].font_name, "Times-Roman");
        assert!(near(
            spans[1].bbox.0 - (spans[0].bbox.0 + spans[0].bbox.2),
            1.2,
            0.01
        ));

        let expected = format!("Hel lo\n{}", [COLUMN_BODY; 7].join("\n"));
        assert_eq!(page_text_in(bytes, PdfTextLayout::Visual), expected);
    }

    #[test]
    fn visual_layout_keeps_a_right_aligned_rail_on_its_entry_line() {
        let mut content = String::new();
        for row in 0..6 {
            let y = 700 - 12 * row;
            content.push_str(&format!("BT /F1 10 Tf 50 {y} Td ({COLUMN_BODY}) Tj ET\n"));
            content.push_str(&format!("BT /F1 10 Tf 560 {y} Td (12) Tj ET\n"));
        }
        let bytes = layout_pdf(&content, "");
        assert_eq!(
            detected_single_column_rows(&bytes),
            6,
            "the rail page is a verified single column of six prose rows"
        );
        let expected = vec![format!("{COLUMN_BODY} 12"); 6].join("\n");
        assert_eq!(page_text_in(bytes, PdfTextLayout::Visual), expected);
    }

    #[test]
    fn visual_layout_separates_a_paragraph_gap_from_uniform_leading() {
        let mut content = String::new();
        for baseline in [700, 688, 676, 664, 652, 640, 600, 588, 576] {
            content.push_str(&format!(
                "BT /F1 10 Tf 72 {baseline} Td ({COLUMN_BODY}) Tj ET\n"
            ));
        }
        let bytes = layout_pdf(&content, "");
        assert_eq!(
            detected_single_column_rows(&bytes),
            9,
            "the fixture is a verified single column of nine rows"
        );
        let expected = format!(
            "{}\n\n{}",
            [COLUMN_BODY; 6].join("\n"),
            [COLUMN_BODY; 3].join("\n")
        );
        assert_eq!(page_text_in(bytes, PdfTextLayout::Visual), expected);
    }

    #[test]
    fn visual_layout_falls_back_to_raw_on_a_page_without_a_layout() {
        // Sideways two-column prose has no render-X gutter to publish, so the
        // reading-order answers are the engine's own text, byte for byte.
        let rotated = layout_pdf(&two_column_content(), "/Rotate 90");
        let raw = page_text(rotated.clone(), None, None).unwrap();
        for options in [visual(), paragraphs()] {
            assert_eq!(
                page_text_with_options(rotated.clone(), None, None, options).unwrap(),
                raw
            );
            let raw_extract = extract(rotated.clone(), None).unwrap();
            let ordered_extract = extract_with_options(rotated.clone(), None, options).unwrap();
            assert_eq!(ordered_extract.pages, raw_extract.pages);
        }

        // And a page below the evidence floor (two body lines) reads raw too.
        let sparse = layout_pdf(
            "BT /F1 10 Tf 72 700 Td (one short line) Tj ET\n\
             BT /F1 10 Tf 72 688 Td (another short line) Tj ET",
            "",
        );
        for layout in [PdfTextLayout::Visual, PdfTextLayout::Paragraphs] {
            assert_eq!(
                page_text_in(sparse.clone(), layout),
                page_text_in(sparse.clone(), PdfTextLayout::Raw)
            );
        }
    }

    // --- running-chrome stamps on a multi-page flow -------------------------

    /// Lines per paragraph in the multi-page flow fixtures.
    const FLOW_PARAGRAPH_LINES: usize = 6;

    /// One flow page's text, paragraph by paragraph: three six-line paragraphs
    /// whose 18 rows differ only in their numerals, so the engine's
    /// running-chrome heuristic collapses all 18 rows to one shared
    /// digit-collapsed signature.
    fn flow_page_paragraphs(page: usize) -> Vec<Vec<String>> {
        (1..=3)
            .map(|paragraph| {
                (1..=FLOW_PARAGRAPH_LINES)
                    .map(|line| {
                        format!(
                            "page {page} paragraph {paragraph} line {line} of the quarterly report"
                        )
                    })
                    .collect()
            })
            .collect()
    }

    /// A flow page in document order: one line per body row, a blank line
    /// between paragraphs.
    fn flow_page_text(page: usize) -> String {
        flow_page_paragraphs(page)
            .iter()
            .map(|paragraph| paragraph.join("\n"))
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    /// The content stream of one flow page: three six-line paragraphs at 13 pt
    /// leading from a 760 pt first baseline with an 8 pt gap between them, so
    /// the whole first paragraph sits inside the top margin band where
    /// positional clustering stamps rows 4-6 of paragraph 1 on later pages.
    fn flow_page_content(page: usize) -> String {
        let mut content = String::new();
        let mut baseline = 760.0;
        let paragraphs = flow_page_paragraphs(page);
        let last = paragraphs.len() - 1;
        for (index, lines) in paragraphs.iter().enumerate() {
            for line in lines {
                content.push_str(&format!("BT /F1 10 Tf 72 {baseline} Td ({line}) Tj ET\n"));
                baseline -= 13.0;
            }
            if index < last {
                baseline -= 8.0;
            }
        }
        content
    }

    /// A single-column flow of `pages` pages that all carry the same shape, so
    /// every page after the first is stamped by the heuristic.
    fn flow_pdf(pages: usize) -> Vec<u8> {
        layout_pages_pdf(&(0..pages).map(flow_page_content).collect::<Vec<_>>())
    }

    /// The runs one page reports as artifacts through the layout probe, whose
    /// `is_artifact` is the engine's raw stamp. The witness that a fixture
    /// really reproduces the running-chrome heuristic, so an ordering
    /// assertion cannot pass on a page it no longer touches.
    fn engine_stamped_spans(bytes: Vec<u8>, page: usize) -> Vec<String> {
        let layout = page_layout(bytes, None, None, "pdf").expect("the fixture lays out");
        layout[page]
            .spans
            .iter()
            .filter(|span| span.is_artifact)
            .map(|span| span.text.clone())
            .collect()
    }

    /// One page's verified single-column row count.
    fn detected_rows_on(bytes: Vec<u8>, page: usize) -> usize {
        let analyzed = page_layout_with_analysis(bytes, Some(&[page]), None, "pdf")
            .expect("the fixture lays out")
            .remove(0);
        let columns = analyzed.columns.expect("the page has a verified layout");
        assert_eq!(columns.column_count, 1, "page {page} is one text flow");
        columns.left_line_count
    }

    /// The artifact disposition table: only the ambiguous `Pagination(Other)`
    /// stamp, and no stamp at all, keep a run in the page's body flow. Every
    /// named furniture kind, the bare page number included, stays furniture.
    #[test]
    fn layout_artifact_keeps_only_the_ambiguous_pagination_stamp_in_the_body() {
        use pdf_oxide::extractors::text::{ArtifactType, PaginationSubtype};

        assert!(!is_layout_artifact(None));
        assert!(!is_layout_artifact(Some(&ArtifactType::Pagination(
            PaginationSubtype::Other
        ))));
        for furniture in [
            ArtifactType::Pagination(PaginationSubtype::Header),
            ArtifactType::Pagination(PaginationSubtype::Footer),
            ArtifactType::Pagination(PaginationSubtype::Watermark),
            ArtifactType::Pagination(PaginationSubtype::PageNumber),
            ArtifactType::Layout,
            ArtifactType::Page,
            ArtifactType::Background,
        ] {
            assert!(is_layout_artifact(Some(&furniture)), "{furniture:?}");
        }
    }

    /// Every page after the first reads its paragraphs in geometric order:
    /// the engine's running-chrome heuristic stamps rows 4-6 of paragraph 1 on
    /// each later page `Pagination(Other)`, and those rows must stay with the
    /// body they belong to rather than trail the page.
    #[test]
    fn page_two_paragraphs_keep_geometric_order_in_both_text_layouts() {
        for pages in [2usize, 3] {
            let bytes = flow_pdf(pages);

            for page in 1..pages {
                let stamped = engine_stamped_spans(bytes.clone(), page);
                assert!(
                    stamped
                        .iter()
                        .any(|text| text.starts_with(&format!("page {page} paragraph 1 "))),
                    "{pages} pages: page {page} must reproduce the engine's stamp, \
                     got {stamped:?}"
                );
                assert_eq!(
                    detected_rows_on(bytes.clone(), page),
                    3 * FLOW_PARAGRAPH_LINES,
                    "{pages} pages: page {page} keeps every body row"
                );
            }

            for options in [visual(), paragraphs()] {
                let rendered = page_text_with_options(bytes.clone(), None, None, options)
                    .expect("the fixture reads");
                let expected: Vec<String> = (0..pages).map(flow_page_text).collect();
                assert_eq!(rendered, expected, "{pages} pages, {options:?}");
            }
        }
    }

    /// A word-processor-shaped tagged flow: an `/H2` section heading in the top
    /// margin, a `/Artifact BMC` bare page-number footer, and ten body rows
    /// below the band. Page two's heading keeps its place above its body, and the
    /// footer folio keeps its words at the end of the page.
    #[test]
    fn page_two_section_heading_keeps_its_place_above_the_body() {
        let content: Vec<String> = (0..2)
            .map(|page| {
                let mut content = format!(
                    "/Artifact BMC\nBT /F1 9 Tf 300 40 Td ({}) Tj ET\nEMC\n\
                     /H2 << /MCID 0 >> BDC\nBT /F1 16 Tf 72 740 Td (Section {}) Tj ET\nEMC\n",
                    page + 1,
                    page + 1
                );
                for row in 0..10 {
                    content.push_str(&format!(
                        "BT /F1 10 Tf 72 {} Td (the section body line {row} of the quarterly report) Tj ET\n",
                        680 - 12 * row
                    ));
                }
                content
            })
            .collect();
        let bytes = layout_pages_pdf(&content);

        // The heading carries the ambiguous stamp and the folio the engine's
        // bare-page-number stamp, exercising both sides of the normalization.
        let stamped = engine_stamped_spans(bytes.clone(), 1);
        assert!(
            stamped.iter().any(|text| text == "Section 2")
                && stamped.iter().any(|text| text == "2"),
            "the fixture must reproduce both stamps, got {stamped:?}"
        );

        for page in 0..2 {
            assert_eq!(
                detected_rows_on(bytes.clone(), page),
                11,
                "page {page}: the heading and ten body rows use the detected layout"
            );
        }

        let body = (0..10)
            .map(|row| format!("the section body line {row} of the quarterly report"))
            .collect::<Vec<_>>()
            .join("\n");
        for options in [visual(), paragraphs()] {
            let rendered =
                page_text_with_options(bytes.clone(), None, None, options).expect("reads");
            assert_eq!(rendered[0], format!("Section 1\n\n{body}\n\n1"));
            assert_eq!(
                rendered[1],
                format!("Section 2\n\n{body}\n\n2"),
                "page two's heading stays ahead of its body; the folio keeps its words \
                 but reads last"
            );
        }
    }

    /// A two-column page whose title band and centred bare folio sit in the
    /// margin bands: the band's second run gets the heuristic stamp, and the
    /// page must still detect two columns and read the band, then the left
    /// column, then the right, with the folio last.
    #[test]
    fn page_two_columns_survive_the_running_chrome_stamp() {
        let suffixes = ["one", "two", "three", "four", "five", "six"];
        // Centred bare folios that grow a digit on the third page.
        let folios = ["1", "2", "10"];
        let content: Vec<String> = (0..3)
            .map(|page| {
                let mut content = format!(
                    "BT /F1 10 Tf 50 720 Td (annual review of the quarterly) Tj ET\n\
                     BT /F1 10 Tf 187 720 Td ({COLUMN_BANNER_TAIL} on page {}) Tj ET\n",
                    page + 1
                );
                for (row, suffix) in suffixes.iter().enumerate() {
                    let y = 700 - 12 * row;
                    content.push_str(&format!(
                        "BT /F1 10 Tf 50 {y} Td (left column body line number {suffix}) Tj ET\n"
                    ));
                    content.push_str(&format!(
                        "BT /F1 10 Tf 320 {y} Td (right column text line number {suffix}) Tj ET\n"
                    ));
                }
                content.push_str(&format!(
                    "BT /F1 10 Tf 300 40 Td ({}) Tj ET\n",
                    folios[page]
                ));
                content
            })
            .collect();
        let bytes = layout_pages_pdf(&content);

        let stamped = engine_stamped_spans(bytes.clone(), 1);
        assert!(
            stamped.iter().any(|text| text.ends_with("on page 2"))
                && stamped.iter().any(|text| text == "2"),
            "the fixture must reproduce both stamps, got {stamped:?}"
        );

        for page in 0..3 {
            let analyzed = page_layout_with_analysis(bytes.clone(), Some(&[page]), None, "pdf")
                .expect("the fixture lays out")
                .remove(0);
            let columns = analyzed.columns.expect("the page keeps its columns");
            assert_eq!(columns.column_count, 2, "page {page}");
            assert!(columns.gutter.is_some(), "page {page}");
            assert_eq!(
                (columns.left_line_count, columns.right_line_count),
                (6, 6),
                "page {page}: only the body rows widen the columns; the folio stays out"
            );
        }

        let left = suffixes
            .iter()
            .map(|suffix| format!("left column body line number {suffix}"))
            .collect::<Vec<_>>()
            .join("\n");
        let right = suffixes
            .iter()
            .map(|suffix| format!("right column text line number {suffix}"))
            .collect::<Vec<_>>()
            .join("\n");
        let rendered = page_text_with_options(bytes, None, None, visual()).expect("reads");
        for page in 0..3 {
            assert_eq!(
                rendered[page],
                format!(
                    "annual review of the quarterly {COLUMN_BANNER_TAIL} on page {}\n\n{left}\n\n{right}\n\n{}",
                    page + 1,
                    folios[page]
                ),
                "page {page}: band, then the left column, then the right, then the folio"
            );
        }
    }

    /// Declared furniture keeps its place at the end of the page (a `/Subtype
    /// /Header` and `/Subtype /Footer`), while an unsubtyped `/Artifact << /Type
    /// /Pagination >>` resolves to the same `Pagination(Other)` value the
    /// heuristic uses and so keeps its geometric place, quietly in the body.
    #[test]
    fn a_declared_artifact_reads_last_but_an_unsubtyped_pagination_artifact_does_not() {
        let mut content = String::from(
            "/Artifact << /Type /Pagination /Subtype /Header >> BDC\n\
             BT /F1 24 Tf 72 720 Td (Header) Tj ET\nEMC\n\
             /Artifact << /Type /Pagination /Subtype /Footer >> BDC\n\
             BT /F1 12 Tf 72 60 Td (Footer) Tj ET\nEMC\n\
             /Artifact << /Type /Pagination >> BDC\n\
             BT /F1 12 Tf 72 748 Td (Unsubtyped) Tj ET\nEMC\n",
        );
        for row in 0..8 {
            content.push_str(&format!(
                "BT /F1 10 Tf 72 {} Td ({COLUMN_BODY}) Tj ET\n",
                700 - 12 * row
            ));
        }
        let bytes = layout_pdf(&content, "");
        let analyzed = page_layout_with_analysis(bytes.clone(), None, None, "pdf")
            .expect("the fixture lays out")
            .remove(0);
        let columns = analyzed.columns.expect("the page has a verified layout");
        assert_eq!(columns.column_count, 1);
        assert_eq!(
            columns.left_line_count, 9,
            "the unsubtyped pagination run joins the eight body rows; the declared pair stays out"
        );
        let expected_body = [COLUMN_BODY; 8].join("\n");
        assert_eq!(
            page_text_in(bytes, PdfTextLayout::Visual),
            format!("Unsubtyped\n\n{expected_body}\n\nHeader\nFooter"),
            "the unsubtyped pagination artifact stays in the body; the declared pair tails the page"
        );
    }

    /// A folio in the top margin band, drawn sideways, over a twelve-row body.
    /// The `folio` argument is the text-matrix line that draws it, so the same
    /// fixture can put it above the body or inside it.
    fn folio_pages(declared: bool, folio: fn(usize) -> String) -> Vec<u8> {
        let content: Vec<String> = (0..2)
            .map(|page| {
                let rotated = folio(page);
                let mut stream = if declared {
                    format!(
                        "/Artifact << /Type /Pagination /Subtype /Header >> BDC\n{rotated}\nEMC\n"
                    )
                } else {
                    format!("{rotated}\n")
                };
                for row in 0..12 {
                    stream.push_str(&format!(
                        "BT /F1 10 Tf 72 {} Td (body line {row} of the quarterly report) Tj ET\n",
                        660 - 12 * row
                    ));
                }
                stream
            })
            .collect();
        layout_pages_pdf(&content)
    }

    /// An undeclared recurring `Page N` run in the top margin band earns the
    /// ambiguous `Pagination(Other)` stamp on page 2. Drawn at 45 degrees it is
    /// not cardinal text, so keeping it in the body makes both pages decline
    /// consistently (`columns.is_none()`, `visual == raw`). The identical
    /// geometry declared as a `/Subtype /Header` artifact is furniture, which the
    /// detector passes over, so both pages still analyze as a single column.
    #[test]
    fn non_cardinal_running_folio_declines_both_pages_while_declared_header_analyzes() {
        let skewed = |page: usize| {
            format!(
                "BT /F1 10 Tf 0.7071 0.7071 -0.7071 0.7071 300 700 Tm (Page {}) Tj ET",
                page + 1
            )
        };

        let undeclared = folio_pages(false, skewed);
        let analyzed =
            page_layout_with_analysis(undeclared.clone(), None, None, "pdf").expect("lays out");
        let stamped: Vec<(String, f32)> = analyzed[1]
            .layout
            .spans
            .iter()
            .filter(|span| span.is_artifact)
            .map(|span| (span.text.clone(), span.rotation_degrees))
            .collect();
        assert_eq!(
            stamped,
            vec![("Page 2".to_string(), 45.0)],
            "page 2 must reproduce the rotated heuristic stamp"
        );
        assert!(analyzed[0].columns.is_none(), "page 1 declines to raw");
        assert!(analyzed[1].columns.is_none(), "page 2 declines to raw");
        let visual_text =
            page_text_with_options(undeclared.clone(), None, None, visual()).expect("reads");
        let raw_text = page_text_with_options(
            undeclared,
            None,
            None,
            PdfTextOptions::new(PdfTextLayout::Raw),
        )
        .expect("reads");
        assert_eq!(
            visual_text, raw_text,
            "both pages fall back to raw consistently"
        );

        let declared = folio_pages(true, skewed);
        let analyzed = page_layout_with_analysis(declared, None, None, "pdf").expect("lays out");
        for (page, entry) in analyzed.iter().enumerate() {
            let columns = entry
                .columns
                .as_ref()
                .unwrap_or_else(|| panic!("page {} analyzes", page + 1));
            assert_eq!(columns.column_count, 1, "page {}", page + 1);
            assert_eq!(
                columns.left_line_count,
                12,
                "page {}: declared furniture is not a reading frame",
                page + 1
            );
        }
    }

    /// A cardinal folio drawn inside the body's own box: it overlaps the body on
    /// both axes, so which of the two reads first is a guess the detector refuses
    /// to make and the page falls back to raw order.
    #[test]
    fn a_rotated_folio_inside_the_body_declines_the_page() {
        let bytes = folio_pages(false, |page| {
            format!("BT /F1 10 Tf 0 1 -1 0 200 600 Tm (Page {}) Tj ET", page + 1)
        });
        let analyzed =
            page_layout_with_analysis(bytes.clone(), None, None, "pdf").expect("lays out");
        for (page, entry) in analyzed.iter().enumerate() {
            assert!(
                entry.columns.is_none(),
                "page {}: a rotated label inside the body declines",
                page + 1
            );
            assert!(entry.visual_order.is_none(), "page {}", page + 1);
        }
        assert_eq!(
            page_text_in(bytes.clone(), PdfTextLayout::Visual),
            page_text_in(bytes, PdfTextLayout::Raw),
            "the page falls back to the engine's own order"
        );
    }

    /// A cardinal folio clear of the body on one axis is its own reading frame:
    /// the page analyzes, the folio reads first, and it contributes its own row
    /// to the single flow's line count.
    #[test]
    fn a_disjoint_rotated_folio_reads_first_as_its_own_frame() {
        let bytes = folio_pages(false, |page| {
            format!("BT /F1 10 Tf 0 1 -1 0 300 700 Tm (Page {}) Tj ET", page + 1)
        });
        let analyzed =
            page_layout_with_analysis(bytes.clone(), None, None, "pdf").expect("lays out");
        for (page, entry) in analyzed.iter().enumerate() {
            let columns = entry
                .columns
                .as_ref()
                .unwrap_or_else(|| panic!("page {} analyzes", page + 1));
            assert_eq!(columns.column_count, 1, "page {}", page + 1);
            assert_eq!(columns.gutter, None, "page {}", page + 1);
            assert_eq!(
                columns.left_line_count,
                13,
                "page {}: the folio's own row reads with the twelve body rows",
                page + 1
            );
            let order = entry.visual_order.as_ref().expect("an order for the page");
            let first = &entry.layout.spans[order[0]];
            assert_eq!(first.text, format!("Page {}", page + 1));
            assert_eq!(first.rotation_degrees, 90.0);
        }
        let text = page_text_in(bytes, PdfTextLayout::Visual);
        assert!(
            text.contains("Page 1\n\nbody line 0 of the quarterly report"),
            "the folio reads before the body: {text:?}"
        );
    }

    /// A /Rotate 90 page of horizontal prose reads in the page's own frame: the
    /// turn and the turn back cancel, so the analysis and the rendered text are
    /// the upright page's.
    #[test]
    fn a_quarter_turned_page_analyzes_and_renders_in_its_own_frame() {
        let upright = single_column_pdf();
        let rotated = layout_pdf(&single_column_content(), "/Rotate 90");
        let analyzed = page_layout_with_analysis(rotated.clone(), None, None, "pdf")
            .expect("lays out")
            .remove(0);
        let upright_analysis = page_layout_with_analysis(upright.clone(), None, None, "pdf")
            .expect("lays out")
            .remove(0);
        assert_eq!(analyzed.columns, upright_analysis.columns);
        assert_eq!(
            analyzed.visual_order, upright_analysis.visual_order,
            "the page turn does not reorder its own reading frame"
        );
        assert_eq!(
            page_text_in(rotated, PdfTextLayout::Visual),
            page_text_in(upright, PdfTextLayout::Visual)
        );
    }

    /// A zero-rotation mirror is not a cardinal reading frame. The engine's
    /// mirrored flag must cross the private span seam so the page fails closed.
    #[test]
    fn mirrored_body_text_declines_instead_of_reading_as_a_half_turn() {
        let mut content = String::new();
        for row in 0..8 {
            let y = 700 - 12 * row;
            content.push_str(&format!(
                "BT /F1 10 Tf 1 0 0 -1 72 {y} Tm ({COLUMN_BODY}) Tj ET\n"
            ));
        }
        let bytes = layout_pdf(&content, "");
        let doc = PdfDocument::from_bytes(bytes.clone()).expect("opens");
        let spans = doc.extract_spans(0).expect("spans");
        assert_eq!(spans.len(), 8);
        let frame = RenderFrame::read(&doc, 0).expect("frame").expect("frame");
        let inputs = span_inputs(&frame, &spans);
        assert!(
            inputs.iter().all(|span| span.is_mirrored),
            "the fixture must exercise the mirrored flag across the private seam"
        );
        let mut unmirrored = inputs;
        for span in &mut unmirrored {
            span.is_mirrored = false;
        }
        assert!(
            analyze_page_spans(&detector_frame(&frame), &unmirrored).is_some(),
            "the same geometry must analyze without the mirrored flag"
        );
        let analyzed = page_layout_with_analysis(bytes.clone(), None, None, "pdf")
            .expect("lays out")
            .remove(0);
        assert_eq!(analyzed.columns, None);
        assert_eq!(analyzed.visual_order, None);
        assert_eq!(
            page_text_in(bytes.clone(), PdfTextLayout::Visual),
            page_text_in(bytes, PdfTextLayout::Raw)
        );
    }

    /// Sideways content crosses the engine's pre-mapped span path on rotated
    /// pages. A crop with a non-zero origin must be translated exactly once.
    #[test]
    fn sideways_content_reads_through_every_page_turn_and_a_crop() {
        let mut content = String::new();
        for row in 0..8 {
            let local_y = 500 - 12 * row;
            let raw_x = 612 - local_y;
            content.push_str(&format!(
                "BT /F1 10 Tf 0 1 -1 0 {raw_x} 50 Tm (body {row}) Tj ET\n"
            ));
        }
        let expected = (0..8)
            .map(|row| format!("body {row}"))
            .collect::<Vec<_>>()
            .join("\n");
        for extras in [
            "",
            "/Rotate 90",
            "/Rotate 180",
            "/Rotate 270",
            "/Rotate 270 /CropBox [50 25 400 400]",
        ] {
            let bytes = layout_pdf(&content, extras);
            let analyzed = page_layout_with_analysis(bytes.clone(), None, None, "pdf")
                .unwrap_or_else(|error| panic!("{extras}: layout failed: {error}"))
                .remove(0);
            let columns = analyzed.columns.unwrap_or_else(|| {
                panic!(
                    "{extras}: sideways content must analyze: {:?}",
                    analyzed.layout.spans
                )
            });
            assert_eq!(columns.column_count, 1, "{extras}");
            assert_eq!(columns.left_line_count, 8, "{extras}");
            let mut order = analyzed.visual_order.expect("an order for the page");
            order.sort_unstable();
            assert_eq!(order, (0..8).collect::<Vec<usize>>(), "{extras}");
            assert_eq!(
                page_text_in(bytes, PdfTextLayout::Visual),
                expected,
                "{extras}"
            );
        }
    }

    /// Every content quarter turn crosses the real engine's span normalization,
    /// not only the detector's synthetic boxes. Distinct equal-width rows make
    /// any misplaced origin or reading-order reversal visible.
    #[test]
    fn every_cardinal_content_turn_reads_through_every_page_turn() {
        // Helvetica's A and digits advance 667 and 556 thousandths of an em.
        // At 10 pt every `A0` ... `A7` row therefore has this exact advance.
        let advance = 12.23;
        for page_rotation in [0, 90, 180, 270] {
            for content_rotation in [0, 90, 180, 270] {
                let mut content = String::new();
                for row in 0..8 {
                    let local = (50.0, 500.0 - 12.0 * row as f32, advance, 10.0);
                    let raw = crate::pdf_page_analysis_impl::emitted_box(
                        local,
                        (612.0, 792.0),
                        page_rotation,
                        content_rotation,
                    );
                    let (a, b, c, d) = match content_rotation {
                        90 => (0, 1, -1, 0),
                        180 => (-1, 0, 0, -1),
                        270 => (0, -1, 1, 0),
                        _ => (1, 0, 0, 1),
                    };
                    content.push_str(&format!(
                        "BT /F1 10 Tf {a} {b} {c} {d} {} {} Tm (A{row}) Tj ET\n",
                        raw.0, raw.1
                    ));
                }
                let extras = match page_rotation {
                    90 => "/Rotate 90",
                    180 => "/Rotate 180",
                    270 => "/Rotate 270",
                    _ => "",
                };
                let bytes = layout_pdf(&content, extras);
                let label = format!("page {page_rotation}, content {content_rotation}");
                let analyzed = page_layout_with_analysis(bytes.clone(), None, None, "pdf")
                    .unwrap_or_else(|error| panic!("{label}: layout failed: {error}"))
                    .remove(0);
                let columns = analyzed
                    .columns
                    .unwrap_or_else(|| panic!("{label}: the rows must analyze"));
                assert_eq!(columns.column_count, 1, "{label}");
                assert_eq!(columns.left_line_count, 8, "{label}");
                let order = analyzed.visual_order.expect("an order for the rows");
                let ordered: Vec<&str> = order
                    .iter()
                    .map(|&index| analyzed.layout.spans[index].text.as_str())
                    .collect();
                assert_eq!(
                    ordered,
                    ["A0", "A1", "A2", "A3", "A4", "A5", "A6", "A7"],
                    "{label}"
                );
                assert_eq!(
                    page_text_in(bytes, PdfTextLayout::Visual),
                    "A0\nA1\nA2\nA3\nA4\nA5\nA6\nA7",
                    "{label}"
                );
            }
        }
    }

    /// A /Rotate 180 page publishes the gutter in render-X, where the
    /// reading-left column is the render-right one, and swaps the public
    /// render-left/render-right row counts to match.
    #[test]
    fn a_half_turned_page_reports_the_mirrored_gutter_and_swapped_counts() {
        let mut content = String::new();
        for row in 0..6 {
            let y = 660 - 12 * row;
            content.push_str(&format!("BT /F1 10 Tf 50 {y} Td ({COLUMN_BODY}) Tj ET\n"));
            if row < 5 {
                content.push_str(&format!("BT /F1 10 Tf 320 {y} Td ({COLUMN_BODY}) Tj ET\n"));
            }
        }
        let upright = page_layout_with_analysis(layout_pdf(&content, ""), None, None, "pdf")
            .expect("lays out")
            .remove(0)
            .columns
            .expect("the fixture is a two-column page");
        assert_eq!(upright.column_count, 2);
        let (gutter_x0, gutter_x1) = upright.gutter.expect("a two-column gutter");
        assert_eq!((upright.left_line_count, upright.right_line_count), (6, 5));

        let turned =
            page_layout_with_analysis(layout_pdf(&content, "/Rotate 180"), None, None, "pdf")
                .expect("lays out")
                .remove(0)
                .columns
                .expect("a half-turned page reads its columns too");
        assert_eq!(turned.column_count, 2);
        let (turned_x0, turned_x1) = turned.gutter.expect("a two-column gutter");
        assert!(
            near(turned_x0, 612.0 - gutter_x1, 0.01) && near(turned_x1, 612.0 - gutter_x0, 0.01),
            "the gutter is published in render-X: {turned_x0}..{turned_x1}"
        );
        assert_eq!(
            (turned.left_line_count, turned.right_line_count),
            (5, 6),
            "render-left and render-right are swapped by the half turn"
        );
    }

    /// A literal non-zero-origin, non-square `/CropBox [50 25 410 325]` across
    /// all four cardinal `/Rotate` values exercises the full `span_inputs` +
    /// `detector_frame` translation seam on viewer-upright two-column pages.
    #[test]
    fn a_non_square_cropped_page_translates_its_columns_across_all_four_turns() {
        let crop_origin = (50.0f32, 25.0f32);
        let crop_extent = (360.0f32, 300.0f32);
        let sample_text = format!("A0 {COLUMN_BODY}");
        let sample_bytes = layout_pdf(
            &format!("BT /F1 8 Tf 50 100 Td ({sample_text}) Tj ET\n"),
            "",
        );
        let sample_page = page_layout_with_analysis(sample_bytes, None, None, "pdf")
            .expect("lays out sample")
            .remove(0);
        let advance = sample_page.layout.spans[0].bbox.2;
        assert!(
            advance > 60.0 && advance < 140.0,
            "unexpected 8 pt Helvetica advance: {advance}"
        );

        let left_expected = (0..6)
            .map(|row| format!("A{row} {COLUMN_BODY}"))
            .collect::<Vec<_>>()
            .join("\n");
        let right_expected = (0..5)
            .map(|row| format!("B{row} {COLUMN_BODY}"))
            .collect::<Vec<_>>()
            .join("\n");
        let expected_body = format!("{left_expected}\n\n{right_expected}");

        for page_rotation in [0, 90, 180, 270] {
            let (a, b, c, d) = match page_rotation {
                90 => (0, 1, -1, 0),
                180 => (-1, 0, 0, -1),
                270 => (0, -1, 1, 0),
                _ => (1, 0, 0, 1),
            };
            let mut content = String::new();
            for row in 0..6 {
                let local_y = 240.0 - 12.0 * row as f32;
                let left_raw = crate::pdf_page_analysis_impl::emitted_box(
                    (15.0, local_y, advance, 8.0),
                    crop_extent,
                    page_rotation,
                    page_rotation,
                );
                content.push_str(&format!(
                    "BT /F1 8 Tf {a} {b} {c} {d} {} {} Tm (A{row} {COLUMN_BODY}) Tj ET\n",
                    left_raw.0 + crop_origin.0,
                    left_raw.1 + crop_origin.1,
                ));
                if row < 5 {
                    let right_raw = crate::pdf_page_analysis_impl::emitted_box(
                        (165.0, local_y, advance, 8.0),
                        crop_extent,
                        page_rotation,
                        page_rotation,
                    );
                    content.push_str(&format!(
                        "BT /F1 8 Tf {a} {b} {c} {d} {} {} Tm (B{row} {COLUMN_BODY}) Tj ET\n",
                        right_raw.0 + crop_origin.0,
                        right_raw.1 + crop_origin.1,
                    ));
                }
            }
            // Off-crop text inside MediaBox [0 0 612 792] but outside
            // CropBox [50 25 410 325]: must never shift or disrupt the columns.
            content.push_str("BT /F1 8 Tf 1 0 0 1 450 150 Tm (outside crop margin) Tj ET\n");

            let extras = if page_rotation == 0 {
                "/CropBox [50 25 410 325]".to_string()
            } else {
                format!("/Rotate {page_rotation} /CropBox [50 25 410 325]")
            };
            let bytes = layout_pdf(&content, &extras);
            let label = format!("crop [50 25 410 325] rotate {page_rotation}");
            let analyzed = page_layout_with_analysis(bytes.clone(), None, None, "pdf")
                .unwrap_or_else(|error| panic!("{label}: layout failed: {error}"))
                .remove(0);
            let columns = analyzed
                .columns
                .unwrap_or_else(|| panic!("{label}: cropped two-column page must analyze"));
            assert_eq!(columns.column_count, 2, "{label}");
            assert_eq!(
                (columns.left_line_count, columns.right_line_count),
                (6, 5),
                "{label}"
            );
            let (gutter_x0, gutter_x1) = columns.gutter.expect("a two-column gutter");
            assert!(
                near(gutter_x0, 15.0 + advance, 0.25) && near(gutter_x1, 165.0, 0.25),
                "{label}: expected gutter ({}..165.0), got ({gutter_x0}..{gutter_x1})",
                15.0 + advance
            );
            let mut order = analyzed.visual_order.expect("a visual order");
            let span_count = analyzed.layout.spans.len();
            order.sort_unstable();
            assert_eq!(order, (0..span_count).collect::<Vec<usize>>(), "{label}");
            let visual = page_text_in(bytes, PdfTextLayout::Visual);
            assert!(
                visual == expected_body
                    || visual == format!("{expected_body}\n\noutside crop margin"),
                "{label}: unexpected visual text: {visual:?}"
            );
        }
    }

    #[test]
    fn visual_layout_renders_no_link_uri_from_annotated_pages() {
        let mut content = String::new();
        for row in 0..8 {
            content.push_str(&format!(
                "BT /F1 10 Tf 72 {} Td ({COLUMN_BODY}) Tj ET\n",
                700 - 12 * row
            ));
        }
        let bytes = objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
               /MediaBox [0 0 612 792] /Contents 5 0 R /Annots [6 0 R] >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            &stream_object(b"", content.as_bytes()),
            b"<< /Type /Annot /Subtype /Link /Rect [72 696 300 710] \
               /A << /S /URI /URI (https://example.com/handbook) >> >>",
        ]);
        // The annotation is real: the link surface still reports it, so the
        // text assertion below is not passing on an unread fixture.
        assert_eq!(
            link_uris(bytes.clone(), None).unwrap(),
            vec![vec!["https://example.com/handbook".to_string()]]
        );
        // And the page really rendered through the reading-order path rather
        // than the raw fallback, which would also carry no annotation text.
        assert_eq!(detected_single_column_rows(&bytes), 8);
        for layout in [PdfTextLayout::Visual, PdfTextLayout::Paragraphs] {
            let text = page_text_in(bytes.clone(), layout);
            assert!(
                !text.contains("https") && !text.contains("example.com"),
                "{layout:?} text must never carry a /Link URI: {text}"
            );
        }
    }

    #[test]
    fn paragraph_layout_opens_a_heading_block_without_a_vertical_gap() {
        // The heading shares the body's 12 pt leading, so the vertical-gap rule
        // cannot be what separates it: only the larger font size can.
        let mut content = String::from("BT /F1 14 Tf 72 712 Td (quarterly review) Tj ET\n");
        for row in 0..7 {
            content.push_str(&format!(
                "BT /F1 10 Tf 72 {} Td ({COLUMN_BODY}) Tj ET\n",
                700 - 12 * row
            ));
        }
        let bytes = layout_pdf(&content, "");
        assert_eq!(
            detected_single_column_rows(&bytes),
            8,
            "the heading and the body are one verified flow of eight rows"
        );
        let body = [COLUMN_BODY; 7].join("\n");
        assert_eq!(
            page_text_in(bytes.clone(), PdfTextLayout::Paragraphs),
            format!("quarterly review\n\n{body}"),
            "the heading opens and closes a block"
        );
        assert_eq!(
            page_text_in(bytes, PdfTextLayout::Visual),
            format!("quarterly review\n{body}"),
            "the visual order alone keeps the uniform leading as soft wraps"
        );
    }

    #[test]
    fn paragraph_layout_opens_list_items_and_keeps_their_continuations() {
        let mut content = String::new();
        for row in 0..4 {
            content.push_str(&format!(
                "BT /F1 10 Tf 72 {} Td ({COLUMN_BODY}) Tj ET\n",
                700 - 12 * row
            ));
        }
        content.push_str("BT /F1 10 Tf 72 652 Td (- quarterly engineering report) Tj ET\n");
        content.push_str("BT /F1 10 Tf 90 640 Td (continued item text) Tj ET\n");
        content.push_str("BT /F1 10 Tf 72 628 Td (1. second quarterly item) Tj ET\n");
        content.push_str("BT /F1 10 Tf 90 616 Td (continued item text) Tj ET\n");
        let bytes = layout_pdf(&content, "");
        assert_eq!(detected_single_column_rows(&bytes), 8);
        let prose = [COLUMN_BODY; 4].join("\n");
        assert_eq!(
            page_text_in(bytes.clone(), PdfTextLayout::Paragraphs),
            format!(
                "{prose}\n\n- quarterly engineering report\ncontinued item text\n\n\
                 1. second quarterly item\ncontinued item text"
            ),
            "each item opens a block and its continuation stays wrapped"
        );
        assert_ne!(
            page_text_in(bytes.clone(), PdfTextLayout::Paragraphs),
            page_text_in(bytes, PdfTextLayout::Visual),
            "the list breaks are paragraph mode's own"
        );
    }

    #[test]
    fn text_layout_surfaces_agree_across_whole_document_and_selections() {
        let bytes = layout_pages_pdf(&[two_column_content(), single_column_content()]);
        for layout in [
            PdfTextLayout::Raw,
            PdfTextLayout::Visual,
            PdfTextLayout::Paragraphs,
        ] {
            let options = PdfTextOptions::new(layout);
            let extracted = extract_with_options(bytes.clone(), None, options).unwrap();
            assert_eq!(
                extracted.pages.len(),
                2,
                "{layout:?}: one text entry per page"
            );
            assert_eq!(
                page_text_with_options(bytes.clone(), None, None, options).unwrap(),
                extracted.pages,
                "{layout:?}: whole document"
            );
            assert_eq!(
                page_text_with_options(bytes.clone(), Some(&[1]), None, options).unwrap(),
                vec![extracted.pages[1].clone()],
                "{layout:?}: a selection reads the same page text"
            );
            assert_eq!(
                page_text_with_options(bytes.clone(), Some(&[1, 0]), None, options).unwrap(),
                extracted.pages,
                "{layout:?}: a selection normalizes into document order"
            );
        }

        // Markdown is the same bytes whichever mode the text takes.
        let raw =
            extract_with_options(bytes.clone(), None, PdfTextOptions::new(PdfTextLayout::Raw))
                .unwrap();
        let visual_markdown = extract_with_options(bytes.clone(), None, visual()).unwrap();
        let paragraph_markdown = extract_with_options(bytes, None, paragraphs()).unwrap();
        assert_eq!(raw.markdown, visual_markdown.markdown);
        assert_eq!(raw.markdown, paragraph_markdown.markdown);
        assert_ne!(
            raw.pages, visual_markdown.pages,
            "the fixture must actually read differently in the two modes"
        );
        assert_ne!(
            raw.pages, paragraph_markdown.pages,
            "the fixture must also read differently in paragraph mode"
        );
    }

    /// The text surfaces are additive: `page_text` and `extract` keep their exact
    /// signatures, and the options exist beside them with `Raw` defaults.
    #[test]
    fn text_surface_signatures_and_options_shape_stay_compatible() {
        type PageTextFn =
            fn(Vec<u8>, Option<&[usize]>, Option<&str>) -> Result<Vec<String>, PagesError>;
        type PageTextOptionsFn = fn(
            Vec<u8>,
            Option<&[usize]>,
            Option<&str>,
            PdfTextOptions,
        ) -> Result<Vec<String>, PagesError>;
        type ExtractFn = fn(Vec<u8>, Option<&str>) -> Result<PdfExtract, PdfError>;
        type ExtractOptionsFn =
            fn(Vec<u8>, Option<&str>, PdfTextOptions) -> Result<PdfExtract, PdfError>;
        let _: PageTextFn = page_text;
        let _: PageTextOptionsFn = page_text_with_options;
        let _: ExtractFn = extract;
        let _: ExtractOptionsFn = extract_with_options;

        fn assert_copy<T: Copy + Default>(value: T) -> T {
            value
        }
        let options = assert_copy(PdfTextOptions::new(PdfTextLayout::Visual));
        let PdfTextOptions { layout } = options;
        assert_eq!(layout, PdfTextLayout::Visual);
        assert_eq!(PdfTextOptions::default().layout, PdfTextLayout::Raw);

        let PdfExtract { pages, markdown } = extract(two_page_pdf("Alpha", "Beta"), None).unwrap();
        let _: Vec<String> = pages;
        let _: String = markdown;
    }
}

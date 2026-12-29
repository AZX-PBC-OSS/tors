//! The documents surface's shared vocabulary: the format kinds, the result and
//! error types, conversion and structure options, the page-geometry unit, the
//! resource ceilings, and the per-format structure payloads. Values only: the
//! routing, reading, and rendering that consume them live in the parent module
//! and its submodules.

use std::sync::Arc;

use anydoc::Format;
use url::Url;

use self::DocumentError::{Convert, Io};
use crate::msg_impl;
use crate::pdf_impl;

/// The working-format vocabulary: anydoc's `Format` (which also names the
/// OOXML container variants: `docm`/`xlsm`/`xlsb`/`ppsx` map onto these),
/// plus HTML (XHTML included: it is HTML's XML serialization on the same
/// engine, which no anydoc parser reads and the lane's own engine serves),
/// Outlook `.msg` (the crate's own MS-OXMSG engine), and the native WebVTT/SRT
/// transcript formats. The names are the `format=`/`Format::from_extension`
/// vocabulary and the spelling the resolved format is reported back as.
///
/// `#[non_exhaustive]` keeps matches inside this crate exhaustive while
/// downstream crates match with a wildcard, making future format additions
/// SemVer-additive downstream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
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
    Vtt,
    Srt,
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
            Kind::Vtt => "vtt",
            Kind::Srt => "srt",
        }
    }

    /// Resolve an explicit format name: HTML's, XHTML's, and TSV's names
    /// route here (HTML/XHTML have no anydoc parser and ride this lane's
    /// own engine: XHTML is HTML's XML serialization, and its
    /// `<?xml …?>` prologue is the one prefix variant the content marker
    /// knows how to skip; TSV is the delimiter-separated family's other
    /// half: anydoc's csv parser is delimiter-separated, and the content
    /// heuristic already resolves TSV bytes, so the name is vocabulary
    /// sugar mapping onto the csv kind). Native MSG and WebVTT/SRT names are
    /// resolved below; everything else goes through anydoc's `from_extension`
    /// (which also maps the container variants:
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
        if spelled.eq_ignore_ascii_case("vtt") || spelled.eq_ignore_ascii_case("webvtt") {
            return Some(Kind::Vtt);
        }
        if spelled.eq_ignore_ascii_case("srt") {
            return Some(Kind::Srt);
        }
        Format::from_extension(spelled).map(Kind::from_anydoc)
    }

    /// Whether this format can be packaged as a ZIP container (OOXML, ODF, or
    /// EPUB). Exhaustive so adding a new [`Kind`] must declare its container
    /// family.
    pub(super) fn is_zip_container(self) -> bool {
        match self {
            Kind::Docx
            | Kind::Excel
            | Kind::Pptx
            | Kind::Odt
            | Kind::Ods
            | Kind::Odp
            | Kind::Epub => true,
            Kind::Pdf
            | Kind::Html
            | Kind::Doc
            | Kind::Ppt
            | Kind::Rtf
            | Kind::Csv
            | Kind::Msg
            | Kind::Vtt
            | Kind::Srt => false,
        }
    }

    pub(super) fn from_anydoc(format: Format) -> Kind {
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

    pub(super) fn to_anydoc(self) -> Option<Format> {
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
            Kind::Html | Kind::Msg | Kind::Vtt | Kind::Srt => None,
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

/// The caller-tuned knobs for the fused HTML extraction pass: the conversion
/// options plus the `main_content` switch.
///
/// [`Default`] is the measured-safe posture: no password, no exclusions, the
/// default input ceiling, and the unchanged `main_content = false` path. With
/// `main_content = true`, main-content extraction scans the raw `<title>`
/// first, filters `exclude_tags` before extraction, runs the bounded
/// preflight, and selects the primary article body without a boilerplate
/// fallback.
#[derive(Default)]
#[non_exhaustive]
pub struct HtmlExtractOptions<'a> {
    pub convert: ConvertOptions<'a>,
    pub main_content: bool,
}

impl<'a> HtmlExtractOptions<'a> {
    /// Build options from conversion options and the main-content switch.
    #[must_use]
    pub fn new(convert: ConvertOptions<'a>, main_content: bool) -> Self {
        Self {
            convert,
            main_content,
        }
    }

    /// Set the main-content switch.
    #[must_use]
    pub fn with_main_content(mut self, main_content: bool) -> Self {
        self.main_content = main_content;
        self
    }
}

/// One fused HTML extraction: the document's own title (`None` when it has
/// none) and its boilerplate-stripped GFM markdown, both taken from one
/// read of one byte buffer (see [`crate::documents_impl::html_extract`]).
#[derive(Debug)]
pub struct HtmlExtracted {
    pub title: Option<String>,
    pub markdown: String,
}

/// One clickable HTML hyperlink (`<a>` or `<area>`) in document order.
///
/// `text` is the normalized visible anchor text (`<area>` uses the normalized
/// `alt` attribute, or `""` when absent). `href`, `rel`, and `title` are the
/// tokenizer-decoded attribute values: entities are decoded once by the HTML
/// tokenizer, and the raw `href` is never trimmed, re-escaped, or canonicalized.
/// `resolved_href` is the WHATWG-resolved URL when resolution succeeds and its
/// scheme is one of `http`, `https`, `mailto`, or `tel`; it is `None` for
/// disallowed schemes, malformed or relative URLs without a usable base, and
/// any URL that was truncated or exceeded the text budget.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HtmlLink {
    pub tag: &'static str,
    pub text: String,
    pub href: String,
    pub resolved_href: Option<String>,
    pub rel: Option<String>,
    pub title: Option<String>,
}

/// The result of one zero-DOM streaming link extraction pass: the admitted
/// links in document order, the effective base URL (field-capped at
/// [`DEFAULT_STRUCTURE_FIELD_CHARS`](crate::documents_impl::DEFAULT_STRUCTURE_FIELD_CHARS)
/// scalars), and the two truncation flags the shared structure budget reports.
/// `entries_truncated` records links omitted by the `max_links` ceiling or the
/// cumulative text budget; `text_truncated` records any capped metadata field,
/// omitted entry text, or unusable resolved URL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct HtmlLinksResult {
    pub links: Vec<HtmlLink>,
    pub base_url: Option<String>,
    pub entries_truncated: bool,
    pub text_truncated: bool,
}

/// Whether `url` can serve as a document base URL: an absolute `http` or
/// `https` URL with a host.
pub(super) fn is_base_capable_url(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https") && url.host().is_some()
}

/// The caller-tuned knobs for zero-DOM HTML link extraction: the optional
/// caller fallback base URL, the input byte ceiling, and the link entry
/// ceiling.
///
/// [`Default`] leaves every knob unset: no fallback base URL, no explicit byte
/// ceiling, and the shared [`MAX_STRUCTURE_ENTRIES`] ceiling. A caller base URL
/// must be an absolute, base-capable `http` or `https` URL with a host, which
/// [`HtmlLinksOptions::new`] validates before any bytes are read or scanned.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct HtmlLinksOptions {
    max_bytes: Option<usize>,
    base_url: Option<Url>,
    max_links: Option<usize>,
}

impl HtmlLinksOptions {
    /// Build options with an optional caller fallback base URL. `None` leaves
    /// the fallback unset; `Some` must parse as an absolute, base-capable
    /// `http` or `https` URL with a host, otherwise this returns
    /// [`DocumentError::Convert`].
    pub fn new(base_url: Option<&str>) -> Result<Self, DocumentError> {
        let base_url = match base_url {
            None => None,
            Some(raw) => {
                let parsed = Url::parse(raw).map_err(|err| {
                    Convert(format!(
                        "base_url must be an absolute http or https URL with a host, \
                         not {raw:?} ({err})"
                    ))
                })?;
                if !is_base_capable_url(&parsed) {
                    let reason = if matches!(parsed.scheme(), "http" | "https") {
                        "the URL has no host".to_string()
                    } else {
                        format!("the scheme is {:?}", parsed.scheme())
                    };
                    return Err(Convert(format!(
                        "base_url must be an absolute http or https URL with a host, \
                         not {raw:?} ({reason})"
                    )));
                }
                Some(parsed)
            }
        };
        Ok(Self {
            max_bytes: None,
            base_url,
            max_links: None,
        })
    }

    /// Set the input byte ceiling. It binds before the scan and, at the
    /// binding layer, before any file read.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = Some(max_bytes);
        self
    }

    /// Set the maximum number of link entries to retain.
    #[must_use]
    pub fn with_max_links(mut self, max_links: usize) -> Self {
        self.max_links = Some(max_links);
        self
    }

    pub fn max_bytes(&self) -> Option<usize> {
        self.max_bytes
    }

    pub fn max_links(&self) -> Option<usize> {
        self.max_links
    }

    pub fn base_url(&self) -> Option<&Url> {
        self.base_url.as_ref()
    }
}

/// Why a conversion could not run. The binding layer maps `Io` to `OSError`,
/// `NeedsOcr` to the payload's `NeedsOcrError` (carrying the page list), and
/// everything else to `ValueError` (`PageLimitExceeded` with
/// `.kind = "page_limit_exceeded"`).
///
/// `#[non_exhaustive]` keeps matches inside this crate exhaustive while
/// downstream crates match with a wildcard, making future variants
/// SemVer-additive downstream and falling back to an untagged `ValueError`
/// in the binding crate.
#[derive(Debug)]
#[non_exhaustive]
pub enum DocumentError {
    /// The file could not be read.
    Io(std::io::Error),
    /// `format=None` and neither the content markers nor the extension named
    /// a known format, or an explicit format name is not in the vocabulary.
    UnknownFormat(String),
    /// The forced backend cannot read this format (`Backend::Oxide` on
    /// anything but PDF and the OOXML/legacy office family;
    /// `Backend::Anydoc` on HTML, MSG, and WebVTT/SRT).
    UnsupportedBackend {
        format: &'static str,
        backend: &'static str,
    },
    /// The `pages=` selection or `max_pages=` applicability is invalid for
    /// this conversion: a non-PDF format, the `anydoc` PDF lane, or (from
    /// `pdf_impl`) an out-of-range or empty selection. An over-limit PDF page
    /// count is [`DocumentError::PageLimitExceeded`] instead.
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
    /// The document (or the normalized `pages=` selection) has more pages
    /// than the caller's `max_pages=` ceiling allows. `count` is the
    /// effective count charged and `limit` the caller's ceiling. The
    /// format-aware lane's copy of [`crate::pdf_impl::PagesError::PageLimitExceeded`].
    PageLimitExceeded { count: usize, limit: usize },
}

/// The error text: byte-equal to the strings the binding layer raises on
/// the Python side, so a Rust caller `?`-ing into `Box<dyn Error>`/anyhow
/// sees exactly what the payload's user sees.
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
            DocumentError::PageLimitExceeded { count, limit } => {
                pdf_impl::fmt_page_limit_exceeded(f, *count, *limit)
            }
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
            | DocumentError::PageLimitExceeded { .. }
            | Convert(_) => None,
        }
    }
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
/// stricter container audit before either office engine parses anything
/// (100,000 entries, 128 MiB for any one part, 512 MiB across all parts,
/// and a 1,000x inflate ratio above a 16 MiB floor; see
/// [`OXIDE_MAX_TOTAL_DECOMPRESSED`] and `audit_oxide_container`), so this
/// input-side bound composes with a decompression-side one instead of
/// standing alone against it. At the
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
/// engine's own stream caps, so the same 32 MiB input-side default applies.
/// WebVTT/SRT transcript parsing is metered too: decoded text, buffered cues,
/// and rendered output are resident together (and the binding's `max_bytes=`
/// binds every metered lane pre-read).
pub const DEFAULT_ANYDOC_INPUT_LIMIT: usize = 32 * 1024 * 1024;

/// The total-decompression ceiling: 512 MiB, the most one container's
/// parts may inflate to IN SUM on either office lane, the same number
/// anydoc's package limit carries and office_oxide's per-part cap names.
/// office_oxide 0.1.17's own package-wide account is 2 GiB; this seam's
/// 512 MiB ceiling is deliberately stricter. Declared sizes are
/// attacker-controlled, so the seam checks both their sum and the actual
/// inflated bytes before either engine parses anything: see
/// `audit_oxide_container`. Sums are not the whole policy: the same audit
/// also refuses any ONE part past 128 MiB (`ZipAuditLimits::DEFAULT`),
/// which is tighter than the 512 MiB per-part cap office_oxide applies
/// underneath it.
pub const OXIDE_MAX_TOTAL_DECOMPRESSED: u64 =
    crate::zip_audit::ZipAuditLimits::DEFAULT.max_total_bytes;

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
    /// selected body; each stream is itself capped by the msg engine), and
    /// WebVTT/SRT (decoded text, buffered cues, and rendered output).
    /// `None` is the default:
    /// the 32 MiB [`DEFAULT_ANYDOC_INPUT_LIMIT`]; `Some(n)` raises or
    /// lowers it for callers with a bigger (or tighter) memory budget:
    /// at the measured multiple the default's anydoc-lane worst case is
    /// ~4.6 GiB, so tighter is often right. The honest limits of what it
    /// bounds: the bytes handed in, never the bytes they inflate to. The
    /// inflated side is bounded one lane deep: anydoc caps decompression
    /// engine-side (its package limits), the seam audits every ZIP-backed
    /// container on both office lanes before either engine parses it
    /// ([`OXIDE_MAX_TOTAL_DECOMPRESSED`], 512 MiB across all parts, plus
    /// 128 MiB for any one part and a 1,000x inflate ratio above a 16 MiB
    /// floor), and msg caps decompressed RTF at
    /// [`msg_impl::MAX_RTF_DECOMPRESSED_BYTES`]. Other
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

/// The most entries one structure payload materializes: 200,000, applied
/// in document order to ALL entry lists as ONE RUNNING BUDGET.
/// Every materialized entry object spends from this budget, and the walk stops
/// building at zero remaining. The honest statement of what this bounds:
/// PAYLOAD CONSTRUCTION, not the parse — office_oxide has already materialized
/// every raw document object by the time the seam sees it, so nothing here can
/// un-spend the parse, and the html collector has already built the node array.
/// A marshalling bound with a marker (`entries_truncated`), never a refusal:
/// per-object Python overhead (>> string bytes) is what a big document costs
/// past this point. Every format spends from the same 200,000-entry running
/// budget: DOCX blocks, nested tables and cells, links, images, section breaks,
/// unreadable parts, and reported footnote/endnote/comment counts; PPTX slides,
/// shapes, paragraphs, tables and cells, links, images, notes, comments, and
/// unreadable parts; HTML nodes and grid cells; ODF blocks, tables and their
/// cells, links, images, note/comment bodies, sheets, slides, and unreadable
/// parts; XLSX metadata entries (worksheets, chartsheets, tabs, unreadable
/// sheets, unreadable parts, defined names, merged cells, hyperlinks, comments)
/// plus cells; and VTT/SRT cues, distinct per-cue speakers, NOTE bodies, a nonempty
/// header, and diagnostics. XLSX marshals metadata in
/// Phase 1 before cells in Phase 2, so normal-sized metadata survives cell-count
/// truncation while hostile metadata counts stay bounded. Truncate-with-marker,
/// never refuse — and never `page_tables`' `tables_refused` shape, which is an
/// engine-cost bail-out with per-page semantics, not a truncation precedent.
/// The stopped prefix keeps the reading-order invariants: a docx table cut
/// mid-cells keeps its grid metadata (rows/cols/widths), its kept cells
/// row-major; an html walk stopped at the budget keeps parents-before-children
/// (a parent is always earlier, so the kept prefix is closed under `parent`),
/// and cells inside a stopped table drop WITH the table (a kept node's grid
/// cells are its own, below its own budget spend).
pub const MAX_STRUCTURE_ENTRIES: usize = 200_000;

/// The default per-field cap on emitted XLSX and ODS cell text, in Unicode
/// scalar
/// values (32,768 — one above Excel's documented 32,767-character in-cell
/// limit). A workbook may repeat one large shared string across thousands of
/// cells, and dereferencing each cell to its full text amplifies one string
/// into a payload sized by the cell count; the cap bounds each field, the
/// SST memo bounds the copy, and [`MAX_XLSX_STRUCTURE_TEXT_BYTES`] bounds
/// the total.
pub const DEFAULT_XLSX_CELL_CHARS: usize = 32_768;

/// The cumulative UTF-8 text ceiling one structure payload may emit (64 MiB,
/// twice the default 32 MiB input ceiling): the DOCX/XLSX/PPTX, ODF, and
/// VTT/SRT builders charge the text they emit against it in document
/// order, and exhaustion stops emission with `text_truncated` (and
/// `entries_truncated` where the omitted object went with its text) rather
/// than shortening a field. Prose (`DocxBlock.text`, `DocxCell.text`,
/// `DocxLink.text`, `PptxParagraph.text`, `PptxCell.text`, `PptxLink.text`,
/// `PptxComment.text`, `OdfBlock.text`, `OdfCell.text`, `OdfLink.text`,
/// `VttCue.text`) is bounded by this budget alone, so a
/// legitimate long paragraph is never chopped; bounded metadata fields (names,
/// style ids, hrefs, anchors, tooltips, alt text, markers, unreadable-part
/// names, damage notices) additionally pass through a 32,768-scalar-value
/// per-field cap.
pub const MAX_STRUCTURE_TEXT_BYTES: usize = 64 * 1024 * 1024;

/// The xlsx name for [`MAX_STRUCTURE_TEXT_BYTES`], kept because it is the
/// spelling the workbook payload's contract was published under: all
/// file-controlled variable-length XLSX text (workbook defined names, tab
/// names, chartsheet names, unreadable-sheet names, and unreadable-part
/// names, worksheet names,
/// declared dimensions, worksheet damage notices (`XlsxSheet::damage`), merged
/// cell ranges, hyperlink refs/hrefs/anchors/tooltips, comment
/// refs/authors/text, cell string/error/temporal values, cell formulas, and
/// per-cell `number_format` strings) charges its emitted UTF-8 byte length
/// against this budget (metadata first in Phase 1, then cells in document order
/// in Phase 2). Generated or static fields whose width is bounded by
/// construction (`XlsxCell::reference`, computed `XlsxSheet::used_range`,
/// `XlsxCell::kind`, `XlsxSheet::state`) do not charge it. This is a logical
/// emitted-text budget rather than an exact process-RSS bound: interned shared
/// strings and memoized `number_format` `Arc<str>`s are charged per referencing
/// cell because PyO3 getters materialize a fresh Python `str` on each access.
/// When a charge would exceed the remaining budget, emission of that list (or
/// worksheet header) stops and `entries_truncated` + `text_truncated` are set
/// (plus `XlsxSheet::comments_truncated` if a sheet's comment list stopped
/// early).
pub const MAX_XLSX_STRUCTURE_TEXT_BYTES: usize = MAX_STRUCTURE_TEXT_BYTES;

/// The widest table span one OOXML cell may declare (mirroring office_oxide's
/// crate-private `MAX_GRID_SPAN`): Word's table limit is 63 columns, and 1,000
/// leaves headroom while keeping a hostile `gridSpan` or `rowSpan` from sizing
/// grid arithmetic unboundedly.
pub(super) const MAX_GRID_SPAN: u32 = 1_000;

/// The structure surface's caller-tuned knobs beyond the routing
/// arguments, deliberately separate from [`ConvertOptions`]: no
/// structure-only knob rides the conversion surface, and no
/// conversion-only knob (a password, an element exclusion) rides this
/// one. `Default` is the measured-safe posture: the 32 MiB input ceiling
/// and the 32,768-scalar-value per-field XLSX/ODS text cap.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct StructureOptions {
    /// The engine-lane input ceiling in bytes; `None` keeps the 32 MiB
    /// [`DEFAULT_ANYDOC_INPUT_LIMIT`] default. Same contract as
    /// [`ConvertOptions::max_bytes`].
    pub max_bytes: Option<usize>,
    /// The per-field cap on emitted XLSX/ODS text, in Unicode scalar values;
    /// `None` applies [`DEFAULT_XLSX_CELL_CHARS`]. On XLSX this applies to all
    /// file-controlled variable-length text fields: worksheet names,
    /// declared dimensions, worksheet damage notices (`XlsxSheet::damage`),
    /// merged-cell range strings, tab names, chartsheet names,
    /// unreadable-sheet names, and unreadable-part names, defined
    /// name/value/sheet-name fields, hyperlink
    /// cell_ref/href/anchor/tooltip fields, comment cell_ref/author/text
    /// fields, cell string/error values, and cell formulas. On ODS it caps
    /// only cell typed string values (`OdfCell::value`, including `date` and
    /// `time` values, which ODS stores as declared strings) and formulas
    /// (`OdfCell::formula`), never cell prose (`OdfCell::text`) or other
    /// metadata fields. Serves the xlsx and ods rows: a `Some` value on the
    /// docx, pptx, odt, odp, html, msg, vtt, or srt rows is a `Convert`
    /// refusal, never a silently-ignored knob. On XLSX, decoded ISO-8601 temporal values are
    /// bounded by construction and are never cut (they still charge
    /// [`MAX_XLSX_STRUCTURE_TEXT_BYTES`]); number-format codes have their own
    /// 255-scalar-value cap
    /// ([`crate::documents_impl::MAX_XLSX_NUMBER_FORMAT_CHARS`]). On ODS,
    /// `date` and `time` values are declared typed strings (`OdfScalar::Text`),
    /// so they are capped by `max_cell_chars` and set
    /// [`OdfCell::value_truncated`].
    pub max_cell_chars: Option<usize>,
}

impl StructureOptions {
    /// Set the engine-lane input ceiling, in bytes.
    #[must_use]
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = Some(max_bytes);
        self
    }

    /// Set the XLSX field cap and ODS cell-value/formula cap, in Unicode
    /// scalar values.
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
    if max_cell_chars.is_some() && !matches!(kind, Kind::Excel | Kind::Ods) {
        return Err(DocumentError::Convert(format!(
            "max_cell_chars serves xlsx and ods only: the resolved format is {}",
            kind.name()
        )));
    }
    Ok(())
}

/// One `document_structure` report: the resolved format's vocabulary name
/// (the `resolved_name` spelling — the Excel kind's container-aware
/// `xls`/`xlsx` case included, `PageLayout.format`'s provenance precedent)
/// and exactly one per-format payload ([`StructurePayload`], the
/// compile-time one-of).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct StructureReport {
    /// The resolved format's vocabulary name: the wire format actually
    /// parsed (`StructurePayload::Vtt` serves both `"vtt"` and `"srt"`),
    /// spelled the same way the refusals and `sniff` do.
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
    /// The PPTX presentation: slides in presentation order, each with its
    /// flattened shapes, notes, and comments from the office_oxide raw layer.
    Pptx(PptxStructure),
    /// The ODF text document, from this crate's own streaming content.xml
    /// reader.
    Odt(OdtStructure),
    /// The ODF spreadsheet, from the same reader.
    Ods(OdsStructure),
    /// The ODF presentation, from the same reader.
    Odp(OdpStructure),
    /// The unified WebVTT/SRT transcript: timed cues, optional WebVTT
    /// header and `NOTE` bodies, and bounded recovery diagnostics. The wire
    /// format is carried by [`StructureReport::format`], not duplicated here.
    Vtt(VttStructure),
}

/// The unified WebVTT/SRT transcript structure payload.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct VttStructure {
    /// Timed cues in document order (never sorted; overlaps, nonmonotonic
    /// starts, zero-duration, and inverted cues are preserved verbatim).
    pub cues: Vec<VttCue>,
    /// Raw WebVTT header text (signature-line trailing text plus pre-cue
    /// header lines, LF-normalized). `None` when empty and always `None`
    /// for SRT.
    pub header: Option<String>,
    /// WebVTT `NOTE` bodies in document order. Always empty for SRT.
    pub notes: Vec<String>,
    /// Bounded `"line N: <reason>"` diagnostics for skipped malformed cue
    /// blocks, stray non-cue blocks, and cues skipped past the 64-entry
    /// nesting depth limit. Capped at 100 entries.
    pub unreadable_parts: Vec<String>,
    /// True when the structure budget or diagnostic cap stopped emission.
    pub entries_truncated: bool,
    /// True when the cumulative text budget omitted an entry or a metadata
    /// field was capped at 32,768 Unicode scalar values.
    pub text_truncated: bool,
}

/// One timed WebVTT or SRT cue.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct VttCue {
    /// Contiguous 0-based position in the emitted `cues` list.
    pub index: usize,
    /// Verbatim cue identifier (WebVTT identifier line or SRT counter string,
    /// leading zeroes preserved); `None` when omitted.
    pub cue_id: Option<String>,
    /// Exact start time in integer milliseconds.
    pub start_ms: u64,
    /// Exact end time in integer milliseconds.
    pub end_ms: u64,
    /// Distinct nonempty WebVTT `<v>` voice names in first-appearance order.
    /// Always empty for SRT.
    pub speakers: Vec<String>,
    /// Semantic plain cue text with dialect-appropriate markup stripped and
    /// internal `\n` preserved.
    pub text: String,
}

impl VttCue {
    /// Derived convenience getter: `Some` iff the cue has exactly one
    /// distinct speaker.
    pub fn speaker(&self) -> Option<&str> {
        match self.speakers.as_slice() {
            [only] => Some(only.as_str()),
            _ => None,
        }
    }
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
    /// PINNED: `section_breaks.len() + 1` over the admitted break prefix —
    /// the body partition law `DocxBlock.section` derives from. NOT
    /// `doc.sections.len()`: a document with no body-level sectPr declares
    /// zero `SectionProperties` yet is one section. When the entry budget cuts
    /// raw breaks, `entries_truncated` is `true` and this count reflects the
    /// admitted prefix. Declared sizes belong to `page_geometry`, not here.
    pub sections: usize,
    /// The admitted prefix of `body.section_breaks` (all breaks on non-truncated
    /// documents; check `entries_truncated` when the entry budget stopped raw
    /// break emission): section i covers body elements
    /// `[prev_break, section_breaks[i])`; the final section runs to the end.
    /// Anchor math for `DocxBlock.section`.
    pub section_breaks: Vec<usize>,
    /// Footnote/endnote/comment BODY counts (v1 keeps note bodies out;
    /// the counts are the cheap part of the answer).
    pub footnotes: usize,
    /// Endnote body count.
    pub endnotes: usize,
    /// Comment body count.
    pub comments: usize,
    /// The raw layer's `unreadable_parts`, bounded and capped (header/footer/note
    /// parts that exist but could not be read or parsed): mirrors
    /// [`XlsxStructure::unreadable_parts`] so partial-read loss is always on
    /// record rather than skipped silently. Each name is capped at the shared
    /// 32,768-scalar-value field ceiling and the list at 100 entries (both
    /// set `entries_truncated`/`text_truncated` when they bite).
    pub unreadable_parts: Vec<String>,
    /// True when the budget stopped the build at
    /// [`MAX_STRUCTURE_ENTRIES`] — blocks, the table objects and cells inside a
    /// table block, links, images, section breaks, and reported
    /// footnote/endnote/comment counts all spend it — or when the raw layer itself omitted unreadable parts
    /// past its own report cap (`DocxDocument::unreadable_parts_omitted`): the
    /// marshalling bound, never a refusal.
    pub entries_truncated: bool,
    /// True when [`MAX_STRUCTURE_TEXT_BYTES`] omitted an entry (its text went
    /// with it), or when any bounded metadata field was capped at 32,768
    /// scalar values. Prose (`DocxBlock::text`, `DocxCell::text`) is never
    /// shortened: a paragraph that does not fit is omitted whole and both
    /// flags are set.
    pub text_truncated: bool,
    /// The presentation/document part's own relationship signal: a `vbaProject`
    /// entry among its relationships. A cheap macro-presence HINT, never a
    /// security decision: the standalone fail-closed [`crate::documents_impl::has_macros`]
    /// check is the authority, and it is the one that reads the package
    /// itself.
    pub has_macros: bool,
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

/// The PPTX structure payload: the deck's slides in presentation order, from
/// office_oxide's raw PresentationML layer. Metadata only: no shape geometry
/// (a caller wanting boxes is on `page_geometry`) and never image bytes.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct PptxStructure {
    /// The slides, presentation order, hidden slides included (`hidden`
    /// says so).
    pub slides: Vec<PptxSlide>,
    /// The presentation part's `vbaProject` relationship signal: a cheap
    /// macro-presence HINT, never a security decision (the standalone
    /// fail-closed [`crate::documents_impl::has_macros`] is the authority).
    pub has_macros: bool,
    /// Parts that could not be used, as the raw layer's `(part, reason)`
    /// pairs rendered `part: reason`, each capped at the shared field
    /// ceiling and the list at 100 entries (both set
    /// `entries_truncated`/`text_truncated` when they bite).
    pub unreadable_parts: Vec<String>,
    /// True when the budget stopped the build at [`MAX_STRUCTURE_ENTRIES`]
    /// (slides, shapes, paragraphs, tables, cells, links, images, comments,
    /// notes, and unreadable parts all spend it) or when the raw layer itself
    /// omitted unreadable parts past its own report cap.
    pub entries_truncated: bool,
    /// True when [`MAX_STRUCTURE_TEXT_BYTES`] omitted an entry, or when any
    /// bounded metadata field was capped at 32,768 scalar values.
    pub text_truncated: bool,
}

/// One slide. `index` is the 0-based presentation position (the container
/// anchor every nested entry is reached through).
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct PptxSlide {
    /// 0-based presentation order.
    pub index: usize,
    /// The `<p:cSld name="…">` name, `None` when the slide declares none.
    pub name: Option<String>,
    /// `<p:sld show="0">`: the author hid the slide from the show. Its
    /// content is still reported.
    pub hidden: bool,
    /// The slide's shapes, flattened iteratively in preorder: a group's
    /// children follow it with `parent` pointing back at the group.
    pub shapes: Vec<PptxShape>,
    /// The speaker notes' paragraphs, `[]` when the slide has no notes part.
    pub notes: Vec<PptxParagraph>,
    /// The slide's comments, part order then comment order.
    pub comments: Vec<PptxComment>,
    /// Why the slide's part could not be read, when it could not (`None` for
    /// a sound slide). The slide keeps its place so a renderer can show the
    /// damage where it was.
    pub damage: Option<String>,
}

/// One shape, flattened. `index` is the shape's position in the slide's
/// preorder list and `parent` the containing group's, so the tree is
/// recoverable from the flat array alone (`parent` is always `< index`).
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct PptxShape {
    /// Position in the slide's flattened shape list.
    pub index: usize,
    /// The containing group's `index`, `None` for a top-level shape.
    pub parent: Option<usize>,
    /// The shape's `cNvPr` id, verbatim (file-controlled, an anchor only).
    pub id: u32,
    /// `"shape" | "picture" | "group" | "table" | "graphic" | "connector"
    /// | "ole_object"`. The closed vocabulary: `"graphic"` covers a graphic
    /// frame whose content is flattened text (a chart, a SmartArt diagram, or
    /// inline text) or an unrecognised graphic, and `"table"` a graphic frame
    /// holding a DrawingML table.
    pub kind: &'static str,
    /// The shape's name from `cNvPr`, `None` when it declares none.
    pub name: Option<String>,
    /// The shape's text body paragraphs (`[]` for a shape with no text, such
    /// as a connector or a picture).
    pub paragraphs: Vec<PptxParagraph>,
    /// The accessibility description (`cNvPr descr`).
    pub alt_text: Option<String>,
    /// The placeholder role (`p:ph type`), `None` for a non-placeholder.
    pub placeholder: Option<String>,
    /// The placeholder index (`p:ph idx`), alongside `placeholder`.
    pub placeholder_index: Option<u32>,
    /// `kind == "table"`: the grid.
    pub table: Option<PptxTable>,
    /// A picture shape's metadata: rid, extension, and a linked picture's
    /// external target. Never the image bytes.
    pub image: Option<PptxImage>,
    /// The shape's own click-action link (`a:hlinkClick`), separate from the
    /// hyperlinks on the runs inside it (`PptxParagraph::links`). Its
    /// `text` is empty: a shape-level action has no text of its own.
    pub link: Option<PptxLink>,
}

/// One paragraph of a text body (a shape's, a notes part's, or a flattened
/// graphic's text lines).
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct PptxParagraph {
    /// `"paragraph" | "list_item"`. A paragraph is a list item when the file
    /// declares a bullet or an auto-number on it; a paragraph that inherits
    /// its bullet from the placeholder reports `"paragraph"` (the raw layer
    /// does not resolve inheritance, and guessing it would be an opinion).
    pub kind: &'static str,
    /// Outline level (`a:pPr lvl`), 0-based.
    pub level: u32,
    /// The paragraph's visible text: runs and field display text joined,
    /// each `a:br` a newline.
    pub text: String,
    /// The declared bullet's kind: `"char"` (`buChar`), `"auto_num"`
    /// (`buAutoNum`), `"picture"` (`buBlip`), `None` when the file declares
    /// none.
    pub list_format: Option<&'static str>,
    /// `auto_num` only: the declared `startAt`, when it is not 1.
    pub start_number: Option<u32>,
    /// `char` only: the literal marker character. Numbering schemes are
    /// described by `list_format`/`start_number`, not by a rendered marker.
    pub marker: Option<String>,
    /// The hyperlinks of the runs inside this paragraph, run order.
    pub links: Vec<PptxLink>,
}

/// One DrawingML table inside a graphic frame.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct PptxTable {
    /// Row count.
    pub rows: usize,
    /// Column count: the widest cell extent, `col + col_span`, across every
    /// cell, so the grid still contains a cell whose file declares a
    /// contradictory `gridSpan` on an `hMerge` continuation.
    pub cols: usize,
    /// `<a:tblPr firstRow="1">`: the first row is a header row. A table that
    /// declares no header reports `false`, which is not the same as the first
    /// row being one.
    pub first_row_header: bool,
    /// `<a:tblPr lastRow="1">`: the last row is a totals row.
    pub last_row_header: bool,
    /// The cells in row-major order; merge-continuation cells the raw layer
    /// parses are included and never hidden by this layer (`office_oxide 0.1.17`
    /// drops self-closing `<a:tc/>` elements).
    pub cells: Vec<PptxCell>,
}

/// One table cell. `row`/`col` are 0-based grid positions: an `hMerge`
/// continuation takes the next physical cell slot, normally inside a preceding
/// non-continuation span; any other cell starts after earlier non-continuation spans.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct PptxCell {
    /// 0-based row.
    pub row: usize,
    /// 0-based starting column: an `hMerge` continuation takes the next
    /// physical cell slot, normally inside a preceding `gridSpan`; any other
    /// cell starts after earlier non-continuation spans.
    pub col: usize,
    /// The cell's text: its paragraphs joined, each separated by a newline.
    pub text: String,
    /// The declared `rowSpan` (1 when undeclared).
    pub row_span: usize,
    /// The declared `gridSpan` (1 when undeclared); the declared column
    /// extent starts at `col` and always ends within `cols`.
    pub col_span: usize,
    /// True when this cell is a horizontal merge continuation (continuations
    /// the raw layer parses are reported and never hidden by this layer;
    /// `office_oxide 0.1.17` drops self-closing `<a:tc/>` elements).
    pub h_merge: bool,
    /// True when this cell is a vertical merge continuation.
    pub v_merge: bool,
    /// The hyperlinks of the runs inside this cell, in reading order.
    pub links: Vec<PptxLink>,
}

/// One hyperlink: the joined text of the runs that carry it and its target,
/// split the way [`DocxLink`] splits one.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct PptxLink {
    /// The hyperlinked runs' text (empty for a shape-level click action),
    /// bounded by the cumulative text budget like `PptxParagraph::text`.
    pub text: String,
    /// The external URL, `None` for an internal target.
    pub href: Option<String>,
    /// The internal target (a slide or anchor reference, `ppaction://…`
    /// included), `None` for an external one.
    pub anchor: Option<String>,
    /// The hover tooltip, when declared.
    pub tooltip: Option<String>,
}

/// One picture shape's metadata. Bytes never cross this surface.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct PptxImage {
    /// The relationship id the picture embeds (`a:blip r:embed`).
    pub relationship_id: Option<String>,
    /// The image part's format from the raw layer ("png", "jpeg", …), `None`
    /// when it could not be inferred.
    pub file_ext: Option<String>,
    /// A linked picture's external target (`a:blip r:link`): the image lives
    /// outside the package.
    pub link_target: Option<String>,
}

/// One slide comment.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct PptxComment {
    /// The author name when the deck's author list resolves it.
    pub author: Option<String>,
    /// The comment body text, bounded by the cumulative text budget (user
    /// visible text, never chopped at a scalar count).
    pub text: String,
}

/// One declared workbook tab, in `xl/workbook.xml` `<sheets>` order: the
/// declared name and its resolved kind.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct XlsxTab {
    /// The tab's declared name, capped at `max_cell_chars`.
    pub name: String,
    /// The tab's kind: `"worksheet" | "macro" | "chart" | "dialog" |
    /// "unreadable" | "unknown"`. The first four are the raw layer's own
    /// `SheetKind` outcomes for the declaration; `"unreadable"` means the
    /// declared name matched `unreadable_sheets`; `"unknown"` means the raw
    /// layer produced neither a parsed worksheet nor an unambiguous
    /// unreadable record, including a duplicated declared name with mixed
    /// outcomes or an unreadable report omitted past the upstream cap.
    pub kind: &'static str,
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
    /// The workbook's declared tabs, in `xl/workbook.xml` `<sheets>` order,
    /// capped at `max_cell_chars`: each entry is the declared name and its
    /// resolved kind. `tabs[i]` is the declared workbook ordinal for the
    /// emitted prefix. Tabs are charged as metadata after the other Phase 1
    /// fields and before cells, so the list is a prefix when the entry or
    /// text budget stops it. Untruncated, `sheets` lists parsed
    /// worksheets/macros in the same order as their resolved tabs, except
    /// that an ambiguous duplicate-name group keeps its parsed sheets while
    /// all its tabs are `unknown`. The shared entry or text budget stops
    /// `tabs` at a prefix, while `sheets` and other metadata may be complete
    /// or partial depending on charge order; the truncation flags report
    /// any truncation.
    pub tabs: Vec<XlsxTab>,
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
    /// [`MAX_XLSX_STRUCTURE_TEXT_BYTES`] omitted any sheets, tabs, chartsheets,
    /// unreadable-sheet or unreadable-part names, merged ranges, cells,
    /// defined names, hyperlinks, or comments. Never set merely because a
    /// field was shortened by `max_cell_chars`.
    pub entries_truncated: bool,
    /// True when any file-controlled variable-length text field (sheet
    /// name, declared dimension, worksheet damage notice, merged-cell range,
    /// tab name, chartsheet name, unreadable-sheet name, or unreadable-part name, defined
    /// name/value/sheet name, hyperlink cell_ref/href/anchor/tooltip, comment
    /// cell_ref/author/text, cell value, or cell formula) was capped at
    /// `max_cell_chars`, or when the cumulative text budget omitted an
    /// entry.
    pub text_truncated: bool,
    /// True when any compiled number format's code exceeded
    /// [`crate::documents_impl::MAX_XLSX_NUMBER_FORMAT_CHARS`]. Such a code is
    /// omitted (never truncated mid-token): the cells that named it stay
    /// non-temporal with `number_format: None`.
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
    /// at or under [`crate::documents_impl::MAX_XLSX_NUMBER_FORMAT_CHARS`].
    /// `None` when unstyled, General, omitted for size (reported on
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

/// The ODT structure payload: the text body's blocks in document order plus
/// the note and comment bodies the body carries. Read from this crate's own
/// streaming `content.xml` reader (no engine raw layer exists for ODF).
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct OdtStructure {
    /// The body's blocks in document order: headings, paragraphs, list
    /// containers and their items, tables, frames, and groups.
    pub blocks: Vec<OdfBlock>,
    /// The footnote bodies (`text:note-class="footnote"`), in the order the
    /// notes are referenced.
    pub footnotes: Vec<OdfBlock>,
    /// The endnote bodies (`text:note-class="endnote"`), in reference order.
    pub endnotes: Vec<OdfBlock>,
    /// The comment bodies (`office:annotation`), in document order.
    pub comments: Vec<OdfBlock>,
    /// Parts that could not be used: a corrupt, unreadable, or over-cap
    /// (> 2 MiB) `META-INF/manifest.xml` (recorded without inspecting its
    /// declarations only once the plaintext `content.xml` parsed cleanly; a
    /// readable manifest within the 2 MiB cap declaring
    /// `manifest:encryption-data` refuses fail-closed). Each entry is capped
    /// at the shared 32,768-scalar-value field ceiling and the list at 100
    /// entries.
    pub unreadable_parts: Vec<String>,
    /// True when the entry budget or cumulative text budget stopped the build,
    /// a populated cell was omitted past the 1,048,576 grid clamp, or a part
    /// was omitted past the unreadable-parts report cap. Never a refusal.
    pub entries_truncated: bool,
    /// True when the cumulative text budget omitted an entry, or a bounded
    /// metadata field was capped at 32,768 scalar values.
    pub text_truncated: bool,
}

/// The ODS structure payload: the spreadsheet's sheets in document order.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct OdsStructure {
    /// The sheets (`table:table`), document order.
    pub sheets: Vec<OdfTable>,
    /// Parts that could not be used (see [`OdtStructure::unreadable_parts`]).
    pub unreadable_parts: Vec<String>,
    /// True when the entry budget or cumulative text budget stopped the build
    /// (see [`OdtStructure::entries_truncated`]).
    pub entries_truncated: bool,
    /// True when the cumulative text budget omitted an entry, or a bounded
    /// metadata field or cell value was capped (see
    /// [`OdtStructure::text_truncated`]).
    pub text_truncated: bool,
}

/// The ODP structure payload: the presentation's pages in document order.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct OdpStructure {
    /// The slides (`draw:page`), document order.
    pub slides: Vec<OdpSlide>,
    /// Parts that could not be used (see [`OdtStructure::unreadable_parts`]).
    pub unreadable_parts: Vec<String>,
    /// True when the entry budget or cumulative text budget stopped the build
    /// (see [`OdtStructure::entries_truncated`]).
    pub entries_truncated: bool,
    /// True when the cumulative text budget omitted an entry, or a bounded
    /// metadata field was capped (see [`OdtStructure::text_truncated`]).
    pub text_truncated: bool,
}

/// One ODP slide (`draw:page`): its blocks, speaker notes, and comments.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct OdpSlide {
    /// 0-based document order (the container anchor).
    pub index: usize,
    /// The `draw:name` attribute, `None` when the page declares none.
    pub name: Option<String>,
    /// The slide's frames, text paragraphs, tables, and groups in document
    /// order.
    pub blocks: Vec<OdfBlock>,
    /// The `presentation:notes` bodies, frame by frame; `[]` when the page
    /// carries no notes.
    pub notes: Vec<OdfBlock>,
    /// The `office:annotation` bodies attached to the slide, document order.
    pub comments: Vec<OdfBlock>,
}

/// One ODF block: a raw ODF element and the content it carries. `kind` is the
/// closed raw-element vocabulary (no style heuristics): `"heading"`,
/// `"paragraph"`, `"list"`, `"list_item"`, `"table"`, `"frame"`, or
/// `"group"`.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct OdfBlock {
    /// `"heading" | "paragraph" | "list" | "list_item" | "table" | "frame" |
    /// "group"`, from the raw element (`text:h`, `text:p`, `text:list`,
    /// `text:list-item`, `table:table`, `draw:frame`, `draw:g`).
    pub kind: &'static str,
    /// The block's visible text: inline runs joined, `text:s` space runs
    /// expanded (bounded by the cumulative text budget), tabs and line breaks
    /// verbatim, nested `text:a` runs included; `""` for list containers,
    /// groups, and table blocks (the cells carry their text).
    pub text: String,
    /// Headings: the declared `text:outline-level`, `None` when undeclared.
    /// Lists and list items: the 0-based nesting depth.
    pub level: Option<u32>,
    /// The raw `text:style-name` (or `draw:style-name`) the element declares,
    /// `None` when it declares none.
    pub style_name: Option<String>,
    /// `kind == "table"` only: the grid.
    pub table: Option<OdfTable>,
    /// The block's hyperlinks (`text:a`), document order. On ODT/ODP `"table"`
    /// blocks, hyperlinks from table cells are attached here in row-major
    /// emission order.
    pub links: Vec<OdfLink>,
    /// The block's images (`draw:image`), document order. On ODT/ODP `"table"`
    /// blocks, inline images from table cells are attached here in row-major
    /// emission order. Metadata only: no asset bytes.
    pub images: Vec<OdfImage>,
}

/// One ODF table or spreadsheet sheet. ODF has one table element; ODS serves
/// it as a sheet and ODT as a table block's grid.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct OdfTable {
    /// The declared `table:name`, `None` when the table names none.
    pub name: Option<String>,
    /// The populated grid's row extent: one past the last row holding a
    /// non-empty or covered cell, clamped at 1,048,576 and never grown by
    /// trailing empty cells or rows (LibreOffice's sheet-filler repeats).
    pub rows: usize,
    /// The populated grid's column extent (the same law).
    pub cols: usize,
    /// The number of grid rows declared inside `table:table-header-rows`.
    pub header_rows: usize,
    /// The populated cells, row-major by emission order. Empty filler cells
    /// are not emitted; a `table:covered-table-cell` is emitted with
    /// `covered = true`.
    pub cells: Vec<OdfCell>,
}

/// One ODF table cell (or a covered cell inside a span). On ODT/ODP tables,
/// hyperlinks and inline images from cells attach to the owning `"table"`
/// [`OdfBlock`]'s `links` and `images` lists in row-major order; ODS sheets
/// report cell values, text, and formulas only.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct OdfCell {
    /// 0-based row.
    pub row: usize,
    /// 0-based starting column (span accumulation).
    pub col: usize,
    /// The cell's typed value, as the file states it (`office:value-type`).
    /// ODS `date` and `time` values are declared typed strings
    /// (`OdfScalar::Text`), so unlike XLSX decoded temporals they are capped
    /// by `max_cell_chars` and set `value_truncated`.
    pub value: OdfScalar,
    /// The cell's visible text: its `text:p` paragraphs joined, one per line.
    /// Prose, so it is bounded by the cumulative text budget, never chopped
    /// at a per-field scalar count. ODS cell text is additionally capped at
    /// `max_cell_chars` only in `value` (the value getter's text), including
    /// declared `date`/`time` strings.
    pub text: String,
    /// The declared `table:formula`, verbatim (the `of:=` namespace prefix
    /// included), `None` for a non-formula cell. Capped at `max_cell_chars`
    /// on ODS and at the shared 32,768-scalar field cap elsewhere.
    pub formula: Option<String>,
    /// The declared `table:number-rows-spanned` (1 when undeclared), clamped
    /// to the 1,048,576 grid ceiling.
    pub row_span: usize,
    /// The declared `table:number-columns-spanned` (1 when undeclared),
    /// clamped to the 1,048,576 grid ceiling.
    pub col_span: usize,
    /// True for a `table:covered-table-cell` (a real cell the file carries
    /// inside a span; reported, never hidden).
    pub covered: bool,
    /// True when this cell's `value` text was capped at the per-field limit.
    pub value_truncated: bool,
    /// True when this cell's formula text was capped at the per-field limit.
    pub formula_truncated: bool,
}

/// The Python-side value an ODF cell's `value` getter returns:
/// `bool | float | str | None`. The core's own enum so the payload struct
/// stays a plain `PartialEq` struct.
#[derive(Clone, Debug, Default, PartialEq)]
#[non_exhaustive]
pub enum OdfScalar {
    /// No typed value (`office:value-type` absent or unmodelled).
    #[default]
    Empty,
    /// `office:value-type="boolean"`.
    Bool(bool),
    /// `office:value-type="float" | "currency" | "percentage"`.
    Number(f64),
    /// A string value (including `office:value-type="date"`/`"time"` and
    /// plain text with no declared type), bounded in [`OdfCell::value`].
    Text(String),
}

/// One ODF hyperlink (`text:a`).
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct OdfLink {
    /// The linked runs' text: prose, bounded by the cumulative text budget
    /// like the block text that carries it.
    pub text: String,
    /// The `xlink:href` target, `None` when undeclared.
    pub href: Option<String>,
    /// The `xlink:title` hover text, `None` when undeclared.
    pub title: Option<String>,
}

/// One ODF image reference (`draw:image`). Bytes never cross this surface.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Default)]
#[non_exhaustive]
pub struct OdfImage {
    /// The `xlink:href` target (a package-relative path or an external URL),
    /// `None` when undeclared.
    pub href: Option<String>,
    /// The enclosing frame's `draw:name`, `None` when undeclared.
    pub name: Option<String>,
    /// The accessibility text (`svg:title`, then `svg:desc`), `None` when
    /// neither is declared.
    pub alt_text: Option<String>,
}

/// The default placement ceiling for `document_images` when `max_images` is
/// unset.
pub const DEFAULT_MAX_DOCUMENT_IMAGES: usize = 256;
/// The hard placement ceiling `document_images` clamps `max_images` to.
pub const MAX_DOCUMENT_IMAGES: usize = 10_000;
/// The default per-unique-source byte ceiling for `document_images` (16 MiB).
pub const DEFAULT_MAX_DOCUMENT_IMAGE_BYTES: usize = 16 * 1024 * 1024;
/// The hard per-unique-source byte ceiling `document_images` clamps
/// `max_image_bytes` to (128 MiB).
pub const MAX_DOCUMENT_IMAGE_BYTES: usize = 128 * 1024 * 1024;
/// The default unique-source inspection budget for `document_images` (64 MiB).
pub const DEFAULT_MAX_DOCUMENT_IMAGES_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// The hard unique-source inspection budget `document_images` clamps
/// `max_total_bytes` to (512 MiB).
pub const MAX_DOCUMENT_IMAGES_TOTAL_BYTES: usize = 512 * 1024 * 1024;

/// The caller-tuned knobs for `document_images`.
///
/// [`Default`] extracts bytes, applies the shared placement/per-source/total
/// ceilings, and lets each entry point's default input ceiling stand.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DocumentImagesOptions {
    /// Whether each [`DocumentImage::data`] carries the raw bytes. `false`
    /// performs the same verification, probing and hashing while returning
    /// `None` for `data`, so every other field and flag is identical.
    pub include_bytes: bool,
    /// The input byte ceiling; `None` applies the present lane's default (the
    /// binding layer's pre-read ceiling on a path, no default on caller-held
    /// data). Auto-detected path reads inspect at most the bounded 64 KiB
    /// prefix for non-ZIP capability refusals; for a ZIP prefix they walk the
    /// central directory once to resolve the kind and XLSB-workbook flag, and
    /// reuse both the prefix and that parsed directory for extraction. If a
    /// closer-to-EOF candidate exceeded a directory cap, extraction repeats
    /// the walk to preserve fail-closed selected-read behavior. An explicit
    /// `max_bytes` binds before ZIP directory inspection or any authoritative
    /// read.
    pub max_bytes: Option<usize>,
    /// The placement count ceiling; `None` uses
    /// [`DEFAULT_MAX_DOCUMENT_IMAGES`], clamped to [`MAX_DOCUMENT_IMAGES`].
    pub max_images: Option<usize>,
    /// The per-unique-source byte ceiling; `None` uses
    /// [`DEFAULT_MAX_DOCUMENT_IMAGE_BYTES`], clamped to
    /// [`MAX_DOCUMENT_IMAGE_BYTES`].
    pub max_image_bytes: Option<usize>,
    /// The unique-source inspection budget; `None` uses
    /// [`DEFAULT_MAX_DOCUMENT_IMAGES_TOTAL_BYTES`], clamped to
    /// [`MAX_DOCUMENT_IMAGES_TOTAL_BYTES`].
    pub max_total_bytes: Option<usize>,
}

impl Default for DocumentImagesOptions {
    fn default() -> Self {
        Self {
            include_bytes: true,
            max_bytes: None,
            max_images: None,
            max_image_bytes: None,
            max_total_bytes: None,
        }
    }
}

impl DocumentImagesOptions {
    /// Set whether emitted images carry their raw bytes.
    #[must_use]
    pub fn with_include_bytes(mut self, value: bool) -> Self {
        self.include_bytes = value;
        self
    }

    /// Set the input byte ceiling.
    #[must_use]
    pub fn with_max_bytes(mut self, value: usize) -> Self {
        self.max_bytes = Some(value);
        self
    }

    /// Set the placement count ceiling.
    #[must_use]
    pub fn with_max_images(mut self, value: usize) -> Self {
        self.max_images = Some(value);
        self
    }

    /// Set the per-unique-source byte ceiling.
    #[must_use]
    pub fn with_max_image_bytes(mut self, value: usize) -> Self {
        self.max_image_bytes = Some(value);
        self
    }

    /// Set the unique-source inspection budget.
    #[must_use]
    pub fn with_max_total_bytes(mut self, value: usize) -> Self {
        self.max_total_bytes = Some(value);
        self
    }
}

/// One embedded-image placement reported by `document_images`.
///
/// Repeated placements of one unique source remain distinct entries with
/// their own provenance and share the same bytes through [`Arc`] when
/// `include_bytes` is true.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DocumentImage {
    /// 0-based sequential ordinal of this placement in
    /// [`DocumentImagesResult::images`].
    pub index: usize,
    /// Canonical lowercase MIME essence without parameters.
    pub media_type: String,
    /// Canonical short format tag, or `None` for an unrecognized or deferred
    /// `image/*` payload.
    pub format: Option<&'static str>,
    /// Encoded intrinsic width in pixels from header-only probing.
    pub width_px: Option<u32>,
    /// Encoded intrinsic height in pixels from header-only probing.
    pub height_px: Option<u32>,
    /// Exact isotropic declared DPI where the container declares one.
    pub dpi: Option<u32>,
    /// Exact verified decoded/inflated byte count.
    pub size_bytes: usize,
    /// Lowercase 64-character hex SHA-256 of the verified payload bytes.
    pub sha256: String,
    /// Normalized OPC archive member path for OOXML placements, `None` for
    /// HTML placements.
    pub source_path: Option<String>,
    /// Substrate-honest placement anchor.
    pub location: Option<String>,
    /// Logical provenance ordinal for the placement: on DOCX and HTML, `0`
    /// before the first non-empty heading (preamble) and `1..=N` for non-empty
    /// headings (not a DOCX `sectPr` index); on PPTX and XLSX, the 0-based
    /// slide or worksheet index (`0..N-1`).
    pub section: usize,
    /// Structural container label (slide name or worksheet name), never an
    /// invented UI label.
    pub section_label: Option<String>,
    /// Nearest logical heading or slide title.
    pub heading: Option<String>,
    /// Explicit alternative text only, distinct from `caption`.
    pub alt_text: Option<String>,
    /// Separate caption text.
    pub caption: Option<String>,
    /// Raw, unsanitized bytes when `include_bytes` was true, else `None`.
    pub data: Option<Arc<[u8]>>,
}

impl std::fmt::Debug for DocumentImage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocumentImage")
            .field("index", &self.index)
            .field("media_type", &DebugPreview(&self.media_type))
            .field("format", &self.format)
            .field("width_px", &self.width_px)
            .field("height_px", &self.height_px)
            .field("dpi", &self.dpi)
            .field("size_bytes", &self.size_bytes)
            .field("sha256", &DebugPreview(&self.sha256))
            .field(
                "source_path",
                &DebugOptionPreview(self.source_path.as_deref()),
            )
            .field("location", &DebugOptionPreview(self.location.as_deref()))
            .field("section", &self.section)
            .field(
                "section_label",
                &DebugOptionPreview(self.section_label.as_deref()),
            )
            .field("heading", &DebugOptionPreview(self.heading.as_deref()))
            .field("alt_text", &DebugOptionPreview(self.alt_text.as_deref()))
            .field("caption", &DebugOptionPreview(self.caption.as_deref()))
            .field("data", &DebugData(self.data.as_deref()))
            .finish()
    }
}

/// The result of one `document_images` pass: the resolved format, the admitted
/// placements in reading/presentation order, and the bounded loss/truncation
/// report.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DocumentImagesResult {
    /// The resolved format family: `"docx"`, `"xlsx"`, `"pptx"`, or `"html"`.
    pub format: &'static str,
    /// Admitted placements in document order.
    pub images: Vec<DocumentImage>,
    /// True when a placement/entry or diagnostic was omitted at a ceiling.
    pub entries_truncated: bool,
    /// True when the unique-source total budget stopped extraction.
    pub bytes_truncated: bool,
    /// True when any human text field or diagnostic was capped at its scalar
    /// ceiling.
    pub text_truncated: bool,
    /// Count of skipped placements whose unique source exceeded
    /// `max_image_bytes`.
    pub skipped_oversized: usize,
    /// Bounded recoverable per-placement diagnostics.
    pub unreadable_parts: Vec<String>,
}

impl std::fmt::Debug for DocumentImagesResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocumentImagesResult")
            .field("format", &self.format)
            .field("images", &DebugImages(&self.images))
            .field("entries_truncated", &self.entries_truncated)
            .field("bytes_truncated", &self.bytes_truncated)
            .field("text_truncated", &self.text_truncated)
            .field("skipped_oversized", &self.skipped_oversized)
            .field("unreadable_parts", &DebugParts(&self.unreadable_parts))
            .finish()
    }
}

/// How many Unicode scalar values a Rust `Debug` preview shows before an
/// ellipsis, matching the Python `__repr__` preview budget so logs stay
/// readable even for hostile metadata fields.
const DEBUG_PREVIEW_CHARS: usize = 120;
/// How many list entries a `DocumentImagesResult` `Debug` preview shows.
const DEBUG_PREVIEW_ENTRIES: usize = 3;

fn debug_preview(value: &str) -> String {
    let mut out = String::new();
    for (index, ch) in value.chars().enumerate() {
        if index >= DEBUG_PREVIEW_CHARS {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

struct DebugPreview<'a>(&'a str);

impl std::fmt::Debug for DebugPreview<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", debug_preview(self.0))
    }
}

struct DebugOptionPreview<'a>(Option<&'a str>);

impl std::fmt::Debug for DebugOptionPreview<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(value) => write!(f, "Some({:?})", debug_preview(value)),
            None => f.write_str("None"),
        }
    }
}

struct DebugData<'a>(Option<&'a [u8]>);

impl std::fmt::Debug for DebugData<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.0 {
            Some(bytes) => write!(f, "<{} bytes>", bytes.len()),
            None => f.write_str("None"),
        }
    }
}

struct DebugImages<'a>(&'a [DocumentImage]);

impl std::fmt::Debug for DebugImages<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[")?;
        for (index, image) in self.0.iter().take(DEBUG_PREVIEW_ENTRIES).enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{image:?}")?;
        }
        if self.0.len() > DEBUG_PREVIEW_ENTRIES {
            write!(
                f,
                ", ... +{} more",
                self.0.len().saturating_sub(DEBUG_PREVIEW_ENTRIES)
            )?;
        }
        f.write_str("]")
    }
}

struct DebugParts<'a>(&'a [String]);

impl std::fmt::Debug for DebugParts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[")?;
        for (index, part) in self.0.iter().take(DEBUG_PREVIEW_ENTRIES).enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{:?}", debug_preview(part))?;
        }
        if self.0.len() > DEBUG_PREVIEW_ENTRIES {
            write!(
                f,
                ", ... +{} more",
                self.0.len().saturating_sub(DEBUG_PREVIEW_ENTRIES)
            )?;
        }
        f.write_str("]")
    }
}

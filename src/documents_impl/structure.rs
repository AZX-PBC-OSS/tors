//! The document-structure surface: the capability table that says which lane
//! serves each format, the refusals it raises, the uniform entry points, and the
//! HTML structure builder the HTML lane answers through. The DOCX, XLSX, PPTX,
//! and ODF builders live in their own submodules.

use std::borrow::Cow;
use std::io::Cursor;
use std::sync::Arc;

use crate::msg_impl;
use crate::zip_audit::is_ole_container;

use super::DocumentError::Convert;
use super::docx::structure_docx;
use super::html::html_prepared;
use super::odf::structure_odf;
use super::pages::probe_resolved_kind;
use super::pptx::structure_pptx;
use super::vtt::TranscriptDialect;
use super::xlsx::structure_xlsx;
use super::zip::audit_oxide_container;
use super::{
    Backend, DEFAULT_ANYDOC_INPUT_LIMIT, DocumentError, Engine, HtmlAnnotation, HtmlGrid,
    HtmlGridCell, HtmlNode, HtmlStructure, Kind, MAX_STRUCTURE_ENTRIES, StructureOptions,
    StructurePayload, StructureReport, backend_name, ceiling_refusal, input_ceiling_refusal,
    resolve, resolved_name, validate_structure_cell_cap,
};
use crate::zip_audit::ZipAuditLimits;

/// Which engine lane a structure surface runs on. Derived, never stored:
/// the third routing table's one served answer per row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StructureLane {
    Docx,
    Xlsx,
    Pptx,
    Html,
    Msg,
    Odt,
    Ods,
    Odp,
    Vtt(TranscriptDialect),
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

/// The rtf/epub/csv row: these formats convert fine (anydoc's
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

/// The anydoc capability refusal on the ODF rows: anydoc reads ODF for
/// whole-document markdown conversion, so saying it cannot read the format
/// would contradict conversion. Structure is served by this crate's own reader
/// under `backend='auto'`.
fn structure_odf_anydoc_refusal(format: &str) -> DocumentError {
    DocumentError::Convert(format!(
        "backend \"anydoc\" cannot serve document_structure for {format}: no structure \
         surface for that backend (its ODF lane is whole-document markdown; ODF structure \
         is served by this crate's own reader); use backend='auto' here"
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
/// - docx, xlsx, pptx (ZIP): office_oxide's raw layers
///   (`as_docx`/`as_xlsx`/`as_pptx`).
/// - html: html-to-markdown-rs's structure collector (a runtime option on
///   the conversion lane's own parse — no second parser, no second
///   opinion).
/// - msg: the crate's own MS-OXMSG reader ([`msg_impl::structure`]).
/// - odt, ods, odp: the crate's own streaming `content.xml` reader.
/// - vtt, srt: the crate's own native transcript parser.
///
/// Every other kind is a format-level refusal ([`structure_refusal`]),
/// fired for EVERY backend (anydoc included, before the backend check —
/// the `(pdf, anydoc)` precedence pin): pdf (its answer is geometry +
/// tables, already two surfaces), the legacy trio (no raw layer; the IR
/// is converter-internal), and the anydoc-only families (no structure
/// surface; the format converts fine). html's forced backends keep
/// conversion's own [`DocumentError::UnsupportedBackend`] row
/// byte-identical. The served office rows refuse `backend="anydoc"` with
/// the capability refusal ([`structure_anydoc_refusal`]).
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
pub(super) fn structure_engine(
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
        (Kind::Rtf | Kind::Epub | Kind::Csv, _) => {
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
        // Transcripts are this crate's own parser: `auto` serves them;
        // forcing a third-party engine is a capability refusal.
        (Kind::Vtt, Backend::Auto) => Ok(StructureLane::Vtt(TranscriptDialect::Vtt)),
        (Kind::Srt, Backend::Auto) => Ok(StructureLane::Vtt(TranscriptDialect::Srt)),
        (Kind::Vtt | Kind::Srt, _) => Err(DocumentError::UnsupportedBackend {
            format: format_name,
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
        // The ODF lane is this crate's own streaming reader: `auto` serves it;
        // `oxide` cannot read ODF at all (matching conversion's UnsupportedBackend),
        // while `anydoc` reads ODF for markdown conversion only, so forcing it
        // here is a capability refusal.
        (Kind::Odt | Kind::Ods | Kind::Odp, Backend::Auto) => Ok(match kind {
            Kind::Odt => StructureLane::Odt,
            Kind::Ods => StructureLane::Ods,
            Kind::Odp => StructureLane::Odp,
            _ => unreachable!("the arm matches only the three ODF kinds"),
        }),
        (Kind::Odt | Kind::Ods | Kind::Odp, Backend::Oxide) => {
            Err(DocumentError::UnsupportedBackend {
                format: format_name,
                backend: "oxide",
            })
        }
        (Kind::Odt | Kind::Ods | Kind::Odp, Backend::Anydoc) => {
            Err(structure_odf_anydoc_refusal(format_name))
        }
        (Kind::Docx | Kind::Excel | Kind::Pptx, Backend::Anydoc) => {
            Err(structure_anydoc_refusal(format_name))
        }
        (Kind::Pptx, _) => Ok(StructureLane::Pptx),
        (Kind::Docx, _) => Ok(StructureLane::Docx),
        (Kind::Excel, _) => Ok(StructureLane::Xlsx),
    }
}

/// The structure surface's pre-read capability probe: the
/// `structure_engine` refusal the call will raise, resolved as far as
/// the format resolves WITHOUT the authoritative (whole-document) read —
/// an explicit `format=` decides alone, then the content markers in
/// `bytes` (the `data=` lane's own bytes; the `path=` lane's bounded
/// 64 KiB sniff prefix), then the name hint's extension. Same contract as
/// [`crate::documents_impl::probe_geometry_capability`], keyed on the structure table, and — the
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

/// The multi-format `document_structure` probe: one report whose resolved `format` discriminates and whose
/// `payload` is exactly one of the nine per-format structures — the
/// docx heading/list/table/link surface from the office_oxide RAW layer,
/// the xlsx sheets/cells/types surface from the same, the pptx
/// slides/shapes/paragraphs/tables/notes/comments surface from the same, the
/// odt/ods/odp raw-element surfaces from this crate's streaming reader,
/// the html heading/link/image/table surface from the conversion lane's own
/// structure collector (one parse, no second opinion), the msg MAPI metadata
/// surface (sender, recipients, attachments, raw body parts) from the crate's
/// own MS-OXMSG reader, and the unified WebVTT/SRT cue surface from this
/// crate's own transcript parser.
///
/// The spine mirrors [`crate::documents_impl::page_geometry`]'s exactly (resolve → capability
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
///    on every backend: pdf, the legacy trio, the anydoc-only
///    families, the Excel-OLE union), then html's forced-backend
///    `UnsupportedBackend`, then the served office rows' anydoc
///    capability refusal.
/// 3. `max_bytes == 0` → `"max_bytes must be positive"`.
/// 4. `max_cell_chars == 0` → `"max_cell_chars must be positive"`, and a
///    `Some` cell cap on the docx, pptx, odt, odp, html, msg, vtt, or srt rows →
///    a refusal naming the xlsx/ods knob (never silently ignored).
/// 5. the engine doors: the office and ODF legs' container audit and input
///    ceiling (the same 32 MiB default, the same message shape, as
///    [`crate::documents_impl::page_geometry`]'s office leg) and the html leg's
///    input ceiling (the conversion lane's ~23x figure is a LOWER bound for
///    the structure lane, which also holds the node array; 32 MiB kept, so
///    labeled).
///
/// There is no `password` on [`StructureOptions`]: no served format
/// accepts one, so the Rust seam cannot be handed one at all.
///
/// Per-format payload laws live on the payload structs
/// ([`crate::documents_impl::DocxStructure`]/[`crate::documents_impl::XlsxStructure`]/[`crate::documents_impl::PptxStructure`]/[`crate::documents_impl::OdtStructure`]/[`crate::documents_impl::OdsStructure`]/[`crate::documents_impl::OdpStructure`]/[`HtmlStructure`]/[`msg_impl::MsgStructure`]/[`crate::documents_impl::VttStructure`])
/// and their entries; the surface-wide laws: entries carry container anchors,
/// never boxes (no coordinates anywhere); loss is reported
/// (`unreadable_parts`/`unreadable_sheets`), never skipped silently; and
/// the marshalling caps ([`MAX_STRUCTURE_ENTRIES`],
/// [`crate::documents_impl::MAX_STRUCTURE_TEXT_BYTES`], and msg's per-list caps) truncate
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
/// Only the OOXML office legs need an owned container; the HTML, `.msg`, and
/// ODF legs read the caller's bytes in place.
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
        StructureLane::Docx | StructureLane::Xlsx | StructureLane::Pptx => {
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
                Kind::Pptx => office_oxide::DocumentFormat::Pptx,
                _ => {
                    return Err(DocumentError::Convert(
                        "office_oxide: unreachable kind".into(),
                    ));
                }
            };
            let doc = open_office_document(bytes.into_owned(), format)?;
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
                Kind::Pptx => {
                    let raw = doc.as_pptx().ok_or_else(|| {
                        Convert("office_oxide: the pptx parse lost its raw layer".into())
                    })?;
                    StructurePayload::Pptx(structure_pptx(raw))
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
        StructureLane::Odt | StructureLane::Ods | StructureLane::Odp => {
            // The ODF leg materializes content.xml out of the container and
            // walks it: the same input ceiling and message shape as every
            // other amplifying lane.
            let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
            if bytes.len() > limit {
                return Err(ceiling_refusal(
                    "odf",
                    "the ODF reader materializes content.xml from the container into resident memory",
                    bytes.len(),
                    limit,
                ));
            }
            structure_odf(&bytes, kind, options.max_cell_chars)?
        }
        StructureLane::Vtt(dialect) => {
            let limit = options.max_bytes.unwrap_or(DEFAULT_ANYDOC_INPUT_LIMIT);
            if bytes.len() > limit {
                return Err(input_ceiling_refusal(
                    Engine::Vtt(dialect),
                    bytes.len(),
                    limit,
                ));
            }
            StructurePayload::Vtt(super::vtt::parse_structure(&bytes, dialect)?)
        }
    };
    Ok(StructureReport {
        format: format_name,
        payload,
    })
}

/// Open one office package for the structure lane under the seam's own
/// bounds: the same entry count, per-part, and package ceilings the container
/// audit enforces ([`ZipAuditLimits::DEFAULT`]), so the engine and the seam
/// cannot disagree about what a bounded package is, plus lazy pictures (the
/// structure payload reports a picture's rid and format, never its bytes, so
/// the ordinary path never pays the second eager inflation and retention of
/// every image part) and [`office_oxide::options::OnIncomplete::Report`] (a
/// partial read is reported through the payload's own unreadable-part lists,
/// never refused here).
///
/// Honest limit of `lazy_pictures: true`: it avoids the eager inflate-and-hold
/// of deflated pictures on this path. It does not claim the package is never
/// read for images at all.
fn open_office_document(
    bytes: Vec<u8>,
    format: office_oxide::DocumentFormat,
) -> Result<office_oxide::Document, DocumentError> {
    use office_oxide::options::{OnIncomplete, ParseOptions};
    let mut limits = office_oxide::limits::Limits::default();
    limits.package_entries = ZipAuditLimits::DEFAULT.max_entries;
    limits.part_bytes = ZipAuditLimits::DEFAULT.max_part_bytes;
    limits.package_bytes = ZipAuditLimits::DEFAULT.max_total_bytes;
    let mut options = ParseOptions::default();
    options.limits = limits;
    options.lazy_pictures = true;
    options.on_incomplete = OnIncomplete::Report;
    office_oxide::Document::from_reader_with(Cursor::new(bytes), format, &options)
        .map_err(|e| Convert(format!("office_oxide: {e}")))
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

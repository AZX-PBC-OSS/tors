//! The page-level surfaces: declared page geometry, layout, tables, images, and
//! text character boxes for every lane that can serve them, plus the geometry
//! capability table and the read ceilings the binding layer meters with. The
//! PDF and office legs sit next to the uniform entry shapes they answer.

use std::borrow::Cow;
use std::io::Cursor;

use crate::pdf_impl;
use crate::zip_audit::{ZIP_LOCAL_HEADER_SIG, is_ole_container};

use super::DocumentError::Convert;
use super::zip::audit_oxide_container;
use super::{
    Backend, ConvertOptions, DEFAULT_ANYDOC_INPUT_LIMIT, DocumentError, Engine, Kind, PageGeometry,
    ProvisionalLane, anydoc_capability_refusal, enforce_msg_sniffing_ceiling,
    has_metered_container_signature, input_ceiling_refusal, pages_error, resolve,
    resolve_provisional_ceiling, resolve_with_authority, resolved_name,
};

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
/// - The no-geometry row (html/csv/rtf/epub/odt/ods/odp/msg/vtt/srt) runs NO engine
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
pub(super) fn geometry_engine(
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
            | Kind::Msg
            | Kind::Vtt
            | Kind::Srt,
            _,
        ) => Ok(None),
    }
}

/// The PDF lane's capability name in the anydoc refusal (why this call
/// cannot run there): the declared page-box read anydoc's whole-document
/// PDF surface has no counterpart for.
pub(super) const PDF_GEOMETRY_CAPABILITY: &str =
    "the declared page-box geometry (no per-page box surface)";

/// The office lane's capability name in the anydoc refusal: the spec's
/// own "page geometry" — the refusal template spells the format beside
/// it (`cannot serve page geometry for {format}`).
pub(super) const OFFICE_GEOMETRY_CAPABILITY: &str = "page geometry";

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
///   probe and before the authoritative read: the PDF-only siblings'
///   exact ordering, which this surface could not keep while its refusal
///   needed a resolved format. Resolving the format first is why the
///   probe cannot fire on an unresolvable prefix: a refusal cannot name
///   a format it has not resolved.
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
pub(super) fn probe_resolved_kind(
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
/// [`crate::documents_impl::provisional_read_ceiling`] keyed on the GEOMETRY capability table
/// (`geometry_engine`), not the conversion routing table, because the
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

/// The multi-format `page_geometry` probe: one entry per unit of the
/// resolved format's geometry lane, `None` where a unit declares no
/// geometry. The spine mirrors `convert`'s shape (resolve format ->
/// capability check -> argument validation -> engine dispatch) with a
/// pinned refusal order: the format resolves first so the capability
/// refusal can name it, then the capability check runs, then the
/// password-kind check, then the `max_pages=` PDF-only applicability check,
/// then `max_bytes` validation (zero is refused here rather than pre-empted
/// by the binding layer so it lands after the capability, password-kind, and
/// `max_pages=` checks; an explicit budget is the binding layer's pre-read
/// gate and the core's post-read ceiling on
/// the office leg, while `None` keeps the 32 MiB default there), and
/// finally each engine leg's encrypted-document checks.
///
/// Per-entry `None` is the single carve-out to no-partial-success: a unit
/// whose own box declaration cannot be read (or whose declared extent is
/// non-positive/non-finite) is a `None` entry, siblings intact — see
/// `pdf_impl::page_geometry` for the PDF rule and `office_geometry`'s
/// per-section alignment for the office one. With otherwise valid arguments,
/// the no-geometry row is the backend-independent `[None]`: no engine or
/// capability refusal runs, while `password=` and `max_pages=` are still
/// refused (silently ignoring either would claim a check this surface never ran).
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
    page_geometry_spine(bytes, name_hint, format, backend, options, None)
}

/// [`page_geometry`] with a caller-level page ceiling.
///
/// The ceiling is PDF-only: a page index cannot name a section, slide, or
/// worksheet, so `max_pages` on any other row is the same typed refusal
/// `pages=` carries on [`page_layout`]. It is charged against the document's
/// total page count ([`pdf_impl::page_geometry_with_max_pages`]), and the
/// refusal fires before the engine dispatch on every row, including the
/// no-geometry zero-read formats, so it never depends on the bytes being read.
/// An over-limit document is [`DocumentError::PageLimitExceeded`], distinct
/// from the applicability refusal above: the binding raises it as a plain
/// `ValueError` carrying `.kind = "page_limit_exceeded"`.
pub fn page_geometry_with_max_pages(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    options: &ConvertOptions,
    max_pages: Option<usize>,
) -> Result<Vec<Option<PageGeometry>>, DocumentError> {
    page_geometry_with_max_pages_cow(
        Cow::Owned(bytes),
        name_hint,
        format,
        backend,
        options,
        max_pages,
    )
}

/// [`page_geometry_with_max_pages`], borrowing the caller's buffer:
/// [`page_geometry_cow`]'s copy contract.
#[doc(hidden)]
pub fn page_geometry_with_max_pages_cow(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    options: &ConvertOptions,
    max_pages: Option<usize>,
) -> Result<Vec<Option<PageGeometry>>, DocumentError> {
    page_geometry_spine(bytes, name_hint, format, backend, options, max_pages)
}

/// The routing spine every `page_geometry` entry point shares, and where the
/// surface's refusal order lives: resolve the format (so the capability
/// refusal can name it), the capability check, the password-kind check, the
/// `max_pages` PDF-only applicability check, then `max_bytes` validation (zero
/// is refused here rather than pre-empted by the binding layer so it lands
/// after the capability and password-kind checks; an explicit budget is the
/// binding layer's pre-read gate and the core's post-read ceiling on the
/// office leg, while `None` keeps the 32 MiB default there), and finally each
/// engine leg's encrypted-document checks. `max_pages` rides in as an option
/// rather than a second copy of the routing: the ceiling changes exactly two
/// things (the PDF-only applicability refusal and the PDF leg's charge), so
/// one spine keeps every entry point in lockstep.
fn page_geometry_spine(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    options: &ConvertOptions,
    max_pages: Option<usize>,
) -> Result<Vec<Option<PageGeometry>>, DocumentError> {
    let kind = resolve(&bytes, name_hint, format)?;
    let lane = geometry_engine(kind, backend, &bytes)?;
    if options.password.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Convert(format!(
            "password= applies to PDF documents only, not {:?}",
            kind.name()
        )));
    }
    // `max_pages` counts PAGES, and only the PDF row has them: a section,
    // slide, or worksheet is not a page. The ceiling is therefore refused
    // here, after the capability and password-kind checks and before the
    // engine dispatch, so it fires on every non-PDF row (the no-geometry
    // zero-read formats included) without consulting the bytes.
    if max_pages.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Pages(format!(
            "max_pages= applies to PDF documents only, not {:?}",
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
            let entries = pdf_impl::page_geometry_with_max_pages(
                bytes.into_owned(),
                options.password,
                max_pages,
            )
            .map_err(pages_error)?;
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
/// Letter for sheets that declare only margins), with per-format unit
/// counts taken from each format's authoritative layer (IR sections for
/// DOCX, raw slides for PPTX, raw worksheets for XLSX). The legacy trio
/// (and the Excel kind's OLE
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
/// `/FlateDecode` or non-stream targets). Unencrypted pages or multi-page calls
/// that exceed the call-scoped nested Form XObject expansion or image-handle
/// ceilings (and encrypted PDFs whose page-level Form `Do` or direct inline or
/// XObject image counts exceed those ceilings; nested encrypted Form-to-Form
/// fan-out is not decrypted by the guard and remains an upstream `pdf_oxide`
/// residual) also fail closed with `DocumentError::Convert` carrying 0-based
/// page-index and `(images)` stage context. Stage labels (e.g. `(media box)`,
/// `(images)`) identify the failing read call rather than the damaged
/// object (a broken `/Contents` stream or over-budget Form XObject expansion
/// surfaces under `images`). Failure is all-or-nothing across the selection
/// while unselected pages outside `pages=` are never inspected: retrying
/// healthy pages with `pages=[i]` isolates them, whereas retrying an
/// over-budget or damaged page alone refuses identically (skipping or
/// dropping that page avoids its refusal). Valid degenerate extents
/// (`/MediaBox [0 0 0 0]`) short-circuit to `geometry: None` + empty lists
/// before content reads run, so content corruption on a degenerate-extent
/// page is not reported. Beyond tors's own Form XObject expansion guard,
/// `page_layout` propagates only errors that `pdf_oxide` returns: failures
/// that `pdf_oxide` silently tolerates internally (for example, individual
/// broken `/Contents` array members, element-level `/MediaBox` coercion,
/// unreadable `/CropBox` fallback to `/MediaBox`, dangling or non-dictionary
/// `/Resources`/`/Font` entries falling back to defaults or empty spans, or
/// non-budget individual `Operator::Do` XObject misses) are not surfaced by
/// the engine and still return partial or default results. Valid blank
/// pages, scanned pages, undefined `/Contents` indirect references
/// (`pdf_oxide` resolves missing indirect refs to `null` per ISO 32000-1
/// §7.3.9), and decoded content streams containing unparseable tokens
/// succeed with geometry intact and empty lists; encrypted doors fail
/// closed.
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
/// Refusal order (resolve format -> capability check -> argument
/// validation -> engine dispatch): a non-PDF `pages=` selection, a
/// non-PDF `password=`, a non-PDF `max_pages=`, or a zero `max_bytes` is
/// reported after the capability refusal, never before it. This matches the
/// sibling page surfaces and is restated here because these arguments are
/// checked at this seam.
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
    page_layout_spine(bytes, name_hint, format, backend, pages, options, None)
}

/// [`page_layout`] with a caller-level page ceiling, charged against the
/// normalized `pages=` selection's length (`page_count` when `pages=None`).
/// The ceiling is PDF-only, and its refusal sits between the password-kind
/// refusal and the `max_bytes` zero check: a section, slide, or worksheet is
/// not a page, so `max_pages` on any other row is the same typed refusal
/// `pages=` carries here, fired before the engine dispatch on every row. An
/// over-limit selection is [`DocumentError::PageLimitExceeded`], which the
/// binding raises as a plain `ValueError` carrying
/// `.kind = "page_limit_exceeded"`.
pub fn page_layout_with_max_pages(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
    max_pages: Option<usize>,
) -> Result<Vec<pdf_impl::PageLayoutData>, DocumentError> {
    page_layout_with_max_pages_cow(
        Cow::Owned(bytes),
        name_hint,
        format,
        backend,
        pages,
        options,
        max_pages,
    )
}

/// [`page_layout_with_max_pages`], borrowing the caller's buffer:
/// [`page_layout_cow`]'s copy contract.
#[doc(hidden)]
pub fn page_layout_with_max_pages_cow(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
    max_pages: Option<usize>,
) -> Result<Vec<pdf_impl::PageLayoutData>, DocumentError> {
    page_layout_spine(bytes, name_hint, format, backend, pages, options, max_pages)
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
    page_layout_spine(bytes, name_hint, format, backend, pages, options, None)
}

/// [`page_layout_with_analysis`] with a caller-level page ceiling, charged
/// exactly as [`page_layout_with_max_pages`] charges it.
pub fn page_layout_with_analysis_and_max_pages(
    bytes: Vec<u8>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
    max_pages: Option<usize>,
) -> Result<Vec<pdf_impl::AnalyzedPageLayout>, DocumentError> {
    page_layout_with_analysis_and_max_pages_cow(
        Cow::Owned(bytes),
        name_hint,
        format,
        backend,
        pages,
        options,
        max_pages,
    )
}

/// [`page_layout_with_analysis_and_max_pages`], borrowing the caller's
/// buffer: [`page_layout_with_analysis_cow`]'s copy contract.
#[doc(hidden)]
pub fn page_layout_with_analysis_and_max_pages_cow(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
    max_pages: Option<usize>,
) -> Result<Vec<pdf_impl::AnalyzedPageLayout>, DocumentError> {
    page_layout_spine(bytes, name_hint, format, backend, pages, options, max_pages)
}

/// The entry type a `page_layout` variant returns: the plain layout entry, or
/// the layout entry paired with its column analysis.
///
/// The two variants differ in nothing but the analysis, so the whole routing
/// spine — resolve, capability, `pages=`/password/`max_pages` refusals, the
/// engine legs — lives once in [`page_layout_spine`] and each type names only
/// what is its own: how a row with no text surface is spelled, and which `pdf_impl` entry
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
        max_pages: Option<usize>,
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
        max_pages: Option<usize>,
    ) -> Result<Vec<Self>, pdf_impl::PagesError> {
        pdf_impl::page_layout_with_max_pages(bytes, pages, password, format, max_pages)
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
        max_pages: Option<usize>,
    ) -> Result<Vec<Self>, pdf_impl::PagesError> {
        pdf_impl::page_layout_with_analysis_and_max_pages(bytes, pages, password, format, max_pages)
    }
}

/// The routing spine both `page_layout` variants share: `max_pages` rides in
/// as an option rather than a second copy of the routing, since the ceiling
/// changes exactly two things (the PDF-only applicability refusal and the
/// charge the PDF leg makes).
fn page_layout_spine<T: LayoutEntry>(
    bytes: Cow<'_, [u8]>,
    name_hint: Option<&str>,
    format: Option<&str>,
    backend: Backend,
    pages: Option<Vec<usize>>,
    options: &ConvertOptions,
    max_pages: Option<usize>,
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
    // `max_pages` counts PAGES, and only the PDF row has them: a section,
    // slide, or worksheet is not a page. Refused after the capability and
    // password-kind checks and before the `max_bytes` zero check, so it fires
    // on every non-PDF row (the no-geometry zero-read formats included)
    // without consulting the bytes, and the capability refusal still wins.
    if max_pages.is_some() && kind != Kind::Pdf {
        return Err(DocumentError::Pages(format!(
            "max_pages= applies to PDF documents only, not {:?}",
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
            max_pages,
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
    // `pages=` is a PDF-lane parameter (matching page_layout's refusal
    // wording): a non-None selection on any non-PDF row returns the same
    // typed refusal as convert(). Following the page-surface refusal
    // order (resolve format -> capability check -> argument validation
    // -> engine dispatch), the capability refusal above wins first, then
    // pages=, password=, and zero max_bytes in that order.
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
/// content judgment: embedded-image placements for XML OOXML packages come
/// from [`super::document_images`]; the entry's `format` field is the marker),
/// with no refused-marker (the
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

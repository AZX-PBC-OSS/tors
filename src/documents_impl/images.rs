//! The `document_images` core: fail-closed format routing, the header-only
//! image classifier (format, dimensions, isotropic DPI, SHA-256), and the
//! unique-source budget/cache state machine the OOXML and HTML placement
//! walkers share.
//!
//! The OOXML and HTML walkers themselves are separate lanes built on the same
//! seam: `document_images` routes a format to its lane here, and the lanes
//! stream placements into [`ImagesCollector`]. This module owns the header
//! probing (never pixel decoding and never allocation proportional to declared
//! dimensions), the zero-allocation PNG `pHYs` and JPEG APP0 `JFIF\0` DPI
//! walkers, the bounded `max_total_bytes` unique-source budget, and the
//! request-scoped source cache that shares one decoded/inflated payload across
//! repeated placements.
use std::collections::HashMap;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::bounded_io::read_bounded_into;
use crate::zip_audit::{
    ZIP_CENTRAL_SIG, ZIP_EOCD_SIG, ZIP_LOCAL_HEADER_SIG, ZipPart, ZipSeekError, ZipWindow,
    first_eocd_zip_parts, first_eocd_zip_parts_fail_closed, is_ole_container, le16, le32,
    read_zip_part_from_seekable, with_seekable_zip_parts_fail_closed,
    with_seekable_zip_parts_recording_cap,
};

use super::budget::{DEFAULT_STRUCTURE_FIELD_CHARS, MAX_UNREADABLE_PARTS, cap_field, cap_text};
use super::docx_images;
use super::html::{extract_html_images, normalize_html_text};
use super::opc;
use super::pptx_images;
use super::types::{
    DEFAULT_MAX_DOCUMENT_IMAGE_BYTES, DEFAULT_MAX_DOCUMENT_IMAGES,
    DEFAULT_MAX_DOCUMENT_IMAGES_TOTAL_BYTES, DocumentError, DocumentImage, DocumentImagesOptions,
    DocumentImagesResult, Kind, MAX_DOCUMENT_IMAGE_BYTES, MAX_DOCUMENT_IMAGES,
    MAX_DOCUMENT_IMAGES_TOTAL_BYTES,
};
use super::xlsx_images;
use super::zip::sniff_zip_parts;
use super::{DEFAULT_ANYDOC_INPUT_LIMIT, SNIFF_PREFIX_BYTES, ceiling_refusal, sniff_kind};

/// The bounded header-scan window for format recognition, dimensions, and DPI:
/// 1 MiB. A header that needs more than this degrades honestly to unknown
/// dimensions/DPI with the exact payload bytes and a bounded diagnostic.
pub(super) const IMAGE_HEADER_SCAN_CAP: usize = 1_048_576;

/// Bound for the SVG root-element sniff (optional BOM, XML declaration,
/// comments, and doctype before `<svg`).
const SVG_SNIFF_CAP: usize = 1_024;

/// The fixed BMP file header (14 bytes) plus a `BITMAPINFOHEADER` or larger
/// DIB header (40 bytes): the smallest bytes the signed-height guard reads.
const BMP_FIXED_HEADER_BYTES: usize = 14 + 40;

const DEFAULT_OOXML_PATH_MAX_BYTES: usize = 512 * 1024 * 1024;
const DEFAULT_HTML_PATH_MAX_BYTES: usize = DEFAULT_ANYDOC_INPUT_LIMIT;

const TYPE_MISMATCH_DIAGNOSTIC: &str = "image bytes did not match the declared media type";
const HEADER_CAP_DIAGNOSTIC: &str =
    "image header did not yield valid dimensions within the 1 MiB scan cap";
const HEADER_UNPARSEABLE_DIAGNOSTIC: &str = "image header did not yield valid dimensions";
const OOXML_NON_IMAGE_CONTAINER_DIAGNOSTIC: &str =
    "declared image bytes matched a known non-image container signature";
const OOXML_NO_DECLARATION_DIAGNOSTIC: &str =
    "unrecognized image bytes with no valid image/* content type";
const HTML_INVALID_MEDIA_TYPE_DIAGNOSTIC: &str = "invalid declared image media type";

/// Extract embedded image placements from a supported XML OOXML package or
/// HTML document.
pub fn document_images(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    options: &DocumentImagesOptions,
) -> Result<DocumentImagesResult, DocumentError> {
    let limits = ImageLimits::from_options(options)?;
    check_data_ceiling(u64::try_from(bytes.len()).unwrap_or(u64::MAX), options)?;
    let (kind, extension_only) = match resolve_images_with_authority(bytes, name_hint, format) {
        Ok((kind, authoritative)) => (kind, !authoritative),
        Err(err) => {
            if format.is_none() && is_ole_container(bytes) {
                return Err(unknown_ole_refusal());
            }
            return Err(err);
        }
    };
    let lane = images_engine(kind, bytes)?;
    reject_excel_binary_variants(kind, name_hint, format, false, extension_only)?;
    match lane {
        ImagesLane::Docx => extract_docx_bytes(bytes, None, &limits),
        ImagesLane::Pptx => extract_pptx_bytes(bytes, None, &limits),
        ImagesLane::Xlsx => extract_xlsx_bytes(bytes, None, &limits),
        ImagesLane::Html => extract_html_images(bytes, &limits),
    }
}

/// [`document_images`] over a seekable reader and its opened length: the
/// core reader entry point. Explicit `max_bytes` binds before reading the
/// prefix, and capability refusals run from the bounded prefix before any
/// whole-file read.
#[doc(hidden)]
pub fn document_images_reader<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    len: u64,
    name_hint: Option<&str>,
    format: Option<&str>,
    options: &DocumentImagesOptions,
) -> Result<DocumentImagesResult, DocumentError> {
    let limits = ImageLimits::from_options(options)?;
    if let Some(limit) = options.max_bytes {
        check_reader_ceiling(len, limit)?;
    }
    let prefix = read_prefix(reader, len)?;
    let (kind, inspection, extension_only) =
        resolve_reader_kind(reader, &prefix, len, name_hint, format)?;
    finish_reader_extraction(
        reader,
        len,
        prefix,
        kind,
        inspection,
        extension_only,
        name_hint,
        format,
        options,
        &limits,
    )
}

/// Auto-detected path entry point for bindings: reads the bounded prefix and
/// refuses non-ZIP unsupported formats from it ahead of `max_bytes`; an
/// explicit `max_bytes` binds before ZIP directory inspection or any
/// authoritative read. For a ZIP prefix the central directory is walked once to
/// resolve the kind and XLSB-workbook flag, and that parsed directory is
/// reused for DOCX/PPTX/XLSX extraction instead of being walked again. If a
/// closer-to-EOF candidate exceeded a directory cap, extraction repeats the
/// walk to preserve fail-closed selected-read behavior.
#[doc(hidden)]
pub fn document_images_reader_probed<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    len: u64,
    name_hint: Option<&str>,
    options: &DocumentImagesOptions,
) -> Result<DocumentImagesResult, DocumentError> {
    let limits = ImageLimits::from_options(options)?;
    let prefix = read_prefix(reader, len)?;
    let whole_in_prefix = prefix.len() as u64 == len;
    let zip_prefix = prefix.starts_with(&ZIP_LOCAL_HEADER_SIG);
    if zip_prefix && let Some(limit) = options.max_bytes {
        check_reader_ceiling(len, limit)?;
    }
    let inspection_result = if zip_prefix {
        if whole_in_prefix {
            inspect_seekable_zip(&mut Cursor::new(prefix.as_slice()), len)
        } else {
            inspect_seekable_zip(reader, len)
        }
    } else {
        Ok(None)
    };
    let (inspection, deferred_zip_err) = match inspection_result {
        Ok(inspection) => (inspection, None),
        Err(err) => (None, Some(err)),
    };
    let resolved = if deferred_zip_err.is_some() {
        None
    } else {
        resolve_probed_reader_kind(
            &prefix,
            whole_in_prefix,
            zip_prefix,
            inspection.as_ref(),
            name_hint,
        )
    };
    if let Some((kind, extension_only)) = resolved {
        let _lane = images_engine_with_prefix(kind, &prefix, inspection.is_none())?;
        let has_workbook_bin = inspection.as_ref().map_or_else(
            || bytes_has_workbook_bin(&prefix),
            |inspection| inspection.has_xlsb_workbook,
        );
        reject_excel_binary_variants(kind, name_hint, None, has_workbook_bin, extension_only)?;
    } else if is_ole_container(&prefix) {
        return Err(unknown_ole_refusal());
    }
    if let Some(limit) = options.max_bytes {
        check_reader_ceiling(len, limit)?;
    }
    if let Some(err) = deferred_zip_err {
        return Err(err);
    }
    let (kind, inspection, extension_only) = match resolved {
        Some((kind, extension_only)) => (kind, inspection, extension_only),
        None if zip_prefix => (resolve_images_name_hint(name_hint)?, inspection, true),
        None => {
            let (kind, authoritative) = resolve_images_with_authority(&prefix, name_hint, None)?;
            (kind, None, !authoritative)
        }
    };
    finish_reader_extraction(
        reader,
        len,
        prefix,
        kind,
        inspection,
        extension_only,
        name_hint,
        None,
        options,
        &limits,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared reader completion step between direct and probed entry points"
)]
fn finish_reader_extraction<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    prefix: Vec<u8>,
    kind: Kind,
    inspection: Option<SeekableZipInspection>,
    extension_only: bool,
    name_hint: Option<&str>,
    format: Option<&str>,
    options: &DocumentImagesOptions,
    limits: &ImageLimits,
) -> Result<DocumentImagesResult, DocumentError> {
    let lane = images_engine_with_prefix(kind, &prefix, inspection.is_none())?;
    let has_workbook_bin = inspection.as_ref().map_or_else(
        || bytes_has_workbook_bin(&prefix),
        |inspection| inspection.has_xlsb_workbook,
    );
    reject_excel_binary_variants(kind, name_hint, format, has_workbook_bin, extension_only)?;
    let default_ceiling = match lane {
        ImagesLane::Docx | ImagesLane::Pptx | ImagesLane::Xlsx => {
            Some(DEFAULT_OOXML_PATH_MAX_BYTES)
        }
        ImagesLane::Html => Some(DEFAULT_HTML_PATH_MAX_BYTES),
    };
    if options.max_bytes.is_none()
        && let Some(limit) = default_ceiling
    {
        check_reader_ceiling(len, limit)?;
    }
    let reusable_parts = inspection.as_ref().and_then(|inspection| {
        if inspection.over_cap_reason.is_some() {
            return None;
        }
        inspection.parts.as_deref()
    });
    if prefix.len() as u64 == len {
        return match lane {
            ImagesLane::Docx => extract_docx_bytes(&prefix, reusable_parts, limits),
            ImagesLane::Pptx => extract_pptx_bytes(&prefix, reusable_parts, limits),
            ImagesLane::Xlsx => extract_xlsx_bytes(&prefix, reusable_parts, limits),
            ImagesLane::Html => extract_html_images(&prefix, limits),
        };
    }
    match lane {
        ImagesLane::Docx => extract_docx_reader(reader, len, reusable_parts, limits),
        ImagesLane::Pptx => extract_pptx_reader(reader, len, reusable_parts, limits),
        ImagesLane::Xlsx => extract_xlsx_reader(reader, len, reusable_parts, limits),
        ImagesLane::Html => {
            let ceiling = options.max_bytes.unwrap_or(DEFAULT_HTML_PATH_MAX_BYTES);
            extract_html_reader(reader, len, prefix, ceiling, limits)
        }
    }
}

/// The pre-read capability probe: the refusal `document_images` would raise,
/// resolved as far as the format resolves from the supplied bytes/prefix and
/// the optional late-ZIP `container` kind.
#[doc(hidden)]
pub fn probe_images_capability_with_container(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
    container: Option<Kind>,
) -> Result<Option<Kind>, DocumentError> {
    let zip_prefix = bytes.starts_with(&ZIP_LOCAL_HEADER_SIG);
    if format.is_none() && container.is_none() && zip_prefix && bytes.len() == SNIFF_PREFIX_BYTES {
        // A bounded prefix can end at an embedded package's footer. Without
        // an outer directory answer, its apparent kind is not authoritative.
        return Ok(None);
    }
    if let Some(named) = format {
        let kind = images_kind_from_name(named)
            .ok_or_else(|| DocumentError::Convert(format!("unknown format name {named:?}")))?;
        let deferred = images_engine_for_probe(kind, bytes)?.is_none();
        reject_excel_binary_variants(kind, name_hint, format, false, false)?;
        if deferred {
            return Ok(None);
        }
        return Ok(Some(kind));
    }
    let resolved = if zip_prefix && let Some(kind) = container {
        Some((kind, false))
    } else {
        match resolve_images_with_authority(bytes, name_hint, None) {
            Ok((kind, true)) => Some((kind, false)),
            Ok((_, false)) if zip_prefix => container.map(|kind| (kind, false)),
            Ok((kind, false)) => Some((kind, true)),
            Err(_) if zip_prefix => container.map(|kind| (kind, false)),
            Err(_) => None,
        }
    };
    let Some((kind, extension_only)) = resolved else {
        if is_ole_container(bytes) {
            return Err(unknown_ole_refusal());
        }
        return Ok(None);
    };
    let deferred = images_engine_for_probe(kind, bytes)?.is_none();
    reject_excel_binary_variants(kind, name_hint, format, false, extension_only)?;
    if deferred {
        return Ok(None);
    }
    Ok(Some(kind))
}

/// Which placement lane serves a resolved kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ImagesLane {
    Docx,
    Pptx,
    Xlsx,
    Html,
}

/// The exhaustive `document_images` capability table. Supported lanes route
/// here; every refused row fails closed with `DocumentError::Convert`.
pub(super) fn images_engine(kind: Kind, bytes: &[u8]) -> Result<ImagesLane, DocumentError> {
    images_engine_with_prefix(kind, bytes, true)
}

/// Route one resolved kind, sniffing `bytes` for XLSB only when they represent
/// the outer archive. A bounded prefix can instead end with an embedded
/// workbook's footer; the seekable outer directory is authoritative then.
fn images_engine_with_prefix(
    kind: Kind,
    bytes: &[u8],
    sniff_xlsb: bool,
) -> Result<ImagesLane, DocumentError> {
    if is_ole_container(bytes) {
        return Err(match kind {
            Kind::Docx => ole_refusal("docx"),
            Kind::Pptx => ole_refusal("pptx"),
            Kind::Excel => ole_refusal("xls"),
            Kind::Doc | Kind::Ppt => ole_refusal(kind.name()),
            _ => unknown_ole_refusal(),
        });
    }
    match kind {
        Kind::Docx => Ok(ImagesLane::Docx),
        Kind::Pptx => Ok(ImagesLane::Pptx),
        Kind::Excel => {
            if sniff_xlsb && bytes_has_workbook_bin(bytes) {
                return Err(xlsb_refusal());
            }
            Ok(ImagesLane::Xlsx)
        }
        Kind::Html => Ok(ImagesLane::Html),
        Kind::Pdf => Err(DocumentError::Convert(
            "document_images cannot serve pdf: PDF images are served by page_images \
             (page-indexed, positioned image handles with bytes under its decode option); \
             use page_images for PDF documents"
                .into(),
        )),
        Kind::Doc | Kind::Ppt => Err(ole_refusal(kind.name())),
        Kind::Odt | Kind::Ods | Kind::Odp => Err(DocumentError::Convert(format!(
            "document_images cannot serve {}: ODF stores per-entry encryption in \
             META-INF/manifest.xml and allows inline binary data, so ODF image extraction \
             is deferred",
            kind.name()
        ))),
        Kind::Msg => Err(DocumentError::Convert(
            "document_images cannot serve msg: MAPI attachments use a distinct \
             email-attachment model rather than document placements"
                .into(),
        )),
        Kind::Rtf | Kind::Epub => Err(DocumentError::Convert(format!(
            "document_images cannot serve {}: no embedded-image placement extractor exists \
             for this format",
            kind.name()
        ))),
        Kind::Csv => Err(DocumentError::Convert(
            "document_images cannot serve csv/tsv: delimiter-separated text carries no \
             embedded-image placements"
                .into(),
        )),
        Kind::Vtt | Kind::Srt => Err(DocumentError::Convert(format!(
            "document_images cannot serve {}: transcript documents carry no embedded-image \
             placements",
            kind.name()
        ))),
    }
}

/// Route a capability input without mistaking an embedded archive for the
/// outer document. A complete Excel input below the 64 KiB sniff window has
/// enough directory evidence to refuse XLSB; a bounded Excel ZIP prefix defers
/// because neither its bytes nor `Kind::Excel` establishes the outer variant.
fn images_engine_for_probe(kind: Kind, bytes: &[u8]) -> Result<Option<ImagesLane>, DocumentError> {
    if kind == Kind::Excel {
        // `Kind::Excel` does not distinguish XLSX from XLSB. A bounded ZIP
        // prefix cannot prove the outer variant, even when a late directory supplied
        // that kind, so the authoritative byte/reader path must decide it.
        if bytes.len() >= SNIFF_PREFIX_BYTES && bytes.starts_with(&ZIP_LOCAL_HEADER_SIG) {
            return Ok(None);
        }
        if bytes_has_terminal_workbook_bin(bytes) {
            return Err(xlsb_refusal());
        }
    }
    images_engine_with_prefix(kind, bytes, false).map(Some)
}

fn resolve_memory_parts<'a>(
    bytes: &'a [u8],
    format: &str,
) -> Result<Vec<ZipPart<'a>>, DocumentError> {
    first_eocd_zip_parts_fail_closed(ZipWindow::whole(bytes)).ok_or_else(|| {
        DocumentError::Convert(format!(
            "document_images: the {format} container's zip directory could not be resolved within \
             the bounded directory caps"
        ))
    })
}

fn walk_seekable_package<R, T>(
    reader: &mut R,
    len: u64,
    format: &str,
    walk: impl FnMut(&mut R, &[ZipPart<'_>]) -> Result<T, DocumentError>,
) -> Result<T, DocumentError>
where
    R: Read + Seek,
{
    let walked = with_seekable_zip_parts_fail_closed(reader, len, walk);
    match walked {
        Ok(Some(result)) => result,
        Ok(None) => Err(DocumentError::Convert(format!(
            "document_images: the {format} container's zip directory could not be resolved within \
             the bounded directory caps"
        ))),
        Err(ZipSeekError::Io(err)) => Err(DocumentError::Io(err)),
        Err(ZipSeekError::OverCap(why)) => Err(DocumentError::Convert(format!(
            "document_images: the {format} container's zip directory exceeded a bounded read cap: \
             {why}"
        ))),
        Err(ZipSeekError::Unresolved(why)) => Err(DocumentError::Convert(format!(
            "document_images: the {format} container's zip directory could not be resolved: {why}"
        ))),
    }
}

fn extract_docx_bytes(
    bytes: &[u8],
    prewalked: Option<&[ZipPart<'_>]>,
    limits: &ImageLimits,
) -> Result<DocumentImagesResult, DocumentError> {
    let reader = opc::PackageReader::new(opc::MemoryPartSource { bytes });
    match prewalked {
        Some(parts) => docx_images::extract_docx_package(parts, reader, limits),
        None => {
            let parts = resolve_memory_parts(bytes, "docx")?;
            docx_images::extract_docx_package(&parts, reader, limits)
        }
    }
}

fn extract_pptx_bytes(
    bytes: &[u8],
    prewalked: Option<&[ZipPart<'_>]>,
    limits: &ImageLimits,
) -> Result<DocumentImagesResult, DocumentError> {
    let reader = opc::PackageReader::new(opc::MemoryPartSource { bytes });
    match prewalked {
        Some(parts) => pptx_images::extract_pptx_package(parts, reader, limits),
        None => {
            let parts = resolve_memory_parts(bytes, "pptx")?;
            pptx_images::extract_pptx_package(&parts, reader, limits)
        }
    }
}

fn extract_xlsx_bytes(
    bytes: &[u8],
    prewalked: Option<&[ZipPart<'_>]>,
    limits: &ImageLimits,
) -> Result<DocumentImagesResult, DocumentError> {
    let reader = opc::PackageReader::new(opc::MemoryPartSource { bytes });
    match prewalked {
        Some(parts) => xlsx_images::extract_xlsx_package(parts, reader, limits),
        None => {
            let parts = resolve_memory_parts(bytes, "xlsx")?;
            xlsx_images::extract_xlsx_package(&parts, reader, limits)
        }
    }
}

fn extract_docx_reader<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    prewalked: Option<&[ZipPart<'_>]>,
    limits: &ImageLimits,
) -> Result<DocumentImagesResult, DocumentError> {
    if let Some(parts) = prewalked {
        let package_reader = opc::PackageReader::new(opc::SeekablePartSource { reader, len });
        return docx_images::extract_docx_package(parts, package_reader, limits);
    }
    walk_seekable_package(reader, len, "docx", |reader, parts| {
        let package_reader = opc::PackageReader::new(opc::SeekablePartSource { reader, len });
        docx_images::extract_docx_package(parts, package_reader, limits)
    })
}

fn extract_pptx_reader<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    prewalked: Option<&[ZipPart<'_>]>,
    limits: &ImageLimits,
) -> Result<DocumentImagesResult, DocumentError> {
    if let Some(parts) = prewalked {
        let package_reader = opc::PackageReader::new(opc::SeekablePartSource { reader, len });
        return pptx_images::extract_pptx_package(parts, package_reader, limits);
    }
    walk_seekable_package(reader, len, "pptx", |reader, parts| {
        let package_reader = opc::PackageReader::new(opc::SeekablePartSource { reader, len });
        pptx_images::extract_pptx_package(parts, package_reader, limits)
    })
}

fn extract_xlsx_reader<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    prewalked: Option<&[ZipPart<'_>]>,
    limits: &ImageLimits,
) -> Result<DocumentImagesResult, DocumentError> {
    if let Some(parts) = prewalked {
        let package_reader = opc::PackageReader::new(opc::SeekablePartSource { reader, len });
        return xlsx_images::extract_xlsx_package(parts, package_reader, limits);
    }
    walk_seekable_package(reader, len, "xlsx", |reader, parts| {
        let package_reader = opc::PackageReader::new(opc::SeekablePartSource { reader, len });
        xlsx_images::extract_xlsx_package(parts, package_reader, limits)
    })
}

fn extract_html_reader<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    prefix: Vec<u8>,
    ceiling: usize,
    limits: &ImageLimits,
) -> Result<DocumentImagesResult, DocumentError> {
    reader
        .seek(SeekFrom::Start(prefix.len() as u64))
        .map_err(DocumentError::Io)?;
    let remaining = len.saturating_sub(prefix.len() as u64);
    let mut tail = reader.by_ref().take(remaining);
    let (bytes, over) = read_bounded_into(&mut tail, prefix, ceiling).map_err(DocumentError::Io)?;
    if over || bytes.len() > ceiling {
        let size = usize::try_from(len).unwrap_or(usize::MAX);
        return Err(ceiling_refusal(
            "document_images",
            "the HTML document exceeds the document_images input ceiling",
            size,
            ceiling,
        ));
    }
    if bytes.len() as u64 != len {
        return Err(DocumentError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the input is shorter than the length it was opened with",
        )));
    }
    extract_html_images(&bytes, limits)
}

fn ole_refusal(format: &str) -> DocumentError {
    DocumentError::Convert(format!(
        "document_images cannot serve {format}: legacy OLE2/CFB binary Office containers and \
         encrypted OOXML packages are not supported (document_images reads XML OOXML packages \
         and takes no password)"
    ))
}

fn unknown_ole_refusal() -> DocumentError {
    DocumentError::Convert(
        "document_images cannot serve this OLE/CFB container: legacy binary Office containers \
         and encrypted OOXML packages are not supported (document_images reads XML OOXML \
         packages and takes no password)"
            .into(),
    )
}

fn xlsb_refusal() -> DocumentError {
    DocumentError::Convert(
        "document_images cannot serve xlsb: binary BIFF12 workbooks (xl/workbook.bin) have no \
         XML image-placement surface; convert to xlsx first"
            .into(),
    )
}

fn is_xlsb_workbook_name(name: &[u8]) -> bool {
    let mut trimmed = name;
    while let Some((&first, rest)) = trimmed.split_first() {
        if first == b'/' || first == b'\\' {
            trimmed = rest;
        } else {
            break;
        }
    }
    trimmed.len() == b"xl/workbook.bin".len()
        && trimmed
            .iter()
            .zip(b"xl/workbook.bin")
            .all(|(&byte, &want)| {
                let folded = if byte == b'\\' {
                    b'/'
                } else {
                    byte.to_ascii_lowercase()
                };
                folded == want
            })
}

fn bytes_has_workbook_bin(bytes: &[u8]) -> bool {
    if !bytes.starts_with(&ZIP_LOCAL_HEADER_SIG) {
        return false;
    }
    first_eocd_zip_parts(ZipWindow::whole(bytes)).is_some_and(|parts| {
        parts
            .iter()
            .any(|part| is_xlsb_workbook_name(part.name.as_ref()))
    })
}

fn bytes_has_terminal_workbook_bin(bytes: &[u8]) -> bool {
    if !bytes.starts_with(&ZIP_LOCAL_HEADER_SIG) || bytes.len() < 22 {
        return false;
    }
    let first_possible = bytes.len().saturating_sub(22 + usize::from(u16::MAX));
    let terminal_eocd = (first_possible..=bytes.len() - 22).rev().any(|pos| {
        bytes[pos..].starts_with(&ZIP_EOCD_SIG)
            && le16(bytes, pos + 20)
                .is_some_and(|comment_len| pos + 22 + usize::from(comment_len) == bytes.len())
    });
    terminal_eocd && bytes_has_workbook_bin(bytes)
}

fn normalized_format_name(named: &str) -> &str {
    named.trim().trim_start_matches('.').trim()
}

fn format_is(format: Option<&str>, expected: &str) -> bool {
    format.is_some_and(|named| normalized_format_name(named).eq_ignore_ascii_case(expected))
}

fn name_extension_is(name_hint: Option<&str>, expected: &str) -> bool {
    name_hint
        .and_then(|hint| hint.rsplit('.').next())
        .is_some_and(|extension| normalized_format_name(extension).eq_ignore_ascii_case(expected))
}

fn reject_excel_binary_variants(
    kind: Kind,
    name_hint: Option<&str>,
    format: Option<&str>,
    has_workbook_bin: bool,
    extension_only: bool,
) -> Result<(), DocumentError> {
    let legacy_excel =
        format_is(format, "xls") || (extension_only && name_extension_is(name_hint, "xls"));
    if kind == Kind::Excel && legacy_excel {
        return Err(ole_refusal("xls"));
    }
    let xlsb =
        format_is(format, "xlsb") || (extension_only && name_extension_is(name_hint, "xlsb"));
    if kind == Kind::Excel && (has_workbook_bin || xlsb) {
        return Err(xlsb_refusal());
    }
    Ok(())
}

fn images_kind_from_name(named: &str) -> Option<Kind> {
    let spelled = normalized_format_name(named);
    match spelled.to_ascii_lowercase().as_str() {
        "docx" | "docm" | "dotx" | "dotm" => Some(Kind::Docx),
        "pptx" | "pptm" | "ppsx" | "ppsm" | "potx" | "potm" => Some(Kind::Pptx),
        "xlsx" | "xlsm" | "xlsb" | "xltx" | "xltm" => Some(Kind::Excel),
        _ => Kind::from_name(spelled),
    }
}

fn resolve_images_with_authority(
    bytes: &[u8],
    name_hint: Option<&str>,
    format: Option<&str>,
) -> Result<(Kind, bool), DocumentError> {
    if let Some(named) = format {
        return images_kind_from_name(named)
            .map(|kind| (kind, true))
            .ok_or_else(|| DocumentError::Convert(format!("unknown format name {named:?}")));
    }
    if let Some(kind) = sniff_kind(bytes) {
        return Ok((kind, true));
    }
    resolve_images_name_hint(name_hint).map(|kind| (kind, false))
}

fn resolve_images_name_hint(name_hint: Option<&str>) -> Result<Kind, DocumentError> {
    if let Some(kind) = name_hint
        .and_then(|hint| hint.rsplit('.').next())
        .and_then(images_kind_from_name)
    {
        return Ok(kind);
    }
    let what = match name_hint {
        Some(hint) => format!("unrecognized content and extension: {hint}"),
        None => "unrecognized content and no name to consult: pass format= \
                 (or sniff(data) first)"
            .into(),
    };
    Err(DocumentError::Convert(what))
}

struct SeekableZipInspection {
    kind: Option<Kind>,
    has_xlsb_workbook: bool,
    /// Resolved directory records detached from the seekable region buffer
    /// for the OOXML extraction lanes, so extraction can reuse them without
    /// a second directory walk; `None` for non-extracting kinds.
    parts: Option<Vec<ZipPart<'static>>>,
    /// An over-cap candidate closer to EOF was skipped to resolve `parts`.
    /// Selected-part reads refuse such a container, so extraction falls back
    /// to its fail-closed walk instead of trusting the recovered directory.
    over_cap_reason: Option<&'static str>,
}

fn inspect_seekable_zip<R: Read + Seek>(
    reader: &mut R,
    len: u64,
) -> Result<Option<SeekableZipInspection>, DocumentError> {
    let walked =
        with_seekable_zip_parts_recording_cap(reader, len, |reader, parts, over_cap_reason| {
            let has_xlsb_workbook = parts
                .iter()
                .any(|part| is_xlsb_workbook_name(part.name.as_ref()));
            let kind = sniff_zip_parts(parts, |part, cap| {
                read_zip_part_from_seekable(reader, len, part, cap)
            })
            .map_err(DocumentError::Io)?;
            // An unresolved kind can still select an OOXML lane through the
            // caller's name hint, so its directory must remain reusable too.
            let extraction_lane = kind.is_none()
                || matches!(kind, Some(Kind::Docx | Kind::Pptx))
                || (kind == Some(Kind::Excel) && !has_xlsb_workbook);
            let parts = extraction_lane.then(|| parts.iter().map(ZipPart::to_owned_part).collect());
            Ok::<_, DocumentError>(SeekableZipInspection {
                kind,
                has_xlsb_workbook,
                parts,
                over_cap_reason,
            })
        });
    match walked {
        Ok(Some(inspected)) => inspected.map(Some),
        Ok(None) => Ok(None),
        Err(ZipSeekError::Io(err)) => Err(DocumentError::Io(err)),
        Err(ZipSeekError::OverCap(why)) => Err(DocumentError::Convert(format!(
            "document_images: the container's zip directory exceeded a bounded read cap: {why}"
        ))),
        Err(ZipSeekError::Unresolved(why)) => Err(DocumentError::Convert(format!(
            "document_images: the container's zip directory could not be resolved: {why}"
        ))),
    }
}

fn resolve_reader_kind<R: Read + Seek>(
    reader: &mut R,
    prefix: &[u8],
    len: u64,
    name_hint: Option<&str>,
    format: Option<&str>,
) -> Result<(Kind, Option<SeekableZipInspection>, bool), DocumentError> {
    let explicit_kind = format
        .map(|named| {
            images_kind_from_name(named)
                .ok_or_else(|| DocumentError::Convert(format!("unknown format name {named:?}")))
        })
        .transpose()?;
    if let Some(kind) = explicit_kind
        && (kind != Kind::Excel || format_is(format, "xls") || format_is(format, "xlsb"))
    {
        return Ok((kind, None, false));
    }
    let zip_prefix = prefix.starts_with(&ZIP_LOCAL_HEADER_SIG);
    let inspection = if zip_prefix {
        if prefix.len() as u64 == len {
            inspect_seekable_zip(&mut Cursor::new(prefix), len)?
        } else {
            inspect_seekable_zip(reader, len)?
        }
    } else {
        None
    };
    if let Some(kind) = explicit_kind {
        return Ok((kind, inspection, false));
    }
    // A bounded prefix can resolve a complete embedded package while the
    // outer directory is authoritative for the document actually being read.
    if let Some(kind) = inspection.as_ref().and_then(|inspection| inspection.kind) {
        return Ok((kind, inspection, false));
    }
    if zip_prefix {
        // The outer ZIP was inspected as far as its own bounds permit. A
        // complete package in the prefix is embedded content, not the outer
        // document; only the caller's suffix remains as a fallback.
        let kind = resolve_images_name_hint(name_hint)?;
        return Ok((kind, inspection, true));
    }
    match resolve_images_with_authority(prefix, name_hint, None) {
        Ok((kind, authoritative)) => Ok((kind, inspection, !authoritative)),
        Err(err) => {
            if is_ole_container(prefix) {
                Err(unknown_ole_refusal())
            } else {
                Err(err)
            }
        }
    }
}

fn resolve_probed_reader_kind(
    prefix: &[u8],
    whole_in_prefix: bool,
    zip_prefix: bool,
    inspection: Option<&SeekableZipInspection>,
    name_hint: Option<&str>,
) -> Option<(Kind, bool)> {
    if zip_prefix {
        if let Some(kind) = inspection.and_then(|inspection| inspection.kind) {
            return Some((kind, false));
        }
        if whole_in_prefix {
            return resolve_images_name_hint(name_hint)
                .ok()
                .map(|kind| (kind, true));
        }
        return None;
    }
    resolve_images_with_authority(prefix, name_hint, None)
        .ok()
        .map(|(kind, authoritative)| (kind, !authoritative))
}

fn read_prefix<R: Read + Seek>(reader: &mut R, len: u64) -> Result<Vec<u8>, DocumentError> {
    let prefix_len = usize::try_from(len)
        .unwrap_or(usize::MAX)
        .min(SNIFF_PREFIX_BYTES);
    reader.seek(SeekFrom::Start(0)).map_err(DocumentError::Io)?;
    let (prefix, _) = read_bounded_into(
        reader.by_ref().take(prefix_len as u64),
        Vec::new(),
        prefix_len,
    )
    .map_err(DocumentError::Io)?;
    if prefix.len() != prefix_len {
        return Err(DocumentError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the input is shorter than the length it was opened with",
        )));
    }
    Ok(prefix)
}

fn check_data_ceiling(len: u64, options: &DocumentImagesOptions) -> Result<(), DocumentError> {
    if let Some(limit) = options.max_bytes
        && len > u64::try_from(limit).unwrap_or(u64::MAX)
    {
        let size = usize::try_from(len).unwrap_or(usize::MAX);
        return Err(ceiling_refusal(
            "document_images",
            "max_bytes binds before document_images scans the input",
            size,
            limit,
        ));
    }
    Ok(())
}

fn check_reader_ceiling(len: u64, limit: usize) -> Result<(), DocumentError> {
    if len > u64::try_from(limit).unwrap_or(u64::MAX) {
        let size = usize::try_from(len).unwrap_or(usize::MAX);
        return Err(ceiling_refusal(
            "document_images",
            "the document exceeds the document_images input ceiling",
            size,
            limit,
        ));
    }
    Ok(())
}

/// The effective per-call placement and unique-source budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ImageLimits {
    pub include_bytes: bool,
    pub max_images: usize,
    pub max_image_bytes: usize,
    pub max_total_bytes: usize,
}

impl ImageLimits {
    pub(super) fn from_options(options: &DocumentImagesOptions) -> Result<Self, DocumentError> {
        for (name, value) in [
            ("max_bytes", options.max_bytes),
            ("max_images", options.max_images),
            ("max_image_bytes", options.max_image_bytes),
            ("max_total_bytes", options.max_total_bytes),
        ] {
            if value == Some(0) {
                return Err(DocumentError::Convert(format!("{name} must be positive")));
            }
        }
        Ok(Self {
            include_bytes: options.include_bytes,
            max_images: options
                .max_images
                .unwrap_or(DEFAULT_MAX_DOCUMENT_IMAGES)
                .min(MAX_DOCUMENT_IMAGES),
            max_image_bytes: options
                .max_image_bytes
                .unwrap_or(DEFAULT_MAX_DOCUMENT_IMAGE_BYTES)
                .min(MAX_DOCUMENT_IMAGE_BYTES),
            max_total_bytes: options
                .max_total_bytes
                .unwrap_or(DEFAULT_MAX_DOCUMENT_IMAGES_TOTAL_BYTES)
                .min(MAX_DOCUMENT_IMAGES_TOTAL_BYTES),
        })
    }
}

/// The declared-media-type context of an image payload.
#[derive(Clone, Copy, Debug)]
pub(super) enum ImageOrigin<'a> {
    /// An admitted HTML `data:image/*` URL: every emitted media type stays
    /// `image/*`.
    Html { declared_media_type: &'a str },
    /// An OOXML media part, optionally backed by a `[Content_Types].xml`
    /// declaration.
    Ooxml {
        declared_media_type: Option<&'a str>,
    },
}

/// One unique source's header-only classification plus exact bytes metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ImageClassification {
    pub media_type: String,
    pub format: Option<&'static str>,
    pub width_px: Option<u32>,
    pub height_px: Option<u32>,
    pub dpi: Option<u32>,
    pub size_bytes: usize,
    pub sha256: String,
    pub diagnostics: Vec<&'static str>,
}

/// Classify and hash one verified payload without decoding pixels: recognize
/// the magic signature, probe header dimensions and isotropic DPI under the
/// 1 MiB scan cap, and apply the OOXML/HTML declaration fallback rules.
pub(super) fn classify_image(bytes: &[u8], origin: ImageOrigin<'_>) -> ImageClassification {
    let sha256 = const_hex::encode(Sha256::digest(bytes));
    let size_bytes = bytes.len();
    let prefix = &bytes[..bytes.len().min(IMAGE_HEADER_SCAN_CAP)];
    let mut diagnostics: Vec<&'static str> = Vec::new();

    if let Some(recognized) = detect_recognized(prefix) {
        let canonical_media_type = recognized.media_type();
        if declaration_mismatches(origin, canonical_media_type) {
            diagnostics.push(TYPE_MISMATCH_DIAGNOSTIC);
        }
        let (width_px, height_px, dpi) = match recognized {
            Recognized::Raster(raster) => match probe_raster_dimensions(prefix, raster) {
                Some((width, height)) => {
                    let dpi = if raster == RasterFormat::Png {
                        png_phys_dpi(prefix)
                    } else if raster == RasterFormat::Jpeg {
                        jpeg_jfif_dpi(prefix)
                    } else {
                        None
                    };
                    (Some(width), Some(height), dpi)
                }
                None => {
                    diagnostics.push(if bytes.len() > IMAGE_HEADER_SCAN_CAP {
                        HEADER_CAP_DIAGNOSTIC
                    } else {
                        HEADER_UNPARSEABLE_DIAGNOSTIC
                    });
                    (None, None, None)
                }
            },
            Recognized::Svg | Recognized::Emf | Recognized::Wmf => (None, None, None),
        };
        return ImageClassification {
            media_type: canonical_media_type.to_string(),
            format: Some(recognized.tag()),
            width_px,
            height_px,
            dpi,
            size_bytes,
            sha256,
            diagnostics,
        };
    }

    match origin {
        ImageOrigin::Html {
            declared_media_type,
        } => {
            let media_type =
                normalize_declared_image_type(declared_media_type).unwrap_or_else(|| {
                    diagnostics.push(HTML_INVALID_MEDIA_TYPE_DIAGNOSTIC);
                    "application/octet-stream".to_string()
                });
            ImageClassification {
                media_type,
                format: None,
                width_px: None,
                height_px: None,
                dpi: None,
                size_bytes,
                sha256,
                diagnostics,
            }
        }
        ImageOrigin::Ooxml {
            declared_media_type,
        } => {
            let declared = declared_media_type.and_then(normalize_declared_image_type);
            let media_type = match declared {
                Some(_) if looks_like_non_image_container(prefix) => {
                    diagnostics.push(OOXML_NON_IMAGE_CONTAINER_DIAGNOSTIC);
                    "application/octet-stream".to_string()
                }
                Some(declared) => declared,
                None => {
                    diagnostics.push(OOXML_NO_DECLARATION_DIAGNOSTIC);
                    "application/octet-stream".to_string()
                }
            };
            ImageClassification {
                media_type,
                format: None,
                width_px: None,
                height_px: None,
                dpi: None,
                size_bytes,
                sha256,
                diagnostics,
            }
        }
    }
}

fn declaration_mismatches(origin: ImageOrigin<'_>, canonical_media_type: &str) -> bool {
    match origin {
        ImageOrigin::Html {
            declared_media_type,
        } => normalize_declared_image_type(declared_media_type)
            .is_some_and(|declared| canonical_image_media_type(&declared) != canonical_media_type),
        ImageOrigin::Ooxml {
            declared_media_type,
        } => declared_media_type.is_some_and(|declared| {
            normalize_declared_image_type(declared)
                .as_deref()
                .map(canonical_image_media_type)
                != Some(canonical_media_type)
        }),
    }
}

/// Map common legacy and vendor `image/*` MIME aliases onto the canonical
/// recognized media type used by [`Recognized::media_type`].
fn canonical_image_media_type(essence: &str) -> &str {
    match essence {
        "image/x-emf" => "image/emf",
        "image/x-wmf" => "image/wmf",
        "image/jpg" | "image/pjpeg" => "image/jpeg",
        "image/x-icon" | "image/ico" => "image/vnd.microsoft.icon",
        "image/x-ms-bmp" | "image/x-bmp" => "image/bmp",
        "image/x-png" => "image/png",
        "image/x-tiff" | "image/tif" => "image/tiff",
        other => other,
    }
}

fn normalize_declared_image_type(declared: &str) -> Option<String> {
    let essence = declared
        .trim()
        .split(';')
        .next()?
        .trim()
        .to_ascii_lowercase();
    let (top, subtype) = essence.split_once('/')?;
    if top != "image" || !is_mime_token(subtype) {
        return None;
    }
    Some(format!("image/{subtype}"))
}

fn is_mime_token(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn looks_like_non_image_container(bytes: &[u8]) -> bool {
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        let brand = &bytes[8..12];
        let is_image_brand = matches!(
            brand,
            b"avif"
                | b"avis"
                | b"heic"
                | b"heix"
                | b"hevc"
                | b"hevx"
                | b"heim"
                | b"heis"
                | b"hevm"
                | b"hevs"
                | b"avci"
                | b"avcs"
                | b"mif1"
                | b"msf1"
                | b"jxl "
        );
        if !is_image_brand {
            return true;
        }
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return true;
    }
    if bytes.starts_with(b"%PDF") || bytes.starts_with(b"\x7FELF") {
        return true;
    }
    bytes.starts_with(&ZIP_LOCAL_HEADER_SIG)
        || bytes.starts_with(&ZIP_CENTRAL_SIG)
        || bytes.starts_with(&ZIP_EOCD_SIG)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Recognized {
    Raster(RasterFormat),
    Svg,
    Emf,
    Wmf,
}

impl Recognized {
    fn tag(self) -> &'static str {
        match self {
            Recognized::Raster(raster) => raster.tag(),
            Recognized::Svg => "svg",
            Recognized::Emf => "emf",
            Recognized::Wmf => "wmf",
        }
    }

    fn media_type(self) -> &'static str {
        match self {
            Recognized::Raster(raster) => raster.media_type(),
            Recognized::Svg => "image/svg+xml",
            Recognized::Emf => "image/emf",
            Recognized::Wmf => "image/wmf",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RasterFormat {
    Png,
    Jpeg,
    Gif,
    Webp,
    Bmp,
    Tiff,
    Ico,
}

impl RasterFormat {
    fn tag(self) -> &'static str {
        match self {
            RasterFormat::Png => "png",
            RasterFormat::Jpeg => "jpeg",
            RasterFormat::Gif => "gif",
            RasterFormat::Webp => "webp",
            RasterFormat::Bmp => "bmp",
            RasterFormat::Tiff => "tiff",
            RasterFormat::Ico => "ico",
        }
    }

    fn media_type(self) -> &'static str {
        match self {
            RasterFormat::Png => "image/png",
            RasterFormat::Jpeg => "image/jpeg",
            RasterFormat::Gif => "image/gif",
            RasterFormat::Webp => "image/webp",
            RasterFormat::Bmp => "image/bmp",
            RasterFormat::Tiff => "image/tiff",
            RasterFormat::Ico => "image/vnd.microsoft.icon",
        }
    }
}

fn detect_recognized(prefix: &[u8]) -> Option<Recognized> {
    if let Some(raster) = detect_raster_magic(prefix) {
        return Some(Recognized::Raster(raster));
    }
    if is_svg(prefix) {
        return Some(Recognized::Svg);
    }
    if is_emf(prefix) {
        return Some(Recognized::Emf);
    }
    if is_wmf(prefix) {
        return Some(Recognized::Wmf);
    }
    None
}

fn detect_raster_magic(prefix: &[u8]) -> Option<RasterFormat> {
    if prefix.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some(RasterFormat::Png);
    }
    if prefix.starts_with(b"\xFF\xD8\xFF") {
        return Some(RasterFormat::Jpeg);
    }
    if prefix.starts_with(b"GIF87a") || prefix.starts_with(b"GIF89a") {
        return Some(RasterFormat::Gif);
    }
    if prefix.len() >= 12 && &prefix[..4] == b"RIFF" && &prefix[8..12] == b"WEBP" {
        return Some(RasterFormat::Webp);
    }
    if prefix.starts_with(b"BM") {
        return Some(RasterFormat::Bmp);
    }
    if (prefix.starts_with(b"II")
        && prefix.len() >= 4
        && matches!(prefix[2], 0x2A | 0x2B)
        && prefix[3] == 0)
        || (prefix.starts_with(b"MM\x00") && prefix.len() >= 4 && matches!(prefix[3], 0x2A | 0x2B))
    {
        return Some(RasterFormat::Tiff);
    }
    if prefix.starts_with(&[0, 0, 1, 0]) {
        return Some(RasterFormat::Ico);
    }
    None
}

fn probe_raster_dimensions(prefix: &[u8], raster: RasterFormat) -> Option<(u32, u32)> {
    match raster {
        RasterFormat::Bmp => bmp_guarded_dimensions(prefix),
        RasterFormat::Ico => ico_guarded_dimensions(prefix),
        RasterFormat::Webp => {
            if prefix.get(12..16) == Some(b"VP8 ") {
                // RFC 6386 §9.1: a lossy frame carries its start code before
                // the two dimension fields, whose upper two bits are the
                // horizontal/vertical scale factors, not dimension bits.
                if prefix.len() < 30 || prefix.get(23..26) != Some(&[0x9D, 0x01, 0x2A]) {
                    return None;
                }
                // Only a key frame carries the start code and dimensions.
                if prefix[20] & 1 != 0 {
                    return None;
                }
                let chunk_len = usize::try_from(le32(prefix, 16)?).ok()?;
                if chunk_len < 10 {
                    return None;
                }
                let width = u16::from_le_bytes([prefix[26], prefix[27]]) & 0x3FFF;
                let height = u16::from_le_bytes([prefix[28], prefix[29]]) & 0x3FFF;
                return (width > 0 && height > 0).then_some((u32::from(width), u32::from(height)));
            }
            raster_size_via_imagesize(prefix).and_then(sanitize_dimensions)
        }
        _ => raster_size_via_imagesize(prefix).and_then(sanitize_dimensions),
    }
}

fn raster_size_via_imagesize(prefix: &[u8]) -> Option<(usize, usize)> {
    let mut cursor = Cursor::new(prefix);
    let image_type = imagesize::reader_type(&mut cursor).ok()?;
    let size = image_type.reader_size(&mut cursor).ok()?;
    Some((size.width, size.height))
}

fn sanitize_dimensions((width, height): (usize, usize)) -> Option<(u32, u32)> {
    let width = u32::try_from(width).ok()?;
    let height = u32::try_from(height).ok()?;
    (width > 0 && height > 0).then_some((width, height))
}

fn ico_guarded_dimensions(prefix: &[u8]) -> Option<(u32, u32)> {
    let entry_count = usize::from(le16(prefix, 4)?);
    let directory_len = entry_count.checked_mul(16)?.checked_add(6)?;
    if directory_len > prefix.len() {
        return None;
    }
    raster_size_via_imagesize(prefix).and_then(sanitize_dimensions)
}

fn bmp_guarded_dimensions(prefix: &[u8]) -> Option<(u32, u32)> {
    if prefix.len() < BMP_FIXED_HEADER_BYTES {
        return None;
    }
    let dib_header_size = le32(prefix, 14)?;
    if dib_header_size < 40 {
        return None;
    }
    let full_header_len = usize::try_from(dib_header_size).ok()?.checked_add(14)?;
    if full_header_len > prefix.len() {
        return None;
    }
    let width = le32(prefix, 18)? as i32;
    let height = le32(prefix, 22)? as i32;
    let compression = le32(prefix, 30)?;
    if width <= 0 || height == 0 {
        return None;
    }
    let height = if height > 0 {
        height as u32
    } else {
        // Top-down DIBs (negative height) are legal only uncompressed or
        // BI_BITFIELDS; a negative height elsewhere is a malformed header.
        if !matches!(compression, 0 | 3) {
            return None;
        }
        height.checked_abs()? as u32
    };
    Some((width as u32, height))
}

fn is_emf(prefix: &[u8]) -> bool {
    prefix.len() >= 44 && le32(prefix, 0) == Some(1) && &prefix[40..44] == b" EMF"
}

fn is_wmf(prefix: &[u8]) -> bool {
    prefix.starts_with(&[0xD7, 0xCD, 0xC6, 0x9A])
        || (prefix.len() >= 18
            && (prefix.starts_with(&[0x01, 0x00, 0x09, 0x00])
                || prefix.starts_with(&[0x02, 0x00, 0x09, 0x00])))
}

fn is_svg(bytes: &[u8]) -> bool {
    let mut probe = &bytes[..bytes.len().min(SVG_SNIFF_CAP)];
    if let Some(rest) = probe.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        probe = rest;
    }
    probe = skip_ascii_whitespace(probe);
    if probe.starts_with(b"<?xml") {
        let Some(end) = probe
            .get(..probe.len().min(1024))
            .and_then(|window| window.windows(2).position(|pair| pair == b"?>"))
        else {
            return false;
        };
        probe = skip_ascii_whitespace(&probe[end + 2..]);
    }
    loop {
        probe = skip_ascii_whitespace(probe);
        if probe.starts_with(b"<!--") {
            let Some(end) = probe[4..].windows(3).position(|pair| pair == b"-->") else {
                return false;
            };
            let next = 4 + end + 3;
            probe = &probe[next..];
            continue;
        }
        if probe.len() >= 9 && probe[..9].eq_ignore_ascii_case(b"<!DOCTYPE") {
            if !probe.get(9).is_some_and(|byte| byte.is_ascii_whitespace()) {
                return false;
            }
            let root = skip_ascii_whitespace(&probe[9..]);
            if !root.starts_with(b"svg")
                || !root
                    .get(3)
                    .is_some_and(|byte| byte.is_ascii_whitespace() || matches!(byte, b'[' | b'>'))
            {
                return false;
            }
            let Some(end) = find_doctype_end(probe) else {
                return false;
            };
            probe = &probe[end + 1..];
            continue;
        }
        break;
    }
    probe.starts_with(b"<svg")
        && matches!(
            probe.get(4),
            Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')
        )
}

fn find_doctype_end(probe: &[u8]) -> Option<usize> {
    let mut quote = 0u8;
    let mut bracket_depth = 0usize;
    for (index, &byte) in probe.iter().enumerate().skip(9) {
        match byte {
            b'"' | b'\'' => {
                if quote == 0 {
                    quote = byte;
                } else if quote == byte {
                    quote = 0;
                }
            }
            b'[' if quote == 0 => bracket_depth += 1,
            b']' if quote == 0 => bracket_depth = bracket_depth.saturating_sub(1),
            b'>' if quote == 0 && bracket_depth == 0 => return Some(index),
            _ => {}
        }
    }
    None
}

fn skip_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn png_phys_dpi(prefix: &[u8]) -> Option<u32> {
    if prefix.len() < 8 || &prefix[..8] != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let mut at = 8usize;
    loop {
        let header_end = at.checked_add(8)?;
        if header_end > prefix.len() {
            return None;
        }
        let length =
            usize::try_from(u32::from_be_bytes(prefix[at..at + 4].try_into().ok()?)).ok()?;
        let chunk_type = &prefix[at + 4..at + 8];
        let data_start = header_end;
        let data_end = data_start.checked_add(length)?;
        let chunk_end = data_end.checked_add(4)?;
        if chunk_end > prefix.len() {
            return None;
        }
        if chunk_type == b"pHYs" {
            if length != 9 {
                return None;
            }
            let data = &prefix[data_start..data_end];
            let x_ppu = u32::from_be_bytes(data[0..4].try_into().ok()?);
            let y_ppu = u32::from_be_bytes(data[4..8].try_into().ok()?);
            let unit = data[8];
            if unit != 1 || x_ppu == 0 || x_ppu != y_ppu {
                return None;
            }
            let dpi = (u64::from(x_ppu) * 254 + 5_000) / 10_000;
            return u32::try_from(dpi).ok().filter(|&dpi| dpi > 0);
        }
        if chunk_type == b"IDAT" || chunk_type == b"IEND" {
            return None;
        }
        at = chunk_end;
    }
}

fn jpeg_jfif_dpi(prefix: &[u8]) -> Option<u32> {
    if prefix.len() < 2 || prefix[0] != 0xFF || prefix[1] != 0xD8 {
        return None;
    }
    let mut at = 2usize;
    while at < prefix.len() {
        if prefix[at] != 0xFF {
            return None;
        }
        while at < prefix.len() && prefix[at] == 0xFF {
            at += 1;
        }
        if at >= prefix.len() {
            return None;
        }
        let marker = prefix[at];
        at += 1;
        if marker == 0x00 {
            return None;
        }
        if marker == 0xDA || marker == 0xD9 {
            return None;
        }
        if marker == 0x01 || marker == 0xD8 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        let length_end = at.checked_add(2)?;
        let length_bytes = prefix.get(at..length_end)?;
        let segment_length = usize::from(u16::from_be_bytes([length_bytes[0], length_bytes[1]]));
        if segment_length < 2 {
            return None;
        }
        let segment_end = at.checked_add(segment_length)?;
        let payload = prefix.get(length_end..segment_end)?;
        if marker == 0xE0 && payload.len() >= 14 && payload.starts_with(b"JFIF\0") {
            let units = payload[7];
            let x_density = u16::from_be_bytes([payload[8], payload[9]]);
            let y_density = u16::from_be_bytes([payload[10], payload[11]]);
            if x_density == 0 || x_density != y_density {
                return None;
            }
            return match units {
                1 => Some(u32::from(x_density)),
                2 => {
                    let dpi = (u64::from(x_density) * 254 + 50) / 100;
                    u32::try_from(dpi).ok().filter(|&dpi| dpi > 0)
                }
                _ => None,
            };
        }
        at = segment_end;
    }
    None
}

/// One placement's provenance and presentation metadata from a format walker.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ImagePlacement {
    pub source_path: Option<String>,
    pub location: Option<String>,
    pub section: usize,
    pub section_label: Option<String>,
    pub heading: Option<String>,
    pub alt_text: Option<String>,
    pub caption: Option<String>,
    /// Already capped/truncated by the walker; the collector folds this into
    /// its result-level `text_truncated` flag.
    pub text_cut: bool,
}

/// What one bounded source acquisition produced under its read cap.
pub(super) enum SourceRead {
    /// The complete source bytes, at most the supplied cap.
    Complete(Vec<u8>),
    /// The source exceeded the cap after `inspected` produced bytes.
    OverCap { inspected: usize },
    /// A recoverable decode failure after `inspected` produced bytes. The
    /// collector adds the current placement's provenance to `diagnostic`.
    Malformed {
        inspected: usize,
        diagnostic: String,
    },
    /// A stored ZIP media part whose verified stored span exceeds the
    /// per-image cap: skipped with zero bytes charged and zero copy work.
    StoredOversize,
}

/// The result of handling one placement against the collection budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PlacementOutcome {
    Emitted,
    SkippedOversize,
    Unreadable,
    Stopped,
}

enum CachedSource {
    Admitted(AdmittedSource),
    Oversized,
    Unreadable(String),
}

struct AdmittedSource {
    classification: ImageClassification,
    data: Option<Arc<[u8]>>,
}

/// The fixed-size identity of one cached source. A domain-separated SHA-256
/// digest keeps retained key memory at 32 bytes regardless of source identity
/// length, so an HTML `data:` URL (whose encoded payload can be megabytes)
/// never outlives admission inside the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) struct SourceKey([u8; 32]);

impl SourceKey {
    const NAMED_DOMAIN: &'static [u8] = b"document_images:named-source\0";
    const HTML_URL_DOMAIN: &'static [u8] = b"document_images:html-data-url\0";

    fn digest(domain: &'static [u8], value: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(domain);
        hasher.update(value.as_bytes());
        let digest = hasher.finalize();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&digest);
        Self(bytes)
    }

    /// Key for one OOXML member path or a NUL-prefixed synthetic diagnostic
    /// key; real OPC member names reject NUL, so the two never alias.
    pub(super) fn named(name: &str) -> Self {
        Self::digest(Self::NAMED_DOMAIN, name)
    }

    /// Key for one exact tokenizer-decoded HTML `data:` URL.
    pub(super) fn html_url(url: &str) -> Self {
        Self::digest(Self::HTML_URL_DOMAIN, url)
    }
}

impl From<&str> for SourceKey {
    fn from(value: &str) -> Self {
        Self::named(value)
    }
}

impl From<&String> for SourceKey {
    fn from(value: &String) -> Self {
        Self::named(value)
    }
}

/// The request-scoped placement collector: enforces the placement ceiling,
/// the per-unique-source and total-byte budgets, the shared source cache, the
/// diagnostic ceiling, and the human text field normalization/cap.
pub(super) struct ImagesCollector {
    limits: ImageLimits,
    images: Vec<DocumentImage>,
    unreadable_parts: Vec<String>,
    entries_truncated: bool,
    bytes_truncated: bool,
    text_truncated: bool,
    skipped_oversized: usize,
    spent: usize,
    stopped: bool,
    cache: HashMap<SourceKey, Arc<CachedSource>>,
}

impl ImagesCollector {
    pub(super) fn new(limits: ImageLimits) -> Self {
        Self {
            limits,
            images: Vec::new(),
            unreadable_parts: Vec::new(),
            entries_truncated: false,
            bytes_truncated: false,
            text_truncated: false,
            skipped_oversized: 0,
            spent: 0,
            stopped: false,
            cache: HashMap::new(),
        }
    }

    pub(super) fn limits(&self) -> &ImageLimits {
        &self.limits
    }

    pub(super) fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Handle a media placement whose first-time source acquisition is done
    /// through `fetch(read_cap)`. Cache hits never call `fetch` and charge 0
    /// bytes.
    pub(super) fn admit_placement<F>(
        &mut self,
        key: impl Into<SourceKey>,
        placement: ImagePlacement,
        origin: ImageOrigin<'_>,
        fetch: F,
    ) -> Result<PlacementOutcome, DocumentError>
    where
        F: FnOnce(usize) -> Result<SourceRead, DocumentError>,
    {
        let (outcome, _) = self.admit_placement_tracked(key, placement, origin, fetch)?;
        Ok(outcome)
    }

    /// Like [`admit_placement`](Self::admit_placement), also returning the
    /// emitted result index so a walker can attach deferred provenance or
    /// caption metadata after paragraph close without retaining every
    /// placement in a pending queue.
    pub(super) fn admit_placement_tracked<F>(
        &mut self,
        key: impl Into<SourceKey>,
        placement: ImagePlacement,
        origin: ImageOrigin<'_>,
        fetch: F,
    ) -> Result<(PlacementOutcome, Option<usize>), DocumentError>
    where
        F: FnOnce(usize) -> Result<SourceRead, DocumentError>,
    {
        if self.stopped {
            return Ok((PlacementOutcome::Stopped, None));
        }
        let key = key.into();
        if let Some(cached) = self.cache.get(&key).cloned() {
            let index = self.images.len();
            let outcome = self.handle_cached_entry(cached, placement);
            return Ok((outcome, emitted_index(outcome, index)));
        }
        let remaining = self.limits.max_total_bytes.saturating_sub(self.spent);
        let read_cap = self.limits.max_image_bytes.min(remaining);
        match fetch(read_cap)? {
            SourceRead::Complete(bytes) => {
                let produced = bytes.len();
                if produced > read_cap {
                    let inspected = produced.min(read_cap.saturating_add(1));
                    return Ok((
                        self.handle_overflow(key, inspected, remaining, read_cap),
                        None,
                    ));
                }
                self.spent = self.spent.saturating_add(produced);
                let classification = classify_image(&bytes, origin);
                let data = if self.limits.include_bytes {
                    Some(Arc::<[u8]>::from(bytes))
                } else {
                    None
                };
                let source = AdmittedSource {
                    classification,
                    data,
                };
                let index = self.images.len();
                let outcome = self.emit_admitted(&source, placement);
                let tracked = emitted_index(outcome, index);
                self.cache
                    .insert(key, Arc::new(CachedSource::Admitted(source)));
                Ok((outcome, tracked))
            }
            SourceRead::OverCap { inspected } => Ok((
                self.handle_overflow(key, inspected, remaining, read_cap),
                None,
            )),
            SourceRead::Malformed {
                inspected,
                diagnostic,
            } => {
                let charge = inspected.min(read_cap);
                self.spent = self.spent.saturating_add(charge);
                let outcome = if self.push_placement_diagnostic(&diagnostic, &placement) {
                    PlacementOutcome::Unreadable
                } else {
                    PlacementOutcome::Stopped
                };
                let stored = cap_field(&diagnostic).0.to_string();
                self.cache
                    .insert(key, Arc::new(CachedSource::Unreadable(stored)));
                Ok((outcome, None))
            }
            SourceRead::StoredOversize => {
                self.cache.insert(key, Arc::new(CachedSource::Oversized));
                self.skipped_oversized = self.skipped_oversized.saturating_add(1);
                Ok((PlacementOutcome::SkippedOversize, None))
            }
        }
    }

    fn handle_cached_entry(
        &mut self,
        cached: Arc<CachedSource>,
        placement: ImagePlacement,
    ) -> PlacementOutcome {
        match cached.as_ref() {
            CachedSource::Admitted(source) => self.emit_admitted(source, placement),
            CachedSource::Oversized => {
                self.skipped_oversized = self.skipped_oversized.saturating_add(1);
                PlacementOutcome::SkippedOversize
            }
            CachedSource::Unreadable(diagnostic) => {
                if self.push_placement_diagnostic(diagnostic, &placement) {
                    PlacementOutcome::Unreadable
                } else {
                    PlacementOutcome::Stopped
                }
            }
        }
    }

    fn handle_overflow(
        &mut self,
        key: SourceKey,
        inspected: usize,
        remaining: usize,
        read_cap: usize,
    ) -> PlacementOutcome {
        if self.limits.max_image_bytes < remaining {
            let charge = inspected.min(read_cap.saturating_add(1));
            self.spent = self.spent.saturating_add(charge);
            self.cache.insert(key, Arc::new(CachedSource::Oversized));
            self.skipped_oversized = self.skipped_oversized.saturating_add(1);
            PlacementOutcome::SkippedOversize
        } else {
            self.bytes_truncated = true;
            self.entries_truncated = true;
            self.stopped = true;
            PlacementOutcome::Stopped
        }
    }

    fn emit_admitted(
        &mut self,
        source: &AdmittedSource,
        placement: ImagePlacement,
    ) -> PlacementOutcome {
        if self.images.len() >= self.limits.max_images {
            self.entries_truncated = true;
            self.stopped = true;
            return PlacementOutcome::Stopped;
        }
        for diagnostic in &source.classification.diagnostics {
            if !self.push_placement_diagnostic(diagnostic, &placement) {
                return PlacementOutcome::Stopped;
            }
        }
        let (section_label, section_cut) = normalize_text_field(placement.section_label, false);
        let (heading, heading_cut) = normalize_text_field(placement.heading, false);
        let (alt_text, alt_cut) = normalize_text_field(placement.alt_text, true);
        let (caption, caption_cut) = normalize_text_field(placement.caption, false);
        self.text_truncated |=
            placement.text_cut || section_cut || heading_cut || alt_cut || caption_cut;
        let index = self.images.len();
        let data = if self.limits.include_bytes {
            source.data.clone()
        } else {
            None
        };
        self.images.push(DocumentImage {
            index,
            media_type: source.classification.media_type.clone(),
            format: source.classification.format,
            width_px: source.classification.width_px,
            height_px: source.classification.height_px,
            dpi: source.classification.dpi,
            size_bytes: source.classification.size_bytes,
            sha256: source.classification.sha256.clone(),
            source_path: placement.source_path,
            location: placement.location,
            section: placement.section,
            section_label,
            heading,
            alt_text,
            caption,
            data,
        });
        PlacementOutcome::Emitted
    }

    fn push_placement_diagnostic(&mut self, diagnostic: &str, placement: &ImagePlacement) -> bool {
        let (diagnostic, diagnostic_cut) = cap_field(diagnostic);
        let Some(context) = placement
            .location
            .as_deref()
            .or(placement.source_path.as_deref())
        else {
            self.text_truncated |= diagnostic_cut;
            return self.push_diagnostic(diagnostic);
        };
        let context_budget = DEFAULT_STRUCTURE_FIELD_CHARS
            .saturating_sub(diagnostic.chars().count().saturating_add(2));
        let (context, context_cut) = cap_text(context, context_budget);
        self.text_truncated |= diagnostic_cut || context_cut;
        if context_budget == 0 {
            return self.push_diagnostic(diagnostic);
        }
        self.push_diagnostic(&format!("{context}: {diagnostic}"))
    }

    fn push_diagnostic(&mut self, diagnostic: &str) -> bool {
        if self.unreadable_parts.len() >= MAX_UNREADABLE_PARTS {
            self.entries_truncated = true;
            self.stopped = true;
            return false;
        }
        let (capped, cut) = cap_field(diagnostic);
        if cut {
            self.text_truncated = true;
        }
        self.unreadable_parts.push(capped.to_string());
        true
    }

    /// Replace an already-emitted image's section label once its slide or
    /// container metadata resolves.
    pub(super) fn assign_section_label(
        &mut self,
        index: usize,
        section_label: Option<String>,
        cut: bool,
    ) {
        let (section_label, field_cut) = normalize_text_field(section_label, false);
        self.text_truncated |= cut || field_cut;
        self.images[index].section_label = section_label;
    }

    /// Replace an already-emitted image's heading once its paragraph resolves.
    pub(super) fn assign_heading(&mut self, index: usize, heading: Option<String>, cut: bool) {
        let (heading, field_cut) = normalize_text_field(heading, false);
        self.text_truncated |= cut || field_cut;
        self.images[index].heading = heading;
    }

    /// Replace an already-emitted image's caption once lookahead resolves it.
    pub(super) fn assign_caption(&mut self, index: usize, caption: Option<String>, cut: bool) {
        let (caption, field_cut) = normalize_text_field(caption, false);
        self.text_truncated |= cut || field_cut;
        self.images[index].caption = caption;
    }

    /// Replace an already-emitted image's section when a heading resolves it.
    pub(super) fn assign_section(&mut self, index: usize, section: usize) {
        self.images[index].section = section;
    }

    /// Compact heading-candidate ordinals after nested paragraphs have closed.
    pub(super) fn renumber_sections(&mut self, mapping: &[usize]) {
        for image in &mut self.images {
            if image.section > 0 {
                image.section = mapping[image.section - 1];
            }
        }
    }

    pub(super) fn finish(self, format: &'static str) -> DocumentImagesResult {
        DocumentImagesResult {
            format,
            images: self.images,
            entries_truncated: self.entries_truncated,
            bytes_truncated: self.bytes_truncated,
            text_truncated: self.text_truncated,
            skipped_oversized: self.skipped_oversized,
            unreadable_parts: self.unreadable_parts,
        }
    }
}

fn emitted_index(outcome: PlacementOutcome, index: usize) -> Option<usize> {
    matches!(outcome, PlacementOutcome::Emitted).then_some(index)
}

fn normalize_text_field(value: Option<String>, preserve_empty: bool) -> (Option<String>, bool) {
    let Some(raw) = value else {
        return (None, false);
    };
    normalize_text_value(&raw, preserve_empty)
}

/// Normalize and cap one already-extracted human text field, returning the
/// field and whether it was cut at [`DEFAULT_STRUCTURE_FIELD_CHARS`].
pub(super) fn normalize_text_value(raw: &str, preserve_empty: bool) -> (Option<String>, bool) {
    // The first excess output can be a collapsed space plus its following
    // character, so two scalars of lookahead are needed to detect every cut.
    let probe_limit = DEFAULT_STRUCTURE_FIELD_CHARS.saturating_add(2);
    let Some(normalized) = normalize_html_text(raw, Some(probe_limit)) else {
        return if preserve_empty {
            (Some(String::new()), false)
        } else {
            (None, false)
        };
    };
    if normalized.chars().count() > DEFAULT_STRUCTURE_FIELD_CHARS {
        let cut = normalized
            .chars()
            .take(DEFAULT_STRUCTURE_FIELD_CHARS)
            .collect::<String>();
        (Some(cut), true)
    } else {
        (Some(normalized), false)
    }
}

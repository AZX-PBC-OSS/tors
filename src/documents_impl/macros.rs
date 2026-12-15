//! Fail-closed macro detection for office container families: ZIP packages
//! (OOXML's `vbaProject.bin`, `word/vbaData.xml`, XLM macro sheets, and macro
//! content/relationship types; ODF's `Basic/`, `Scripts/`, and
//! `META-INF/manifest.xml` declarations) and OLE2 compound files (Word's macro
//! storage and FIB, Excel's `ObProj` and macro sheets, PowerPoint's
//! `VBAInfoAtom`, and the root storage names or corroborated VBA project tree
//! of any CFB container).
//!
//! # Why every unreadable container is an error, never `false`
//!
//! A macro detector answers a security question, so it has exactly one safe
//! default: `Ok(false)` means "this container was inspected and carries no
//! macro evidence", never "this container could not be inspected". Every
//! corrupt, truncated, over-cap, or encrypted-uninspectable container is
//! therefore a typed refusal (which the payload raises as `ValueError`), so a
//! caller can never mistake a damaged or hostile package for a clean one.
//!
//! Positive evidence is evaluated first and short-circuits: the central
//! directory's part names in a ZIP and the root storage names in a CFB are
//! readable without touching the streams they name, so a package that declares
//! `word/vbaProject.bin`, ODF `Basic/` or `Scripts/`, or a `Macros` storage
//! answers `Ok(true)` even when the metadata XML or an auxiliary stream behind
//! it is damaged or encrypted. Only when no positive evidence exists does the
//! lane read the small metadata parts (`[Content_Types].xml`, `_rels/.rels`,
//! the three fixed OOXML main-part relationship files, and ODF's
//! `META-INF/manifest.xml`) and the format-specific records.
//!
//! # One reader, two entry points
//!
//! Both public entry points run the same implementation over a `Read + Seek`
//! reader: [`has_macros`] wraps the caller's bytes in a cursor,
//! [`has_macros_reader`] takes the file the payload opened once. Nothing here
//! reads a whole container: the ZIP lane reads a bounded tail window and, past
//! it, a bounded directory region, and the OLE2 lane seeks the CFB streams and
//! records it needs behind [`msg_impl`]'s directory guard.

use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};

use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};

use crate::msg_impl;
use crate::zip_audit::{
    self, BoundedPart, OLE_MAGIC, ZIP_LOCAL_HEADER_SIG, ZipPart, ZipSeekError, le16, le32,
    read_zip_part_from_seekable,
};

use super::DocumentError;
use super::DocumentError::Convert;

/// The most one `[Content_Types].xml` or ODF `META-INF/manifest.xml` part may
/// occupy. Even a large office package's content-type or manifest table stays
/// well under 2 MiB.
const CONTENT_TYPES_CAP: usize = 2 * 1024 * 1024;
pub(super) const ODF_MANIFEST_CAP: usize = 2 * 1024 * 1024;

/// The most an ODF `mimetype` entry may occupy when checked to identify an ODF
/// container without `META-INF/manifest.xml`. Every OASIS OpenDocument media
/// type is well under 100 bytes.
const ODF_MIMETYPE_CAP: usize = 256;
const ODF_MIMETYPE_PREFIX: &[u8] = b"application/vnd.oasis.opendocument.";

/// The fixed OOXML relationship files inspected for macro relationship types:
/// package-level `_rels/.rels` plus the three fixed main-part relationship
/// files where Word, Excel, and PowerPoint bind VBA projects and XLM macro
/// sheets. Per-slide and per-sheet relationship files are deliberately not
/// read: a deck or workbook can carry hundreds of them.
const OOXML_RELS_PATHS: [&[u8]; 4] = [
    b"_rels/.rels",
    b"word/_rels/document.xml.rels",
    b"xl/_rels/workbook.xml.rels",
    b"ppt/_rels/presentation.xml.rels",
];

/// The most one inspected OOXML relationship part may occupy, the most
/// inspected package metadata entries (duplicates included) one container may
/// hand the scan, and the cumulative inflated-byte ceiling across all of them.
/// A container carrying more metadata parts or more total inflated metadata
/// bytes is shaped to hide evidence or amplify XML scan work, which is what a
/// fail-closed answer refuses.
const RELS_CAP: usize = 512 * 1024;
const METADATA_PART_LIMIT: usize = 64;
const METADATA_TOTAL_BYTE_CAP: usize = 4 * 1024 * 1024;

/// How much of a Word `WordDocument` stream the FIB check reads: the fixed
/// FibBase plus the counted field groups up to the Word 6.0/95 `ccpMcr` slot.
const FIB_PREFIX_CAP: u64 = 0x5C;

/// The Word 6.0/95 `nFib` ceiling. Later FIBs use the `0x58` slot for a
/// reserved field and carry no macro-text count at all.
const WORD95_MAX_NFIB: u16 = 0x68;

/// The most records one record walk steps through. A walk that exhausts it
/// before its `EOF` record fails closed rather than guessing.
const RECORD_WALK_LIMIT: u64 = 65_536;

/// The furthest a BIFF workbook-globals walk may go before its `EOF` record.
/// Seeking past bodies keeps memory flat; this offset cap separately bounds
/// the metadata walk's work and buffer refills.
const BIFF_GLOBALS_BYTE_CAP: u64 = 8 * 1024 * 1024;

/// The most one PowerPoint `Current User` stream may occupy: its
/// `CurrentUserAtom` is a few dozen bytes.
const PPT_CURRENT_USER_CAP: u64 = 4 * 1024;

/// The most one PowerPoint `UserEditAtom` body may occupy. Per [MS-PPT] 2.3.3
/// a `UserEditAtom` is 28 to 32 bytes; 4 KiB leaves generous headroom while
/// keeping every edit record bounded.
const PPT_USER_EDIT_CAP: u64 = 4 * 1024;

/// The most one PowerPoint `PersistDirectoryAtom` body may occupy. A deck with
/// tens of thousands of persist objects still keeps its directory well under
/// this; a declared length past it is refused rather than read.
const PPT_ATOM_CAP: u64 = 4 * 1024 * 1024;

/// Cumulative byte and entry caps across the PowerPoint edit chain's
/// `UserEditAtom` and `PersistDirectoryAtom` reads. Paired with persist-offset
/// memoization, these bound both CPU work and directory map memory strictly.
const PPT_PERSIST_TOTAL_BYTE_CAP: u64 = 16 * 1024 * 1024;
const PPT_PERSIST_ENTRY_CAP: usize = 2_000_000;

/// The most a `VBAInfoAtom` body occupies: its `persistIdRef` and `fHasMacros`
/// fields plus the version word, with room to spare.
const PPT_VBA_INFO_CAP: u64 = 64;

/// The most `UserEditAtom`s the incremental-save chain is followed through,
/// and the most nested containers the `VBAInfoAtom` scan descends.
const PPT_MAX_EDITS: usize = 4_096;
const PPT_MAX_DEPTH: usize = 8;
/// BIFF record ids and substream types the Excel walk reads ([MS-XLS] 2.4.21,
/// 2.4.28, 2.4.96, 2.4.117, 2.4.221).
const BIFF_EOF: u16 = 0x000A;
const BIFF_FILEPASS: u16 = 0x002F;
const BIFF_BOUNDSHEET8: u16 = 0x0085;
const BIFF_OBPROJ: u16 = 0x00D3;
const BIFF_BOF: [u16; 4] = [0x0809, 0x0409, 0x0209, 0x0009];
const BIFF_DT_WORKBOOK_GLOBALS: u16 = 0x0005;
const BIFF_DT_VBA_MODULE: u16 = 0x0006;
const BIFF_DT_MACRO_SHEET: u16 = 0x0040;

/// `BoundSheet8` `dt` values that name a macro sheet or a VBA module ([MS-XLS]
/// 2.4.28; the byte at body offset 5, after `lbPlyPos` and `hsState`).
const BIFF_SHEET_DT_MACRO: [u8; 2] = [0x01, 0x06];

/// PowerPoint record ids the persist resolution and the VBA check read
/// ([MS-PPT] 2.3.2, 2.3.3, 2.3.4, 2.13.11, 2.13.14).
const PPT_CURRENT_USER_ATOM: u16 = 0x0FF6;
const PPT_USER_EDIT_ATOM: u16 = 0x0FF5;
const PPT_PERSIST_DIRECTORY_ATOM: u16 = 0x1772;
const PPT_DOCUMENT_CONTAINER: u16 = 0x03E8;
const PPT_VBA_INFO_ATOM: u16 = 0x0400;
const PPT_HEADER_TOKEN_ENCRYPTED: u32 = 0xF3D1_C4DF;

/// The root storages that name a VBA project directly ([MS-OVBA] 2.2.1: a
/// Word document's project lives in `Macros`, an Excel or PowerPoint one in
/// `_VBA_PROJECT_CUR`, and the pre-project form is `_VBA_PROJECT`).
const VBA_ROOT_STORAGES: [&str; 3] = ["macros", "_vba_project_cur", "_vba_project"];

/// The content types that name a macro part ([MS-OFFMACRO2] 2.1.1.3 and
/// [MS-XLS] 2.1.9). The macro-enabled *document* content types
/// (`...macroEnabled.main+xml` spellings) are deliberately absent: they name a
/// package that may carry macros, not one that does, which is why an empty
/// `.docm` answers `false`.
const MACRO_CONTENT_TYPES: [&str; 4] = [
    "application/vnd.ms-office.vbaproject",
    "application/vnd.ms-word.vbadata+xml",
    "application/vnd.ms-excel.macrosheet+xml",
    "application/vnd.ms-excel.intlmacrosheet+xml",
];

/// The relationship types that name a macro part ([MS-OFFMACRO2] 2.1.2,
/// [MS-XLS] 2.1.9).
const MACRO_RELATIONSHIP_TYPES: [&str; 4] = [
    "http://schemas.microsoft.com/office/2006/relationships/vbaproject",
    "http://schemas.microsoft.com/office/2006/relationships/wordvbadata",
    "http://schemas.microsoft.com/office/2006/relationships/xlmacrosheet",
    "http://schemas.microsoft.com/office/2006/relationships/xlintlmacrosheet",
];

/// Whether `bytes` carry macro evidence. `Ok(false)` means the container was
/// inspected and carries none; every container this call cannot inspect is an
/// `Err` (see the module docs).
pub fn has_macros(bytes: &[u8]) -> Result<bool, DocumentError> {
    has_macros_reader(&mut std::io::Cursor::new(bytes), bytes.len() as u64)
}

/// [`has_macros`] over a seekable reader whose total length is `len`: the
/// payload hands it the file it already opened, so the container is inspected
/// once without a whole-file read. Only metadata is read: the ZIP lane reads a
/// bounded tail window (and, past it, a bounded directory region) plus the
/// small package metadata parts, and the OLE2 lane seeks the CFB streams and
/// records it needs.
pub fn has_macros_reader<R: Read + Seek>(reader: &mut R, len: u64) -> Result<bool, DocumentError> {
    let mut head = [0u8; 8];
    let read = read_prefix(reader, &mut head, len).map_err(MacroError::into_document)?;
    if read.starts_with(&ZIP_LOCAL_HEADER_SIG) {
        return zip_office_has_macros(reader, len, true).map_err(MacroError::into_document);
    }
    if read.starts_with(&OLE_MAGIC) {
        return ole_has_macros(reader, len).map_err(MacroError::into_document);
    }
    // A ZIP package can carry arbitrary prefix bytes (such as leading framing
    // or a self-extracting stub) and still resolve from its trailing
    // end-of-central-directory record. Inspect any resolvable or over-cap ZIP
    // tail rather than concluding from the first eight bytes alone; plain
    // non-ZIP inputs without a ZIP directory answer false. Note that
    // `has_macros` intentionally inspects prefixed ZIPs for security even
    // though `sniff`/`sniff_reader` require a leading `PK\x03\x04` signature
    // and return `None` for prefixed ZIPs.
    if len >= zip_audit::ZIP_EOCD_MIN_LEN as u64 {
        return zip_office_has_macros(reader, len, false).map_err(MacroError::into_document);
    }
    // Too short to hold an office container header or an EOCD record.
    Ok(false)
}

/// A macro-inspection failure: an I/O error, or the lane's typed refusal. The
/// distinction is the payload's `OSError`/`ValueError` split, kept until the
/// one boundary that maps it.
enum MacroError {
    Io(std::io::Error),
    Refused(String),
}

impl MacroError {
    fn into_document(self) -> DocumentError {
        match self {
            Self::Io(err) => DocumentError::Io(err),
            Self::Refused(why) => Convert(format!("has_macros: {why}")),
        }
    }

    /// Prefix a refusal with what was being inspected. An I/O error already
    /// names its own failing operation and passes through unchanged.
    fn with_context(self, what: impl FnOnce() -> String) -> Self {
        match self {
            Self::Io(err) => Self::Io(err),
            Self::Refused(why) => Self::Refused(format!("{}: {why}", what())),
        }
    }
}

impl From<std::io::Error> for MacroError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// The lane's refusal constructor.
fn refused(why: impl Into<String>) -> MacroError {
    MacroError::Refused(why.into())
}

/// Fill the start of `out` from the reader's beginning, returning the bytes
/// that exist: a container shorter than the length it was opened with is an
/// environmental short-read error rather than a clean non-office answer.
fn read_prefix<R: Read + Seek>(
    reader: &mut R,
    out: &mut [u8],
    len: u64,
) -> Result<Vec<u8>, MacroError> {
    reader.seek(SeekFrom::Start(0))?;
    let want = usize::try_from(len).unwrap_or(usize::MAX).min(out.len());
    let filled = read_exact_or_eof(reader, &mut out[..want])?;
    if filled != want {
        return Err(MacroError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the input is shorter than the length it was opened with",
        )));
    }
    Ok(out[..filled].to_vec())
}

// --- OOXML / ODF (ZIP) ------------------------------------------------------

/// The ZIP package lane: positive central-directory evidence first, then the
/// package's own metadata parts (OOXML content types and fixed main-part
/// relationships, plus ODF `META-INF/manifest.xml` when the archive is an ODF
/// container).
///
/// When `has_zip_header` is true the input explicitly opens with a ZIP local
/// header, so missing or unresolvable end-of-directory records fail closed.
/// When `has_zip_header` is false this is a tail check for a prefixed ZIP
/// package: a resolvable directory is inspected fail-closed (and a plausible
/// over-cap candidate also fails closed), while inputs with no EOCD or only
/// stray non-ZIP signatures answer `Ok(false)`.
fn zip_office_has_macros<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    has_zip_header: bool,
) -> Result<bool, MacroError> {
    let walked = zip_audit::inspect_seekable_zip_fail_closed(
        reader,
        len,
        |reader, parts| zip_office_evidence(reader, len, parts),
        |err| matches!(err, MacroError::Io(_)),
    );
    match walked {
        Ok(Some(Ok(found))) => Ok(found),
        Ok(Some(Err(err))) => Err(err),
        Ok(None) if has_zip_header => Err(refused(
            "the container opens with a zip local header but carries no end-of-directory record",
        )),
        Ok(None) => Ok(false),
        Err(ZipSeekError::Io(err)) => Err(MacroError::Io(err)),
        Err(ZipSeekError::OverCap(why)) => Err(refused(why)),
        Err(ZipSeekError::Unresolved(why)) if has_zip_header => Err(refused(why)),
        Err(ZipSeekError::Unresolved(_)) => Ok(false),
    }
}

/// The evidence decision over one walked central directory. `Err` is a part
/// this lane could not inspect, which fails the whole answer closed.
fn zip_office_evidence<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    parts: &[ZipPart<'_>],
) -> Result<bool, MacroError> {
    // Positive evidence first: a part name is readable without touching the
    // part, so damaged or encrypted bytes behind it cannot hide it.
    if parts.iter().any(|part| is_macro_part_path(part.name)) {
        return Ok(true);
    }

    // Only apply ODF macro rules (`Basic/`, `Scripts/`, `META-INF/manifest.xml`)
    // when the archive identifies itself as an ODF container so generic ZIPs
    // (such as Python wheels or source archives with a `Scripts/` folder) do
    // not false-positive.
    let has_odf_manifest = parts
        .iter()
        .any(|part| path_equals(part.name, b"meta-inf/manifest.xml"));
    let is_odf = has_odf_manifest || has_odf_mimetype(reader, len, parts)?;
    if is_odf && parts.iter().any(|part| is_odf_macro_part_path(part.name)) {
        return Ok(true);
    }

    let metadata_parts = parts
        .iter()
        .filter(|part| {
            part.name.eq_ignore_ascii_case(b"[Content_Types].xml")
                || is_ooxml_rels_path(part.name)
                || (is_odf && path_equals(part.name, b"meta-inf/manifest.xml"))
        })
        .count();
    if metadata_parts > METADATA_PART_LIMIT {
        return Err(refused(format!(
            "the container carries more than {METADATA_PART_LIMIT} package metadata parts, \
             so its macro evidence cannot be inspected"
        )));
    }
    let mut metadata_bytes_read = 0usize;
    for part in parts {
        let is_content_types = part.name.eq_ignore_ascii_case(b"[Content_Types].xml");
        let is_ooxml_rels = is_ooxml_rels_path(part.name);
        let is_odf_manifest = is_odf && path_equals(part.name, b"meta-inf/manifest.xml");
        if !is_content_types && !is_ooxml_rels && !is_odf_manifest {
            continue;
        }
        let part_cap = if is_content_types {
            CONTENT_TYPES_CAP
        } else if is_odf_manifest {
            ODF_MANIFEST_CAP
        } else {
            RELS_CAP
        };
        let remaining = METADATA_TOTAL_BYTE_CAP.saturating_sub(metadata_bytes_read);
        let xml = read_metadata_part(reader, len, part, part_cap, remaining)?;
        metadata_bytes_read = metadata_bytes_read.saturating_add(xml.len());
        let declares = if is_content_types {
            content_types_declare_macros(&xml)?
        } else if is_odf_manifest {
            odf_manifest_declares_macros(&xml)?
        } else {
            rels_declare_macros(&xml)?
        };
        if declares {
            // Evidence found: the answer is yes whatever the remaining
            // entries hold, so nothing after this point can change it.
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `name` is one of the fixed OOXML relationship files inspected for
/// macro relationship declarations.
fn is_ooxml_rels_path(name: &[u8]) -> bool {
    OOXML_RELS_PATHS
        .iter()
        .any(|wanted| path_equals(name, wanted))
}

/// Whether any `mimetype` entry in `parts` starts with the OASIS OpenDocument
/// media-type prefix (`application/vnd.oasis.opendocument.`), read under a
/// tight 256-byte cap.
fn has_odf_mimetype<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    parts: &[ZipPart<'_>],
) -> Result<bool, MacroError> {
    let mimetype_parts = parts
        .iter()
        .filter(|part| path_equals(part.name, b"mimetype"))
        .count();
    if mimetype_parts == 0 {
        return Ok(false);
    }
    if mimetype_parts > METADATA_PART_LIMIT {
        return Err(refused(format!(
            "the container carries more than {METADATA_PART_LIMIT} mimetype entries, \
             so its container type cannot be inspected"
        )));
    }
    for part in parts {
        if !path_equals(part.name, b"mimetype") {
            continue;
        }
        if part.encrypted {
            return Err(refused(
                "part 'mimetype' is encrypted, so its container type cannot be inspected",
            ));
        }
        match read_zip_part_from_seekable(reader, len, part, ODF_MIMETYPE_CAP) {
            BoundedPart::Ok(data) => {
                let trimmed = data.trim_ascii();
                if trimmed.len() >= ODF_MIMETYPE_PREFIX.len()
                    && trimmed[..ODF_MIMETYPE_PREFIX.len()]
                        .eq_ignore_ascii_case(ODF_MIMETYPE_PREFIX)
                {
                    return Ok(true);
                }
            }
            // Every OASIS OpenDocument media type is well under 256 bytes, so
            // an oversized `mimetype` entry belongs to a non-ODF archive.
            BoundedPart::ExceedsCap => {}
            BoundedPart::Unreadable => {
                return Err(refused("part 'mimetype' could not be read"));
            }
            BoundedPart::Io(err) => return Err(MacroError::Io(err)),
        }
    }
    Ok(false)
}

/// Whether an ODF central-directory entry or manifest `full-path` names a
/// `Basic/` or `Scripts/` macro/script path (ASCII case-insensitive, `/` or
/// `\`, ignoring any leading path separators).
fn is_odf_macro_part_path(name: &[u8]) -> bool {
    let trimmed = trim_leading_path_separators(name);
    path_starts_with(trimmed, b"basic/")
        || path_starts_with(trimmed, b"scripts/")
        || path_equals(trimmed, b"basic")
        || path_equals(trimmed, b"scripts")
}

fn trim_leading_path_separators(mut name: &[u8]) -> &[u8] {
    while let Some((first, rest)) = name.split_first() {
        if *first == b'/' || *first == b'\\' {
            name = rest;
        } else {
            break;
        }
    }
    name
}

/// Whether an ODF `manifest:media-type` names a StarBasic or script payload.
/// `application/postscript` is excluded because it names an EPS image/print
/// payload rather than executable document macros.
fn is_odf_macro_media_type(media_type: &str) -> bool {
    let lower = media_type.trim().to_ascii_lowercase();
    if lower == "application/postscript" {
        return false;
    }
    lower.contains("starbasic") || lower.contains("vnd.sun.star.basic") || lower.contains("script")
}

/// Whether an ODF `META-INF/manifest.xml` declares a macro or script entry.
fn odf_manifest_declares_macros(xml: &[u8]) -> Result<bool, MacroError> {
    scan_elements(xml, |local, element| {
        if !local.eq_ignore_ascii_case("file-entry") {
            return Ok(false);
        }
        for attribute in element.attributes() {
            let attribute =
                attribute.map_err(|err| refused(format!("an attribute did not parse: {err}")))?;
            let attr_name = attribute.key.local_name();
            let attr_name = attr_name.as_ref();
            if attr_name.eq_ignore_ascii_case("full-path") {
                let value = attribute
                    .normalized_value(XmlVersion::Implicit1_0)
                    .map_err(|err| {
                        refused(format!("an attribute value did not unescape: {err}"))
                    })?;
                if is_odf_macro_part_path(value.trim().as_bytes()) {
                    return Ok(true);
                }
            } else if attr_name.eq_ignore_ascii_case("media-type") {
                let value = attribute
                    .normalized_value(XmlVersion::Implicit1_0)
                    .map_err(|err| {
                        refused(format!("an attribute value did not unescape: {err}"))
                    })?;
                if is_odf_macro_media_type(&value) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    })
}

/// Whether a central-directory entry names a macro part: any `vbaProject.bin`,
/// Word's `word/vbaData.xml`, and Excel's XLM macro sheets ([MS-OFFMACRO2]
/// 2.1.1.3, [MS-XLS] 2.1.9). `vbaProjectSignature.bin` is deliberately not
/// evidence: a signature without a project names no macro code. Names are
/// compared ASCII-case-insensitively with `\` read as the path separator,
/// since a package spelling its paths the Windows way names the same part to a
/// reader that normalizes, and taking it as evidence errs toward the safe
/// answer.
fn is_macro_part_path(name: &[u8]) -> bool {
    let last = name.rsplit(|&byte| byte == b'/' || byte == b'\\').next();
    if last.is_some_and(|last| last.eq_ignore_ascii_case(b"vbaproject.bin")) {
        return true;
    }
    path_equals(name, b"word/vbadata.xml")
        || path_starts_with(name, b"xl/macrosheets/")
        || path_starts_with(name, b"xl/intlmacrosheets/")
}

/// Whether `name` is exactly `wanted`, comparing ASCII case-insensitively with
/// `\` read as `/`. `wanted` is lowercased ASCII.
fn path_equals(name: &[u8], wanted: &[u8]) -> bool {
    name.len() == wanted.len() && path_segment_matches(name, wanted)
}

/// Whether `name` opens with `prefix`, under the same comparison.
fn path_starts_with(name: &[u8], prefix: &[u8]) -> bool {
    name.len() >= prefix.len() && path_segment_matches(&name[..prefix.len()], prefix)
}

/// Byte-wise comparison of two equal-length path prefixes: ASCII case folded,
/// with `\` and `/` the same separator.
fn path_segment_matches(name: &[u8], wanted: &[u8]) -> bool {
    name.iter().zip(wanted).all(|(&byte, &wanted)| {
        let folded = if byte == b'\\' {
            b'/'
        } else {
            byte.to_ascii_lowercase()
        };
        folded == wanted
    })
}

/// One bounded metadata part, or the refusal that says why it could not be
/// inspected. An encrypted part is a refusal rather than a skip: its clear
/// bytes say nothing about what it holds.
fn read_metadata_part<R: Read + Seek>(
    reader: &mut R,
    len: u64,
    part: &ZipPart<'_>,
    part_cap: usize,
    remaining_budget: usize,
) -> Result<Vec<u8>, MacroError> {
    if part.encrypted {
        return Err(refused(format!(
            "part '{}' is encrypted, so its contents cannot be inspected",
            String::from_utf8_lossy(part.name)
        )));
    }
    let effective_cap = part_cap.min(remaining_budget);
    match read_zip_part_from_seekable(reader, len, part, effective_cap) {
        BoundedPart::Ok(data) => Ok(data),
        BoundedPart::ExceedsCap => {
            if effective_cap < part_cap {
                Err(refused(format!(
                    "the container's package metadata parts exceed the \
                     {METADATA_TOTAL_BYTE_CAP}-byte cumulative bound this lane reads them under"
                )))
            } else {
                Err(refused(format!(
                    "part '{}' exceeds the {part_cap}-byte bound this lane reads it under",
                    String::from_utf8_lossy(part.name)
                )))
            }
        }
        BoundedPart::Unreadable => Err(refused(format!(
            "part '{}' could not be read",
            String::from_utf8_lossy(part.name)
        ))),
        BoundedPart::Io(err) => Err(MacroError::Io(err)),
    }
}

/// Whether an OPC content-type part declares a macro content type, over either
/// an `Override` or a `Default` element.
fn content_types_declare_macros(xml: &[u8]) -> Result<bool, MacroError> {
    scan_elements(xml, |local, element| {
        if local != "Override" && local != "Default" {
            return Ok(false);
        }
        element_has_matching_attribute(element, "contenttype", &MACRO_CONTENT_TYPES)
    })
}

/// Whether a relationship part declares a macro relationship type.
fn rels_declare_macros(xml: &[u8]) -> Result<bool, MacroError> {
    scan_elements(xml, |local, element| {
        if local != "Relationship" {
            return Ok(false);
        }
        element_has_matching_attribute(element, "type", &MACRO_RELATIONSHIP_TYPES)
    })
}

/// Whether `element` carries an attribute whose local name equals `wanted`
/// (ASCII case-insensitively) and whose unescaped value matches any entry of
/// `vocabulary`. Only the matching attribute is unescaped; all other
/// attributes on the element skip unescaping and allocation.
fn element_has_matching_attribute(
    element: &BytesStart<'_>,
    wanted: &str,
    vocabulary: &[&str],
) -> Result<bool, MacroError> {
    for attribute in element.attributes() {
        let attribute =
            attribute.map_err(|err| refused(format!("an attribute did not parse: {err}")))?;
        if !attribute
            .key
            .local_name()
            .as_ref()
            .eq_ignore_ascii_case(wanted)
        {
            continue;
        }
        let value = attribute
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|err| refused(format!("an attribute value did not unescape: {err}")))?;
        if matches_any(&value, vocabulary) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether `value` equals any entry of `vocabulary`, case-insensitively (a
/// content type and a relationship type are both case-insensitive tokens).
fn matches_any(value: &str, vocabulary: &[&str]) -> bool {
    vocabulary
        .iter()
        .any(|candidate| value.eq_ignore_ascii_case(candidate))
}

/// Walk one metadata part's elements, handing each element's local name and
/// start tag to `visit`, and answer whether it matched.
///
/// A document type declaration, or an entity reference only a DTD could
/// resolve, is a refusal: entity expansion is exactly how an attacker would
/// spell a macro content type that one parser reads and another misses.
/// Character references and XML's five predefined entities are ordinary text
/// and resolve through the library's own unescaping. This is a streaming walk
/// over a bounded part, not a DOM: nothing proportional to the part's
/// structure is allocated, and attributes are inspected only on the elements
/// `visit` cares about.
fn scan_elements(
    xml: &[u8],
    mut visit: impl FnMut(&str, &BytesStart<'_>) -> Result<bool, MacroError>,
) -> Result<bool, MacroError> {
    let xml = xml.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(xml);
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().enable_all_checks(true);
    let mut open_elements = 0usize;
    let mut root_seen = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) => {
                if open_elements == 0 {
                    if root_seen {
                        return Err(refused("its XML carries more than one document root"));
                    }
                    root_seen = true;
                }
                open_elements += 1;
                if visit(element.name().local_name().as_ref(), &element)? {
                    return Ok(true);
                }
            }
            Ok(Event::Empty(element)) => {
                if open_elements == 0 {
                    if root_seen {
                        return Err(refused("its XML carries more than one document root"));
                    }
                    root_seen = true;
                }
                if visit(element.name().local_name().as_ref(), &element)? {
                    return Ok(true);
                }
            }
            Ok(Event::End(_)) => {
                // quick-xml rejects an unmatched end before it reaches here.
                open_elements -= 1;
            }
            Ok(Event::Text(text))
                if open_elements == 0
                    && !text
                        .as_bytes()
                        .iter()
                        .all(|byte| matches!(*byte, b' ' | b'\t' | b'\r' | b'\n')) =>
            {
                return Err(refused("its XML carries text outside the document root"));
            }
            Ok(Event::CData(_)) if open_elements == 0 => {
                return Err(refused("its XML carries CDATA outside the document root"));
            }
            Ok(Event::DocType(_)) => {
                return Err(refused("it declares a document type definition"));
            }
            Ok(Event::GeneralRef(reference)) => {
                if open_elements == 0 {
                    return Err(refused(
                        "its XML carries an entity reference outside the document root",
                    ));
                }
                if !resolves_without_a_dtd(reference.as_ref()) {
                    return Err(refused(
                        "it references an entity that only a DTD could resolve",
                    ));
                }
            }
            Ok(Event::Eof) if open_elements != 0 => {
                return Err(refused("its XML ended with an unclosed element"));
            }
            Ok(Event::Eof) if !root_seen => {
                return Err(refused("its XML has no document root"));
            }
            Ok(Event::Eof) => return Ok(false),
            Ok(_) => {}
            Err(err) => return Err(refused(format!("its XML did not parse: {err}"))),
        }
    }
}

/// Whether a general entity reference resolves without a DTD: a character
/// reference or one of XML's five predefined entities.
pub(super) fn resolves_without_a_dtd(reference: &str) -> bool {
    // Let quick-xml validate the whole reference, including the numeric
    // character's syntax and codepoint, rather than accepting every `#` prefix.
    quick_xml::escape::unescape(&format!("&{reference};")).is_ok()
}

// --- OLE2 (CFB) -------------------------------------------------------------

/// The compound-file lane: the container's root storages first, then the
/// format its root streams name.
fn ole_has_macros<R: Read + Seek>(reader: &mut R, len: u64) -> Result<bool, MacroError> {
    let mut container =
        msg_impl::open_guarded_seekable(&mut *reader, len).map_err(|err| match err {
            msg_impl::OpenGuardedError::Io(err) => MacroError::Io(err),
            msg_impl::OpenGuardedError::Malformed(err) => {
                refused(msg_impl::format_ole_guard_error(&err))
            }
        })?;
    let mut storages: Vec<String> = Vec::new();
    let mut streams: Vec<String> = Vec::new();
    for entry in container.read_root_storage() {
        if entry.is_storage() {
            storages.push(entry.name().to_owned());
        } else {
            streams.push(entry.name().to_owned());
        }
    }
    if storages.iter().any(|name| {
        VBA_ROOT_STORAGES
            .iter()
            .any(|known| name.eq_ignore_ascii_case(known))
    }) {
        return Ok(true);
    }
    // A project stored under a name none of the formats mandates: the
    // [MS-OVBA] 2.2.1 shape of `PROJECT` plus `VBA/_VBA_PROJECT` plus
    // `VBA/dir`, at the root or under any nested storage, resolved in one
    // linear walk with zero per-entry lookups.
    if has_corroborated_vba_project(&container) {
        return Ok(true);
    }
    let has_stream = |name: &str| streams.iter().any(|known| known.eq_ignore_ascii_case(name));
    // A generic CFB can carry more than one office stream. A clean stream must
    // not hide another stream's evidence, nor make an unreadable stream clean.
    let mut first_failure = None;
    let mut inspect = |result: Result<bool, MacroError>| match result {
        Ok(found) => found,
        Err(err) => {
            first_failure.get_or_insert(err);
            false
        }
    };
    if has_stream("WordDocument") && inspect(word_has_macros(&mut container)) {
        return Ok(true);
    }
    if has_stream("PowerPoint Document") && inspect(ppt_has_macros(&mut container)) {
        return Ok(true);
    }
    for stream in ["Workbook", "Book"] {
        if has_stream(stream) && inspect(workbook_has_macros(&mut container, stream)) {
            return Ok(true);
        }
    }
    if (has_stream("EncryptedPackage")
        || storages
            .iter()
            .any(|name| name.eq_ignore_ascii_case("EncryptedPackage")))
        && first_failure.is_none()
    {
        first_failure = Some(refused(
            "the container is an encrypted OOXML package, whose parts cannot be inspected",
        ));
    }
    if let Some(err) = first_failure {
        return Err(err);
    }
    // Any other compound file (a generic container, or an office document
    // whose streams this lane does not know) carries no macro evidence this
    // check can name.
    Ok(false)
}

/// Whether any storage scope in `container` carries the corroborated
/// [MS-OVBA] 2.2.1 project shape: a `PROJECT` stream beside a `VBA` storage
/// holding both `_VBA_PROJECT` and `dir` streams.
///
/// Resolved in a single linear `container.walk()` pass with zero per-entry
/// path lookups: `cfb` searches sibling trees without enforcing tree balance,
/// so calling `container.is_stream(...)` per candidate degrades to quadratic
/// work on an unbalanced sibling spine.
fn has_corroborated_vba_project<R: Read + Seek>(container: &cfb::CompoundFile<R>) -> bool {
    const HAS_PROJECT: u8 = 0b001;
    const HAS_VBA_PROJECT: u8 = 0b010;
    const HAS_VBA_DIR: u8 = 0b100;
    const FULL_PROJECT: u8 = HAS_PROJECT | HAS_VBA_PROJECT | HAS_VBA_DIR;

    let mut scopes: HashMap<String, u8> = HashMap::new();
    for entry in container.walk() {
        if !entry.is_stream() {
            continue;
        }
        let name = entry.name();
        let (scope, bit) = if name.eq_ignore_ascii_case("PROJECT") {
            let Some(parent) = entry.path().parent() else {
                continue;
            };
            (parent, HAS_PROJECT)
        } else if name.eq_ignore_ascii_case("_VBA_PROJECT") || name.eq_ignore_ascii_case("dir") {
            let Some(vba_dir) = entry.path().parent() else {
                continue;
            };
            let is_vba_storage = vba_dir
                .file_name()
                .and_then(|segment| segment.to_str())
                .is_some_and(|segment| segment.eq_ignore_ascii_case("VBA"));
            if !is_vba_storage {
                continue;
            }
            let Some(parent) = vba_dir.parent() else {
                continue;
            };
            let bit = if name.eq_ignore_ascii_case("dir") {
                HAS_VBA_DIR
            } else {
                HAS_VBA_PROJECT
            };
            (parent, bit)
        } else {
            continue;
        };
        let key = scope.to_string_lossy().to_ascii_lowercase();
        let flags = scopes.entry(key).or_insert(0);
        *flags |= bit;
        if *flags == FULL_PROJECT {
            return true;
        }
    }
    false
}

/// The Word lane: a bounded FIB prefix from the `WordDocument` stream.
fn word_has_macros<R: Read + Seek>(
    container: &mut cfb::CompoundFile<R>,
) -> Result<bool, MacroError> {
    let fib = read_stream_prefix(container, "WordDocument", FIB_PREFIX_CAP, "Word FIB")?;
    if fib.len() < 0x44 {
        return Err(refused(
            "the Word FIB prefix is truncated before its fixed field groups",
        ));
    }
    if le16(&fib, 0) != Some(0xA5EC) {
        return Err(refused("the Word FIB signature is missing or invalid"));
    }
    let Some(n_fib) = le16(&fib, 0x02) else {
        return Err(refused(
            "the Word FIB prefix is truncated before its format version",
        ));
    };
    let Some(flags) = le16(&fib, 0x0A) else {
        return Err(refused(
            "the Word FIB prefix is truncated before its base flags",
        ));
    };
    // A Word 6.0/95 FIB counts the characters of its macro text at the
    // `ccpMcr` slot; a Word 97 and later FIB uses that slot for a reserved
    // field, so the count applies to the older layouts only.
    if n_fib <= WORD95_MAX_NFIB {
        let Some(ccp_mcr) = le32(&fib, 0x58) else {
            return Err(refused(
                "the Word 6.0/95 FIB is truncated before its macro-text count",
            ));
        };
        if ccp_mcr > 0 {
            return Ok(true);
        }
    }
    // `fEncrypted` (bit 8 of the base flags): the document body, its macro
    // storage included, is ciphertext, and no macro storage was found above.
    if flags & 0x0100 != 0 {
        return Err(refused(
            "the Word document is encrypted (fEncrypted) and no macro storage names its project",
        ));
    }
    Ok(false)
}

/// The Excel lane: the workbook globals substream's record walk.
fn workbook_has_macros<R: Read + Seek>(
    container: &mut cfb::CompoundFile<R>,
    stream: &str,
) -> Result<bool, MacroError> {
    let mut workbook = container
        .open_stream(stream)
        .map_err(|err| refused(format!("the {stream} stream did not open: {err}")))?;
    biff_globals_has_macros(&mut workbook)
        .map_err(|err| err.with_context(|| format!("the {stream} stream")))
}

/// Walk the BIFF workbook globals substream for macro evidence.
///
/// Before a `FilePass` record the walk reads the bodies it needs: a
/// `BoundSheet8` whose sheet type is a macro sheet or a VBA module, or an
/// `ObProj` record, is evidence. From `FilePass` on, [MS-XLS] 2.2.10 leaves
/// only record headers (and one field of `BoundSheet8`) in the clear, so a
/// `BoundSheet8` body is ciphertext that MUST NOT be interpreted: only an
/// `ObProj` record's type stays readable, and a workbook that ends its
/// substream without one is refused rather than reported macro-free.
/// `ObNoMacros` is ignored on purpose: a record that claims a workbook has no
/// macros cannot override the evidence beside it.
fn biff_globals_has_macros<R: Read + Seek>(stream: &mut R) -> Result<bool, MacroError> {
    let mut records: u64 = 0;
    let mut encrypted = false;
    loop {
        if stream.stream_position()? >= BIFF_GLOBALS_BYTE_CAP {
            return Err(refused(
                "the walk reached the 8 MiB workbook-globals bound before its end-of-file record",
            ));
        }
        records += 1;
        if records > RECORD_WALK_LIMIT {
            return Err(refused(format!(
                "the walk passed {RECORD_WALK_LIMIT} records before the globals substream's \
                 end-of-file record"
            )));
        }
        let Some((record_type, length)) = next_biff_header(stream)? else {
            return Err(refused(
                "the stream ended before the workbook globals substream's end-of-file record",
            ));
        };
        if records == 1 {
            if !BIFF_BOF.contains(&record_type) {
                return Err(refused(
                    "the stream does not open with a BIFF begin-of-file record",
                ));
            }
            let mut body = [0u8; 4];
            if length < body.len() as u32 || read_exact_or_eof(stream, &mut body)? < body.len() {
                return Err(refused("the begin-of-file record is truncated"));
            }
            skip_bytes(stream, u64::from(length) - body.len() as u64)?;
            match le16(&body, 2) {
                Some(BIFF_DT_WORKBOOK_GLOBALS) => {}
                // A stream that opens on a macro substream is evidence in
                // itself.
                Some(BIFF_DT_MACRO_SHEET) | Some(BIFF_DT_VBA_MODULE) => return Ok(true),
                other => {
                    return Err(refused(format!(
                        "the stream opens on substream type {:#06x}, not a workbook globals \
                         substream",
                        other.unwrap_or(0)
                    )));
                }
            }
            continue;
        }
        match record_type {
            BIFF_EOF => {
                if encrypted {
                    return Err(refused(
                        "the workbook is encrypted (it carries a FilePass record) and holds no \
                         readable macro project record",
                    ));
                }
                return Ok(false);
            }
            BIFF_FILEPASS => {
                encrypted = true;
                skip_bytes(stream, u64::from(length))?;
            }
            BIFF_OBPROJ => return Ok(true),
            BIFF_BOUNDSHEET8 if !encrypted => {
                // `lbPlyPos` (4) then `hsState` (1) then `dt` (1).
                let mut body = [0u8; 6];
                if length < body.len() as u32 || read_exact_or_eof(stream, &mut body)? < body.len()
                {
                    return Err(refused("a BoundSheet8 record is truncated"));
                }
                skip_bytes(stream, u64::from(length) - body.len() as u64)?;
                if BIFF_SHEET_DT_MACRO.contains(&body[5]) {
                    return Ok(true);
                }
            }
            _ => skip_bytes(stream, u64::from(length))?,
        }
    }
}

/// The next BIFF record's id and body length, with the reader positioned at
/// the body. `None` at a clean end of stream.
fn next_biff_header<R: Read>(stream: &mut R) -> Result<Option<(u16, u32)>, MacroError> {
    let mut head = [0u8; 4];
    match read_exact_or_eof(stream, &mut head)? {
        0 => Ok(None),
        4 => Ok(Some((
            u16::from_le_bytes([head[0], head[1]]),
            u32::from(u16::from_le_bytes([head[2], head[3]])),
        ))),
        _ => Err(refused("a record header is truncated")),
    }
}

/// The PowerPoint lane: the current edit's `DocumentContainer`, reached through
/// the persist directory the incremental-save chain builds, searched for a
/// `VBAInfoAtom`.
fn ppt_has_macros<R: Read + Seek>(
    container: &mut cfb::CompoundFile<R>,
) -> Result<bool, MacroError> {
    let current_user = read_stream_prefix(
        container,
        "Current User",
        PPT_CURRENT_USER_CAP,
        "Current User stream",
    )?;
    if le16(&current_user, 2) != Some(PPT_CURRENT_USER_ATOM) {
        return Err(refused(
            "the Current User stream does not open with a CurrentUserAtom",
        ));
    }
    if le32(&current_user, 12) == Some(PPT_HEADER_TOKEN_ENCRYPTED) {
        return Err(refused(
            "the presentation is encrypted (CurrentUserAtom.headerToken) and no macro storage \
             names its project",
        ));
    }
    let Some(current_edit) = le32(&current_user, 16) else {
        return Err(refused(
            "the CurrentUserAtom is truncated before its current-edit offset",
        ));
    };
    let mut document = container
        .open_stream("PowerPoint Document")
        .map_err(|err| {
            refused(format!(
                "the PowerPoint Document stream did not open: {err}"
            ))
        })?;
    let (directory, document_id) = ppt_persist_directory(&mut document, u64::from(current_edit))?;
    let Some(offset) = directory.get(&document_id).copied() else {
        return Err(refused(format!(
            "the persist directory names no current DocumentContainer for persist id {document_id}"
        )));
    };
    ppt_document_vba_info(&mut document, u64::from(offset))
}

/// The persist object directory of the current edit: every persist id the
/// newest edit and its predecessors name, plus the current edit's
/// `docPersistIdRef`.
///
/// Each `UserEditAtom` is reached through the previous one's `offsetLastEdit`
/// and contributes the entries of its own `PersistDirectoryAtom`, newest edit
/// first, so an older edit can never overwrite a newer object's position. A
/// chain that does not resolve at its first edit is a refusal: the current
/// document's container cannot be named, and guessing at it is exactly the
/// stale-copy false positive this resolution exists to avoid.
fn ppt_persist_directory<F: Read + Seek>(
    document: &mut cfb::Stream<F>,
    current_edit: u64,
) -> Result<(HashMap<u32, u32>, u32), MacroError> {
    let mut directory: HashMap<u32, u32> = HashMap::new();
    let mut seen: HashSet<u64> = HashSet::new();
    let mut seen_persist: HashSet<u64> = HashSet::new();
    let mut total_bytes: u64 = 0;
    let mut document_id: Option<u32> = None;
    let mut next = Some(current_edit);
    for _ in 0..PPT_MAX_EDITS {
        let Some(offset) = next else { break };
        if !seen.insert(offset) {
            return Err(refused(
                "the presentation's incremental-save chain loops back on itself",
            ));
        }
        let Some(header) = ppt_record_header(document, offset)? else {
            return Err(refused(format!(
                "the presentation's edit chain names no user edit at offset {offset}"
            )));
        };
        if header.record_type != PPT_USER_EDIT_ATOM || header.is_container {
            return Err(refused(format!(
                "the presentation's edit chain lands on record {:#06x} at offset {offset}, not \
                 a UserEditAtom",
                header.record_type
            )));
        }
        total_bytes = total_bytes.saturating_add(header.body_len);
        if total_bytes > PPT_PERSIST_TOTAL_BYTE_CAP {
            return Err(refused(format!(
                "the presentation's persist directories exceed the {PPT_PERSIST_TOTAL_BYTE_CAP}-byte \
                 bound this check reads"
            )));
        }
        let body = ppt_record_body(document, &header, PPT_USER_EDIT_CAP)?;
        let (Some(last_edit), Some(persist_at), Some(document_at)) =
            (le32(&body, 8), le32(&body, 12), le32(&body, 16))
        else {
            return Err(refused(
                "a UserEditAtom is truncated before the fields this check reads",
            ));
        };
        document_id.get_or_insert(document_at);
        let persist_offset = u64::from(persist_at);
        if seen_persist.insert(persist_offset) {
            let Some(header) = ppt_record_header(document, persist_offset)? else {
                return Err(refused(format!(
                    "the presentation's edit chain names no PersistDirectoryAtom at offset \
                     {persist_offset}"
                )));
            };
            if header.record_type != PPT_PERSIST_DIRECTORY_ATOM || header.is_container {
                return Err(refused(format!(
                    "the presentation's edit chain lands on record {:#06x} at offset \
                     {persist_offset}, not a PersistDirectoryAtom",
                    header.record_type
                )));
            }
            total_bytes = total_bytes.saturating_add(header.body_len);
            if total_bytes > PPT_PERSIST_TOTAL_BYTE_CAP {
                return Err(refused(format!(
                    "the presentation's persist directories exceed the \
                     {PPT_PERSIST_TOTAL_BYTE_CAP}-byte bound this check reads"
                )));
            }
            let entries = ppt_record_body(document, &header, PPT_ATOM_CAP)?;
            ppt_persist_entries(&entries, &mut directory)?;
        }
        next = (last_edit != 0).then_some(u64::from(last_edit));
    }
    if next.is_some() {
        return Err(refused(format!(
            "the presentation's incremental-save chain is longer than the {PPT_MAX_EDITS} edits \
             this check follows"
        )));
    }
    let Some(document_id) = document_id else {
        return Err(refused("the presentation's edit chain names no user edit"));
    };
    Ok((directory, document_id))
}

/// Merge one `PersistDirectoryAtom` body's entries into `directory`, keeping
/// the first (newest) position for every persist id.
fn ppt_persist_entries(body: &[u8], directory: &mut HashMap<u32, u32>) -> Result<(), MacroError> {
    let mut at = 0usize;
    while at < body.len() {
        let Some(word) = le32(body, at) else {
            return Err(refused("a persist directory entry is truncated"));
        };
        at += 4;
        let persist_id = word & 0x000F_FFFF;
        let count = (word >> 20) as usize;
        for index in 0..count {
            let Some(offset) = le32(body, at) else {
                return Err(refused("a persist directory entry is truncated"));
            };
            at += 4;
            let key = persist_id.wrapping_add(index as u32);
            if !directory.contains_key(&key) {
                if directory.len() >= PPT_PERSIST_ENTRY_CAP {
                    return Err(refused(format!(
                        "the presentation's persist directory exceeds the \
                         {PPT_PERSIST_ENTRY_CAP}-entry bound this check reads"
                    )));
                }
                directory.insert(key, offset);
            }
        }
    }
    Ok(())
}

/// One record's header at an absolute offset in the record stream: its id,
/// whether it is a container, and where its body starts and how long it is.
/// `None` at or past the end of the stream.
fn ppt_record_header<F: Read + Seek>(
    document: &mut cfb::Stream<F>,
    offset: u64,
) -> Result<Option<PptHeader>, MacroError> {
    if offset >= document.len() {
        return Ok(None);
    }
    let mut head = [0u8; 8];
    document.seek(SeekFrom::Start(offset)).map_err(|err| {
        if err.kind() == std::io::ErrorKind::InvalidInput {
            refused(format!("record offset {offset} lies past the stream end"))
        } else {
            MacroError::Io(err)
        }
    })?;
    if read_exact_or_eof(document, &mut head)? < head.len() {
        return Ok(None);
    }
    let version_instance = u16::from_le_bytes([head[0], head[1]]);
    let record_type = u16::from_le_bytes([head[2], head[3]]);
    let Some(body_start) = offset.checked_add(head.len() as u64) else {
        return Err(refused(format!(
            "record {record_type:#06x} at offset {offset} has an unaddressable body"
        )));
    };
    Ok(Some(PptHeader {
        record_type,
        is_container: version_instance & 0x000F == 0x000F,
        body_start,
        body_len: u64::from(le32(&head, 4).unwrap_or(0)),
    }))
}

/// A record header the PowerPoint walk stepped over.
struct PptHeader {
    record_type: u16,
    is_container: bool,
    body_start: u64,
    body_len: u64,
}

/// One record's body at an absolute offset, at most `cap` bytes: the small
/// atoms the persist resolution reads. A body over the cap is a refusal: the
/// atom this check wants could not be read in full.
fn ppt_record_body<F: Read + Seek>(
    document: &mut cfb::Stream<F>,
    header: &PptHeader,
    cap: u64,
) -> Result<Vec<u8>, MacroError> {
    if header.body_len > cap {
        return Err(refused(format!(
            "record {:#06x} declares {} bytes, past the {cap}-byte bound this check reads",
            header.record_type, header.body_len
        )));
    }
    if header
        .body_start
        .checked_add(header.body_len)
        .is_none_or(|end| end > document.len())
    {
        return Err(refused(format!(
            "record {:#06x} at offset {} is truncated",
            header.record_type, header.body_start
        )));
    }
    document
        .seek(SeekFrom::Start(header.body_start))
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::InvalidInput {
                refused(format!(
                    "record {:#06x} at offset {} is truncated",
                    header.record_type, header.body_start
                ))
            } else {
                MacroError::Io(err)
            }
        })?;
    let mut body = vec![0u8; header.body_len as usize];
    if read_exact_or_eof(document, &mut body)? < body.len() {
        return Err(refused(format!(
            "record {:#06x} at offset {} is truncated",
            header.record_type, header.body_start
        )));
    }
    Ok(body)
}

/// Whether the `DocumentContainer` record at `offset` holds a `VBAInfoAtom`
/// that names a project and sets `fHasMacros` ([MS-PPT] 2.13.11).
///
/// The container is walked through its children's record headers rather than
/// materialized: a deck's current `DocumentContainer` carries its slide lists
/// and can be far larger than the atom this check looks for, so only the
/// atom's own body is read. A nested container is descended, and a walk that
/// cannot be completed (a truncated record, or nesting past
/// [`PPT_MAX_DEPTH`]) is a refusal: evidence may lie past what the walk saw.
fn ppt_document_vba_info<F: Read + Seek>(
    document: &mut cfb::Stream<F>,
    offset: u64,
) -> Result<bool, MacroError> {
    let Some(header) = ppt_record_header(document, offset)? else {
        return Err(refused(format!(
            "the persist directory names offset {offset}, which holds no record"
        )));
    };
    if header.record_type != PPT_DOCUMENT_CONTAINER || !header.is_container {
        return Err(refused(format!(
            "the persist directory names record {:#06x} at offset {offset}, not a \
             DocumentContainer",
            header.record_type
        )));
    }
    ppt_scan_container(document, &header, 0)
}

/// Search one container record's children for the VBA atom, descending into
/// nested containers.
fn ppt_scan_container<F: Read + Seek>(
    document: &mut cfb::Stream<F>,
    container: &PptHeader,
    depth: usize,
) -> Result<bool, MacroError> {
    if depth > PPT_MAX_DEPTH {
        return Err(refused("its records nest deeper than this check descends"));
    }
    let end = container
        .body_start
        .checked_add(container.body_len)
        .ok_or_else(|| refused("a container declares an unaddressable length"))?;
    let mut cursor = container.body_start;
    let mut records: u64 = 0;
    while cursor < end {
        records += 1;
        if records > RECORD_WALK_LIMIT {
            return Err(refused(format!(
                "its record walk passed {RECORD_WALK_LIMIT} records inside one container"
            )));
        }
        if cursor
            .checked_add(8)
            .is_none_or(|header_end| header_end > end)
        {
            return Err(refused(
                "a record header extends past its DocumentContainer",
            ));
        }
        let Some(header) = ppt_record_header(document, cursor)? else {
            return Err(refused(
                "a record inside its DocumentContainer is truncated",
            ));
        };
        let Some(next) = header.body_start.checked_add(header.body_len) else {
            return Err(refused("a record declares an unaddressable length"));
        };
        if next > end {
            return Err(refused("a record extends past its DocumentContainer"));
        }
        if header.record_type == PPT_VBA_INFO_ATOM {
            let body = ppt_record_body(document, &header, PPT_VBA_INFO_CAP)?;
            let (Some(persist_id_ref), Some(has_macros)) = (le32(&body, 0), le32(&body, 4)) else {
                return Err(refused(
                    "a VBAInfoAtom is truncated before the fields this check reads",
                ));
            };
            if persist_id_ref != 0 && has_macros == 1 {
                return Ok(true);
            }
            cursor = next;
            continue;
        }
        if header.is_container && ppt_scan_container(document, &header, depth + 1)? {
            return Ok(true);
        }
        cursor = next;
    }
    Ok(false)
}

// --- Shared stream reads ----------------------------------------------------

/// A bounded prefix of one CFB stream: at most `cap` bytes, which is all a FIB
/// or a `CurrentUserAtom` needs.
fn read_stream_prefix<R: Read + Seek>(
    container: &mut cfb::CompoundFile<R>,
    name: &str,
    cap: u64,
    what: &str,
) -> Result<Vec<u8>, MacroError> {
    if !container.exists(name) {
        return Err(refused(format!("the container has no {what}")));
    }
    let stream = container
        .open_stream(name)
        .map_err(|err| refused(format!("the {what} did not open: {err}")))?;
    let mut bytes = Vec::new();
    if stream
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(MacroError::Io)?
        == 0
    {
        return Err(refused(format!("the {what} is empty")));
    }
    Ok(bytes)
}

/// Read into `buf` until it is full or the reader ends, returning how many
/// bytes were read.
fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<usize, MacroError> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(MacroError::Io(err)),
        }
    }
    Ok(filled)
}

/// Advance `stream` past `bytes` bytes, refusing a stream that ends first.
fn skip_bytes<R: Read + Seek>(stream: &mut R, bytes: u64) -> Result<(), MacroError> {
    if bytes == 0 {
        return Ok(());
    }
    let offset =
        i64::try_from(bytes).map_err(|_| refused("a record declares an unaddressable length"))?;
    stream.seek(SeekFrom::Current(offset)).map_err(|err| {
        if err.kind() == std::io::ErrorKind::InvalidInput {
            refused(format!("a record's skip did not resolve: {err}"))
        } else {
            MacroError::Io(err)
        }
    })?;
    Ok(())
}

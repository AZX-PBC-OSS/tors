//! The container lane's ZIP work, shared by the office and ODF structure
//! readers: the decompression audit wrapper that
//! keeps the lane's user-facing refusal text, and the `Kind`-producing
//! container classification (whole-input and bounded late-directory) the format
//! sniffer calls. Container-level EOCD and inflation-audit mechanics live in
//! `crate::zip_audit`; this module is where those answers become document types
//! and messages.

use std::collections::HashSet;

use anydoc::Format;

use crate::bounded_io::read_bounded_into;
use crate::zip_audit::{
    self, BoundedPart, ZIP_CENTRAL_SIG, ZIP_EOCD_SIG, ZIP_LOCAL_HEADER_SIG, ZipAuditError,
    ZipAuditLimits, ZipPart, ZipWindow, first_eocd_zip_parts, is_ole_container,
    read_zip_part_bounded, read_zip_part_from_seekable,
};

use super::DocumentError::Convert;
use super::{DocumentError, Kind};

/// The oxide lane's decompression audit, run on every office container before
/// [`office_oxide::Document::from_reader`] sees it: refuse any ZIP container
/// that breaks [`ZipAuditLimits::DEFAULT`] (100,000 entries, 128 MiB for one
/// part, 512 MiB across all parts, and a 1,000x inflation ratio above a 16 MiB
/// floor), whether the breach shows in the declared sizes or only in the bytes
/// actually inflated.
///
/// Legacy OLE/CFB containers (`doc`/`xls`/`ppt`) are skipped here via
/// [`is_ole_container`] because `office_oxide` reads them through its own CFB
/// reader, whose sector addressing is bounded by input length. All EOCD
/// resolution and audit mechanics live in
/// [`crate::zip_audit::audit_container_with_limits`]; this wrapper maps its
/// neutral [`ZipAuditError`] variants onto the lane's user-facing refusals
/// through [`audit_refusal`].
pub(super) fn audit_oxide_container(bytes: &[u8]) -> Result<(), DocumentError> {
    if is_ole_container(bytes) {
        return Ok(());
    }
    audit_in_lane(bytes, AuditLane::Oxide)
}

/// The anydoc lane's audit, run before `anydoc::to_markdown_bytes` sees a ZIP
/// container.
///
/// Same audit, same limits, different vocabulary: anydoc's own package limits
/// are these numbers, and its `"resource limit exceeded (max_entry_count)"`
/// wording is what callers' assertions grew on before the seam audited this
/// lane, so a seam refusal keeps it. Unlike [`audit_oxide_container`], this
/// wrapper does NOT skip OLE/CFB magic: `anydoc` opens DOCX/PPTX/ODF/EPUB
/// through `zip::ZipArchive`, which tolerates a prepended CFB header. The
/// caller gates on [`Kind::is_zip_container`] and excludes only legacy OLE
/// workbooks (`Kind::Excel` with OLE magic, which `anydoc` routes to its BIFF
/// reader instead of `zip::ZipArchive`).
pub(super) fn audit_anydoc_container(bytes: &[u8]) -> Result<(), DocumentError> {
    audit_in_lane(bytes, AuditLane::Anydoc)
}

/// The ODF lane's audit, run before this crate's own `content.xml` reader sees
/// a package: the same [`ZipAuditLimits::DEFAULT`] posture as the office
/// lanes, worded in the ODF reader's own name (no office engine reads an ODF
/// package through this path).
pub(super) fn audit_odf_container(bytes: &[u8]) -> Result<(), DocumentError> {
    audit_in_lane(bytes, AuditLane::Odf)
}

fn audit_in_lane(bytes: &[u8], lane: AuditLane) -> Result<(), DocumentError> {
    zip_audit::audit_container_with_limits(bytes, &ZipAuditLimits::DEFAULT)
        .map_err(|err| audit_refusal(err, lane))
}

/// [`audit_oxide_container`] against an explicit total-inflate ceiling, every
/// other limit at its default. Production always audits under
/// [`ZipAuditLimits::DEFAULT`]; the unit tests drive fixture-scale ceilings
/// through this so the remaining-budget arithmetic runs over real containers
/// instead of 512 MiB of inflated bytes.
#[cfg(test)]
pub(super) fn audit_oxide_container_within(
    bytes: &[u8],
    ceiling: u64,
) -> Result<(), DocumentError> {
    if is_ole_container(bytes) {
        return Ok(());
    }
    zip_audit::audit_container_within(bytes, ceiling)
        .map_err(|err| audit_refusal(err, AuditLane::Oxide))
}

/// The lane vocabulary an audit refusal is worded in.
#[derive(Clone, Copy)]
enum AuditLane {
    Oxide,
    Anydoc,
    Odf,
}

impl AuditLane {
    fn name(self) -> &'static str {
        match self {
            AuditLane::Oxide => "office_oxide",
            AuditLane::Anydoc => "anydoc",
            AuditLane::Odf => "odf",
        }
    }

    /// One limit refusal. The oxide lane names its own ceiling in prose; the
    /// anydoc lane keeps that engine's pinned `resource limit exceeded
    /// ({limit})` vocabulary (its limit names are anydoc's own: these audit
    /// limits are its package limits, and its callers already assert on them).
    /// The ODF lane keeps the oxide prose under its own name.
    fn limit(self, phrase: &str, limit: &'static str, detail: String) -> String {
        match self {
            AuditLane::Oxide | AuditLane::Odf => format!("{}: {phrase}: {detail}", self.name()),
            AuditLane::Anydoc => format!("anydoc: resource limit exceeded ({limit}): {detail}"),
        }
    }
}

/// The lane's wording for an audit refusal. The exact strings are pinned on
/// both sides (the Rust tests and the payload suite's `pytest.raises` match), so
/// they live here, next to the lane that raises them, and never in the neutral
/// mechanics.
fn audit_refusal(err: ZipAuditError, lane: AuditLane) -> DocumentError {
    let lane_said = |detail: String| format!("{}: {detail}", lane.name());
    Convert(match err {
        ZipAuditError::TooManyEntries { entries, ceiling } => lane.limit(
            "entry limit exceeded",
            "max_entry_count",
            format!(
                "the container's zip directory holds {entries} entries, over this lane's \
                 {ceiling}-entry ceiling for one container"
            ),
        ),
        ZipAuditError::DeclaredPart {
            part,
            part_declared,
            ceiling,
        } => lane.limit(
            "decompression limit exceeded",
            "max_entry_bytes",
            format!(
                "part '{}' declares {part_declared} uncompressed bytes, over this lane's \
                 {ceiling}-byte ceiling for one part of a container",
                String::from_utf8_lossy(&part),
            ),
        ),
        ZipAuditError::DeclaredTotal {
            part,
            part_declared,
            declared_total,
            ceiling,
        } => lane.limit(
            "decompression limit exceeded",
            "max_total_bytes",
            format!(
                "part '{}' declares {part_declared} uncompressed bytes ({declared_total} across \
                 all parts), over this lane's {ceiling}-byte total ceiling across all parts of one \
                 container",
                String::from_utf8_lossy(&part),
            ),
        ),
        ZipAuditError::InflatedPart {
            part,
            part_inflated,
            ceiling,
        } => lane.limit(
            "decompression limit exceeded",
            "max_entry_bytes",
            format!(
                "part '{}' inflates to {part_inflated} bytes, over this lane's {ceiling}-byte \
                 ceiling for one part of a container (a declared size does not bound what a part \
                 inflates to)",
                String::from_utf8_lossy(&part),
            ),
        ),
        ZipAuditError::InflatedTotal {
            ceiling,
            declared_total,
        } => lane.limit(
            "decompression limit exceeded",
            "max_total_bytes",
            format!(
                "the container's parts inflate past this lane's {ceiling}-byte ceiling across all \
                 parts while their declared sizes sum to only {declared_total} (a declared size \
                 does not bound what a part inflates to)"
            ),
        ),
        ZipAuditError::DeclaredRatio {
            part,
            declared,
            compressed,
        } => lane.limit(
            "decompression limit exceeded",
            "max_entry_bytes",
            format!(
                "part '{}' declares {declared} uncompressed bytes from only {compressed} \
                 compressed: past the inflation ratio this lane admits above its floor",
                String::from_utf8_lossy(&part),
            ),
        ),
        ZipAuditError::InflatedRatio {
            part,
            inflated,
            consumed,
        } => lane.limit(
            "decompression limit exceeded",
            "max_entry_bytes",
            format!(
                "part '{}' inflates to {inflated} bytes from only {consumed} compressed bytes: \
                 past the inflation ratio this lane admits above its floor",
                String::from_utf8_lossy(&part),
            ),
        ),
        ZipAuditError::TruncatedPart { part } => lane_said(format!(
            "part '{}' declares a compressed span running past the end of the container: the \
             bytes the reader would inflate are not all there",
            String::from_utf8_lossy(&part),
        )),
        ZipAuditError::LocalHeaderMismatch { part, field } => lane_said(format!(
            "part '{}': the local file header's {field} disagrees with the central directory, so \
             the reader and this audit would take different bytes for the part",
            String::from_utf8_lossy(&part),
        )),
        ZipAuditError::StrongEncryption { part } => lane_said(format!(
            "part '{}' asks for strong encryption: this lane audits the bytes it inflates and \
             cannot bound encrypted ones",
            String::from_utf8_lossy(&part),
        )),
        ZipAuditError::DirectoryUnparsed { why } => lane_said(format!(
            "the container's zip directory did not parse under this lane's decompression audit: \
             {why}"
        )),
        ZipAuditError::EncryptedPart { part } => lane_said(format!(
            "part '{}' is encrypted: this lane audits the bytes it inflates and cannot bound \
             encrypted ones",
            String::from_utf8_lossy(&part),
        )),
        ZipAuditError::UnaddressableHeader { part } => lane_said(format!(
            "part '{}' names a local header this audit cannot address",
            String::from_utf8_lossy(&part),
        )),
        ZipAuditError::UnreadableLocalHeader { part } => lane_said(format!(
            "part '{}' has an unreadable local header: the audit cannot locate the bytes the \
             reader will inflate",
            String::from_utf8_lossy(&part),
        )),
        ZipAuditError::UnsupportedCompressionMethod { part, method } => lane_said(format!(
            "part '{}' names compression method {method}: this lane audits stored and deflated \
             parts only, so the container is refused before it can inflate",
            String::from_utf8_lossy(&part),
        )),
    })
}

/// Bounded ZIP format sniffer: walks the whole input's directory and
/// classifies it with [`sniff_zip_parts`].
pub(super) fn sniff_zip_bounded(bytes: &[u8]) -> Option<Kind> {
    let parts = first_eocd_zip_parts(ZipWindow::whole(bytes))?;
    sniff_zip_parts(&parts, |part, cap| read_zip_part_bounded(bytes, part, cap))
        .expect("in-memory ZIP part reads do not perform I/O")
}

/// The most of a file's tail [`sniff_late_zip_container`] materializes: room
/// for the end-of-directory record (22 bytes plus its 64 KiB comment bound) and
/// a central directory naming roughly twenty thousand entries at 46 fixed bytes
/// each. A container whose directory is larger than this is not resolved here:
/// its answer stays whatever the prefix gave, the conservative ceiling exactly
/// as before this reader existed.
pub(super) const LATE_ZIP_WINDOW_BYTES: usize = 1024 * 1024;

/// Resolve a ZIP container that a bounded prefix cannot: its central directory
/// (and with it the `mimetype`/OPC metadata that names the format) lies past
/// the sniff prefix, so the prefix has nothing but the file's extension to
/// offer, and the extension is exactly what a misleading suffix gets wrong.
///
/// Reads only the container's bounded tail window and its small package
/// metadata parts, through the same directory walk (`first_eocd_zip_parts`)
/// and classifier (`sniff_zip_parts`) the whole-input sniff uses, so there is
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
/// Callers are the read's own decisions: the capability probe (so a refused
/// row is refused before the read), the provisional ceiling (so a ZIP-backed
/// no-geometry row keeps its unmetered lane), and zero-budget conversion (so
/// capability routing still precedes the value refusal). Content beats a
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
        .expect("in-memory ZIP part reads do not perform I/O")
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
    sniff_zip_parts(&parts, |part, cap| {
        read_zip_part_from_seekable(&mut *file, len, part, cap)
    })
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
/// the late-container and seekable-reader lanes seek the file. Their reader
/// failures are the result's `Err`; malformed parts remain an unknown format.
pub(super) fn sniff_zip_parts(
    parts: &[ZipPart<'_>],
    mut read_part: impl FnMut(&ZipPart<'_>, usize) -> BoundedPart,
) -> std::io::Result<Option<Kind>> {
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
    let find_part = |name: &[u8]| parts.iter().rev().find(|part| part.name.as_ref() == name);

    if let Some(mime_part) = find_part(b"mimetype") {
        match read_part(mime_part, SNIFF_MIMETYPE_CAP) {
            BoundedPart::Ok(data) => {
                let mini = build_stored_zip(&[(b"mimetype", data.as_slice())]);
                return Ok(Format::from_bytes(&mini).map(Kind::from_anydoc));
            }
            BoundedPart::ExceedsCap => return Ok(None),
            BoundedPart::Unreadable => {}
            BoundedPart::Io(err) => return Err(err),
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
                BoundedPart::ExceedsCap => return Ok(None),
                BoundedPart::Unreadable => {}
                BoundedPart::Io(err) => return Err(err),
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
        return Ok(Some(kind));
    }

    // Rare fallback: `_rels/.rels` pointed at a non-conventional main part
    // path whose `[Content_Types].xml` was absent or generic, so anydoc needs
    // the main part's root XML element. Include only small XML parts under a
    // tight cumulative cap so a large/hostile XML part can never amplify RSS.
    if !has_rels {
        return Ok(None);
    }
    let mut fallback_total = 0usize;
    let mut fallback_count = 0usize;
    let mut seen_names: HashSet<&[u8]> = owned_entries.iter().map(|(n, _)| *n).collect();
    for part in parts.iter().rev() {
        if fallback_count >= SNIFF_FALLBACK_MAX_PARTS || fallback_total >= SNIFF_FALLBACK_TOTAL_CAP
        {
            break;
        }
        let name: &[u8] = part.name.as_ref();
        if name.len() > u16::MAX as usize
            || !seen_names.insert(name)
            || name.len() < 4
            || !name[name.len() - 4..].eq_ignore_ascii_case(b".xml")
        {
            continue;
        }
        let remaining = SNIFF_FALLBACK_TOTAL_CAP.saturating_sub(fallback_total);
        let cap = SNIFF_FALLBACK_PART_CAP.min(remaining);
        match read_part(part, cap) {
            BoundedPart::Ok(data) => {
                fallback_total += data.len();
                fallback_count += 1;
                owned_entries.push((name, data));
            }
            BoundedPart::Io(err) => return Err(err),
            BoundedPart::ExceedsCap | BoundedPart::Unreadable => {}
        }
    }
    if fallback_count == 0 {
        return Ok(None);
    }
    // Drop zero-byte placeholders for any conventional path whose real bounded
    // XML body was added above so the real entry wins cleanly.
    presence_entries.retain(|path| !owned_entries.iter().any(|(name, _)| name == path));
    Ok(build_and_sniff(&owned_entries, &presence_entries))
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

/// Strip any leading path separators (either slash direction) from a ZIP
/// member path.
pub(super) fn trim_leading_path_separators(mut name: &[u8]) -> &[u8] {
    while let Some((first, rest)) = name.split_first() {
        if *first == b'/' || *first == b'\\' {
            name = rest;
        } else {
            break;
        }
    }
    name
}

/// Whether `name` is exactly `wanted`, comparing ASCII case-insensitively with
/// `\` read as `/`. `wanted` is lowercased ASCII.
pub(super) fn path_equals(name: &[u8], wanted: &[u8]) -> bool {
    name.len() == wanted.len() && path_segment_matches(name, wanted)
}

/// Whether `name` opens with `prefix`, under the same comparison.
pub(super) fn path_starts_with(name: &[u8], prefix: &[u8]) -> bool {
    name.len() >= prefix.len() && path_segment_matches(&name[..prefix.len()], prefix)
}

/// Byte-wise comparison of two equal-length path prefixes: ASCII case folded,
/// with `\` and `/` the same separator.
pub(super) fn path_segment_matches(name: &[u8], wanted: &[u8]) -> bool {
    name.iter().zip(wanted).all(|(&byte, &wanted)| {
        let folded = if byte == b'\\' {
            b'/'
        } else {
            byte.to_ascii_lowercase()
        };
        folded == wanted
    })
}

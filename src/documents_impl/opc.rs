//! Strict ECMA-376 Part 2 OPC package metadata for the OOXML image lane:
//! normalized member indexing with collision and traversal refusal,
//! `[Content_Types].xml` parsing, `.rels` parsing with duplicate-id refusal,
//! and strict lexical relationship-target resolution.
//!
//! Everything here streams through [`CheckedXml`] and the hardened selected
//! part readers in [`crate::zip_audit`]; no unreferenced archive entry is ever
//! opened or inflated.

use std::collections::HashMap;
use std::io::{Read, Seek};

use quick_xml::XmlVersion;

use crate::zip_audit::{
    CheckedPartError, CheckedPartErrorReason, CheckedPartOutcome, CheckedPartRead, ZipAuditLimits,
    ZipPart, read_zip_part_bounded_checked, read_zip_part_from_seekable_checked,
};

use super::DocumentError;
use super::xml::{CheckedXml, MAX_PLACEMENT_XML_DEPTH, XmlEvent};

pub(super) const CONTENT_TYPES_CAP: usize = 2 * 1024 * 1024;
pub(super) const RELS_CAP: usize = 512 * 1024;
pub(super) const PLACEMENT_XML_CAP: usize = 64 * 1024 * 1024;
pub(super) const CUMULATIVE_READ_CAP: u64 = 512 * 1024 * 1024;

const STANDARD_RELATIONSHIP_PREFIXES: [&str; 2] = [
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/",
];

/// One source of selected-part reads: the whole input slice, or the seekable
/// reader a path-based call opened.
pub(super) trait PartSource {
    fn read_part(
        &mut self,
        part: &ZipPart<'_>,
        cap: usize,
    ) -> Result<CheckedPartRead, CheckedPartError>;
}

pub(super) struct MemoryPartSource<'a> {
    pub(super) bytes: &'a [u8],
}

impl PartSource for MemoryPartSource<'_> {
    fn read_part(
        &mut self,
        part: &ZipPart<'_>,
        cap: usize,
    ) -> Result<CheckedPartRead, CheckedPartError> {
        read_zip_part_bounded_checked(self.bytes, part, cap, &ZipAuditLimits::DEFAULT)
    }
}

pub(super) struct SeekablePartSource<'a, R> {
    pub(super) reader: &'a mut R,
    pub(super) len: u64,
}

impl<R: Read + Seek> PartSource for SeekablePartSource<'_, R> {
    fn read_part(
        &mut self,
        part: &ZipPart<'_>,
        cap: usize,
    ) -> Result<CheckedPartRead, CheckedPartError> {
        read_zip_part_from_seekable_checked(
            self.reader,
            self.len,
            part,
            cap,
            &ZipAuditLimits::DEFAULT,
        )
    }
}

/// A selected-part reader that charges every produced byte against the
/// call-wide cumulative inflated-byte backstop.
pub(super) struct PackageReader<S> {
    source: S,
    produced: u64,
    cumulative_cap: u64,
}

impl<S: PartSource> PackageReader<S> {
    pub(super) fn new(source: S) -> Self {
        Self {
            source,
            produced: 0,
            cumulative_cap: CUMULATIVE_READ_CAP,
        }
    }

    #[cfg(test)]
    pub(super) fn with_cumulative_cap(source: S, cap: u64) -> Self {
        Self {
            source,
            produced: 0,
            cumulative_cap: cap,
        }
    }

    pub(super) fn read_part(
        &mut self,
        part: &ZipPart<'_>,
        cap: usize,
    ) -> Result<CheckedPartRead, DocumentError> {
        let read = self.source.read_part(part, cap).map_err(checked_error)?;
        let charge = match &read.outcome {
            // A stored part over cap returned its verified span without copying
            // any payload bytes, so it produced no bytes for the backstop.
            CheckedPartOutcome::ExceedsCap {
                stored_span_len: Some(_),
            } => 0,
            _ => read.produced,
        };
        self.produced = self.produced.saturating_add(charge);
        if self.produced > self.cumulative_cap {
            return Err(DocumentError::Convert(format!(
                "document_images: selected OOXML part reads produced {} bytes, past the \
                 {}-byte cumulative backstop",
                self.produced, self.cumulative_cap
            )));
        }
        Ok(read)
    }

    pub(super) fn read_xml(
        &mut self,
        part: &ZipPart<'_>,
        cap: usize,
        what: &str,
    ) -> Result<Vec<u8>, DocumentError> {
        match self.read_part(part, cap)?.outcome {
            CheckedPartOutcome::Complete(bytes) => Ok(bytes),
            CheckedPartOutcome::ExceedsCap { .. } => Err(DocumentError::Convert(format!(
                "document_images: {what} part '{}' exceeds the {cap}-byte per-part cap",
                String::from_utf8_lossy(part.name.as_ref())
            ))),
        }
    }
}

fn checked_error(err: CheckedPartError) -> DocumentError {
    let CheckedPartError { reason, produced } = err;
    match reason {
        CheckedPartErrorReason::Io(io) => DocumentError::Io(io),
        reason if produced > 0 => DocumentError::Convert(format!(
            "document_images: {reason} ({produced} bytes produced)"
        )),
        reason => DocumentError::Convert(format!("document_images: {reason}")),
    }
}

/// The strict package directory index: canonical normalized member names
/// aligned 1:1 with the archive's `ZipPart` slice (`None` for skipped
/// directory-only items) plus their case-folded lookup map.
pub(super) struct OpcIndex {
    canonical: Vec<Option<String>>,
    by_key: HashMap<String, usize>,
}

impl OpcIndex {
    pub(super) fn build(parts: &[ZipPart<'_>]) -> Result<Self, DocumentError> {
        let mut canonical: Vec<Option<String>> = Vec::with_capacity(parts.len());
        let mut by_key: HashMap<String, usize> = HashMap::with_capacity(parts.len());
        for (part_index, part) in parts.iter().enumerate() {
            let Some(name) = normalize_member_name(part)? else {
                canonical.push(None);
                continue;
            };
            let key = name.to_ascii_lowercase();
            if let Some(&existing) = by_key.get(&key) {
                let existing_name = canonical[existing].as_deref().unwrap_or("");
                return Err(DocumentError::Convert(format!(
                    "document_images: package contains an OPC part-name duplicate or collision: \
                     '{existing_name}' and '{name}'"
                )));
            }
            by_key.insert(key, part_index);
            canonical.push(Some(name));
        }
        Ok(Self { canonical, by_key })
    }

    pub(super) fn find(&self, normalized_target: &str) -> Option<usize> {
        self.by_key
            .get(&normalized_target.to_ascii_lowercase())
            .copied()
    }

    pub(super) fn name(&self, index: usize) -> &str {
        self.canonical[index]
            .as_deref()
            .expect("indexed OPC part has a canonical name")
    }
}

fn normalize_member_name(part: &ZipPart<'_>) -> Result<Option<String>, DocumentError> {
    let text = std::str::from_utf8(part.name.as_ref()).map_err(|_| {
        DocumentError::Convert("document_images: package member name is not valid UTF-8".into())
    })?;
    let slash_normalized = if text.contains('\\') {
        text.replace('\\', "/")
    } else {
        text.to_string()
    };
    let trimmed = slash_normalized.trim_start_matches('/');
    if let Some(dir) = trimmed.strip_suffix('/') {
        // ZIP directory items (e.g. `_rels/`, `word/`, `word/media/`) emitted
        // by standard archive tools are not OPC parts: validate the directory
        // path and require a zero-length payload, then skip them.
        validate_part_name_text(dir, "package member name")?;
        if part.uncompressed_size != 0 {
            return Err(DocumentError::Convert(format!(
                "document_images: malformed package member name '{trimmed}'"
            )));
        }
        return Ok(None);
    }
    validate_part_name_text(trimmed, "package member name")?;
    Ok(Some(trimmed.to_string()))
}

fn validate_part_name_text(name: &str, what: &str) -> Result<(), DocumentError> {
    if name.is_empty() {
        return Err(DocumentError::Convert(format!(
            "document_images: malformed {what}: empty part name"
        )));
    }
    if name
        .chars()
        .any(|ch| ch == '\0' || ch == '\\' || ch.is_ascii_control() || matches!(ch, '?' | '#'))
    {
        return Err(DocumentError::Convert(format!(
            "document_images: malformed {what} '{name}'"
        )));
    }
    for segment in name.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(DocumentError::Convert(format!(
                "document_images: malformed {what} '{name}'"
            )));
        }
        if is_interleaved_piece_segment(segment) {
            return Err(DocumentError::Convert(format!(
                "document_images: interleaved OPC piece path '{name}' is not supported"
            )));
        }
    }
    Ok(())
}

fn is_interleaved_piece_segment(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    if lower.ends_with(".last.piece") {
        return true;
    }
    let Some(stem) = lower.strip_suffix(".piece") else {
        return false;
    };
    let Some(inner) = stem
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    else {
        return false;
    };
    !inner.is_empty() && inner.bytes().all(|byte| byte.is_ascii_digit())
}

/// The parsed `[Content_Types].xml` lookup table.
pub(super) struct OpcContentTypes {
    defaults: HashMap<String, String>,
    overrides: HashMap<String, String>,
}

impl OpcContentTypes {
    pub(super) fn parse(xml: &[u8]) -> Result<Self, DocumentError> {
        let mut defaults = HashMap::new();
        let mut overrides = HashMap::new();
        let mut checked = CheckedXml::new(xml, Some(MAX_PLACEMENT_XML_DEPTH));
        let mut root_seen = false;
        loop {
            let depth = checked.depth();
            let Some(event) = checked.next_event().map_err(|err| {
                DocumentError::Convert(format!("document_images: [Content_Types].xml {err}"))
            })?
            else {
                break;
            };
            match event {
                XmlEvent::Start(element) | XmlEvent::Empty(element) => {
                    let local = element.local();
                    if depth == 0 {
                        if local != "Types" {
                            return Err(DocumentError::Convert(format!(
                                "document_images: [Content_Types].xml root is '{local}', not 'Types'"
                            )));
                        }
                        root_seen = true;
                        continue;
                    }
                    if depth != 1 {
                        return Err(DocumentError::Convert(
                            "document_images: [Content_Types].xml has nested entries".into(),
                        ));
                    }
                    let is_default = local == "Default";
                    let is_override = local == "Override";
                    if !is_default && !is_override {
                        return Err(DocumentError::Convert(format!(
                            "document_images: [Content_Types].xml carries unexpected element '{local}'"
                        )));
                    }
                    let mut extension = None;
                    let mut part_name = None;
                    let mut content_type = None;
                    for attribute in element.start.attributes() {
                        let attribute = attribute.map_err(|err| {
                            DocumentError::Convert(format!(
                                "document_images: [Content_Types].xml attribute did not parse: {err}"
                            ))
                        })?;
                        let attr_name = attribute.key.local_name();
                        let attr_name = attr_name.as_ref();
                        let wanted = if is_default && attr_name.eq_ignore_ascii_case("Extension") {
                            Some(&mut extension)
                        } else if is_override && attr_name.eq_ignore_ascii_case("PartName") {
                            Some(&mut part_name)
                        } else if attr_name.eq_ignore_ascii_case("ContentType") {
                            Some(&mut content_type)
                        } else {
                            None
                        };
                        if let Some(slot) = wanted {
                            let value = attribute
                                .normalized_value(XmlVersion::Implicit1_0)
                                .map_err(|err| {
                                    DocumentError::Convert(format!(
                                        "document_images: [Content_Types].xml attribute value did \
                                         not unescape: {err}"
                                    ))
                                })?;
                            *slot = Some(value.into_owned());
                        }
                    }
                    let content_type = content_type
                        .map(|value| value.trim().to_string())
                        .filter(|value| !value.is_empty())
                        .ok_or_else(|| {
                            DocumentError::Convert(
                                "document_images: [Content_Types].xml entry is missing ContentType"
                                    .into(),
                            )
                        })?;
                    if is_default {
                        let extension = extension
                            .map(|value| value.trim().to_ascii_lowercase())
                            .filter(|value| !value.is_empty())
                            .ok_or_else(|| {
                                DocumentError::Convert(
                                    "document_images: [Content_Types].xml Default is missing \
                                     Extension"
                                        .into(),
                                )
                            })?;
                        if defaults.contains_key(&extension) {
                            return Err(DocumentError::Convert(format!(
                                "document_images: [Content_Types].xml declares duplicate Default \
                                 extension '{extension}'"
                            )));
                        }
                        defaults.insert(extension, content_type);
                    } else {
                        let raw = part_name.filter(|value| !value.is_empty()).ok_or_else(|| {
                            DocumentError::Convert(
                                "document_images: [Content_Types].xml Override is missing \
                                 PartName"
                                    .into(),
                            )
                        })?;
                        let normalized = raw.trim_start_matches('/').to_string();
                        validate_part_name_text(&normalized, "content-type part name")?;
                        let key = normalized.to_ascii_lowercase();
                        if overrides.contains_key(&key) {
                            return Err(DocumentError::Convert(format!(
                                "document_images: [Content_Types].xml declares duplicate Override \
                                 part '{normalized}'"
                            )));
                        }
                        overrides.insert(key, content_type);
                    }
                }
                XmlEvent::Text(text) if !text.trim().is_empty() => {
                    return Err(DocumentError::Convert(
                        "document_images: [Content_Types].xml carries text outside its entries"
                            .into(),
                    ));
                }
                XmlEvent::End(_) | XmlEvent::Text(_) => {}
            }
        }
        if !root_seen {
            return Err(DocumentError::Convert(
                "document_images: [Content_Types].xml has no root".into(),
            ));
        }
        Ok(Self {
            defaults,
            overrides,
        })
    }

    pub(super) fn lookup(&self, part_name: &str) -> Option<&str> {
        let key = part_name.trim_start_matches('/').to_ascii_lowercase();
        if let Some(value) = self.overrides.get(&key) {
            return Some(value.as_str());
        }
        let last = part_name.rsplit('/').next()?;
        let extension = last.rsplit_once('.')?.1.to_ascii_lowercase();
        self.defaults.get(&extension).map(String::as_str)
    }

    pub(super) fn declares_audio_or_video(&self, part_name: &str) -> bool {
        let Some(declared) = self.lookup(part_name) else {
            return false;
        };
        let essence = declared
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        essence.starts_with("audio/") || essence.starts_with("video/")
    }
}

/// One parsed relationship entry. External targets carry `target: None` and
/// are never resolved or fetched.
pub(super) struct OpcRelationship {
    pub(super) rel_type: String,
    pub(super) target: Option<String>,
}

pub(super) struct OpcRels {
    pub(super) entries: Vec<OpcRelationship>,
    by_id: HashMap<String, usize>,
}

impl OpcRels {
    pub(super) fn empty() -> Self {
        Self {
            entries: Vec::new(),
            by_id: HashMap::new(),
        }
    }

    pub(super) fn get(&self, id: &str) -> Option<&OpcRelationship> {
        self.by_id.get(id).map(|&index| &self.entries[index])
    }

    pub(super) fn parse(xml: &[u8], source_part: Option<&str>) -> Result<Self, DocumentError> {
        let mut entries = Vec::new();
        let mut by_id = HashMap::new();
        let mut checked = CheckedXml::new(xml, Some(MAX_PLACEMENT_XML_DEPTH));
        let mut root_seen = false;
        loop {
            let depth = checked.depth();
            let Some(event) = checked.next_event().map_err(|err| {
                DocumentError::Convert(format!("document_images: relationship part {err}"))
            })?
            else {
                break;
            };
            match event {
                XmlEvent::Start(element) | XmlEvent::Empty(element) => {
                    let local = element.local();
                    if depth == 0 {
                        if local != "Relationships" {
                            return Err(DocumentError::Convert(format!(
                                "document_images: relationship part root is '{local}', not \
                                 'Relationships'"
                            )));
                        }
                        root_seen = true;
                        continue;
                    }
                    if depth != 1 {
                        return Err(DocumentError::Convert(
                            "document_images: relationship part has nested entries".into(),
                        ));
                    }
                    if local != "Relationship" {
                        return Err(DocumentError::Convert(format!(
                            "document_images: relationship part carries unexpected element '{local}'"
                        )));
                    }
                    let mut id = None;
                    let mut rel_type = None;
                    let mut target = None;
                    let mut target_mode = None;
                    for attribute in element.start.attributes() {
                        let attribute = attribute.map_err(|err| {
                            DocumentError::Convert(format!(
                                "document_images: relationship attribute did not parse: {err}"
                            ))
                        })?;
                        let attr_name = attribute.key.local_name();
                        let attr_name = attr_name.as_ref();
                        let slot = if attr_name.eq_ignore_ascii_case("Id") {
                            Some(&mut id)
                        } else if attr_name.eq_ignore_ascii_case("Type") {
                            Some(&mut rel_type)
                        } else if attr_name.eq_ignore_ascii_case("Target") {
                            Some(&mut target)
                        } else if attr_name.eq_ignore_ascii_case("TargetMode") {
                            Some(&mut target_mode)
                        } else {
                            None
                        };
                        if let Some(slot) = slot {
                            let value = attribute
                                .normalized_value(XmlVersion::Implicit1_0)
                                .map_err(|err| {
                                    DocumentError::Convert(format!(
                                        "document_images: relationship attribute value did not \
                                         unescape: {err}"
                                    ))
                                })?;
                            *slot = Some(value.into_owned());
                        }
                    }
                    let id = id.filter(|value| !value.is_empty()).ok_or_else(|| {
                        DocumentError::Convert("document_images: relationship is missing Id".into())
                    })?;
                    let rel_type = rel_type.filter(|value| !value.is_empty()).ok_or_else(|| {
                        DocumentError::Convert(format!(
                            "document_images: relationship '{id}' is missing Type"
                        ))
                    })?;
                    let raw_target = target.filter(|value| !value.is_empty()).ok_or_else(|| {
                        DocumentError::Convert(format!(
                            "document_images: relationship '{id}' is missing Target"
                        ))
                    })?;
                    let external = match target_mode.as_deref() {
                        None | Some("Internal") => false,
                        Some("External") => true,
                        Some(other) => {
                            return Err(DocumentError::Convert(format!(
                                "document_images: relationship '{id}' has invalid TargetMode \
                                 '{other}'"
                            )));
                        }
                    };
                    let resolved = if external {
                        None
                    } else {
                        Some(resolve_relationship_target(source_part, &raw_target)?)
                    };
                    if by_id.contains_key(&id) {
                        return Err(DocumentError::Convert(format!(
                            "document_images: relationship part declares duplicate Id '{id}'"
                        )));
                    }
                    let index = entries.len();
                    by_id.insert(id.clone(), index);
                    entries.push(OpcRelationship {
                        rel_type,
                        target: resolved,
                    });
                }
                XmlEvent::Text(text) if !text.trim().is_empty() => {
                    return Err(DocumentError::Convert(
                        "document_images: relationship part carries text outside its entries"
                            .into(),
                    ));
                }
                XmlEvent::End(_) | XmlEvent::Text(_) => {}
            }
        }
        if !root_seen {
            return Err(DocumentError::Convert(
                "document_images: relationship part has no root".into(),
            ));
        }
        Ok(Self { entries, by_id })
    }
}

fn is_standard_relationship_type(rel_type: &str, tail: &str) -> bool {
    STANDARD_RELATIONSHIP_PREFIXES.iter().any(|prefix| {
        rel_type
            .strip_prefix(prefix)
            .is_some_and(|rest| rest == tail)
    })
}

/// Whether `rel_type` names an Office document main-part relationship.
pub(super) fn is_office_document_type(rel_type: &str) -> bool {
    is_standard_relationship_type(rel_type, "officeDocument")
}

/// Whether `rel_type` names an embedded image relationship.
pub(super) fn is_image_relationship_type(rel_type: &str) -> bool {
    is_standard_relationship_type(rel_type, "image")
}

/// Whether `rel_type` names a presentation slide relationship.
pub(super) fn is_slide_relationship_type(rel_type: &str) -> bool {
    is_standard_relationship_type(rel_type, "slide")
}

/// Whether `rel_type` names a spreadsheet worksheet relationship.
pub(super) fn is_worksheet_relationship_type(rel_type: &str) -> bool {
    is_standard_relationship_type(rel_type, "worksheet")
}

/// Whether `rel_type` names a spreadsheet drawing relationship.
pub(super) fn is_drawing_relationship_type(rel_type: &str) -> bool {
    is_standard_relationship_type(rel_type, "drawing")
}

/// Whether `rel_type` names a known audio or video relationship; those targets
/// are skipped before opening or inflating them.
pub(super) fn is_audio_or_video_relationship_type(rel_type: &str) -> bool {
    let tail = rel_type.rsplit('/').next().unwrap_or("");
    tail.eq_ignore_ascii_case("audio") || tail.eq_ignore_ascii_case("video")
}

/// The `.rels` part path for `part_name`, or `_rels/.rels` for the package
/// root when `part_name` is `None`.
pub(super) fn rels_path_for(part_name: Option<&str>) -> String {
    let Some(part) = part_name else {
        return "_rels/.rels".to_string();
    };
    match part.rsplit_once('/') {
        Some((dir, file)) => format!("{dir}/_rels/{file}.rels"),
        None => format!("_rels/{part}.rels"),
    }
}

/// Strictly resolve an internal OPC relationship target relative to its source
/// part directory.
pub(super) fn resolve_relationship_target(
    source_part: Option<&str>,
    target: &str,
) -> Result<String, DocumentError> {
    if target.is_empty() {
        return Err(DocumentError::Convert(
            "document_images: relationship target is empty".into(),
        ));
    }
    if target.contains('\\') {
        return Err(DocumentError::Convert(
            "document_images: relationship target contains a backslash".into(),
        ));
    }
    if target.contains('?') || target.contains('#') {
        return Err(DocumentError::Convert(
            "document_images: relationship target carries a query or fragment suffix".into(),
        ));
    }
    let bytes = target.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            if at + 2 >= bytes.len() {
                return Err(DocumentError::Convert(
                    "document_images: relationship target has an invalid percent escape".into(),
                ));
            }
            let Some(high) = hex_value(bytes[at + 1]) else {
                return Err(DocumentError::Convert(
                    "document_images: relationship target has an invalid percent escape".into(),
                ));
            };
            let Some(low) = hex_value(bytes[at + 2]) else {
                return Err(DocumentError::Convert(
                    "document_images: relationship target has an invalid percent escape".into(),
                ));
            };
            let byte = (high << 4) | low;
            if byte == b'/' || byte == b'\\' {
                return Err(DocumentError::Convert(
                    "document_images: relationship target has an encoded slash or backslash \
                     separator"
                        .into(),
                ));
            }
            decoded.push(byte);
            at += 3;
        } else {
            decoded.push(bytes[at]);
            at += 1;
        }
    }
    let decoded = String::from_utf8(decoded).map_err(|_| {
        DocumentError::Convert(
            "document_images: relationship target percent-decodes to invalid UTF-8".into(),
        )
    })?;
    if decoded.contains('?') || decoded.contains('#') {
        return Err(DocumentError::Convert(
            "document_images: relationship target carries a query or fragment suffix".into(),
        ));
    }
    if decoded.contains('\\') {
        return Err(DocumentError::Convert(
            "document_images: relationship target contains a forbidden path character".into(),
        ));
    }
    if decoded
        .chars()
        .any(|ch| ch == '\0' || ch.is_ascii_control())
    {
        return Err(DocumentError::Convert(
            "document_images: relationship target contains a control character".into(),
        ));
    }
    let (absolute, remainder) = match decoded.strip_prefix('/') {
        Some(rest) => {
            if rest.starts_with('/') {
                return Err(DocumentError::Convert(
                    "document_images: relationship target has an empty segment".into(),
                ));
            }
            (true, rest)
        }
        None => (false, decoded.as_str()),
    };
    let mut segments: Vec<String> = Vec::new();
    if !absolute
        && let Some(source) = source_part
        && let Some((dir, _)) = source.rsplit_once('/')
    {
        segments.extend(dir.split('/').map(str::to_string));
    }
    for segment in remainder.split('/') {
        match segment {
            "" => {
                return Err(DocumentError::Convert(
                    "document_images: relationship target has an empty segment".into(),
                ));
            }
            "." => {}
            ".." => {
                if segments.pop().is_none() {
                    return Err(DocumentError::Convert(
                        "document_images: relationship target escapes the package root".into(),
                    ));
                }
            }
            other => segments.push(other.to_string()),
        }
    }
    if segments.is_empty() {
        return Err(DocumentError::Convert(
            "document_images: relationship target names no part".into(),
        ));
    }
    let resolved = segments.join("/");
    validate_part_name_text(&resolved, "relationship target")?;
    Ok(resolved)
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub(super) fn load_content_types<S: PartSource>(
    reader: &mut PackageReader<S>,
    parts: &[ZipPart<'_>],
    index: &OpcIndex,
) -> Result<OpcContentTypes, DocumentError> {
    let index_in_package = index.find("[Content_Types].xml").ok_or_else(|| {
        DocumentError::Convert(
            "document_images: required [Content_Types].xml part is missing".into(),
        )
    })?;
    let xml = reader.read_xml(
        &parts[index_in_package],
        CONTENT_TYPES_CAP,
        "[Content_Types].xml",
    )?;
    OpcContentTypes::parse(&xml)
}

pub(super) fn load_rels<S: PartSource>(
    reader: &mut PackageReader<S>,
    parts: &[ZipPart<'_>],
    index: &OpcIndex,
    source_part: Option<&str>,
) -> Result<Option<OpcRels>, DocumentError> {
    let path = rels_path_for(source_part);
    let Some(index_in_package) = index.find(&path) else {
        return Ok(None);
    };
    let xml = reader.read_xml(&parts[index_in_package], RELS_CAP, "relationship")?;
    OpcRels::parse(&xml, source_part).map(Some)
}

/// Resolve the package's `officeDocument` relationship to its canonical member
/// index in the archive.
pub(super) fn resolve_office_document(
    rels: &OpcRels,
    index: &OpcIndex,
) -> Result<usize, DocumentError> {
    let mut found = None;
    for rel in &rels.entries {
        if !is_office_document_type(&rel.rel_type) {
            continue;
        }
        let Some(target) = rel.target.as_deref() else {
            continue;
        };
        let part = index.find(target).ok_or_else(|| {
            DocumentError::Convert(format!(
                "document_images: officeDocument relationship target '{target}' is missing from \
                 the package"
            ))
        })?;
        if found.is_some() {
            return Err(DocumentError::Convert(
                "document_images: package declares more than one internal officeDocument \
                 relationship"
                    .into(),
            ));
        }
        found = Some(part);
    }
    found.ok_or_else(|| {
        DocumentError::Convert(
            "document_images: package declares no internal officeDocument relationship".into(),
        )
    })
}

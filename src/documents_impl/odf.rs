//! The ODF structure reader: a zero-DOM streaming `quick-xml` walk over the
//! package's `content.xml`, turned into the three thin format payloads
//! (`OdtStructure`, `OdsStructure`, `OdpStructure`) that share the ODF leaf
//! types.
//!
//! There is no ODF engine in the tree that exposes a parse tree, so this module
//! is the reader: it inflates exactly the required `content.xml` part (128 MiB
//! cap) and the optional `META-INF/manifest.xml` (2 MiB cap) through the same
//! audited ZIP reader the office lanes use, and never touches `styles.xml`,
//! media parts, or a URL. The XML walk refuses a document type declaration, an
//! entity only a DTD could resolve, element nesting past [`MAX_XML_DEPTH`],
//! more than [`MAX_XML_EVENTS`] events, and a body element that disagrees with
//! the resolved format; every materialized object and its emitted text is
//! charged against the shared [`StructureBudget`].
//!
//! The LibreOffice sheet-filler shape is handled explicitly: a trailing run of
//! empty repeated cells or rows never spends the budget and never grows the
//! grid extent, while a non-empty repeated cell or row expands one emitted
//! entry at a time and stops at the shared caps.

use std::borrow::Cow;

use quick_xml::Reader;
use quick_xml::XmlVersion;
use quick_xml::events::{BytesStart, Event};

use crate::zip_audit::{
    BoundedPart, ZipAuditLimits, ZipWindow, first_eocd_zip_parts, read_zip_part_bounded,
};

use super::DocumentError::Convert;
use super::budget::{
    Admission, DEFAULT_STRUCTURE_FIELD_CHARS, MAX_UNREADABLE_PARTS, StructureBudget, cap_field,
    cap_text,
};
use super::macros::ODF_MANIFEST_CAP;
use super::types::DEFAULT_XLSX_CELL_CHARS;
use super::xml::resolve_without_a_dtd;
use super::zip::audit_odf_container;
use super::{
    DocumentError, Kind, OdfBlock, OdfCell, OdfImage, OdfLink, OdfScalar, OdfTable, OdpSlide,
    OdpStructure, OdsStructure, OdtStructure, StructurePayload,
};

/// The most one `content.xml` part may occupy, derived from the container
/// audit's single per-part ceiling.
pub(super) const ODF_CONTENT_CAP: usize = ZipAuditLimits::DEFAULT.max_part_bytes as usize;

/// The deepest element nesting the walk admits. A legitimate ODF body stays
/// far under it; deeper input is shaped to exhaust the stack.
pub(super) const MAX_XML_DEPTH: usize = 256;

/// The most XML events the walk reads from one part: text, CDATA, entity
/// references, and comments included. Bounds the CPU and allocation one
/// hostile part can demand.
pub(super) const MAX_XML_EVENTS: usize = 2_000_000;

/// Byte ceiling for reading metadata-only text elements (`svg:title`,
/// `svg:desc`): `DEFAULT_STRUCTURE_FIELD_CHARS` four-byte UTF-8 scalars plus
/// one extra scalar so exact cap-overflow detection works without ever
/// allocating up to the 64 MiB prose budget.
const FIELD_TEXT_READ_LIMIT: usize = DEFAULT_STRUCTURE_FIELD_CHARS * 4 + 4;

/// The largest grid extent (both rows and columns) a table reports (matching
/// Excel's maximum row count), so a hostile repeat count cannot size a
/// downstream allocation.
const MAX_TABLE_EXTENT: usize = 1_048_576;

/// The required main part and the optional metadata part.
const CONTENT_PART: &[u8] = b"content.xml";
const MANIFEST_NAME: &str = "META-INF/manifest.xml";

/// One `document_structure` call's ODF payload, read from the package's
/// `content.xml`.
pub(super) fn structure_odf(
    bytes: &[u8],
    kind: Kind,
    max_cell_chars: Option<usize>,
) -> Result<StructurePayload, DocumentError> {
    structure_odf_with_budget(bytes, kind, max_cell_chars, StructureBudget::new())
}

/// [`structure_odf`] against an explicit budget: the unit tests drive
/// fixture-scale ceilings so the repeat and space-run arithmetic runs over real
/// documents instead of 200,000 entries and 64 MiB of text.
pub(super) fn structure_odf_with_budget(
    bytes: &[u8],
    kind: Kind,
    max_cell_chars: Option<usize>,
    budget: StructureBudget,
) -> Result<StructurePayload, DocumentError> {
    let (content, manifest_loss) = read_package(bytes)?;
    let cell_cap = if kind == Kind::Ods {
        CellCap::CellChars(max_cell_chars.unwrap_or(DEFAULT_XLSX_CELL_CHARS))
    } else {
        CellCap::Field
    };
    build_payload(&content, kind, cell_cap, manifest_loss, budget)
}

/// One ODF package's bounded parts: the required plaintext `content.xml` and
/// the corrupt-manifest diagnostic, which is recorded only once the content
/// parsed cleanly.
fn read_package(bytes: &[u8]) -> Result<(Vec<u8>, Option<String>), DocumentError> {
    audit_odf_container(bytes)?;
    let parts = first_eocd_zip_parts(ZipWindow::whole(bytes)).ok_or_else(|| {
        odf_refusal("the container's zip directory did not parse under the decompression audit")
    })?;
    let find = |name: &[u8]| parts.iter().rev().find(|part| part.name.as_ref() == name);
    let content_part = find(CONTENT_PART).ok_or_else(|| {
        odf_refusal("the container carries no content.xml part, so it has no document body")
    })?;
    let content = match read_zip_part_bounded(bytes, content_part, ODF_CONTENT_CAP) {
        BoundedPart::Ok(bytes) => bytes,
        BoundedPart::ExceedsCap => {
            return Err(odf_refusal(format!(
                "content.xml exceeds the {} MiB per-part ceiling this reader admits",
                ODF_CONTENT_CAP / (1024 * 1024)
            )));
        }
        BoundedPart::Unreadable => {
            return Err(odf_refusal(
                "content.xml could not be read: its declared span is not all there, or its \
                 compression method is not stored/deflated",
            ));
        }
        BoundedPart::Io(err) => return Err(Convert(format!("odf: content.xml: {err}"))),
    };
    let manifest_loss = match find(MANIFEST_NAME.as_bytes()) {
        None => None,
        Some(part) => match read_zip_part_bounded(bytes, part, ODF_MANIFEST_CAP) {
            BoundedPart::Ok(manifest) => inspect_manifest(&manifest)?,
            BoundedPart::ExceedsCap => {
                Some("the part exceeds the 2 MiB manifest ceiling".to_string())
            }
            BoundedPart::Unreadable => {
                Some("the part could not be read: its declared span is not all there".to_string())
            }
            BoundedPart::Io(err) => Some(format!("the part could not be read: {err}")),
        },
    };
    Ok((
        content,
        manifest_loss.map(|reason| format!("{MANIFEST_NAME}: {reason}")),
    ))
}

/// Walk a readable `META-INF/manifest.xml` (within the 2 MiB manifest cap)
/// looking for `<manifest:encryption-data>`.
///
/// An encryption declaration in a readable manifest is a fail-closed refusal
/// (`Err`), not a loss: the plaintext structure does not exist. A manifest
/// that fails to parse becomes a reported loss (`Some(reason)`), never a
/// silent pass. An over-cap (> 2 MiB) or unreadable manifest is recorded in
/// `unreadable_parts` by [`read_package`] without inspecting its declarations
/// when plaintext `content.xml` parses cleanly.
fn inspect_manifest(xml: &[u8]) -> Result<Option<String>, DocumentError> {
    let xml = strip_bom(xml);
    let mut src = XmlSource::new(xml);
    loop {
        match src.step(|element| {
            if element.local_name().into_inner().as_bytes() == b"encryption-data" {
                return Err(encryption_refusal());
            }
            Ok(())
        }) {
            Ok(XmlToken::Eof) => return Ok(None),
            Ok(_) => {}
            Err(XmlStepError::Hook(err)) => return Err(err),
            Err(XmlStepError::Xml(reason)) => return Ok(Some(format!("its XML {reason}"))),
        }
    }
}

fn encryption_refusal() -> DocumentError {
    odf_refusal(
        "the manifest declares manifest:encryption-data, so the document is encrypted and its \
         plaintext structure is not available",
    )
}

/// Build the format payload from the parsed `content.xml`.
fn build_payload(
    content: &[u8],
    kind: Kind,
    cell_cap: CellCap,
    manifest_loss: Option<String>,
    budget: StructureBudget,
) -> Result<StructurePayload, DocumentError> {
    std::str::from_utf8(content)
        .map_err(|err| odf_refusal(format!("the content.xml is not UTF-8: {err}")))?;
    let mut reader = OdfReader::new(content, kind, cell_cap, budget);
    let body = reader.walk_document(kind)?;
    reader.src.skip_to_eof()?;
    let mut unreadable_parts = Vec::new();
    if let Some(loss) = manifest_loss {
        reader.push_unreadable(&mut unreadable_parts, &loss);
    }
    let entries_truncated = reader.budget.entries_truncated();
    let text_truncated = reader.budget.text_truncated();
    Ok(match body {
        Body::Text(flow) => StructurePayload::Odt(OdtStructure {
            blocks: flow.blocks,
            footnotes: flow.footnotes,
            endnotes: flow.endnotes,
            comments: flow.comments,
            unreadable_parts,
            entries_truncated,
            text_truncated,
        }),
        Body::Sheets(sheets) => StructurePayload::Ods(OdsStructure {
            sheets,
            unreadable_parts,
            entries_truncated,
            text_truncated,
        }),
        Body::Slides(slides) => StructurePayload::Odp(OdpStructure {
            slides,
            unreadable_parts,
            entries_truncated,
            text_truncated,
        }),
    })
}

/// The parsed body's shape: exactly one, matching the resolved kind.
enum Body {
    Text(FlowBlocks),
    Sheets(Vec<OdfTable>),
    Slides(Vec<OdpSlide>),
}

/// The block lists one ODF text scope produces. ODP reuses the same shape per
/// slide (blocks, notes, comments); ODT fills the whole set at document level.
#[derive(Default)]
struct FlowBlocks {
    blocks: Vec<OdfBlock>,
    footnotes: Vec<OdfBlock>,
    endnotes: Vec<OdfBlock>,
    comments: Vec<OdfBlock>,
}

#[derive(Clone, Copy)]
struct FlowSnapshot {
    blocks: usize,
    footnotes: usize,
    endnotes: usize,
    comments: usize,
}

impl FlowBlocks {
    fn snapshot(&self) -> FlowSnapshot {
        FlowSnapshot {
            blocks: self.blocks.len(),
            footnotes: self.footnotes.len(),
            endnotes: self.endnotes.len(),
            comments: self.comments.len(),
        }
    }

    fn truncate_to(&mut self, snapshot: FlowSnapshot) {
        self.blocks.truncate(snapshot.blocks);
        self.footnotes.truncate(snapshot.footnotes);
        self.endnotes.truncate(snapshot.endnotes);
        self.comments.truncate(snapshot.comments);
    }

    fn absorb(&mut self, other: FlowBlocks) {
        self.blocks.extend(other.blocks);
        self.footnotes.extend(other.footnotes);
        self.endnotes.extend(other.endnotes);
        self.comments.extend(other.comments);
    }
}

/// The per-field cap a cell's typed value and formula use: the shared field
/// cap on ODT/ODP, the caller's cell cap on ODS.
#[derive(Clone, Copy)]
enum CellCap {
    Field,
    CellChars(usize),
}

impl CellCap {
    fn chars(self) -> usize {
        match self {
            CellCap::Field => DEFAULT_STRUCTURE_FIELD_CHARS,
            CellCap::CellChars(chars) => chars,
        }
    }
}

/// The streaming reader's state: the bounded XML token source plus the shared
/// structure budget and the stop latch.
struct OdfReader<'a> {
    src: XmlSource<'a>,
    budget: StructureBudget,
    stopped: bool,
    cell_cap: CellCap,
    collect_notes: bool,
}

impl<'a> OdfReader<'a> {
    fn new(content: &'a [u8], kind: Kind, cell_cap: CellCap, budget: StructureBudget) -> Self {
        Self {
            src: XmlSource::new(content),
            budget,
            stopped: false,
            cell_cap,
            collect_notes: kind == Kind::Odt,
        }
    }

    /// Admit one emitted entry with its UTF-8 text. Refusal latches the stop:
    /// the budget never recovers, so later entries cannot fit either.
    fn admit(&mut self, text_bytes: usize, field_truncated: bool) -> bool {
        if self.stopped {
            return false;
        }
        match self.budget.admit(text_bytes, field_truncated) {
            Admission::Admitted => true,
            Admission::EntryCapReached | Admission::TextBudgetReached => {
                self.stopped = true;
                false
            }
        }
    }

    /// Refuse the entry whose accumulated text did not fit the remaining
    /// budget: the entry is omitted whole, and both loss flags are set.
    fn refuse_text_overflow(&mut self) {
        self.budget.note_text_overflow();
        self.stopped = true;
    }

    fn text_limit(&self) -> usize {
        self.budget.remaining_text_bytes()
    }

    /// Record one unreadable-part diagnostic, capped and charged like any other
    /// bounded metadata entry.
    fn push_unreadable(&mut self, out: &mut Vec<String>, loss: &str) {
        if out.len() >= MAX_UNREADABLE_PARTS {
            self.budget.note_entries_truncated();
            return;
        }
        let (loss, capped) = cap_field(loss);
        if !self.admit(loss.len(), capped) {
            return;
        }
        out.push(loss.to_string());
    }

    /// Walk the document root, find the one `office:body` container, and parse
    /// the body matching the resolved kind.
    fn walk_document(&mut self, kind: Kind) -> Result<Body, DocumentError> {
        let root = loop {
            match self.src.next()? {
                XmlToken::Start(element) => break element,
                XmlToken::Text(text) if text.trim().is_empty() => {}
                XmlToken::Text(_) => {
                    return Err(odf_refusal(
                        "the content.xml carries text outside the document root",
                    ));
                }
                XmlToken::Eof => return Err(odf_refusal("the content.xml has no document root")),
                _ => {
                    return Err(odf_refusal(
                        "the content.xml does not open with its document root",
                    ));
                }
            }
        };
        if !local_name_is(&root, b"document-content") {
            return Err(odf_refusal(
                "the content.xml root is not office:document-content",
            ));
        }
        let mut body = None;
        loop {
            match self.src.next()? {
                XmlToken::Start(element) => {
                    if local_name_is(&element, b"body") {
                        if body.is_some() {
                            return Err(odf_refusal(
                                "the content.xml carries more than one office:body",
                            ));
                        }
                        body = Some(self.parse_body(kind)?);
                    } else {
                        self.src.skip_current()?;
                    }
                }
                XmlToken::Empty(_) => {}
                XmlToken::End => break,
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended before its document root closed",
                    ));
                }
            }
        }
        body.ok_or_else(|| odf_refusal("the content.xml carries no office:body"))
    }

    /// Parse `office:body`'s single flavor container, refusing a body that does
    /// not match the resolved format (the explicit format/body mismatch).
    fn parse_body(&mut self, kind: Kind) -> Result<Body, DocumentError> {
        let expected = match kind {
            Kind::Odt => "text",
            Kind::Ods => "spreadsheet",
            Kind::Odp => "presentation",
            _ => {
                return Err(odf_refusal(format!(
                    "the resolved format {} has no ODF body",
                    kind.name()
                )));
            }
        };
        let mut body = None;
        loop {
            match self.src.next()? {
                XmlToken::Start(element) => {
                    let found = match element_name(&element) {
                        "text" => Some("text"),
                        "spreadsheet" => Some("spreadsheet"),
                        "presentation" => Some("presentation"),
                        _ => None,
                    };
                    match found {
                        Some(found) if found == expected => {
                            if body.is_some() {
                                return Err(odf_refusal(
                                    "the content.xml carries more than one body container",
                                ));
                            }
                            body = Some(match kind {
                                Kind::Odt => Body::Text(self.parse_flow_blocks()?),
                                Kind::Ods => Body::Sheets(self.parse_sheets()?),
                                Kind::Odp => Body::Slides(self.parse_slides()?),
                                _ => unreachable!("expected is only set for the three ODF kinds"),
                            });
                        }
                        Some(found) => {
                            return Err(odf_refusal(format!(
                                "the content.xml carries an office:{found} body, but the \
                                 resolved format is {} (an office:{expected} body expected)",
                                kind.name()
                            )));
                        }
                        None => self.src.skip_current()?,
                    }
                }
                XmlToken::Empty(element) => {
                    let found = match element_name(&element) {
                        "text" => Some("text"),
                        "spreadsheet" => Some("spreadsheet"),
                        "presentation" => Some("presentation"),
                        _ => None,
                    };
                    match found {
                        Some(found) if found == expected => {
                            if body.is_some() {
                                return Err(odf_refusal(
                                    "the content.xml carries more than one body container",
                                ));
                            }
                            body = Some(match kind {
                                Kind::Odt => Body::Text(FlowBlocks::default()),
                                Kind::Ods => Body::Sheets(Vec::new()),
                                Kind::Odp => Body::Slides(Vec::new()),
                                _ => unreachable!("expected is only set for the three ODF kinds"),
                            });
                        }
                        Some(found) => {
                            return Err(odf_refusal(format!(
                                "the content.xml carries an office:{found} body, but the \
                                 resolved format is {} (an office:{expected} body expected)",
                                kind.name()
                            )));
                        }
                        None => {}
                    }
                }
                XmlToken::End => break,
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended before office:body closed",
                    ));
                }
            }
        }
        body.ok_or_else(|| {
            odf_refusal(format!(
                "the content.xml carries no office:{expected} body, so the resolved format {} \
                 has no structure here",
                kind.name()
            ))
        })
    }

    /// The ODT body: blocks, with inline notes and annotations collected into
    /// their own lists.
    fn parse_flow_blocks(&mut self) -> Result<FlowBlocks, DocumentError> {
        let mut flow = FlowBlocks::default();
        loop {
            if self.stopped {
                self.src.skip_current()?;
                return Ok(flow);
            }
            match self.src.next()? {
                XmlToken::End => return Ok(flow),
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => {
                    let name = element_name(&element);
                    match name {
                        "h" => self.parse_text_block(element, "heading", None, &mut flow)?,
                        "p" => self.parse_text_block(element, "paragraph", None, &mut flow)?,
                        "list" => self.parse_list(element, &mut flow, 0)?,
                        "list-item" | "list-header" => {
                            self.parse_list_item(element, &mut flow, 0)?;
                        }
                        "table" => self.parse_table_block(element, &mut flow)?,
                        "frame" => self.parse_frame_block(element, &mut flow)?,
                        "g" => self.parse_group(element, &mut flow)?,
                        "note" => self.parse_note(element, &mut flow, None)?,
                        "annotation" => self.parse_annotation(element, &mut flow)?,
                        // Page containers, sections, and stored indexes are
                        // transparent: their blocks belong to the surrounding scope.
                        "page" | "section" | "index-body" | "index-title" | "table-of-content"
                        | "alphabetical-index" | "bibliography" | "illustration-index" => {
                            let inner = self.parse_flow_blocks()?;
                            flow.absorb(inner);
                        }
                        name if is_text_bearing_shape(name) => {
                            let inner = self.parse_flow_blocks()?;
                            flow.absorb(inner);
                        }
                        _ => self.src.skip_current()?,
                    }
                }
                XmlToken::Empty(element) => {
                    let name = element_name(&element);
                    match name {
                        "h" => self.emit_empty_text_block(&element, "heading", &mut flow)?,
                        "p" => self.emit_empty_text_block(&element, "paragraph", &mut flow)?,
                        "list" => self.emit_block(
                            &mut flow,
                            "list",
                            TextSink::empty(),
                            Some(0),
                            &element,
                            PendingLeaves::empty(),
                        )?,
                        "table" => self.parse_empty_table_block(&element, &mut flow)?,
                        "frame" => self.emit_empty_frame_block(&element, &mut flow)?,
                        "g" => self.emit_empty_group_block(&element, &mut flow)?,
                        _ => {}
                    }
                }
            }
        }
    }

    /// One `text:h` / `text:p` block: reserve the block slot in document
    /// preorder before descending into inline content and nested frames.
    fn parse_text_block(
        &mut self,
        start: OdfElement<'a>,
        kind: &'static str,
        fixed_level: Option<u32>,
        flow: &mut FlowBlocks,
    ) -> Result<(), DocumentError> {
        let level = match fixed_level {
            Some(level) => Some(level),
            None if kind == "heading" => attribute_u32(&start, OdfAttribute::OutlineLevel),
            None => None,
        };
        let (style_name, style_capped) = optional_field(attribute(&start, OdfAttribute::StyleName));
        let saved = flow.snapshot();
        if !self.admit(style_name.as_ref().map_or(0, String::len), style_capped) {
            self.src.skip_current()?;
            return Ok(());
        }
        let slot = flow.blocks.len();
        flow.blocks.push(OdfBlock {
            kind,
            level,
            style_name,
            ..OdfBlock::default()
        });
        let mut sink = TextSink::new(self.text_limit());
        let mut leaves = PendingLeaves::new(self.budget.remaining_entries(), self.text_limit());
        self.parse_inline(&mut sink, Some(&mut leaves), Some(flow), None)?;
        self.finalize_block(flow, slot, saved, sink, leaves);
        Ok(())
    }

    fn emit_empty_text_block(
        &mut self,
        element: &OdfElement<'a>,
        kind: &'static str,
        flow: &mut FlowBlocks,
    ) -> Result<(), DocumentError> {
        let level = if kind == "heading" {
            attribute_u32(element, OdfAttribute::OutlineLevel)
        } else {
            None
        };
        self.emit_block(
            flow,
            kind,
            TextSink::empty(),
            level,
            element,
            PendingLeaves::empty(),
        )
    }

    /// Finalize a pre-admitted block slot at `slot` with its accumulated text
    /// and staged leaves. If text or leaf admission fails, roll back `flow`
    /// to `saved` so the kept prefix never carries a half-built block.
    fn finalize_block(
        &mut self,
        flow: &mut FlowBlocks,
        slot: usize,
        saved: FlowSnapshot,
        sink: TextSink,
        leaves: PendingLeaves,
    ) {
        let (text, overflow) = sink.finish();
        if overflow {
            self.refuse_text_overflow();
            flow.truncate_to(saved);
            return;
        }
        if !text.is_empty() && !self.budget.charge_text(text.len(), false) {
            self.stopped = true;
            flow.truncate_to(saved);
            return;
        }
        let mut links = Vec::new();
        let mut images = Vec::new();
        if !self.admit_pending_leaves(leaves, &mut links, &mut images) {
            flow.truncate_to(saved);
            return;
        }
        let block = &mut flow.blocks[slot];
        block.text = text;
        block.links = links;
        block.images = images;
    }

    /// Admit one self-contained block (empty elements or loose list-item
    /// fallback) without pre-reserving a slot.
    fn emit_block(
        &mut self,
        flow: &mut FlowBlocks,
        kind: &'static str,
        sink: TextSink,
        level: Option<u32>,
        element: &OdfElement<'a>,
        leaves: PendingLeaves,
    ) -> Result<(), DocumentError> {
        let (text, overflow) = sink.finish();
        if overflow {
            self.refuse_text_overflow();
            return Ok(());
        }
        let (style_name, style_capped) =
            optional_field(attribute(element, OdfAttribute::StyleName));
        let metadata_bytes = style_name.as_ref().map_or(0, String::len);
        if !self.admit(text.len() + metadata_bytes, style_capped) {
            return Ok(());
        }
        let mut block = OdfBlock {
            kind,
            text,
            level,
            style_name,
            ..OdfBlock::default()
        };
        if !self.admit_pending_leaves(leaves, &mut block.links, &mut block.images) {
            return Ok(());
        }
        flow.blocks.push(block);
        Ok(())
    }

    /// One table block: the block entry first, then the table object and its
    /// cells, with any nested cell frames appended after the table block in
    /// document preorder.
    fn parse_table_block(
        &mut self,
        start: OdfElement<'a>,
        flow: &mut FlowBlocks,
    ) -> Result<(), DocumentError> {
        let (style_name, style_capped) = optional_field(attribute(&start, OdfAttribute::StyleName));
        if !self.admit(style_name.as_ref().map_or(0, String::len), style_capped) {
            self.src.skip_current()?;
            return Ok(());
        }
        let mut nested = FlowBlocks::default();
        let mut table_links = Vec::new();
        let mut table_images = Vec::new();
        let mut leaves = TableLeaves {
            links: &mut table_links,
            images: &mut table_images,
        };
        let Some(table) = self.parse_table(&start, Some(&mut nested), Some(&mut leaves))? else {
            return Ok(());
        };
        flow.blocks.push(OdfBlock {
            kind: "table",
            style_name,
            table: Some(table),
            links: table_links,
            images: table_images,
            ..OdfBlock::default()
        });
        flow.absorb(nested);
        Ok(())
    }

    fn parse_empty_table_block(
        &mut self,
        element: &OdfElement<'a>,
        flow: &mut FlowBlocks,
    ) -> Result<(), DocumentError> {
        let (style_name, style_capped) =
            optional_field(attribute(element, OdfAttribute::StyleName));
        if !self.admit(style_name.as_ref().map_or(0, String::len), style_capped) {
            return Ok(());
        }
        let Some(table) = self.empty_table(element)? else {
            return Ok(());
        };
        flow.blocks.push(OdfBlock {
            kind: "table",
            style_name,
            table: Some(table),
            ..OdfBlock::default()
        });
        Ok(())
    }

    /// One `draw:frame`: reserve the frame block slot in document preorder
    /// before descending into its text box, image metadata, and nested tables.
    fn parse_frame_block(
        &mut self,
        start: OdfElement<'a>,
        flow: &mut FlowBlocks,
    ) -> Result<(), DocumentError> {
        let (style_name, style_capped) = optional_field(attribute(&start, OdfAttribute::StyleName));
        let saved = flow.snapshot();
        if !self.admit(style_name.as_ref().map_or(0, String::len), style_capped) {
            self.src.skip_current()?;
            return Ok(());
        }
        let slot = flow.blocks.len();
        flow.blocks.push(OdfBlock {
            kind: "frame",
            style_name,
            ..OdfBlock::default()
        });
        let (sink, leaves) = self.parse_frame_contents(&start, flow)?;
        self.finalize_block(flow, slot, saved, sink, leaves);
        Ok(())
    }

    fn emit_empty_frame_block(
        &mut self,
        element: &OdfElement<'a>,
        flow: &mut FlowBlocks,
    ) -> Result<(), DocumentError> {
        self.emit_block(
            flow,
            "frame",
            TextSink::empty(),
            None,
            element,
            PendingLeaves::empty(),
        )
    }

    /// Frame children: a text box's paragraphs become one prose blob (newline
    /// separated), images carry the frame's name and the svg title/desc alt
    /// text. The returned sink keeps the prose-overflow flag, so a frame whose
    /// text did not fit the text budget is omitted whole by the caller.
    fn parse_frame_contents(
        &mut self,
        frame: &OdfElement<'a>,
        flow: &mut FlowBlocks,
    ) -> Result<(TextSink, PendingLeaves), DocumentError> {
        let mut sink = TextSink::new(self.text_limit());
        let mut leaves = PendingLeaves::new(self.budget.remaining_entries(), self.text_limit());
        let frame_name = attribute(frame, OdfAttribute::Name);
        let mut image_href: Option<String> = None;
        let mut alt_title: Option<String> = None;
        let mut alt_description: Option<String> = None;
        let mut image_alt_title: Option<String> = None;
        let mut image_alt_description: Option<String> = None;
        let mut first_box = true;
        loop {
            match self.src.next()? {
                XmlToken::End => break,
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => match element_name(&element) {
                    "text-box" => {
                        if !first_box {
                            sink.push_char('\n');
                        }
                        first_box = false;
                        let mut first_paragraph = true;
                        self.parse_text_box(
                            &mut sink,
                            &mut leaves,
                            flow,
                            frame_name,
                            &mut first_paragraph,
                        )?;
                    }
                    "image" => {
                        if image_href.is_none() && !leaves.is_overflowed() {
                            image_href =
                                attribute(&element, OdfAttribute::Href).map(str::to_string);
                            let (title, desc) = self.read_image_alt_text()?;
                            image_alt_title = title;
                            image_alt_description = desc;
                        } else {
                            self.src.skip_current()?;
                        }
                    }
                    "table" => self.parse_table_block(element, flow)?,
                    "title" => {
                        alt_title = Some(self.read_text_content(FIELD_TEXT_READ_LIMIT)?.0);
                    }
                    "desc" => {
                        alt_description = Some(self.read_text_content(FIELD_TEXT_READ_LIMIT)?.0);
                    }
                    _ => self.src.skip_current()?,
                },
                XmlToken::Empty(element) => match element_name(&element) {
                    "image" => {
                        if image_href.is_none() && !leaves.is_overflowed() {
                            image_href =
                                attribute(&element, OdfAttribute::Href).map(str::to_string);
                        }
                    }
                    "table" => self.parse_empty_table_block(&element, flow)?,
                    "title" => alt_title = Some(String::new()),
                    "desc" => alt_description = Some(String::new()),
                    _ => {}
                },
            }
        }
        if let Some(href) = image_href
            && !leaves.is_overflowed()
        {
            // Frame-level title/desc take precedence, falling back to
            // image-level title/desc; a declared-but-empty title is skipped.
            let alt = alt_title
                .filter(|title| !title.is_empty())
                .or_else(|| alt_description.filter(|desc| !desc.is_empty()))
                .or_else(|| image_alt_title.filter(|title| !title.is_empty()))
                .or_else(|| image_alt_description.filter(|desc| !desc.is_empty()));
            leaves.push_image(Some(href), frame_name.map(str::to_string), alt);
        }
        Ok((sink, leaves))
    }

    /// One `draw:text-box` inside a frame: its paragraphs joined by newlines,
    /// with inline links/images collected into the frame's bounded leaf staging.
    fn parse_text_box(
        &mut self,
        sink: &mut TextSink,
        leaves: &mut PendingLeaves,
        flow: &mut FlowBlocks,
        frame_name: Option<&str>,
        first: &mut bool,
    ) -> Result<(), DocumentError> {
        loop {
            match self.src.next()? {
                XmlToken::End => return Ok(()),
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => match element_name(&element) {
                    "p" | "h" => {
                        if !*first {
                            sink.push_char('\n');
                        }
                        *first = false;
                        self.parse_inline(sink, Some(leaves), Some(flow), frame_name)?;
                    }
                    "list" | "list-item" | "list-header" => {
                        self.parse_text_box(sink, leaves, flow, frame_name, first)?;
                    }
                    _ => self.src.skip_current()?,
                },
                XmlToken::Empty(element) => {
                    if matches!(element_name(&element), "p" | "h") {
                        if !*first {
                            sink.push_char('\n');
                        }
                        *first = false;
                    }
                }
            }
        }
    }

    /// One `draw:g`: a group marker followed by its children at the same level.
    fn parse_group(
        &mut self,
        start: OdfElement<'a>,
        flow: &mut FlowBlocks,
    ) -> Result<(), DocumentError> {
        let (style_name, style_capped) = optional_field(attribute(&start, OdfAttribute::StyleName));
        if !self.admit(style_name.as_ref().map_or(0, String::len), style_capped) {
            self.src.skip_current()?;
            return Ok(());
        }
        flow.blocks.push(OdfBlock {
            kind: "group",
            style_name,
            ..OdfBlock::default()
        });
        let mut inner = self.parse_flow_blocks()?;
        flow.absorb(std::mem::take(&mut inner));
        Ok(())
    }

    fn emit_empty_group_block(
        &mut self,
        element: &OdfElement<'a>,
        flow: &mut FlowBlocks,
    ) -> Result<(), DocumentError> {
        let (style_name, style_capped) =
            optional_field(attribute(element, OdfAttribute::StyleName));
        if !self.admit(style_name.as_ref().map_or(0, String::len), style_capped) {
            return Ok(());
        }
        flow.blocks.push(OdfBlock {
            kind: "group",
            style_name,
            ..OdfBlock::default()
        });
        Ok(())
    }

    /// One `text:list`: a list marker at `depth`, then its direct items at
    /// `depth` and nested lists at `depth + 1`, in document order.
    fn parse_list(
        &mut self,
        start: OdfElement<'a>,
        flow: &mut FlowBlocks,
        depth: u32,
    ) -> Result<(), DocumentError> {
        let (style_name, style_capped) = optional_field(attribute(&start, OdfAttribute::StyleName));
        if !self.admit(style_name.as_ref().map_or(0, String::len), style_capped) {
            self.src.skip_current()?;
            return Ok(());
        }
        flow.blocks.push(OdfBlock {
            kind: "list",
            level: Some(depth),
            style_name,
            ..OdfBlock::default()
        });
        loop {
            if self.stopped {
                self.src.skip_current()?;
                return Ok(());
            }
            match self.src.next()? {
                XmlToken::End => return Ok(()),
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => match element_name(&element) {
                    "list-item" | "list-header" => self.parse_list_item(element, flow, depth)?,
                    "list" => self.parse_list(element, flow, depth + 1)?,
                    _ => self.src.skip_current()?,
                },
                XmlToken::Empty(element) => {
                    if element_name(&element) == "list" {
                        self.emit_block(
                            flow,
                            "list",
                            TextSink::empty(),
                            Some(depth + 1),
                            &element,
                            PendingLeaves::empty(),
                        )?;
                    }
                }
            }
        }
    }

    /// One list item: its paragraphs become `list_item` blocks at the enclosing
    /// list's 0-based `depth`, and nested lists recurse at `depth + 1`.
    fn parse_list_item(
        &mut self,
        start: OdfElement<'a>,
        flow: &mut FlowBlocks,
        depth: u32,
    ) -> Result<(), DocumentError> {
        let mut loose = TextSink::new(self.text_limit());
        let mut loose_leaves =
            PendingLeaves::new(self.budget.remaining_entries(), self.text_limit());
        loop {
            if self.stopped {
                self.src.skip_current()?;
                break;
            }
            match self.src.next()? {
                XmlToken::End => break,
                XmlToken::Text(text) => {
                    if !text.trim().is_empty() {
                        loose.push_str(&text);
                    }
                }
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => match element_name(&element) {
                    "p" => self.parse_text_block(element, "list_item", Some(depth), flow)?,
                    "h" => self.parse_text_block(element, "heading", None, flow)?,
                    "list" => self.parse_list(element, flow, depth + 1)?,
                    "table" => self.parse_table_block(element, flow)?,
                    "frame" => self.parse_frame_block(element, flow)?,
                    "g" => self.parse_group(element, flow)?,
                    "note" => self.parse_note(element, flow, None)?,
                    "annotation" => self.parse_annotation(element, flow)?,
                    _ => {
                        self.parse_inline(&mut loose, Some(&mut loose_leaves), Some(flow), None)?
                    }
                },
                XmlToken::Empty(element) => {
                    if element_name(&element) == "list" {
                        self.emit_block(
                            flow,
                            "list",
                            TextSink::empty(),
                            Some(depth + 1),
                            &element,
                            PendingLeaves::empty(),
                        )?;
                    }
                }
            }
        }
        if !self.stopped && (!loose.is_empty() || !loose_leaves.is_empty()) {
            self.emit_block(flow, "list_item", loose, Some(depth), &start, loose_leaves)?;
        }
        Ok(())
    }

    /// Walk inline content into `sink`, collecting links and images into
    /// `leaves` when `Some` (omitted on ODS) and notes/comments/nested frames
    /// into `flow` when `Some` (omitted on ODS so non-payload containers skip
    /// without allocating or spending budget).
    fn parse_inline(
        &mut self,
        sink: &mut TextSink,
        mut leaves: Option<&mut PendingLeaves>,
        mut flow: Option<&mut FlowBlocks>,
        frame_name: Option<&str>,
    ) -> Result<(), DocumentError> {
        loop {
            match self.src.next()? {
                XmlToken::End => return Ok(()),
                XmlToken::Text(text) => sink.push_str(&text),
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => match element_name(&element) {
                    "note" => {
                        if let Some(flow) = flow.as_deref_mut() {
                            self.parse_note(element, flow, Some(sink))?;
                        } else {
                            self.src.skip_current()?;
                        }
                    }
                    "annotation" => {
                        if let Some(flow) = flow.as_deref_mut() {
                            self.parse_annotation(element, flow)?;
                        } else {
                            self.src.skip_current()?;
                        }
                    }
                    "a" => {
                        let collect = leaves.as_deref().is_some_and(|l| !l.is_overflowed());
                        let (href, title, start) = if collect {
                            (
                                attribute(&element, OdfAttribute::Href).map(str::to_string),
                                attribute(&element, OdfAttribute::Title).map(str::to_string),
                                sink.len(),
                            )
                        } else {
                            (None, None, 0)
                        };
                        self.parse_inline(
                            sink,
                            leaves.as_deref_mut(),
                            flow.as_deref_mut(),
                            frame_name,
                        )?;
                        if collect
                            && let Some(leaves) = leaves.as_deref_mut()
                            && !leaves.is_overflowed()
                        {
                            let text = sink.slice_from(start);
                            leaves.push_link(text, href, title);
                        }
                    }
                    "s" => {
                        sink.push_spaces(attribute_usize(&element, OdfAttribute::C).unwrap_or(1))
                    }
                    "tab" => sink.push_char('\t'),
                    "line-break" => sink.push_char('\n'),
                    "frame" => {
                        if let Some(flow) = flow.as_deref_mut() {
                            self.parse_frame_block(element, flow)?;
                        } else {
                            self.src.skip_current()?;
                        }
                    }
                    "image" => {
                        if let Some(leaves) = leaves.as_deref_mut()
                            && !leaves.is_overflowed()
                        {
                            let href = attribute(&element, OdfAttribute::Href).map(str::to_string);
                            let (title, desc) = self.read_image_alt_text()?;
                            let alt = title
                                .filter(|title| !title.is_empty())
                                .or_else(|| desc.filter(|desc| !desc.is_empty()));
                            leaves.push_image(href, frame_name.map(str::to_owned), alt);
                        } else {
                            self.src.skip_current()?;
                        }
                    }
                    _ => self.parse_inline(
                        sink,
                        leaves.as_deref_mut(),
                        flow.as_deref_mut(),
                        frame_name,
                    )?,
                },
                XmlToken::Empty(element) => match element_name(&element) {
                    "s" => {
                        sink.push_spaces(attribute_usize(&element, OdfAttribute::C).unwrap_or(1))
                    }
                    "tab" => sink.push_char('\t'),
                    "line-break" => sink.push_char('\n'),
                    "frame" => {
                        if let Some(flow) = flow.as_deref_mut() {
                            self.emit_empty_frame_block(&element, flow)?;
                        }
                    }
                    "image" => {
                        if let Some(leaves) = leaves.as_deref_mut()
                            && !leaves.is_overflowed()
                        {
                            let href = attribute(&element, OdfAttribute::Href).map(str::to_string);
                            leaves.push_image(href, frame_name.map(str::to_owned), None);
                        }
                    }
                    _ => {}
                },
            }
        }
    }

    /// One `text:note`: its citation joins the surrounding prose, and its body
    /// becomes footnote/endnote blocks on ODT (skipped on ODP, whose payload
    /// carries no footnote/endnote lists).
    fn parse_note(
        &mut self,
        start: OdfElement<'a>,
        flow: &mut FlowBlocks,
        mut outer: Option<&mut TextSink>,
    ) -> Result<(), DocumentError> {
        let endnote = attribute(&start, OdfAttribute::NoteClass) == Some("endnote");
        loop {
            match self.src.next()? {
                XmlToken::End => return Ok(()),
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => match element_name(&element) {
                    "note-citation" => {
                        if let Some(sink) = outer.as_deref_mut() {
                            let (text, overflow) = self.read_text_content(self.text_limit())?;
                            if overflow {
                                sink.mark_overflow();
                            } else {
                                sink.push_str(&text);
                            }
                        } else {
                            self.src.skip_current()?;
                        }
                    }
                    "note-body" => {
                        if self.collect_notes {
                            let mut note_flow = self.parse_flow_blocks()?;
                            let note_blocks = std::mem::take(&mut note_flow.blocks);
                            if endnote {
                                flow.endnotes.extend(note_blocks);
                            } else {
                                flow.footnotes.extend(note_blocks);
                            }
                            flow.absorb(note_flow);
                        } else {
                            self.src.skip_current()?;
                        }
                    }
                    _ => self.src.skip_current()?,
                },
                XmlToken::Empty(_) => {}
            }
        }
    }

    /// Read image-level `svg:title` and `svg:desc` inside a `Start("image")`
    /// element under [`FIELD_TEXT_READ_LIMIT`], skipping unknown children.
    fn read_image_alt_text(&mut self) -> Result<(Option<String>, Option<String>), DocumentError> {
        let mut title: Option<String> = None;
        let mut desc: Option<String> = None;
        loop {
            match self.src.next()? {
                XmlToken::End => return Ok((title, desc)),
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => match element_name(&element) {
                    "title" => {
                        title = Some(self.read_text_content(FIELD_TEXT_READ_LIMIT)?.0);
                    }
                    "desc" => {
                        desc = Some(self.read_text_content(FIELD_TEXT_READ_LIMIT)?.0);
                    }
                    _ => self.src.skip_current()?,
                },
                XmlToken::Empty(element) => match element_name(&element) {
                    "title" => title = Some(String::new()),
                    "desc" => desc = Some(String::new()),
                    _ => {}
                },
            }
        }
    }

    /// One `office:annotation`: its body blocks become comments.
    fn parse_annotation(
        &mut self,
        start: OdfElement<'a>,
        flow: &mut FlowBlocks,
    ) -> Result<(), DocumentError> {
        let _ = start;
        let mut annotation = self.parse_flow_blocks()?;
        flow.comments.append(&mut annotation.blocks);
        flow.comments.append(&mut annotation.comments);
        flow.footnotes.append(&mut annotation.footnotes);
        flow.endnotes.append(&mut annotation.endnotes);
        Ok(())
    }

    /// Read the character content of a leaf element (title, citation, desc)
    /// into a string bounded by `limit`, reporting whether the limit cut it.
    fn read_text_content(&mut self, limit: usize) -> Result<(String, bool), DocumentError> {
        let mut sink = TextSink::new(limit);
        loop {
            match self.src.next()? {
                XmlToken::End => return Ok(sink.finish()),
                XmlToken::Text(text) => sink.push_str(&text),
                XmlToken::Start(element) => {
                    if element_name(&element) == "s" {
                        sink.push_spaces(attribute_usize(&element, OdfAttribute::C).unwrap_or(1));
                    } else {
                        self.src.skip_current()?;
                    }
                }
                XmlToken::Empty(element) => {
                    if element_name(&element) == "s" {
                        sink.push_spaces(attribute_usize(&element, OdfAttribute::C).unwrap_or(1));
                    }
                }
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
            }
        }
    }

    /// The ODS body: one entry per `table:table` sheet.
    fn parse_sheets(&mut self) -> Result<Vec<OdfTable>, DocumentError> {
        let mut sheets = Vec::new();
        loop {
            if self.stopped {
                self.src.skip_current()?;
                return Ok(sheets);
            }
            match self.src.next()? {
                XmlToken::End => return Ok(sheets),
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => {
                    if element_name(&element) == "table" {
                        if let Some(table) = self.parse_table(&element, None, None)? {
                            sheets.push(table);
                        }
                    } else {
                        self.src.skip_current()?;
                    }
                }
                XmlToken::Empty(element) => {
                    if element_name(&element) == "table"
                        && let Some(table) = self.empty_table(&element)?
                    {
                        sheets.push(table);
                    }
                }
            }
        }
    }

    /// The ODP body: one entry per `draw:page`.
    fn parse_slides(&mut self) -> Result<Vec<OdpSlide>, DocumentError> {
        let mut slides: Vec<OdpSlide> = Vec::new();
        loop {
            if self.stopped {
                self.src.skip_current()?;
                return Ok(slides);
            }
            match self.src.next()? {
                XmlToken::End => return Ok(slides),
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => {
                    if element_name(&element) == "page" {
                        self.parse_slide(&element, &mut slides)?;
                    } else {
                        self.src.skip_current()?;
                    }
                }
                XmlToken::Empty(element) => {
                    if element_name(&element) == "page" {
                        let (name, name_capped) =
                            optional_field(attribute(&element, OdfAttribute::Name));
                        if self.admit(name.as_ref().map_or(0, String::len), name_capped) {
                            let index = slides.len();
                            slides.push(OdpSlide {
                                index,
                                name,
                                ..OdpSlide::default()
                            });
                        }
                    }
                }
            }
        }
    }

    /// One `draw:page`: its blocks, notes, and comments.
    fn parse_slide(
        &mut self,
        start: &OdfElement<'a>,
        slides: &mut Vec<OdpSlide>,
    ) -> Result<(), DocumentError> {
        let (name, name_capped) = optional_field(attribute(start, OdfAttribute::Name));
        if !self.admit(name.as_ref().map_or(0, String::len), name_capped) {
            self.src.skip_current()?;
            return Ok(());
        }
        let index = slides.len();
        slides.push(OdpSlide {
            index,
            name,
            ..OdpSlide::default()
        });
        loop {
            if self.stopped {
                self.src.skip_current()?;
                return Ok(());
            }
            match self.src.next()? {
                XmlToken::End => return Ok(()),
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => match element_name(&element) {
                    "frame" => {
                        let mut flow = FlowBlocks::default();
                        self.parse_frame_block(element, &mut flow)?;
                        absorb_into_slide(&mut slides[index], flow);
                    }
                    "g" => {
                        let mut flow = FlowBlocks::default();
                        self.parse_group(element, &mut flow)?;
                        absorb_into_slide(&mut slides[index], flow);
                    }
                    "p" => {
                        let mut flow = FlowBlocks::default();
                        self.parse_text_block(element, "paragraph", None, &mut flow)?;
                        absorb_into_slide(&mut slides[index], flow);
                    }
                    "h" => {
                        let mut flow = FlowBlocks::default();
                        self.parse_text_block(element, "heading", None, &mut flow)?;
                        absorb_into_slide(&mut slides[index], flow);
                    }
                    "table" => {
                        let mut flow = FlowBlocks::default();
                        self.parse_table_block(element, &mut flow)?;
                        absorb_into_slide(&mut slides[index], flow);
                    }
                    "notes" => {
                        let mut note_flow = self.parse_flow_blocks()?;
                        slides[index].notes.append(&mut note_flow.blocks);
                        slides[index].comments.append(&mut note_flow.comments);
                    }
                    "annotation" => {
                        let mut flow = FlowBlocks::default();
                        self.parse_annotation(element, &mut flow)?;
                        slides[index].comments.append(&mut flow.comments);
                    }
                    name if is_text_bearing_shape(name) => {
                        let flow = self.parse_flow_blocks()?;
                        absorb_into_slide(&mut slides[index], flow);
                    }
                    _ => self.src.skip_current()?,
                },
                XmlToken::Empty(element) => {
                    // An empty slide child (including an empty notes container)
                    // contributes nothing.
                    let _ = element_name(&element);
                }
            }
        }
    }

    /// One `table:table`: admitted as an entry after its name, then its rows.
    /// ODT/ODP pass `Some` `flow` and `table_leaves` to collect nested cell
    /// blocks and cell links/images onto the owning table block; ODS passes
    /// `None` so non-payload containers skip without spending budget.
    fn parse_table(
        &mut self,
        start: &OdfElement<'a>,
        mut flow: Option<&mut FlowBlocks>,
        mut table_leaves: Option<&mut TableLeaves<'_>>,
    ) -> Result<Option<OdfTable>, DocumentError> {
        let (name, name_capped) = optional_field(attribute(start, OdfAttribute::Name));
        if !self.admit(name.as_ref().map_or(0, String::len), name_capped) {
            self.src.skip_current()?;
            return Ok(None);
        }
        let mut table = OdfTable {
            name,
            ..OdfTable::default()
        };
        let mut row_cursor = 0usize;
        let mut header_rows = 0usize;
        loop {
            if self.stopped {
                self.src.skip_current()?;
                break;
            }
            match self.src.next()? {
                XmlToken::End => break,
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => match element_name(&element) {
                    "table-row" => {
                        self.parse_row(
                            &element,
                            false,
                            &mut row_cursor,
                            &mut header_rows,
                            &mut table,
                            flow.as_deref_mut(),
                            table_leaves.as_deref_mut(),
                        )?;
                    }
                    "table-header-rows" => {
                        self.parse_row_container(
                            true,
                            &mut row_cursor,
                            &mut header_rows,
                            &mut table,
                            flow.as_deref_mut(),
                            table_leaves.as_deref_mut(),
                        )?;
                    }
                    "table-row-group" | "table-rows" => {
                        self.parse_row_container(
                            false,
                            &mut row_cursor,
                            &mut header_rows,
                            &mut table,
                            flow.as_deref_mut(),
                            table_leaves.as_deref_mut(),
                        )?;
                    }
                    _ => self.src.skip_current()?,
                },
                XmlToken::Empty(element) => match element_name(&element) {
                    "table-row" => {
                        self.parse_empty_row(&element, false, &mut row_cursor, &mut header_rows)?
                    }
                    "table-header-rows" | "table-row-group" => {}
                    _ => {}
                },
            }
        }
        table.header_rows = header_rows.min(MAX_TABLE_EXTENT);
        Ok(Some(table))
    }

    fn empty_table(&mut self, element: &OdfElement<'a>) -> Result<Option<OdfTable>, DocumentError> {
        let (name, name_capped) = optional_field(attribute(element, OdfAttribute::Name));
        if !self.admit(name.as_ref().map_or(0, String::len), name_capped) {
            return Ok(None);
        }
        Ok(Some(OdfTable {
            name,
            ..OdfTable::default()
        }))
    }

    /// A `table:table-header-rows` / `table:table-row-group` container: every
    /// row inside is emitted in order, header rows marked by the container.
    fn parse_row_container(
        &mut self,
        in_header: bool,
        row_cursor: &mut usize,
        header_rows: &mut usize,
        table: &mut OdfTable,
        mut flow: Option<&mut FlowBlocks>,
        mut table_leaves: Option<&mut TableLeaves<'_>>,
    ) -> Result<(), DocumentError> {
        loop {
            if self.stopped {
                self.src.skip_current()?;
                return Ok(());
            }
            match self.src.next()? {
                XmlToken::End => return Ok(()),
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => match element_name(&element) {
                    "table-row" => {
                        self.parse_row(
                            &element,
                            in_header,
                            row_cursor,
                            header_rows,
                            table,
                            flow.as_deref_mut(),
                            table_leaves.as_deref_mut(),
                        )?;
                    }
                    "table-header-rows" => {
                        self.parse_row_container(
                            true,
                            row_cursor,
                            header_rows,
                            table,
                            flow.as_deref_mut(),
                            table_leaves.as_deref_mut(),
                        )?;
                    }
                    "table-row-group" | "table-rows" => {
                        self.parse_row_container(
                            false,
                            row_cursor,
                            header_rows,
                            table,
                            flow.as_deref_mut(),
                            table_leaves.as_deref_mut(),
                        )?;
                    }
                    _ => self.src.skip_current()?,
                },
                XmlToken::Empty(element) => {
                    if element_name(&element) == "table-row" {
                        self.parse_empty_row(&element, in_header, row_cursor, header_rows)?;
                    }
                }
            }
        }
    }

    /// One row: collapse empty filler into column-offset arithmetic, stage at
    /// most the budget's remaining populated entries, then expand repeats one
    /// emission at a time.
    #[expect(
        clippy::too_many_arguments,
        reason = "row parsing threads cursor, header count, table grid, nested flow, and optional leaf sink"
    )]
    fn parse_row(
        &mut self,
        start: &OdfElement<'a>,
        in_header: bool,
        row_cursor: &mut usize,
        header_rows: &mut usize,
        table: &mut OdfTable,
        mut flow: Option<&mut FlowBlocks>,
        table_leaves: Option<&mut TableLeaves<'_>>,
    ) -> Result<(), DocumentError> {
        let repeat = attribute_usize(start, OdfAttribute::NumberRowsRepeated).unwrap_or(1);
        let row_past_grid = *row_cursor >= MAX_TABLE_EXTENT;
        let collect_leaves = table_leaves.is_some();
        let mut stage = RowStageState::default();
        loop {
            if self.stopped {
                self.src.skip_current()?;
                break;
            }
            match self.src.next()? {
                XmlToken::End => break,
                XmlToken::Text(_) => {}
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => {
                    let name = element_name(&element);
                    if name == "table-cell" || name == "covered-table-cell" {
                        let parsed = self.parse_cell(
                            &element,
                            name == "covered-table-cell",
                            stage.staged_emissions,
                            stage.pending_text_bytes,
                            collect_leaves,
                            flow.as_deref_mut(),
                        )?;
                        if self.stage_row_cell(parsed, row_past_grid, &mut stage) {
                            self.src.skip_current()?;
                            break;
                        }
                    } else {
                        self.src.skip_current()?;
                    }
                }
                XmlToken::Empty(element) => {
                    let name = element_name(&element);
                    if name == "table-cell" || name == "covered-table-cell" {
                        let parsed = self.empty_cell(&element, name == "covered-table-cell")?;
                        if self.stage_row_cell(parsed, row_past_grid, &mut stage) {
                            self.src.skip_current()?;
                            break;
                        }
                    }
                }
            }
        }
        self.emit_row(
            &stage.cells,
            repeat,
            in_header,
            row_cursor,
            header_rows,
            table,
            table_leaves,
            stage.truncate_after_row,
        )
    }

    /// Update row staging state for one parsed cell. Returns `true` when the
    /// row should stop scanning further cells (either an overflow stop sentinel
    /// was staged, or another in-grid populated cell arrived past the budget's
    /// remaining entry capacity).
    fn stage_row_cell(
        &mut self,
        parsed: CellParse,
        row_past_grid: bool,
        stage: &mut RowStageState,
    ) -> bool {
        let mut cell = match parsed {
            CellParse::Empty { skip_cols } => {
                stage.pending_empty_cols = stage
                    .pending_empty_cols
                    .saturating_add(skip_cols)
                    .min(MAX_TABLE_EXTENT);
                stage.col_preview = stage
                    .col_preview
                    .saturating_add(skip_cols)
                    .min(MAX_TABLE_EXTENT);
                stage.covered_preview = None;
                return false;
            }
            CellParse::Populated(cell) => cell,
        };
        if row_past_grid {
            self.budget.note_entries_truncated();
            return false;
        }
        let first_col = if cell.covered {
            stage.covered_preview.unwrap_or(stage.col_preview)
        } else {
            stage.col_preview
        };
        if first_col >= MAX_TABLE_EXTENT {
            self.budget.note_entries_truncated();
            return false;
        }
        if stage.staged_emissions >= self.budget.remaining_entries() {
            self.budget.note_entries_truncated();
            stage.truncate_after_row = true;
            return true;
        }
        cell.leading_empty_cols = std::mem::take(&mut stage.pending_empty_cols);
        if cell.text_overflow || cell.leaves.is_overflowed() {
            stage.cells.push(cell);
            return true;
        }
        let in_grid_repeats = if cell.covered {
            match stage.covered_preview {
                Some(next) if next < stage.col_preview => {
                    let span_rem = stage.col_preview - next;
                    if cell.repeat < span_rem {
                        stage.covered_preview = Some(next + cell.repeat);
                        cell.repeat
                    } else if cell.repeat == span_rem {
                        stage.covered_preview = None;
                        cell.repeat
                    } else {
                        let rem = cell.repeat - span_rem;
                        let extra = rem.min(MAX_TABLE_EXTENT.saturating_sub(stage.col_preview));
                        stage.col_preview = stage
                            .col_preview
                            .saturating_add(extra)
                            .min(MAX_TABLE_EXTENT);
                        stage.covered_preview = None;
                        span_rem.saturating_add(extra)
                    }
                }
                _ => {
                    let take = cell
                        .repeat
                        .min(MAX_TABLE_EXTENT.saturating_sub(stage.col_preview));
                    stage.col_preview =
                        stage.col_preview.saturating_add(take).min(MAX_TABLE_EXTENT);
                    stage.covered_preview = None;
                    take
                }
            }
        } else {
            let avail = MAX_TABLE_EXTENT - stage.col_preview;
            let in_grid = cell.repeat.min((avail - 1) / cell.col_span + 1);
            let last_at = stage
                .col_preview
                .saturating_add((in_grid - 1).saturating_mul(cell.col_span));
            stage.col_preview = last_at.saturating_add(cell.col_span).min(MAX_TABLE_EXTENT);
            stage.covered_preview = if cell.col_span > 1 {
                Some(last_at.saturating_add(1))
            } else {
                None
            };
            in_grid
        };
        let entries_per_repeat = 1usize.saturating_add(cell.leaves.staged_entries);
        stage.staged_emissions = stage
            .staged_emissions
            .saturating_add(in_grid_repeats.saturating_mul(entries_per_repeat));
        stage.pending_text_bytes = stage
            .pending_text_bytes
            .saturating_add(in_grid_repeats.saturating_mul(cell.emitted_text_bytes()));
        stage.cells.push(cell);
        false
    }

    fn parse_empty_row(
        &mut self,
        element: &OdfElement<'a>,
        in_header: bool,
        row_cursor: &mut usize,
        header_rows: &mut usize,
    ) -> Result<(), DocumentError> {
        let repeat = attribute_usize(element, OdfAttribute::NumberRowsRepeated).unwrap_or(1);
        if in_header {
            *header_rows = header_rows.saturating_add(repeat).min(MAX_TABLE_EXTENT);
        }
        *row_cursor = row_cursor.saturating_add(repeat).min(MAX_TABLE_EXTENT);
        Ok(())
    }

    /// Emit one row template `repeat` times (or advance the cursor over an
    /// empty one). Empty rows never spend the budget.
    #[expect(
        clippy::too_many_arguments,
        reason = "row emission updates grid cursors, table cells, optional leaf sink, and truncation latch"
    )]
    fn emit_row(
        &mut self,
        cells: &[CellTemplate],
        repeat: usize,
        in_header: bool,
        row_cursor: &mut usize,
        header_rows: &mut usize,
        table: &mut OdfTable,
        mut table_leaves: Option<&mut TableLeaves<'_>>,
        truncate_after_row: bool,
    ) -> Result<(), DocumentError> {
        if cells.is_empty() {
            if in_header {
                *header_rows = header_rows.saturating_add(repeat).min(MAX_TABLE_EXTENT);
            }
            *row_cursor = row_cursor.saturating_add(repeat).min(MAX_TABLE_EXTENT);
            if truncate_after_row {
                self.stopped = true;
            }
            return Ok(());
        }
        for iter in 0..repeat {
            if self.stopped {
                return Ok(());
            }
            let row = *row_cursor;
            if row >= MAX_TABLE_EXTENT {
                self.budget.note_entries_truncated();
                if in_header {
                    let remaining_repeats = repeat - iter;
                    *header_rows = header_rows
                        .saturating_add(remaining_repeats)
                        .min(MAX_TABLE_EXTENT);
                }
                return Ok(());
            }
            let mut col = 0usize;
            // A covered cell fills a position inside the preceding span; it
            // never moves the origin cursor past the span's end.
            let mut covered_cursor: Option<usize> = None;
            for template in cells {
                if self.stopped {
                    return Ok(());
                }
                if template.leading_empty_cols > 0 {
                    col = col
                        .saturating_add(template.leading_empty_cols)
                        .min(MAX_TABLE_EXTENT);
                    covered_cursor = None;
                }
                if template.covered {
                    for _ in 0..template.repeat {
                        if self.stopped {
                            return Ok(());
                        }
                        let at = covered_cursor.unwrap_or(col);
                        match self.emit_cell(template, row, at, table, table_leaves.as_deref_mut())
                        {
                            CellEmit::Emitted => {}
                            CellEmit::OutOfGrid => break,
                            CellEmit::Stopped => return Ok(()),
                        }
                        match covered_cursor {
                            Some(next) if next.saturating_add(1) < col => {
                                covered_cursor = Some(next.saturating_add(1));
                            }
                            Some(_) => covered_cursor = None,
                            None => {
                                col = col.saturating_add(1).min(MAX_TABLE_EXTENT);
                            }
                        }
                    }
                    continue;
                }
                for _ in 0..template.repeat {
                    if self.stopped {
                        return Ok(());
                    }
                    let at = col;
                    match self.emit_cell(template, row, at, table, table_leaves.as_deref_mut()) {
                        CellEmit::Emitted => {}
                        CellEmit::OutOfGrid => break,
                        CellEmit::Stopped => return Ok(()),
                    }
                    col = col.saturating_add(template.col_span).min(MAX_TABLE_EXTENT);
                    covered_cursor = if template.col_span > 1 {
                        Some(at.saturating_add(1))
                    } else {
                        None
                    };
                }
            }
            *row_cursor = row_cursor.saturating_add(1).min(MAX_TABLE_EXTENT);
            if in_header {
                *header_rows = header_rows.saturating_add(1).min(MAX_TABLE_EXTENT);
            }
            if truncate_after_row {
                self.stopped = true;
                return Ok(());
            }
        }
        Ok(())
    }

    /// Admit and push one emitted cell, plus any ODT/ODP cell leaves onto the
    /// owning table block in row-major order.
    fn emit_cell(
        &mut self,
        template: &CellTemplate,
        row: usize,
        col: usize,
        table: &mut OdfTable,
        table_leaves: Option<&mut TableLeaves<'_>>,
    ) -> CellEmit {
        if template.text_overflow || template.leaves.text_overflow {
            self.refuse_text_overflow();
            return CellEmit::Stopped;
        }
        if template.leaves.entry_overflow {
            self.budget.note_entries_truncated();
            self.stopped = true;
            return CellEmit::Stopped;
        }
        // Filler repeats clamp the cursor without growing the grid. A later
        // populated cell beyond that boundary cannot carry a valid coordinate.
        if row >= MAX_TABLE_EXTENT || col >= MAX_TABLE_EXTENT {
            self.budget.note_entries_truncated();
            return CellEmit::OutOfGrid;
        }
        let metadata_bytes =
            template.formula.as_ref().map_or(0, String::len) + template.value_text_bytes();
        if !self.admit(
            template.text.len() + metadata_bytes,
            template.value_truncated || template.formula_truncated,
        ) {
            return CellEmit::Stopped;
        }
        let row_span = template.row_span.min(MAX_TABLE_EXTENT - row);
        let col_span = template.col_span.min(MAX_TABLE_EXTENT - col);
        let cell = OdfCell {
            row,
            col,
            value: template.value.clone(),
            text: template.text.clone(),
            formula: template.formula.clone(),
            row_span,
            col_span,
            covered: template.covered,
            value_truncated: template.value_truncated,
            formula_truncated: template.formula_truncated,
        };
        table.rows = table.rows.max(row + row_span);
        table.cols = table.cols.max(col + col_span);
        table.cells.push(cell);
        if let Some(table_leaves) = table_leaves {
            for (link, capped) in &template.leaves.links {
                let bytes = link.text.len()
                    + link.href.as_ref().map_or(0, String::len)
                    + link.title.as_ref().map_or(0, String::len);
                if !self.admit(bytes, *capped) {
                    return CellEmit::Stopped;
                }
                table_leaves.links.push(link.clone());
            }
            for (image, capped) in &template.leaves.images {
                let bytes = image.href.as_ref().map_or(0, String::len)
                    + image.name.as_ref().map_or(0, String::len)
                    + image.alt_text.as_ref().map_or(0, String::len);
                if !self.admit(bytes, *capped) {
                    return CellEmit::Stopped;
                }
                table_leaves.images.push(image.clone());
            }
        }
        CellEmit::Emitted
    }

    /// One table cell, with its value, text, formula, span attributes, and
    /// optional ODT/ODP inline leaves.
    fn parse_cell(
        &mut self,
        start: &OdfElement<'a>,
        covered: bool,
        staged_emissions: usize,
        pending_text_bytes: usize,
        collect_leaves: bool,
        mut flow: Option<&mut FlowBlocks>,
    ) -> Result<CellParse, DocumentError> {
        let repeat = attribute_usize(start, OdfAttribute::NumberColumnsRepeated).unwrap_or(1);
        let row_span = attribute_usize(start, OdfAttribute::NumberRowsSpanned)
            .unwrap_or(1)
            .max(1);
        let col_span = attribute_usize(start, OdfAttribute::NumberColumnsSpanned)
            .unwrap_or(1)
            .max(1);
        let remaining_text = self.text_limit().saturating_sub(pending_text_bytes);
        let mut sink = TextSink::new(remaining_text);
        let mut leaves = if collect_leaves {
            let max_entries = self
                .budget
                .remaining_entries()
                .saturating_sub(staged_emissions)
                .saturating_sub(1);
            Some(PendingLeaves::new(max_entries, remaining_text))
        } else {
            None
        };
        let mut first_paragraph = true;
        loop {
            if self.stopped {
                self.src.skip_current()?;
                break;
            }
            match self.src.next()? {
                XmlToken::End => break,
                XmlToken::Text(text) => {
                    // Indentation between elements is formatting, not cell text.
                    if !text.trim().is_empty() {
                        sink.push_str(&text);
                    }
                }
                XmlToken::Eof => {
                    return Err(odf_refusal(
                        "the content.xml ended with an unclosed element",
                    ));
                }
                XmlToken::Start(element) => {
                    if element_name(&element) == "p" {
                        if !first_paragraph {
                            sink.push_char('\n');
                        }
                        first_paragraph = false;
                        self.parse_inline(&mut sink, leaves.as_mut(), flow.as_deref_mut(), None)?;
                    } else {
                        self.src.skip_current()?;
                    }
                }
                XmlToken::Empty(element) => {
                    if element_name(&element) == "p" {
                        if !first_paragraph {
                            sink.push_char('\n');
                        }
                        first_paragraph = false;
                    }
                }
            }
        }
        let (text, text_overflow) = sink.finish();
        self.cell_template(
            start,
            covered,
            text,
            text_overflow,
            (repeat, row_span, col_span),
            leaves.unwrap_or_else(PendingLeaves::empty),
        )
    }

    fn empty_cell(
        &mut self,
        element: &OdfElement<'a>,
        covered: bool,
    ) -> Result<CellParse, DocumentError> {
        let repeat = attribute_usize(element, OdfAttribute::NumberColumnsRepeated).unwrap_or(1);
        let row_span = attribute_usize(element, OdfAttribute::NumberRowsSpanned)
            .unwrap_or(1)
            .max(1);
        let col_span = attribute_usize(element, OdfAttribute::NumberColumnsSpanned)
            .unwrap_or(1)
            .max(1);
        self.cell_template(
            element,
            covered,
            String::new(),
            false,
            (repeat, row_span, col_span),
            PendingLeaves::empty(),
        )
    }

    /// Turn one cell's attributes and collected text into either an empty
    /// column-skip count or a populated emission template. `max_cell_chars`
    /// caps the typed value and the formula on ODS exactly as XLSX does; on
    /// ODT/ODP the shared field cap bounds them.
    fn cell_template(
        &mut self,
        start: &OdfElement<'a>,
        covered: bool,
        text: String,
        text_overflow: bool,
        spans: (usize, usize, usize),
        leaves: PendingLeaves,
    ) -> Result<CellParse, DocumentError> {
        let (repeat, row_span, col_span) = spans;
        let repeat = repeat.max(1);
        let row_span = row_span.min(MAX_TABLE_EXTENT);
        let col_span = col_span.min(MAX_TABLE_EXTENT);
        let field_cap = self.cell_cap.chars();
        let value_type = attribute(start, OdfAttribute::ValueType);
        let raw_value = attribute(start, OdfAttribute::Value);
        let boolean_value = attribute(start, OdfAttribute::BooleanValue);
        let date_value = attribute(start, OdfAttribute::DateValue);
        let time_value = attribute(start, OdfAttribute::TimeValue);
        let string_value = attribute(start, OdfAttribute::StringValue);
        let (mut value, mut value_truncated) = match value_type {
            Some("boolean") => {
                let flag = boolean_value.or(raw_value).and_then(|raw| match raw {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                });
                (flag.map_or(OdfScalar::Empty, OdfScalar::Bool), false)
            }
            Some("float" | "currency" | "percentage") => {
                match raw_value.and_then(|raw| raw.trim().parse::<f64>().ok()) {
                    Some(number) => (OdfScalar::Number(number), false),
                    None => (OdfScalar::Empty, false),
                }
            }
            Some("date") => (
                odf_text_scalar(date_value, &text).unwrap_or(OdfScalar::Empty),
                false,
            ),
            Some("time") => (
                odf_text_scalar(time_value, &text).unwrap_or(OdfScalar::Empty),
                false,
            ),
            Some("string") => (
                odf_text_scalar(string_value, &text).unwrap_or(OdfScalar::Empty),
                false,
            ),
            Some(_) => (OdfScalar::Empty, false),
            None if !text.is_empty() => (OdfScalar::Text(text.clone()), false),
            None => (OdfScalar::Empty, false),
        };
        if let OdfScalar::Text(value_text) = &value {
            let (capped, cut) = cap_text(value_text, field_cap);
            if cut {
                value = OdfScalar::Text(capped.to_string());
                value_truncated = true;
            }
        }
        let (formula, formula_truncated) = match attribute(start, OdfAttribute::Formula) {
            Some(formula) => {
                let (capped, cut) = cap_text(formula, field_cap);
                (Some(capped.to_string()), cut)
            }
            None => (None, false),
        };
        let populated = covered
            || row_span > 1
            || col_span > 1
            || !text.is_empty()
            || text_overflow
            || formula.is_some()
            || matches!(&value, OdfScalar::Bool(_) | OdfScalar::Number(_))
            || matches!(&value, OdfScalar::Text(text) if !text.is_empty())
            || !leaves.is_empty();
        if !populated {
            return Ok(CellParse::Empty {
                skip_cols: repeat.saturating_mul(col_span),
            });
        }
        Ok(CellParse::Populated(CellTemplate {
            leading_empty_cols: 0,
            repeat,
            row_span,
            col_span,
            covered,
            value,
            value_truncated,
            text,
            text_overflow,
            formula,
            formula_truncated,
            leaves,
        }))
    }

    /// Admit all staged links and images onto `out_links` / `out_images`.
    /// Refusal or staged overflow stops admission and returns `false` so the
    /// owning block can roll back cleanly.
    fn admit_pending_leaves(
        &mut self,
        leaves: PendingLeaves,
        out_links: &mut Vec<OdfLink>,
        out_images: &mut Vec<OdfImage>,
    ) -> bool {
        if leaves.text_overflow {
            self.refuse_text_overflow();
            return false;
        }
        if leaves.entry_overflow {
            self.budget.note_entries_truncated();
            self.stopped = true;
            return false;
        }
        for (link, capped) in leaves.links {
            let bytes = link.text.len()
                + link.href.as_ref().map_or(0, String::len)
                + link.title.as_ref().map_or(0, String::len);
            if !self.admit(bytes, capped) {
                return false;
            }
            out_links.push(link);
        }
        for (image, capped) in leaves.images {
            let bytes = image.href.as_ref().map_or(0, String::len)
                + image.name.as_ref().map_or(0, String::len)
                + image.alt_text.as_ref().map_or(0, String::len);
            if !self.admit(bytes, capped) {
                return false;
            }
            out_images.push(image);
        }
        true
    }
}

/// Outcome of trying to emit one cell into a table grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CellEmit {
    /// Cell (and any ODT/ODP table leaves) admitted and pushed.
    Emitted,
    /// Coordinate fell at or past [`MAX_TABLE_EXTENT`]; only the inner repeat
    /// loop stops so remaining cells and later rows keep advancing.
    OutOfGrid,
    /// Budget or text overflow latched `stopped`; abort table emission.
    Stopped,
}

/// Sink for ODT/ODP table-cell links and images attached to the owning
/// `"table"` [`OdfBlock`]. Absent on ODS sheets.
struct TableLeaves<'b> {
    links: &'b mut Vec<OdfLink>,
    images: &'b mut Vec<OdfImage>,
}

/// Result of parsing one cell element: either pure filler column count or a
/// populated cell template.
enum CellParse {
    Empty { skip_cols: usize },
    Populated(CellTemplate),
}

/// Bounded per-row staging state during [`OdfReader::parse_row`].
#[derive(Default)]
struct RowStageState {
    cells: Vec<CellTemplate>,
    pending_empty_cols: usize,
    pending_text_bytes: usize,
    col_preview: usize,
    covered_preview: Option<usize>,
    staged_emissions: usize,
    truncate_after_row: bool,
}

/// One block's or cell's staged leaves, bounded by the caller's remaining
/// entry and text budgets so an unemitted scope cannot stage unbounded objects
/// before admission. Metadata fields are capped at push time and freed
/// immediately if staging overflows.
struct PendingLeaves {
    links: Vec<(OdfLink, bool)>,
    images: Vec<(OdfImage, bool)>,
    max_entries: usize,
    max_text_bytes: usize,
    staged_entries: usize,
    staged_text_bytes: usize,
    entry_overflow: bool,
    text_overflow: bool,
}

impl PendingLeaves {
    fn empty() -> Self {
        Self {
            links: Vec::new(),
            images: Vec::new(),
            max_entries: 0,
            max_text_bytes: 0,
            staged_entries: 0,
            staged_text_bytes: 0,
            entry_overflow: false,
            text_overflow: false,
        }
    }

    fn new(max_entries: usize, max_text_bytes: usize) -> Self {
        Self {
            links: Vec::new(),
            images: Vec::new(),
            max_entries,
            max_text_bytes,
            staged_entries: 0,
            staged_text_bytes: 0,
            entry_overflow: false,
            text_overflow: false,
        }
    }

    fn is_overflowed(&self) -> bool {
        self.entry_overflow || self.text_overflow
    }

    fn is_empty(&self) -> bool {
        self.links.is_empty() && self.images.is_empty() && !self.is_overflowed()
    }

    fn clear_on_overflow(&mut self) {
        self.links.clear();
        self.links.shrink_to(0);
        self.images.clear();
        self.images.shrink_to(0);
    }

    fn push_link(&mut self, text: String, href: Option<String>, title: Option<String>) {
        if self.is_overflowed() {
            return;
        }
        if self.staged_entries >= self.max_entries {
            self.entry_overflow = true;
            self.clear_on_overflow();
            return;
        }
        let (href, href_capped) = optional_field(href.as_deref());
        let (title, title_capped) = optional_field(title.as_deref());
        let bytes = text
            .len()
            .saturating_add(href.as_ref().map_or(0, String::len))
            .saturating_add(title.as_ref().map_or(0, String::len));
        if bytes > self.max_text_bytes.saturating_sub(self.staged_text_bytes) {
            self.text_overflow = true;
            self.clear_on_overflow();
            return;
        }
        self.staged_entries += 1;
        self.staged_text_bytes += bytes;
        self.links
            .push((OdfLink { text, href, title }, href_capped || title_capped));
    }

    fn push_image(&mut self, href: Option<String>, name: Option<String>, alt_text: Option<String>) {
        if self.is_overflowed() {
            return;
        }
        if self.staged_entries >= self.max_entries {
            self.entry_overflow = true;
            self.clear_on_overflow();
            return;
        }
        let (href, href_capped) = optional_field(href.as_deref());
        let (name, name_capped) = optional_field(name.as_deref());
        let (alt_text, alt_capped) = optional_field(alt_text.as_deref());
        let bytes = href
            .as_ref()
            .map_or(0, String::len)
            .saturating_add(name.as_ref().map_or(0, String::len))
            .saturating_add(alt_text.as_ref().map_or(0, String::len));
        if bytes > self.max_text_bytes.saturating_sub(self.staged_text_bytes) {
            self.text_overflow = true;
            self.clear_on_overflow();
            return;
        }
        self.staged_entries += 1;
        self.staged_text_bytes += bytes;
        self.images.push((
            OdfImage {
                href,
                name,
                alt_text,
            },
            href_capped || name_capped || alt_capped,
        ));
    }
}

/// ODF drawing shapes whose raw text paragraphs remain useful even though the
/// structure vocabulary deliberately has no style-derived shape kind.
fn is_text_bearing_shape(name: &str) -> bool {
    matches!(
        name,
        "custom-shape" | "rect" | "ellipse" | "polygon" | "path" | "line" | "connector" | "caption"
    )
}

/// Merge a page child's blocks and comments into the slide (an annotation
/// inside a frame's text box belongs to the slide, not to nothing).
fn absorb_into_slide(slide: &mut OdpSlide, mut flow: FlowBlocks) {
    slide.blocks.append(&mut flow.blocks);
    slide.comments.append(&mut flow.comments);
}

/// One populated cell's parsed attributes/content before repeat expansion.
struct CellTemplate {
    leading_empty_cols: usize,
    repeat: usize,
    row_span: usize,
    col_span: usize,
    covered: bool,
    value: OdfScalar,
    value_truncated: bool,
    text: String,
    text_overflow: bool,
    formula: Option<String>,
    formula_truncated: bool,
    leaves: PendingLeaves,
}

impl CellTemplate {
    fn value_text_bytes(&self) -> usize {
        match &self.value {
            OdfScalar::Text(text) => text.len(),
            _ => 0,
        }
    }

    fn emitted_text_bytes(&self) -> usize {
        self.text
            .len()
            .saturating_add(self.value_text_bytes())
            .saturating_add(self.formula.as_ref().map_or(0, String::len))
            .saturating_add(self.leaves.staged_text_bytes)
    }
}

/// A bounded text accumulator: every push stops at the remaining text budget,
/// so a hostile paragraph or `<text:s text:c="…">` run cannot allocate past
/// what the payload could ever emit. Overflow means the entry is omitted whole
/// by the caller.
struct TextSink {
    text: String,
    limit: usize,
    overflow: bool,
}

impl TextSink {
    fn new(limit: usize) -> Self {
        Self {
            text: String::new(),
            limit,
            overflow: false,
        }
    }

    fn empty() -> Self {
        Self::new(0)
    }

    fn len(&self) -> usize {
        self.text.len()
    }

    fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    fn push_str(&mut self, value: &str) {
        if self.overflow || value.is_empty() {
            return;
        }
        let remaining = self.limit.saturating_sub(self.text.len());
        if value.len() <= remaining {
            self.text.push_str(value);
        } else {
            let cut = floor_char_boundary(value, remaining);
            self.text.push_str(&value[..cut]);
            self.overflow = true;
        }
    }

    fn push_char(&mut self, value: char) {
        let mut buffer = [0u8; 4];
        self.push_str(value.encode_utf8(&mut buffer));
    }

    fn push_spaces(&mut self, count: usize) {
        if self.overflow || count == 0 {
            return;
        }
        let remaining = self.limit.saturating_sub(self.text.len());
        let take = count.min(remaining);
        self.text.extend(std::iter::repeat_n(' ', take));
        if take < count {
            self.overflow = true;
        }
    }

    fn slice_from(&self, start: usize) -> String {
        self.text.get(start..).unwrap_or_default().to_string()
    }

    fn finish(self) -> (String, bool) {
        (self.text, self.overflow)
    }

    fn mark_overflow(&mut self) {
        self.overflow = true;
    }
}

/// The largest byte index at or before `limit` that is a char boundary.
fn floor_char_boundary(text: &str, limit: usize) -> usize {
    let mut cut = limit.min(text.len());
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    cut
}

/// The ODF attribute local names the reader looks up. Namespace prefixes vary
/// between writers (`office:value-type`, `table:formula`, `xlink:href`), so
/// the local name is the stable identity; this closed vocabulary gives each
/// prepared lookup a dense ordinal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum OdfAttribute {
    OutlineLevel,
    StyleName,
    Name,
    Href,
    Title,
    C,
    NoteClass,
    ValueType,
    Value,
    BooleanValue,
    DateValue,
    TimeValue,
    StringValue,
    Formula,
    NumberColumnsRepeated,
    NumberRowsSpanned,
    NumberColumnsSpanned,
    NumberRowsRepeated,
}

impl OdfAttribute {
    fn from_local_name(name: &[u8]) -> Option<Self> {
        match name {
            b"outline-level" => Some(Self::OutlineLevel),
            b"style-name" => Some(Self::StyleName),
            b"name" => Some(Self::Name),
            b"href" => Some(Self::Href),
            b"title" => Some(Self::Title),
            b"c" => Some(Self::C),
            b"note-class" => Some(Self::NoteClass),
            b"value-type" => Some(Self::ValueType),
            b"value" => Some(Self::Value),
            b"boolean-value" => Some(Self::BooleanValue),
            b"date-value" => Some(Self::DateValue),
            b"time-value" => Some(Self::TimeValue),
            b"string-value" => Some(Self::StringValue),
            b"formula" => Some(Self::Formula),
            b"number-columns-repeated" => Some(Self::NumberColumnsRepeated),
            b"number-rows-spanned" => Some(Self::NumberRowsSpanned),
            b"number-columns-spanned" => Some(Self::NumberColumnsSpanned),
            b"number-rows-repeated" => Some(Self::NumberRowsRepeated),
            _ => None,
        }
    }

    fn index(self) -> usize {
        self as usize
    }

    fn bit(self) -> u32 {
        1u32 << self.index()
    }
}

/// One start/empty element's attributes decoded and scalar-checked once at
/// the token boundary. Values are ordered by attribute ordinal so a lookup is
/// a presence-bit test plus a popcount index; the first occurrence of a local
/// name wins, matching the previous attribute-order scan.
struct PreparedAttributes {
    present: u32,
    entries: Vec<(OdfAttribute, String)>,
}

impl PreparedAttributes {
    fn prepare(element: &BytesStart<'_>) -> Result<Self, XmlStepError> {
        ensure_xml_content_scalars(element.name().into_inner())?;
        let mut present = 0u32;
        let mut entries: Vec<(OdfAttribute, String)> = Vec::new();
        for attribute in element.attributes() {
            let attribute = attribute.map_err(|err| invalid_attribute(element, err))?;
            ensure_xml_content_scalars(attribute.key.as_ref())?;
            let value = attribute
                .normalized_value(XmlVersion::Explicit1_0)
                .map_err(|err| invalid_attribute(element, err))?;
            if let Some(scalar) = illegal_xml_scalar(&value) {
                ensure_xml_content_scalars(attribute.value.as_ref())?;
                return Err(invalid_attribute(
                    element,
                    format!("illegal XML scalar U+{:04X}", scalar as u32),
                ));
            }
            #[cfg(test)]
            note_xml_attribute_decode();
            let Some(name) =
                OdfAttribute::from_local_name(attribute.key.local_name().into_inner().as_bytes())
            else {
                continue;
            };
            let bit = name.bit();
            if present & bit != 0 {
                continue;
            }
            present |= bit;
            entries.push((name, value.into_owned()));
        }
        entries.sort_unstable_by_key(|(name, _)| *name);
        Ok(Self { present, entries })
    }

    fn get(&self, name: OdfAttribute) -> Option<&str> {
        let bit = name.bit();
        if self.present & bit == 0 {
            return None;
        }
        let index = (self.present & (bit - 1)).count_ones() as usize;
        self.entries.get(index).map(|(_, value)| value.as_str())
    }
}

/// One start/empty element with its local name still in the raw event and its
/// attributes in the prepared view every `parse_*` lookup reads.
struct OdfElement<'a> {
    start: BytesStart<'a>,
    attributes: PreparedAttributes,
}

impl OdfElement<'_> {
    fn local_name(&self) -> &str {
        self.start.local_name().into_inner()
    }

    fn attribute(&self, name: OdfAttribute) -> Option<&str> {
        self.attributes.get(name)
    }
}

#[cfg(test)]
thread_local! {
    static XML_ATTRIBUTE_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_xml_attribute_decode() {
    XML_ATTRIBUTE_DECODES.with(|count| count.set(count.get() + 1));
}

/// Number of raw XML attribute values this thread has decoded while walking
/// ODF parts. Used to pin that each attribute is decoded once per element.
#[cfg(test)]
pub(super) fn xml_attribute_decodes() -> usize {
    XML_ATTRIBUTE_DECODES.with(std::cell::Cell::get)
}

/// The bounded XML token stream: one wrapper enforces the DTD/entity, depth,
/// and event caps for both the content and the manifest walk.
struct XmlSource<'a> {
    xml: &'a [u8],
    reader: Reader<&'a [u8]>,
    events: usize,
    depth: usize,
    root_seen: bool,
}

/// One accepted event: comments, processing instructions, and declarations are
/// consumed by [`XmlSource::step`] rather than surfaced.
enum XmlToken<'a> {
    Start(OdfElement<'a>),
    Empty(OdfElement<'a>),
    End,
    Text(Cow<'a, str>),
    Eof,
}

/// Failure from one [`XmlSource::step`]: either a malformed/over-limit XML
/// reason or an error raised by the caller's start-element hook.
enum XmlStepError {
    Xml(String),
    Hook(DocumentError),
}

impl<'a> XmlSource<'a> {
    fn new(xml: &'a [u8]) -> Self {
        let xml = strip_bom(xml);
        let mut reader = Reader::from_reader(xml);
        reader.config_mut().enable_all_checks(true);
        Self {
            xml,
            reader,
            events: 0,
            depth: 0,
            root_seen: false,
        }
    }

    fn next(&mut self) -> Result<XmlToken<'a>, DocumentError> {
        self.step(|_| Ok(())).map_err(|err| match err {
            XmlStepError::Xml(reason) => odf_refusal(format!("the content.xml {reason}")),
            XmlStepError::Hook(err) => err,
        })
    }

    /// Advance to the next accepted token. `on_start` runs on every
    /// `Event::Start` and `Event::Empty` before raw markup and attributes are
    /// validated, so fail-closed element checks (such as
    /// `manifest:encryption-data`) cannot be downgraded by malformed markup on
    /// the same element.
    fn step(
        &mut self,
        mut on_start: impl FnMut(&BytesStart<'a>) -> Result<(), DocumentError>,
    ) -> Result<XmlToken<'a>, XmlStepError> {
        loop {
            self.events += 1;
            if self.events > MAX_XML_EVENTS {
                return Err(XmlStepError::Xml(format!(
                    "emits more than {MAX_XML_EVENTS} XML events"
                )));
            }
            match self.reader.read_event() {
                Ok(Event::Start(element)) => {
                    on_start(&element).map_err(XmlStepError::Hook)?;
                    let element = prepare_element(element)?;
                    if self.depth == 0 {
                        if self.root_seen {
                            return Err(XmlStepError::Xml(
                                "carries more than one document root".to_string(),
                            ));
                        }
                        self.root_seen = true;
                    }
                    self.depth += 1;
                    if self.depth > MAX_XML_DEPTH {
                        return Err(XmlStepError::Xml(format!(
                            "nests elements deeper than {MAX_XML_DEPTH} levels"
                        )));
                    }
                    return Ok(XmlToken::Start(element));
                }
                Ok(Event::Empty(element)) => {
                    on_start(&element).map_err(XmlStepError::Hook)?;
                    let element = prepare_element(element)?;
                    if self.depth == 0 {
                        if self.root_seen {
                            return Err(XmlStepError::Xml(
                                "carries more than one document root".to_string(),
                            ));
                        }
                        self.root_seen = true;
                    }
                    return Ok(XmlToken::Empty(element));
                }
                Ok(Event::End(end)) => {
                    ensure_xml_content_scalars(&end)?;
                    self.depth = self.depth.saturating_sub(1);
                    return Ok(XmlToken::End);
                }
                Ok(Event::Text(text)) => {
                    let text = text.xml_content(XmlVersion::Explicit1_0);
                    ensure_xml_content_scalars(&text)?;
                    if self.depth == 0 {
                        if text.trim().is_empty() {
                            continue;
                        }
                        return Err(XmlStepError::Xml(
                            "carries text outside the document root".to_string(),
                        ));
                    }
                    return Ok(XmlToken::Text(text));
                }
                Ok(Event::CData(data)) => {
                    let data = data.into_inner();
                    ensure_xml_content_scalars(&data)?;
                    if self.depth == 0 {
                        return Err(XmlStepError::Xml(
                            "carries CDATA outside the document root".to_string(),
                        ));
                    }
                    return Ok(XmlToken::Text(data));
                }
                Ok(Event::GeneralRef(reference)) => {
                    let raw = reference.as_ref();
                    ensure_xml_content_scalars(raw)?;
                    let resolved = resolve_without_a_dtd(raw)
                        .map_err(|detail| XmlStepError::Xml(format!("did not parse: {detail}")))?
                        .ok_or_else(|| {
                            XmlStepError::Xml(
                                "references an entity that only a DTD could resolve".to_string(),
                            )
                        })?;
                    ensure_xml_content_scalars(&resolved)?;
                    return Ok(XmlToken::Text(resolved));
                }
                Ok(Event::DocType(declaration)) => {
                    ensure_xml_content_scalars(&declaration)?;
                    return Err(XmlStepError::Xml(
                        "declares a document type definition".to_string(),
                    ));
                }
                Ok(Event::Comment(comment)) => {
                    ensure_xml_content_scalars(&comment)?;
                    continue;
                }
                Ok(Event::PI(instruction)) => {
                    ensure_xml_content_scalars(&instruction)?;
                    continue;
                }
                Ok(Event::Decl(declaration)) => {
                    ensure_xml_content_scalars(&declaration)?;
                    continue;
                }
                Ok(Event::Eof) => {
                    if self.depth != 0 {
                        return Err(XmlStepError::Xml(
                            "ended with an unclosed element".to_string(),
                        ));
                    }
                    if !self.root_seen {
                        return Err(XmlStepError::Xml("has no document root".to_string()));
                    }
                    return Ok(XmlToken::Eof);
                }
                Err(err) => {
                    // quick-xml can reject a malformed token before emitting
                    // it (for example, a closing name with an illegal scalar).
                    // Check that raw token before surfacing the parser error.
                    let start = self.reader.error_position() as usize;
                    let end = self.reader.buffer_position() as usize;
                    if let Some(raw) = self.xml.get(start..end)
                        && let Ok(raw) = std::str::from_utf8(raw)
                    {
                        ensure_xml_content_scalars(raw)?;
                    }
                    return Err(XmlStepError::Xml(format!("did not parse: {err}")));
                }
            }
        }
    }

    /// Consume the rest of the current element (its matching end included).
    fn skip_current(&mut self) -> Result<(), DocumentError> {
        let inner = self.depth;
        while self.depth >= inner {
            if let XmlToken::Eof = self.next()? {
                return Err(odf_refusal(
                    "the content.xml ended with an unclosed element",
                ));
            }
        }
        Ok(())
    }

    /// Consume events to EOF, keeping the depth/event/DTD caps in force for the
    /// part the payload already read (a malformed tail fails closed).
    fn skip_to_eof(&mut self) -> Result<(), DocumentError> {
        loop {
            if let XmlToken::Eof = self.next()? {
                return Ok(());
            }
        }
    }
}

/// The ODF reader's refusal: every message names the reader so a caller can
/// tell a structure refusal from a conversion one.
fn odf_refusal(what: impl Into<String>) -> DocumentError {
    Convert(format!("odf: {}", what.into()))
}

fn strip_bom(xml: &[u8]) -> &[u8] {
    xml.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(xml)
}

fn illegal_xml_scalar(text: &str) -> Option<char> {
    text.chars().find(|&scalar| {
        !matches!(
            scalar,
            '\u{9}'
                | '\u{A}'
                | '\u{D}'
                | '\u{20}'..='\u{D7FF}'
                | '\u{E000}'..='\u{FFFD}'
                | '\u{10000}'..='\u{10FFFF}'
        )
    })
}

/// Refuse an illegal XML scalar found in decoded text, CDATA, comments,
/// instructions, declarations, names, or entity references. Streaming catches
/// what the old whole-file pre-scan did, with identical refusal wording.
fn ensure_xml_content_scalars(text: &str) -> Result<(), XmlStepError> {
    if let Some(scalar) = illegal_xml_scalar(text) {
        return Err(XmlStepError::Xml(format!(
            "carries illegal XML scalar U+{:04X}",
            scalar as u32
        )));
    }
    Ok(())
}

/// Preserve the raw illegal-scalar refusal when malformed or undecodable
/// attributes would otherwise hide it. The raw span is rescanned only on an
/// attribute error; valid tags check raw names during preparation and validate
/// raw values through their decoded representation.
fn invalid_attribute(element: &BytesStart<'_>, error: impl std::fmt::Display) -> XmlStepError {
    if let Err(err) = ensure_xml_content_scalars(element.attributes_raw()) {
        return err;
    }
    XmlStepError::Xml(format!("carries an invalid attribute: {error}"))
}

/// Decode and validate a start/empty element's attributes once into its
/// prepared lookup view. quick-xml decodes attribute values on demand, so the
/// token boundary must still validate every attribute, not only those the
/// payload consumes.
fn prepare_element<'a>(element: BytesStart<'a>) -> Result<OdfElement<'a>, XmlStepError> {
    let attributes = PreparedAttributes::prepare(&element)?;
    Ok(OdfElement {
        start: element,
        attributes,
    })
}

fn local_name_is(element: &OdfElement<'_>, name: &[u8]) -> bool {
    element.local_name().as_bytes() == name
}

fn element_name<'b>(element: &'b OdfElement<'_>) -> &'b str {
    element.local_name()
}

fn attribute<'b>(element: &'b OdfElement<'_>, name: OdfAttribute) -> Option<&'b str> {
    element.attribute(name)
}

fn attribute_usize(element: &OdfElement<'_>, name: OdfAttribute) -> Option<usize> {
    attribute(element, name).and_then(|value| value.trim().parse::<usize>().ok())
}

fn attribute_u32(element: &OdfElement<'_>, name: OdfAttribute) -> Option<u32> {
    attribute(element, name).and_then(|value| value.trim().parse::<u32>().ok())
}

/// Cap an optional metadata field; empty becomes `None` (ODF writes an empty
/// attribute for "declared but unnamed", which the payload reports as absent).
fn optional_field(value: Option<&str>) -> (Option<String>, bool) {
    match value {
        None | Some("") => (None, false),
        Some(value) => {
            let (capped, cut) = cap_field(value);
            (Some(capped.to_string()), cut)
        }
    }
}

/// The typed text value a string/date/time cell carries: the declared
/// attribute when it has one, otherwise the visible text, otherwise nothing.
fn odf_text_scalar(declared: Option<&str>, text: &str) -> Option<OdfScalar> {
    declared
        .map(str::to_string)
        .or_else(|| (!text.is_empty()).then(|| text.to_string()))
        .map(OdfScalar::Text)
}

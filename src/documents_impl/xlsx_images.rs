//! The SpreadsheetML (`xlsx`/`xlsm`/`xltx`/`xltm`) placement walker.
//!
//! Workbook sheet order drives provenance (`section` and `section_label`).
//! Only `xl/workbook.xml`, workbook `.rels`, worksheet `.rels`, drawing XML,
//! drawing `.rels`, and selected media are read: a worksheet's row/cell XML
//! (`xl/worksheets/sheetN.xml`) is never opened, inflated, or parsed.

use office_oxide::xlsx::CellRef;

use crate::zip_audit::ZipPart;

use super::DocumentError;
use super::images::{ImageLimits, ImagePlacement, ImagesCollector, normalize_text_value};
use super::ooxml_images::{
    AlternateContentTracker, OoxmlPackage, admit_ooxml_placement, attribute, attributes,
};
use super::opc::{
    OpcContentTypes, OpcIndex, OpcRels, PLACEMENT_XML_CAP, PackageReader, PartSource,
    is_drawing_relationship_type, is_worksheet_relationship_type, load_content_types, load_rels,
    resolve_office_document,
};
use super::xml::{CheckedXml, MAX_PLACEMENT_XML_DEPTH, OoxmlNs, XmlAttrNs, XmlElement, XmlEvent};

/// Extract all SpreadsheetML placements from one resolved ZIP directory and
/// package reader.
pub(super) fn extract_xlsx_package<S: PartSource>(
    parts: &[ZipPart<'_>],
    mut reader: PackageReader<S>,
    limits: &ImageLimits,
) -> Result<super::DocumentImagesResult, DocumentError> {
    let index = OpcIndex::build(parts)?;
    let content_types = load_content_types(&mut reader, parts, &index)?;
    let root_rels = load_rels(&mut reader, parts, &index, None)?.ok_or_else(|| {
        DocumentError::Convert(
            "document_images: package is missing required _rels/.rels relationship part".into(),
        )
    })?;
    let workbook_index = resolve_office_document(&root_rels, &index)?;
    let workbook_part = index.name(workbook_index).to_string();
    let workbook_rels =
        load_rels(&mut reader, parts, &index, Some(&workbook_part))?.unwrap_or_else(OpcRels::empty);
    let workbook_xml = reader.read_xml(&parts[workbook_index], PLACEMENT_XML_CAP, "workbook")?;
    let sheets = parse_workbook_sheets(&workbook_xml)?;
    let mut collector = ImagesCollector::new(*limits);
    for (section, sheet) in sheets.iter().enumerate() {
        if collector.is_stopped() {
            break;
        }
        let Some(rel) = workbook_rels.get(&sheet.rid) else {
            return Err(DocumentError::Convert(format!(
                "document_images: workbook sheet '{}' relationship id '{}' is not declared",
                sheet.name, sheet.rid
            )));
        };
        let Some(sheet_target) = rel.target.as_deref() else {
            continue;
        };
        if !is_worksheet_relationship_type(&rel.rel_type) {
            continue;
        }
        if index.find(sheet_target).is_none() {
            return Err(DocumentError::Convert(format!(
                "document_images: worksheet relationship target '{}' is missing from the package",
                sheet_target
            )));
        }
        let sheet_rels = load_rels(&mut reader, parts, &index, Some(sheet_target))?
            .unwrap_or_else(OpcRels::empty);
        for drawing_rel in &sheet_rels.entries {
            if collector.is_stopped() {
                break;
            }
            if !is_drawing_relationship_type(&drawing_rel.rel_type) {
                continue;
            }
            let Some(drawing_target) = drawing_rel.target.as_deref() else {
                continue;
            };
            let drawing_index = index.find(drawing_target).ok_or_else(|| {
                DocumentError::Convert(format!(
                    "document_images: drawing relationship target '{}' is missing from the \
                     package",
                    drawing_target
                ))
            })?;
            let drawing_part = index.name(drawing_index).to_string();
            let drawing_rels = load_rels(&mut reader, parts, &index, Some(&drawing_part))?
                .unwrap_or_else(OpcRels::empty);
            let drawing_xml =
                reader.read_xml(&parts[drawing_index], PLACEMENT_XML_CAP, "drawing")?;
            let context = DrawingContext {
                section,
                section_label: sheet.section_label.as_deref(),
                text_cut: sheet.text_cut,
                parts,
                index: &index,
                content_types: &content_types,
                rels: &drawing_rels,
            };
            walk_drawing_images(&drawing_xml, &context, &mut reader, &mut collector)?;
        }
    }
    Ok(collector.finish("xlsx"))
}

struct SheetEntry {
    name: String,
    section_label: Option<String>,
    text_cut: bool,
    rid: String,
}

/// Parse the ordered workbook `<sheets>` list: each sheet's name and its
/// relationship id.
fn parse_workbook_sheets(xml: &[u8]) -> Result<Vec<SheetEntry>, DocumentError> {
    let mut checked = CheckedXml::new(xml, Some(MAX_PLACEMENT_XML_DEPTH));
    let mut root_seen = false;
    let mut sheets_list: Option<(usize, usize)> = None;
    let mut alternate_content = AlternateContentTracker::default();
    let mut sheets = Vec::new();
    while let Some(event) = checked
        .next_event()
        .map_err(|err| DocumentError::Convert(format!("document_images: workbook {err}")))?
    {
        let depth = checked.depth();
        let empty = matches!(&event, XmlEvent::Empty(_));
        match event {
            XmlEvent::Start(element) | XmlEvent::Empty(element) => {
                let element_depth = if empty { depth + 1 } else { depth };
                let ns = element.ns;
                let local = element.local();
                if !root_seen {
                    root_seen = true;
                    if ns != OoxmlNs::Spreadsheet || local != "workbook" {
                        return Err(DocumentError::Convert(
                            "document_images: workbook root is not workbook".into(),
                        ));
                    }
                }
                if ns == OoxmlNs::MarkupCompatibility {
                    alternate_content.start(local, element_depth, empty);
                    continue;
                }
                if alternate_content.skip_content() {
                    continue;
                }
                match (ns, local) {
                    (OoxmlNs::Spreadsheet, "sheets") if !empty && sheets_list.is_none() => {
                        sheets_list = Some((element_depth, alternate_content.open_wrapper_depth()));
                    }
                    (OoxmlNs::Spreadsheet, "sheet")
                        if sheets_list.is_some_and(|(list_depth, list_wrappers)| {
                            alternate_content
                                .open_wrapper_depth()
                                .checked_sub(list_wrappers)
                                .and_then(|wrappers| list_depth.checked_add(wrappers))
                                .is_some_and(|parent| element_depth.checked_sub(1) == Some(parent))
                        }) =>
                    {
                        let attrs = attributes(&element, &[(XmlAttrNs::Empty, "name")])?;
                        let name = attrs[0]
                            .as_ref()
                            .filter(|value| !value.is_empty())
                            .cloned()
                            .ok_or_else(|| {
                                DocumentError::Convert(
                                    "document_images: workbook sheet is missing its name".into(),
                                )
                            })?;
                        let rid = attribute(&element, XmlAttrNs::Relationships, "id")?
                            .filter(|value| !value.is_empty())
                            .ok_or_else(|| {
                                DocumentError::Convert(format!(
                                    "document_images: workbook sheet '{name}' is missing its \
                                     relationship id"
                                ))
                            })?;
                        let (section_label, text_cut) = normalize_text_value(&name, false);
                        sheets.push(SheetEntry {
                            name,
                            section_label,
                            text_cut,
                            rid,
                        });
                        alternate_content.note_shape();
                    }
                    _ => {}
                }
            }
            XmlEvent::End(element) => {
                if element.ns == OoxmlNs::MarkupCompatibility {
                    alternate_content.end(element.local(), depth + 1);
                    continue;
                }
                if alternate_content.skip_content() {
                    continue;
                }
                if element.ns == OoxmlNs::Spreadsheet
                    && element.local() == "sheets"
                    && sheets_list.is_some_and(|(list_depth, _)| list_depth == depth + 1)
                {
                    sheets_list = None;
                }
            }
            XmlEvent::Text(_) => {}
        }
    }
    Ok(sheets)
}

struct DrawingContext<'a, 'n> {
    section: usize,
    section_label: Option<&'a str>,
    text_cut: bool,
    parts: &'a [ZipPart<'n>],
    index: &'a OpcIndex,
    content_types: &'a OpcContentTypes,
    rels: &'a OpcRels,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CoordField {
    Column,
    Row,
}

struct AnchorState {
    anchored: bool,
    depth: usize,
    in_from: bool,
    coord_field: Option<CoordField>,
    coord_buf: String,
    col: Option<u32>,
    row: Option<u32>,
}

impl AnchorState {
    fn location(&self) -> Option<String> {
        if !self.anchored {
            return None;
        }
        let col = self.col?;
        let row = self.row?;
        // `CellRef::col_name` adds one internally, so refuse the one 0-based
        // index whose shifted value overflows `u32`.
        let column = (col < u32::MAX).then(|| CellRef::col_name(col))?;
        let row_number = row.checked_add(1)?;
        Some(format!("{column}{row_number}"))
    }
}

struct AltScope {
    depth: usize,
    descr: Option<String>,
}

fn walk_drawing_images<S: PartSource>(
    xml: &[u8],
    context: &DrawingContext<'_, '_>,
    reader: &mut PackageReader<S>,
    collector: &mut ImagesCollector,
) -> Result<(), DocumentError> {
    DrawingWalker::new(context, reader, collector).walk(xml)
}

struct DrawingWalker<'a, 'n, S: PartSource> {
    context: &'a DrawingContext<'a, 'n>,
    reader: &'a mut PackageReader<S>,
    collector: &'a mut ImagesCollector,
    alt_scopes: Vec<AltScope>,
    alternate_content: AlternateContentTracker,
    anchor: Option<AnchorState>,
    root_seen: bool,
}

impl<'a, 'n, S: PartSource> DrawingWalker<'a, 'n, S> {
    fn new(
        context: &'a DrawingContext<'a, 'n>,
        reader: &'a mut PackageReader<S>,
        collector: &'a mut ImagesCollector,
    ) -> Self {
        Self {
            context,
            reader,
            collector,
            alt_scopes: Vec::new(),
            alternate_content: AlternateContentTracker::default(),
            anchor: None,
            root_seen: false,
        }
    }

    fn walk(&mut self, xml: &[u8]) -> Result<(), DocumentError> {
        let mut checked = CheckedXml::new(xml, Some(MAX_PLACEMENT_XML_DEPTH));
        while let Some(event) = checked
            .next_event()
            .map_err(|err| DocumentError::Convert(format!("document_images: drawing {err}")))?
        {
            let depth = checked.depth();
            match event {
                XmlEvent::Start(element) => {
                    let (ns, local) = (element.ns, element.local());
                    self.check_root(ns, local)?;
                    if ns == OoxmlNs::MarkupCompatibility {
                        self.alternate_content.start(local, depth, false);
                    } else if !self.alternate_content.skip_content() {
                        self.handle_element(&element, depth, false)?;
                    }
                }
                XmlEvent::Empty(element) => {
                    let (ns, local) = (element.ns, element.local());
                    self.check_root(ns, local)?;
                    if ns == OoxmlNs::MarkupCompatibility {
                        self.alternate_content.start(local, depth + 1, true);
                    } else if !self.alternate_content.skip_content() {
                        self.handle_element(&element, depth + 1, true)?;
                    }
                }
                XmlEvent::End(element) => {
                    if element.ns == OoxmlNs::MarkupCompatibility {
                        self.alternate_content.end(element.local(), depth + 1);
                    } else if !self.alternate_content.skip_content() {
                        self.handle_end(element.ns, element.local(), depth);
                    }
                }
                XmlEvent::Text(text) => {
                    if !self.alternate_content.skip_content()
                        && let Some(anchor) = self.anchor.as_mut()
                        && anchor.coord_field.is_some()
                    {
                        anchor.coord_buf.push_str(&text);
                    }
                }
            }
            if self.collector.is_stopped() {
                break;
            }
        }
        Ok(())
    }

    fn check_root(&mut self, ns: OoxmlNs, local: &str) -> Result<(), DocumentError> {
        if self.root_seen {
            return Ok(());
        }
        self.root_seen = true;
        if ns != OoxmlNs::SpreadsheetDrawing || local != "wsDr" {
            return Err(DocumentError::Convert(
                "document_images: drawing root is not xdr:wsDr".into(),
            ));
        }
        Ok(())
    }

    fn handle_element(
        &mut self,
        element: &XmlElement<'_>,
        depth: usize,
        empty: bool,
    ) -> Result<(), DocumentError> {
        let ns = element.ns;
        let local = element.local();
        if matches!((ns, local), (OoxmlNs::SpreadsheetDrawing, "pic" | "sp")) {
            self.alternate_content.note_shape();
        }
        match (ns, local) {
            (OoxmlNs::SpreadsheetDrawing, "oneCellAnchor" | "twoCellAnchor" | "absoluteAnchor")
                if !empty && self.anchor.is_none() =>
            {
                self.anchor = Some(AnchorState {
                    anchored: local != "absoluteAnchor",
                    depth,
                    in_from: false,
                    coord_field: None,
                    coord_buf: String::new(),
                    col: None,
                    row: None,
                });
            }
            (OoxmlNs::SpreadsheetDrawing, "from") if !empty => {
                if let Some(anchor) = self.anchor.as_mut() {
                    anchor.in_from = true;
                }
            }
            (OoxmlNs::SpreadsheetDrawing, "col") if !empty => {
                if let Some(anchor) = self.anchor.as_mut()
                    && anchor.in_from
                {
                    anchor.coord_field = Some(CoordField::Column);
                    anchor.coord_buf.clear();
                }
            }
            (OoxmlNs::SpreadsheetDrawing, "row") if !empty => {
                if let Some(anchor) = self.anchor.as_mut()
                    && anchor.in_from
                {
                    anchor.coord_field = Some(CoordField::Row);
                    anchor.coord_buf.clear();
                }
            }
            (OoxmlNs::SpreadsheetDrawing, "pic" | "sp") if !empty => {
                self.alt_scopes.push(AltScope { depth, descr: None });
            }
            (_, "cNvPr") => {
                let attrs = attributes(element, &[(XmlAttrNs::Empty, "descr")])?;
                if let Some(scope) = self.alt_scopes.last_mut()
                    && scope.descr.is_none()
                {
                    scope.descr = attrs[0].clone();
                }
            }
            (OoxmlNs::Drawing, "blip") => {
                let attrs = attributes(element, &[(XmlAttrNs::Relationships, "embed")])?;
                if let Some(rid) = attrs[0].as_deref().filter(|value| !value.is_empty()) {
                    self.submit_image(rid.to_string())?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_end(&mut self, ns: OoxmlNs, local: &str, depth: usize) {
        if ns == OoxmlNs::SpreadsheetDrawing {
            match local {
                "col" | "row" => {
                    if let Some(anchor) = self.anchor.as_mut() {
                        let parsed = anchor.coord_buf.trim().parse::<u32>().ok();
                        let field = anchor.coord_field.take();
                        anchor.coord_buf.clear();
                        match field {
                            Some(CoordField::Column) => anchor.col = parsed,
                            Some(CoordField::Row) => anchor.row = parsed,
                            None => {}
                        }
                    }
                }
                "from" => {
                    if let Some(anchor) = self.anchor.as_mut() {
                        anchor.in_from = false;
                    }
                }
                "oneCellAnchor" | "twoCellAnchor" | "absoluteAnchor" => {
                    if self
                        .anchor
                        .as_ref()
                        .is_some_and(|anchor| anchor.depth == depth + 1)
                    {
                        self.anchor = None;
                    }
                }
                "pic" | "sp"
                    if self
                        .alt_scopes
                        .last()
                        .is_some_and(|scope| scope.depth == depth + 1) =>
                {
                    self.alt_scopes.pop();
                }
                _ => {}
            }
        }
    }

    fn submit_image(&mut self, rid: String) -> Result<(), DocumentError> {
        let context = self.context;
        let location = self.anchor.as_ref().and_then(AnchorState::location);
        let placement = ImagePlacement {
            source_path: None,
            location,
            section: context.section,
            section_label: context.section_label.map(str::to_string),
            heading: None,
            alt_text: self.alt_scopes.last().and_then(|scope| scope.descr.clone()),
            caption: None,
            text_cut: context.text_cut,
        };
        let package = OoxmlPackage {
            parts: context.parts,
            index: context.index,
            content_types: context.content_types,
            rels: context.rels,
        };
        admit_ooxml_placement(&package, self.reader, self.collector, &rid, placement)?;
        Ok(())
    }
}

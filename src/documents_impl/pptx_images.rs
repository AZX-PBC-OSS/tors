//! The PresentationML (`pptx`/`pptm`/`ppsx`/`ppsm`/`potx`/`potm`) placement
//! walker.
//!
//! Slide order comes from `p:sldIdLst` resolved through the presentation
//! `.rels` map, never from slide filenames. Each slide is streamed twice
//! through the shared checked XML driver: one pass extracts the slide name
//! and any direct `title`/`ctrTitle` placeholder text, and the second walks
//! shapes and grouped shapes in preorder for picture image references.

use crate::zip_audit::ZipPart;

use super::DocumentError;
use super::images::{ImageLimits, ImagePlacement, ImagesCollector, normalize_text_value};
use super::ooxml_images::{
    AlternateContentTracker, OoxmlPackage, admit_ooxml_placement, attribute, attributes,
    imagedata_attributes,
};
use super::opc::{
    OpcContentTypes, OpcIndex, OpcRels, PLACEMENT_XML_CAP, PackageReader, PartSource,
    is_slide_relationship_type, load_content_types, load_rels, resolve_office_document,
};
use super::xml::{CheckedXml, MAX_PLACEMENT_XML_DEPTH, OoxmlNs, XmlAttrNs, XmlElement, XmlEvent};

/// Extract all PresentationML placements from one resolved ZIP directory and
/// package reader.
pub(super) fn extract_pptx_package<S: PartSource>(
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
    let presentation_index = resolve_office_document(&root_rels, &index)?;
    let presentation_part = index.name(presentation_index).to_string();
    let presentation_rels = load_rels(&mut reader, parts, &index, Some(&presentation_part))?
        .unwrap_or_else(OpcRels::empty);
    let presentation_xml = reader.read_xml(
        &parts[presentation_index],
        PLACEMENT_XML_CAP,
        "presentation",
    )?;
    let slide_rids = parse_slide_id_list(&presentation_xml)?;
    let mut collector = ImagesCollector::new(*limits);
    for (section, rid) in slide_rids.iter().enumerate() {
        if collector.is_stopped() {
            break;
        }
        let Some(rel) = presentation_rels.get(rid) else {
            return Err(DocumentError::Convert(format!(
                "document_images: presentation slide relationship id '{rid}' is not declared"
            )));
        };
        let Some(target) = rel.target.as_deref() else {
            continue;
        };
        if !is_slide_relationship_type(&rel.rel_type) {
            return Err(DocumentError::Convert(format!(
                "document_images: presentation relationship '{rid}' is not a slide"
            )));
        }
        let slide_index = index.find(target).ok_or_else(|| {
            DocumentError::Convert(format!(
                "document_images: slide relationship target '{target}' is missing from the package"
            ))
        })?;
        let slide_part = index.name(slide_index).to_string();
        let slide_rels = load_rels(&mut reader, parts, &index, Some(&slide_part))?
            .unwrap_or_else(OpcRels::empty);
        let slide_xml = reader.read_xml(&parts[slide_index], PLACEMENT_XML_CAP, "slide")?;
        let metadata = scan_slide_metadata(&slide_xml)?;
        let context = SlideContext {
            slide_part: &slide_part,
            section,
            section_label: metadata.name.as_deref(),
            heading: metadata.title.as_deref(),
            text_cut: metadata.text_cut,
            parts,
            index: &index,
            content_types: &content_types,
            rels: &slide_rels,
        };
        walk_slide_images(&slide_xml, &context, &mut reader, &mut collector)?;
    }
    Ok(collector.finish("pptx"))
}

/// Parse `p:sldIdLst` in presentation order, returning each `p:sldId`'s
/// relationship id.
fn parse_slide_id_list(xml: &[u8]) -> Result<Vec<String>, DocumentError> {
    let mut checked = CheckedXml::new(xml, Some(MAX_PLACEMENT_XML_DEPTH));
    let mut root_seen = false;
    let mut sld_id_list: Option<(usize, usize)> = None;
    let mut alternate_content = AlternateContentTracker::default();
    let mut rids = Vec::new();
    while let Some(event) = checked
        .next_event()
        .map_err(|err| DocumentError::Convert(format!("document_images: presentation {err}")))?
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
                    if ns != OoxmlNs::Presentation || local != "presentation" {
                        return Err(DocumentError::Convert(
                            "document_images: presentation root is not p:presentation".into(),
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
                    (OoxmlNs::Presentation, "sldIdLst") if !empty && sld_id_list.is_none() => {
                        sld_id_list = Some((element_depth, alternate_content.open_wrapper_depth()));
                    }
                    (OoxmlNs::Presentation, "sldId")
                        if sld_id_list.is_some_and(|(list_depth, list_wrappers)| {
                            alternate_content
                                .open_wrapper_depth()
                                .checked_sub(list_wrappers)
                                .and_then(|wrappers| list_depth.checked_add(wrappers))
                                .is_some_and(|parent| element_depth.checked_sub(1) == Some(parent))
                        }) =>
                    {
                        let rid = attribute(&element, XmlAttrNs::Relationships, "id")?
                            .filter(|value| !value.is_empty())
                            .ok_or_else(|| {
                                DocumentError::Convert(
                                    "document_images: presentation p:sldId is missing its \
                                     relationship id"
                                        .into(),
                                )
                            })?;
                        rids.push(rid);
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
                if element.ns == OoxmlNs::Presentation
                    && element.local() == "sldIdLst"
                    && sld_id_list.is_some_and(|(list_depth, _)| list_depth == depth + 1)
                {
                    sld_id_list = None;
                }
            }
            XmlEvent::Text(_) => {}
        }
    }
    Ok(rids)
}

struct SlideMetadata {
    name: Option<String>,
    title: Option<String>,
    text_cut: bool,
}

fn scan_slide_metadata(xml: &[u8]) -> Result<SlideMetadata, DocumentError> {
    let mut checked = CheckedXml::new(xml, Some(MAX_PLACEMENT_XML_DEPTH));
    let mut root_seen = false;
    let mut name = None;
    let mut name_cut = false;
    let mut title = None;
    let mut title_cut = false;
    let mut shape: Option<TitleShape> = None;
    let mut in_text = false;
    let mut alternate_content = AlternateContentTracker::default();
    while let Some(event) = checked
        .next_event()
        .map_err(|err| DocumentError::Convert(format!("document_images: slide {err}")))?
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
                    if ns != OoxmlNs::Presentation || local != "sld" {
                        return Err(DocumentError::Convert(
                            "document_images: slide root is not p:sld".into(),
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
                if matches!((ns, local), (OoxmlNs::Presentation, "sp" | "pic")) {
                    alternate_content.note_shape();
                }
                match (ns, local) {
                    (OoxmlNs::Presentation, "cSld") => {
                        let attrs = attributes(&element, &[(XmlAttrNs::Empty, "name")])?;
                        if let Some(value) = attrs[0].as_ref().filter(|value| !value.is_empty()) {
                            (name, name_cut) = normalize_text_value(value, false);
                        }
                    }
                    (OoxmlNs::Presentation, "sp") if !empty && shape.is_none() => {
                        shape = Some(TitleShape {
                            depth: element_depth,
                            is_title: false,
                            draft: String::new(),
                            paragraph_has_text: false,
                        });
                    }
                    (OoxmlNs::Presentation, "ph") => {
                        if let Some(shape) = shape.as_mut() {
                            let attrs = attributes(&element, &[(XmlAttrNs::Empty, "type")])?;
                            shape.is_title = attrs[0].as_deref().is_some_and(|value| {
                                value.eq_ignore_ascii_case("title")
                                    || value.eq_ignore_ascii_case("ctrTitle")
                            });
                        }
                    }
                    (OoxmlNs::Drawing, "p") => {
                        if let Some(shape) = shape.as_mut() {
                            shape.paragraph_has_text = false;
                        }
                    }
                    (OoxmlNs::Drawing, "br") => {
                        if let Some(shape) = shape.as_mut() {
                            shape.paragraph_has_text = false;
                        }
                    }
                    (OoxmlNs::Drawing, "t") if !empty => in_text = true,
                    _ => {}
                }
            }
            XmlEvent::Text(text) => {
                if !alternate_content.skip_content()
                    && in_text
                    && let Some(shape) = shape.as_mut()
                    && shape.is_title
                {
                    if !shape.paragraph_has_text {
                        if !shape.draft.is_empty() {
                            shape.draft.push(' ');
                        }
                        shape.paragraph_has_text = true;
                    }
                    shape.draft.push_str(&text);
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
                if element.ns == OoxmlNs::Drawing && element.local() == "t" {
                    in_text = false;
                } else if element.ns == OoxmlNs::Presentation
                    && element.local() == "sp"
                    && shape.as_ref().is_some_and(|open| open.depth == depth + 1)
                {
                    let shape = shape.take().expect("checked open title shape");
                    if shape.is_title && title.is_none() {
                        let (normalized, cut) = normalize_text_value(&shape.draft, false);
                        if normalized.is_some() {
                            title = normalized;
                            title_cut = cut;
                        }
                    }
                }
            }
        }
    }
    Ok(SlideMetadata {
        name,
        title,
        text_cut: name_cut || title_cut,
    })
}

struct TitleShape {
    depth: usize,
    is_title: bool,
    draft: String,
    paragraph_has_text: bool,
}

struct SlideContext<'a, 'n> {
    slide_part: &'a str,
    section: usize,
    section_label: Option<&'a str>,
    heading: Option<&'a str>,
    text_cut: bool,
    parts: &'a [ZipPart<'n>],
    index: &'a OpcIndex,
    content_types: &'a OpcContentTypes,
    rels: &'a OpcRels,
}

struct AltScope {
    depth: usize,
    descr: Option<String>,
}

fn walk_slide_images<S: PartSource>(
    xml: &[u8],
    context: &SlideContext<'_, '_>,
    reader: &mut PackageReader<S>,
    collector: &mut ImagesCollector,
) -> Result<(), DocumentError> {
    SlideWalker::new(context, reader, collector).walk(xml)
}

struct SlideWalker<'a, 'n, S: PartSource> {
    context: &'a SlideContext<'a, 'n>,
    reader: &'a mut PackageReader<S>,
    collector: &'a mut ImagesCollector,
    alt_scopes: Vec<AltScope>,
    alternate_content: AlternateContentTracker,
    root_seen: bool,
}

impl<'a, 'n, S: PartSource> SlideWalker<'a, 'n, S> {
    fn new(
        context: &'a SlideContext<'a, 'n>,
        reader: &'a mut PackageReader<S>,
        collector: &'a mut ImagesCollector,
    ) -> Self {
        Self {
            context,
            reader,
            collector,
            alt_scopes: Vec::new(),
            alternate_content: AlternateContentTracker::default(),
            root_seen: false,
        }
    }

    fn walk(&mut self, xml: &[u8]) -> Result<(), DocumentError> {
        let mut checked = CheckedXml::new(xml, Some(MAX_PLACEMENT_XML_DEPTH));
        while let Some(event) = checked
            .next_event()
            .map_err(|err| DocumentError::Convert(format!("document_images: slide {err}")))?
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
                    } else if !self.alternate_content.skip_content()
                        && element.ns == OoxmlNs::Presentation
                        && matches!(element.local(), "pic" | "sp")
                        && self
                            .alt_scopes
                            .last()
                            .is_some_and(|scope| scope.depth == depth + 1)
                    {
                        self.alt_scopes.pop();
                    }
                }
                XmlEvent::Text(_) => {}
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
        if ns != OoxmlNs::Presentation || local != "sld" {
            return Err(DocumentError::Convert(
                "document_images: slide root is not p:sld".into(),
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
        if matches!((ns, local), (OoxmlNs::Presentation, "pic" | "sp")) {
            self.alternate_content.note_shape();
        }
        match (ns, local) {
            (OoxmlNs::Presentation, "pic" | "sp") if !empty => {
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
            (OoxmlNs::Vml, "imagedata") => {
                let (id, relid) = imagedata_attributes(element)?;
                let rid = id
                    .filter(|value| !value.is_empty())
                    .or_else(|| relid.filter(|value| !value.is_empty()));
                if let Some(rid) = rid {
                    self.submit_image(rid)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn submit_image(&mut self, rid: String) -> Result<(), DocumentError> {
        let context = self.context;
        let placement = ImagePlacement {
            source_path: None,
            location: Some(format!("{}#{}", context.slide_part, rid)),
            section: context.section,
            section_label: context.section_label.map(str::to_string),
            heading: context.heading.map(str::to_string),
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

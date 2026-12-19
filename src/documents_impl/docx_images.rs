//! The WordprocessingML (`docx`/`docm`/`dotx`/`dotm`) placement walker.
//!
//! The main document part is streamed once in document order through the
//! shared checked XML driver; paragraphs, table cells, and text boxes all
//! flow through the same paragraph state, headings and captions follow the
//! one-paragraph lookahead contract, and each unique media part is read once
//! through the hardened selected-part reader and the shared source cache.

use std::sync::Arc;

use quick_xml::events::BytesStart;

use crate::zip_audit::ZipPart;

use super::DocumentError;
use super::images::{ImageLimits, ImagePlacement, ImagesCollector, normalize_text_value};
use super::ooxml_images::{
    AlternateContentTracker, OoxmlPackage, admit_ooxml_placement, attributes, imagedata_attributes,
};
use super::opc::{
    OpcContentTypes, OpcIndex, OpcRels, PLACEMENT_XML_CAP, PackageReader, PartSource,
    load_content_types, load_rels, resolve_office_document,
};
use super::xml::{CheckedXml, MAX_PLACEMENT_XML_DEPTH, OoxmlNs, XmlEvent};

/// Extract all DOCX placements from one resolved ZIP directory and package
/// reader.
pub(super) fn extract_docx_package<S: PartSource>(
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
    let main_index = resolve_office_document(&root_rels, &index)?;
    let main_part = index.name(main_index).to_string();
    let main_rels =
        load_rels(&mut reader, parts, &index, Some(&main_part))?.unwrap_or_else(OpcRels::empty);
    let document_xml = reader.read_xml(&parts[main_index], PLACEMENT_XML_CAP, "main document")?;
    let mut extractor = DocxExtractor {
        parts,
        index,
        content_types,
        main_rels,
        main_part,
        reader,
        collector: ImagesCollector::new(*limits),
        alternate_content: AlternateContentTracker::default(),
        paragraphs: Vec::new(),
        drawings: Vec::new(),
        text_depth: 0,
        section: 0,
        heading: None,
        heading_cut: false,
        deferred: Vec::new(),
        caption_pending: Vec::new(),
        next_paragraph_id: 0,
        next_section: 0,
        heading_nonempty: Vec::new(),
        root_seen: false,
        body_seen: false,
    };
    extractor.run(&document_xml)?;
    extractor.renumber_sections();
    Ok(extractor.collector.finish("docx"))
}

/// Metadata still awaiting paragraph-close provenance or one-paragraph caption
/// lookahead for an already-emitted image. Bounded by the collector's
/// `max_images`, never by the number of references in a paragraph.
struct DeferredImage {
    paragraph_id: usize,
    paragraph_path: Arc<[usize]>,
    baseline_heading: Option<String>,
    baseline_heading_cut: bool,
    provenance_resolved: bool,
    caption_resolved: bool,
}

#[derive(Default)]
struct ParagraphState {
    id: usize,
    depth: usize,
    ppr_depth: Option<usize>,
    paragraph_path: Arc<[usize]>,
    heading_section: Option<usize>,
    is_heading: bool,
    is_caption: bool,
    text: String,
    /// Emitted image indices in this heading's paragraph subtree. Each open
    /// heading owns its list, so closing one never scans unrelated deferrals.
    heading_images: Vec<usize>,
}

#[derive(Default)]
struct DrawingAlt {
    doc_descr: Option<String>,
    doc_title: Option<String>,
    cnv_descr: Option<String>,
    cnv_title: Option<String>,
}

struct DocxExtractor<'p, 'n, S: PartSource> {
    parts: &'p [ZipPart<'n>],
    index: OpcIndex,
    content_types: OpcContentTypes,
    main_rels: OpcRels,
    main_part: String,
    reader: PackageReader<S>,
    collector: ImagesCollector,
    alternate_content: AlternateContentTracker,
    paragraphs: Vec<ParagraphState>,
    drawings: Vec<DrawingAlt>,
    text_depth: usize,
    section: usize,
    heading: Option<String>,
    heading_cut: bool,
    deferred: Vec<Option<DeferredImage>>,
    caption_pending: Vec<usize>,
    next_paragraph_id: usize,
    next_section: usize,
    heading_nonempty: Vec<bool>,
    root_seen: bool,
    body_seen: bool,
}

impl<S: PartSource> DocxExtractor<'_, '_, S> {
    fn renumber_sections(&mut self) {
        let mut ordinal = 0usize;
        let mapping: Vec<usize> = self
            .heading_nonempty
            .iter()
            .map(|nonempty| {
                if *nonempty {
                    ordinal += 1;
                }
                ordinal
            })
            .collect();
        self.collector.renumber_sections(&mapping);
    }

    fn run(&mut self, xml: &[u8]) -> Result<(), DocumentError> {
        let mut checked = CheckedXml::new(xml, Some(MAX_PLACEMENT_XML_DEPTH));
        while let Some(event) = checked.next_event().map_err(|err| {
            DocumentError::Convert(format!("document_images: main document {err}"))
        })? {
            let depth = checked.depth();
            match event {
                XmlEvent::Text(text) => {
                    if !self.alternate_content.skip_content()
                        && self.text_depth > 0
                        && let Some(paragraph) = self.paragraphs.last_mut()
                    {
                        paragraph.text.push_str(&text);
                    }
                }
                XmlEvent::End(end) => {
                    if end.ns == OoxmlNs::MarkupCompatibility {
                        self.alternate_content.end(end.local());
                    } else if !self.alternate_content.skip_content() && end.ns == OoxmlNs::Word {
                        match end.local() {
                            "t" => self.text_depth = self.text_depth.saturating_sub(1),
                            "pPr" => {
                                if let Some(paragraph) = self.paragraphs.last_mut()
                                    && paragraph.ppr_depth == Some(depth + 1)
                                {
                                    paragraph.ppr_depth = None;
                                }
                            }
                            "p" => {
                                if let Some(paragraph) = self.paragraphs.pop() {
                                    self.finish_paragraph(paragraph)?;
                                }
                            }
                            "drawing" => {
                                self.drawings.pop();
                            }
                            _ => {}
                        }
                    }
                }
                XmlEvent::Start(element) => {
                    if self.handle_element(
                        element.ns,
                        element.local(),
                        &element.start,
                        depth,
                        false,
                    )? {
                        break;
                    }
                }
                XmlEvent::Empty(element) => {
                    if self.handle_element(
                        element.ns,
                        element.local(),
                        &element.start,
                        depth,
                        true,
                    )? {
                        break;
                    }
                }
            }
            if self.collector.is_stopped() {
                break;
            }
        }
        self.finalize_metadata();
        if !self.body_seen {
            return Err(DocumentError::Convert(
                "document_images: main document has no w:body".into(),
            ));
        }
        Ok(())
    }

    /// Handle one Start or Empty element; returns true when the collector
    /// stopped and scanning should end immediately.
    fn handle_element(
        &mut self,
        ns: OoxmlNs,
        local: &str,
        element: &BytesStart<'_>,
        depth: usize,
        empty: bool,
    ) -> Result<bool, DocumentError> {
        if !self.root_seen {
            self.root_seen = true;
            let expected_depth = usize::from(!empty);
            if depth != expected_depth || ns != OoxmlNs::Word || local != "document" {
                return Err(DocumentError::Convert(
                    "document_images: main document root is not w:document".into(),
                ));
            }
        }
        let body_depth = if empty { 1 } else { 2 };
        if depth == body_depth && ns == OoxmlNs::Word && local == "body" {
            self.body_seen = true;
        }

        if ns == OoxmlNs::MarkupCompatibility {
            self.alternate_content.start(local, empty);
            return Ok(false);
        }
        if self.alternate_content.skip_content() {
            return Ok(false);
        }

        if ns == OoxmlNs::Word {
            if matches!(local, "drawing" | "pict") {
                self.alternate_content.note_shape();
            }
            let parent_depth = if empty {
                depth
            } else {
                depth.saturating_sub(1)
            };
            if local == "pPr" {
                if !empty
                    && let Some(paragraph) = self.paragraphs.last_mut()
                    && paragraph.depth == parent_depth
                    && paragraph.ppr_depth.is_none()
                {
                    paragraph.ppr_depth = Some(depth);
                }
                return Ok(false);
            }
            let direct_in_ppr = self
                .paragraphs
                .last()
                .is_some_and(|paragraph| paragraph.ppr_depth == Some(parent_depth));
            if direct_in_ppr && (local == "pStyle" || local == "outlineLvl") {
                let attrs = attributes(element, &["val"])?;
                if let Some(value) = attrs[0].as_deref()
                    && let Some(paragraph) = self.paragraphs.last_mut()
                {
                    let heading = if local == "pStyle" {
                        if value.trim().eq_ignore_ascii_case("Caption") {
                            paragraph.is_caption = true;
                        }
                        is_heading_style(value)
                    } else {
                        outline_level_is_heading(value)
                    };
                    if heading {
                        paragraph.is_heading = true;
                        if paragraph.heading_section.is_none() {
                            self.next_section += 1;
                            paragraph.heading_section = Some(self.next_section);
                            self.heading_nonempty.push(false);
                        }
                    }
                }
                return Ok(false);
            }
            match local {
                "tab" | "br" | "cr" => {
                    if let Some(paragraph) = self.paragraphs.last_mut()
                        && paragraph.ppr_depth.is_none()
                    {
                        paragraph.text.push(' ');
                    }
                }
                "p" => {
                    let id = self.next_paragraph_id;
                    self.next_paragraph_id += 1;
                    let mut path = self
                        .paragraphs
                        .last()
                        .map_or_else(Vec::new, |parent| parent.paragraph_path.to_vec());
                    path.push(id);
                    let paragraph = ParagraphState {
                        id,
                        depth,
                        paragraph_path: Arc::from(path),
                        ..ParagraphState::default()
                    };
                    if empty {
                        self.finish_paragraph(paragraph)?;
                    } else {
                        self.paragraphs.push(paragraph);
                    }
                }
                "t" if !empty => self.text_depth += 1,
                "drawing" if !empty => self.drawings.push(DrawingAlt::default()),
                _ => {}
            }
            return Ok(self.collector.is_stopped());
        }

        match (ns, local) {
            (OoxmlNs::WordDrawing, "docPr") => {
                let attrs = attributes(element, &["descr", "title"])?;
                if let Some(drawing) = self.drawings.last_mut() {
                    if let Some(descr) = attrs[0].clone() {
                        drawing.doc_descr = Some(descr);
                    }
                    if let Some(title) = attrs[1].clone() {
                        drawing.doc_title = Some(title);
                    }
                }
            }
            (_, "cNvPr") => {
                let attrs = attributes(element, &["descr", "title"])?;
                if let Some(drawing) = self.drawings.last_mut() {
                    if drawing.cnv_descr.is_none()
                        && let Some(descr) = attrs[0].clone()
                    {
                        drawing.cnv_descr = Some(descr);
                    }
                    if drawing.cnv_title.is_none()
                        && let Some(title) = attrs[1].clone()
                    {
                        drawing.cnv_title = Some(title);
                    }
                }
            }
            (OoxmlNs::Drawing, "blip") => {
                let attrs = attributes(element, &["embed"])?;
                if let Some(rid) = attrs[0].as_deref().filter(|value| !value.is_empty()) {
                    let (alt_text, alt_cut) = self.current_alt();
                    self.submit_image(rid.to_string(), alt_text, alt_cut)?;
                }
            }
            (OoxmlNs::Vml, "imagedata") => {
                let (id, relid) = imagedata_attributes(element)?;
                let rid = id
                    .filter(|value| !value.is_empty())
                    .or_else(|| relid.filter(|value| !value.is_empty()));
                if let Some(rid) = rid {
                    self.submit_image(rid, None, false)?;
                }
            }
            _ => {}
        }
        Ok(self.collector.is_stopped())
    }

    fn current_alt(&self) -> (Option<String>, bool) {
        let Some(drawing) = self.drawings.last() else {
            return (None, false);
        };
        let chosen = drawing
            .doc_descr
            .as_deref()
            .or(drawing.doc_title.as_deref())
            .or(drawing.cnv_descr.as_deref())
            .or(drawing.cnv_title.as_deref());
        match chosen {
            Some(raw) => normalize_text_value(raw, true),
            None => (None, false),
        }
    }

    fn finish_paragraph(&mut self, paragraph: ParagraphState) -> Result<(), DocumentError> {
        if paragraph.is_heading {
            let (normalized, cut) = normalize_text_value(&paragraph.text, false);
            let recognized = normalized.is_some();
            let mut section = self.section;
            let mut heading = None;
            let mut heading_cut = false;
            if let Some(text) = normalized {
                section = paragraph
                    .heading_section
                    .expect("a heading paragraph reserves its section at its start");
                self.heading_nonempty[section - 1] = true;
                self.section = section;
                self.heading = Some(text.clone());
                self.heading_cut = cut;
                heading = Some(text);
                heading_cut = cut;
            }
            let ancestor_heading_open = self.paragraphs.iter().any(|ancestor| ancestor.is_heading);
            for index in paragraph.heading_images {
                let Some(image) = self.deferred[index].as_mut() else {
                    continue;
                };
                if recognized {
                    // A closer non-empty heading has already claimed nested
                    // images. All other images in this heading's subtree take
                    // its provenance, including ordinary and empty-heading
                    // text-box paragraphs.
                    if !image.provenance_resolved || image.paragraph_id == paragraph.id {
                        self.collector.assign_section(index, section);
                        self.collector
                            .assign_heading(index, heading.clone(), heading_cut);
                        image.baseline_heading = None;
                        image.provenance_resolved = true;
                    }
                } else if !image.provenance_resolved && !ancestor_heading_open {
                    let baseline = image.baseline_heading.take();
                    self.collector
                        .assign_heading(index, baseline, image.baseline_heading_cut);
                    image.provenance_resolved = true;
                }
                if image.provenance_resolved && image.caption_resolved {
                    self.deferred[index] = None;
                }
            }
        }

        let (caption, caption_cut) = if paragraph.is_caption {
            normalize_text_value(&paragraph.text, false)
        } else {
            (None, false)
        };
        let deferred = &mut self.deferred;
        let collector = &mut self.collector;
        self.caption_pending.retain_mut(|&mut index| {
            let Some(image) = deferred[index].as_mut() else {
                return false;
            };
            if image.paragraph_id == paragraph.id {
                return true;
            }
            if image.paragraph_path.contains(&paragraph.id) {
                // A containing paragraph is not the following paragraph for
                // images in its text boxes, and a later caption belongs to the
                // containing paragraph's own final segment instead.
            } else {
                collector.assign_caption(index, caption.clone(), caption_cut);
            }
            image.caption_resolved = true;
            if image.provenance_resolved {
                deferred[index] = None;
            }
            false
        });
        Ok(())
    }

    /// Resolve any still-open metadata at EOF or an early cap stop. An image
    /// inside an open non-empty heading takes that heading even though its
    /// paragraph-close event was not reached; other unresolved headings keep
    /// the baseline that was current when the image was met. Unresolved
    /// captions stay `None`.
    fn finalize_metadata(&mut self) {
        let mut open_headings = Vec::new();
        for paragraph in &self.paragraphs {
            if !paragraph.is_heading {
                continue;
            }
            let (heading, cut) = normalize_text_value(&paragraph.text, false);
            let Some(heading) = heading else {
                continue;
            };
            let section = paragraph
                .heading_section
                .expect("a heading paragraph reserves its section at its start");
            self.heading_nonempty[section - 1] = true;
            open_headings.push((paragraph.id, section, heading, cut));
        }
        for (index, slot) in self.deferred.iter_mut().enumerate() {
            let Some(image) = slot else {
                continue;
            };
            if image.provenance_resolved {
                continue;
            }
            if let Some((_, section, heading, cut)) = open_headings
                .iter()
                .rev()
                .find(|(id, _, _, _)| image.paragraph_path.contains(id))
            {
                self.collector.assign_section(index, *section);
                self.collector
                    .assign_heading(index, Some(heading.clone()), *cut);
            } else {
                let baseline = image.baseline_heading.take();
                self.collector
                    .assign_heading(index, baseline, image.baseline_heading_cut);
            }
        }
        self.deferred.clear();
        self.caption_pending.clear();
    }

    /// Admit one placement in encounter order, then retain only its emitted
    /// result index while provenance/caption closure is still pending.
    fn submit_image(
        &mut self,
        rid: String,
        alt_text: Option<String>,
        alt_cut: bool,
    ) -> Result<(), DocumentError> {
        let Some(paragraph) = self.paragraphs.last() else {
            return Ok(());
        };
        let paragraph_id = paragraph.id;
        let within_heading = self.paragraphs.iter().any(|paragraph| paragraph.is_heading);
        let location = format!("{}#{}", self.main_part, rid);
        let placement = ImagePlacement {
            source_path: None,
            location: Some(location),
            section: self.section,
            section_label: None,
            heading: None,
            alt_text,
            caption: None,
            text_cut: alt_cut,
        };
        let package = OoxmlPackage {
            parts: self.parts,
            index: &self.index,
            content_types: &self.content_types,
            rels: &self.main_rels,
        };
        let emitted_index = admit_ooxml_placement(
            &package,
            &mut self.reader,
            &mut self.collector,
            &rid,
            placement,
        )?;
        let Some(index) = emitted_index else {
            return Ok(());
        };
        let paragraph_path = self
            .paragraphs
            .last()
            .filter(|paragraph| paragraph.id == paragraph_id)
            .expect("an emitted image belongs to its open paragraph")
            .paragraph_path
            .clone();
        debug_assert_eq!(index, self.deferred.len());
        let (baseline_heading, baseline_heading_cut) = if within_heading {
            (self.heading.clone(), self.heading_cut)
        } else {
            let heading = self.heading.clone();
            let heading_cut = self.heading_cut;
            self.collector.assign_heading(index, heading, heading_cut);
            (None, false)
        };
        self.deferred.push(Some(DeferredImage {
            paragraph_id,
            paragraph_path,
            baseline_heading,
            baseline_heading_cut,
            provenance_resolved: !within_heading,
            caption_resolved: false,
        }));
        self.caption_pending.push(index);
        if within_heading {
            for paragraph in &mut self.paragraphs {
                if paragraph.is_heading {
                    paragraph.heading_images.push(index);
                }
            }
        }
        Ok(())
    }
}

fn is_heading_style(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("Title") {
        return true;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 7 || !bytes[..7].eq_ignore_ascii_case(b"heading") {
        return false;
    }
    // The matched prefix is ASCII, so byte 7 is a UTF-8 boundary.
    trimmed[7..]
        .trim()
        .parse::<u8>()
        .is_ok_and(|level| (1..=9).contains(&level))
}

fn outline_level_is_heading(raw: &str) -> bool {
    raw.trim().parse::<u8>().is_ok_and(|level| level <= 8)
}

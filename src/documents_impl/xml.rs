//! The shared checked XML event driver for OOXML package parts.
//!
//! One streaming `quick-xml` loop owns the DTD/entity/single-root refusal
//! rules, an optional nesting-depth ceiling, and OOXML namespace
//! classification so the macro scanner, OPC metadata parsers, and placement
//! walkers share one parser contract instead of each re-deriving it.

use std::borrow::Cow;

use quick_xml::escape::{EscapeError, resolve_predefined_entity};
use quick_xml::events::{BytesEnd, BytesRef, BytesStart, Event};
use quick_xml::name::{NamespaceResolver, QName, ResolveResult};
use quick_xml::{NsReader, XmlVersion};

/// The nesting ceiling for OOXML package and placement XML parts.
pub(super) const MAX_PLACEMENT_XML_DEPTH: usize = 100;

const WORD_NAMESPACES: [&str; 2] = [
    "http://schemas.openxmlformats.org/wordprocessingml/2006/main",
    "http://purl.oclc.org/ooxml/wordprocessingml/main",
];
const DRAWING_NAMESPACES: [&str; 2] = [
    "http://schemas.openxmlformats.org/drawingml/2006/main",
    "http://purl.oclc.org/ooxml/drawingml/main",
];
const WORD_DRAWING_NAMESPACES: [&str; 2] = [
    "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing",
    "http://purl.oclc.org/ooxml/drawingml/wordprocessingDrawing",
];
const PICTURE_NAMESPACES: [&str; 2] = [
    "http://schemas.openxmlformats.org/drawingml/2006/picture",
    "http://purl.oclc.org/ooxml/drawingml/picture",
];
const PRESENTATION_NAMESPACES: [&str; 2] = [
    "http://schemas.openxmlformats.org/presentationml/2006/main",
    "http://purl.oclc.org/ooxml/presentationml/main",
];
const SPREADSHEET_NAMESPACES: [&str; 2] = [
    "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
    "http://purl.oclc.org/ooxml/spreadsheetml/main",
];
const SPREADSHEET_DRAWING_NAMESPACES: [&str; 2] = [
    "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing",
    "http://purl.oclc.org/ooxml/drawingml/spreadsheetDrawing",
];
const VML_NAMESPACE: &str = "urn:schemas-microsoft-com:vml";
const OFFICE_NAMESPACE: &str = "urn:schemas-microsoft-com:office:office";
const RELATIONSHIPS_NAMESPACES: [&str; 2] = [
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships",
    "http://purl.oclc.org/ooxml/officeDocument/relationships",
];
const MARKUP_COMPATIBILITY_NAMESPACE: &str =
    "http://schemas.openxmlformats.org/markup-compatibility/2006";

/// The OOXML namespaces the placement walkers distinguish. Anything else is
/// [`Other`](Self::Other); an element with no namespace is
/// [`None`](Self::None).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OoxmlNs {
    Word,
    Drawing,
    WordDrawing,
    Picture,
    Presentation,
    Spreadsheet,
    SpreadsheetDrawing,
    Vml,
    Office,
    MarkupCompatibility,
    Other,
    None,
}

fn classify_namespace(result: ResolveResult<'_>) -> OoxmlNs {
    match result {
        ResolveResult::Bound(namespace) => {
            let name = namespace.as_ref();
            if WORD_NAMESPACES.contains(&name) {
                OoxmlNs::Word
            } else if DRAWING_NAMESPACES.contains(&name) {
                OoxmlNs::Drawing
            } else if WORD_DRAWING_NAMESPACES.contains(&name) {
                OoxmlNs::WordDrawing
            } else if PICTURE_NAMESPACES.contains(&name) {
                OoxmlNs::Picture
            } else if PRESENTATION_NAMESPACES.contains(&name) {
                OoxmlNs::Presentation
            } else if SPREADSHEET_NAMESPACES.contains(&name) {
                OoxmlNs::Spreadsheet
            } else if SPREADSHEET_DRAWING_NAMESPACES.contains(&name) {
                OoxmlNs::SpreadsheetDrawing
            } else if name == VML_NAMESPACE {
                OoxmlNs::Vml
            } else if name == OFFICE_NAMESPACE {
                OoxmlNs::Office
            } else if name == MARKUP_COMPATIBILITY_NAMESPACE {
                OoxmlNs::MarkupCompatibility
            } else {
                OoxmlNs::Other
            }
        }
        ResolveResult::Unbound | ResolveResult::Unknown(_) => OoxmlNs::None,
    }
}

/// The attribute namespaces the OOXML placement helpers distinguish.
/// Unprefixed attributes resolve to [`Empty`](Self::Empty); declarations
/// (`xmlns`, `xmlns:*`), unresolved prefixes, and unrelated namespaces are
/// [`Other`](Self::Other) so decoys cannot alias a real namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum XmlAttrNs {
    Empty,
    Word,
    Relationships,
    Office,
    Vml,
    Other,
}

const INLINE_ATTR_NAMESPACES: usize = 8;

/// Resolved attribute namespaces in attribute order, stored inline for the
/// ordinary small element and spilled only past [`INLINE_ATTR_NAMESPACES`].
enum XmlAttrNamespaceStore {
    Inline {
        tags: [XmlAttrNs; INLINE_ATTR_NAMESPACES],
        len: usize,
    },
    Spill(Vec<XmlAttrNs>),
}

impl Default for XmlAttrNamespaceStore {
    fn default() -> Self {
        Self::Inline {
            tags: [XmlAttrNs::Other; INLINE_ATTR_NAMESPACES],
            len: 0,
        }
    }
}

impl XmlAttrNamespaceStore {
    fn push(&mut self, namespace: XmlAttrNs) {
        match self {
            Self::Inline { tags, len } if *len < INLINE_ATTR_NAMESPACES => {
                tags[*len] = namespace;
                *len += 1;
            }
            Self::Inline { tags, len } => {
                let count = *len;
                let mut spill = Vec::with_capacity(INLINE_ATTR_NAMESPACES + 1);
                spill.extend_from_slice(&tags[..count]);
                spill.push(namespace);
                *self = Self::Spill(spill);
            }
            Self::Spill(tags) => tags.push(namespace),
        }
    }

    fn get(&self, index: usize) -> Option<XmlAttrNs> {
        match self {
            Self::Inline { tags, len } => (*len > index).then(|| tags[index]),
            Self::Spill(tags) => tags.get(index).copied(),
        }
    }
}

fn classify_attribute_namespace(resolver: &NamespaceResolver, name: QName<'_>) -> XmlAttrNs {
    if name.as_namespace_binding().is_some() {
        return XmlAttrNs::Other;
    }
    match resolver.resolve_attribute(name).0 {
        ResolveResult::Bound(namespace) => {
            let name = namespace.as_ref();
            if WORD_NAMESPACES.contains(&name) {
                XmlAttrNs::Word
            } else if RELATIONSHIPS_NAMESPACES.contains(&name) {
                XmlAttrNs::Relationships
            } else if name == OFFICE_NAMESPACE {
                XmlAttrNs::Office
            } else if name == VML_NAMESPACE {
                XmlAttrNs::Vml
            } else {
                XmlAttrNs::Other
            }
        }
        ResolveResult::Unbound => XmlAttrNs::Empty,
        ResolveResult::Unknown(_) => XmlAttrNs::Other,
    }
}

/// One start or empty element with its namespace classification, resolved
/// attribute namespaces, and local name already separated.
pub(super) struct XmlElement<'a> {
    pub(super) ns: OoxmlNs,
    pub(super) start: BytesStart<'a>,
    attribute_namespaces: XmlAttrNamespaceStore,
}

impl XmlElement<'_> {
    pub(super) fn local(&self) -> &str {
        self.start.local_name().into_inner()
    }

    /// The resolved namespace of the `index`-th attribute in iteration order.
    pub(super) fn attribute_namespace(&self, index: usize) -> Option<XmlAttrNs> {
        self.attribute_namespaces.get(index)
    }
}

fn build_element<'a>(
    element: BytesStart<'a>,
    ns: OoxmlNs,
    resolver: &NamespaceResolver,
) -> Result<XmlElement<'a>, XmlError> {
    let mut attribute_namespaces = XmlAttrNamespaceStore::default();
    for attribute in element.attributes() {
        let attribute = attribute.map_err(|err| XmlError::Malformed(err.to_string()))?;
        attribute_namespaces.push(classify_attribute_namespace(resolver, attribute.key));
    }
    Ok(XmlElement {
        ns,
        start: element,
        attribute_namespaces,
    })
}

pub(super) struct XmlEnd<'a> {
    pub(super) ns: OoxmlNs,
    end: BytesEnd<'a>,
}

impl XmlEnd<'_> {
    pub(super) fn local(&self) -> &str {
        self.end.local_name().into_inner()
    }
}

/// One accepted checked XML event. Text and CDATA both arrive as [`Text`],
/// with general references resolved (only XML's predefined entities and
/// character references are admitted).
pub(super) enum XmlEvent<'a> {
    Start(XmlElement<'a>),
    Empty(XmlElement<'a>),
    End(XmlEnd<'a>),
    Text(Cow<'a, str>),
}

/// Why a checked XML document was refused.
pub(super) enum XmlError {
    Malformed(String),
    MultipleRoots,
    MissingRoot,
    UnclosedElement,
    TextOutsideRoot,
    CDataOutsideRoot,
    EntityOutsideRoot,
    Doctype,
    UnresolvedEntity,
    TooDeep { limit: usize },
}

impl std::fmt::Display for XmlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed(detail) => write!(f, "its XML did not parse: {detail}"),
            Self::MultipleRoots => write!(f, "its XML carries more than one document root"),
            Self::MissingRoot => write!(f, "its XML has no document root"),
            Self::UnclosedElement => write!(f, "its XML ended with an unclosed element"),
            Self::TextOutsideRoot => write!(f, "its XML carries text outside the document root"),
            Self::CDataOutsideRoot => write!(f, "its XML carries CDATA outside the document root"),
            Self::EntityOutsideRoot => {
                write!(
                    f,
                    "its XML carries an entity reference outside the document root"
                )
            }
            Self::Doctype => write!(f, "it declares a document type definition"),
            Self::UnresolvedEntity => {
                write!(f, "it references an entity that only a DTD could resolve")
            }
            Self::TooDeep { limit } => {
                write!(f, "its XML nests elements deeper than {limit} levels")
            }
        }
    }
}

/// Resolve one general entity reference without a DTD: a numeric character
/// reference decodes through quick-xml's character-reference parser, and one
/// of XML's five predefined entities borrows its static replacement (no
/// intermediate `&…;` string or unescape buffer). Any other named reference
/// returns `Ok(None)` so the caller reports it as DTD-only. An invalid
/// character reference keeps its distinct parser error.
pub(super) fn resolve_without_a_dtd(reference: &str) -> Result<Option<Cow<'static, str>>, String> {
    #[cfg(test)]
    note_entity_resolution();
    let reference = BytesRef::new(reference);
    if reference.is_char_ref() {
        return reference
            .resolve_char_ref()
            .map(|resolved| resolved.map(|resolved| Cow::Owned(resolved.to_string())))
            .map_err(|err| match err {
                quick_xml::Error::Escape(EscapeError::InvalidCharRef(err)) => {
                    format!("invalid character reference: {err}")
                }
                err => err.to_string(),
            });
    }
    Ok(resolve_predefined_entity(reference.as_ref()).map(Cow::Borrowed))
}

#[cfg(test)]
thread_local! {
    static SLIDE_XML_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_slide_xml_pass(namespace: OoxmlNs, element: &BytesStart<'_>) {
    if namespace == OoxmlNs::Presentation && element.local_name().into_inner() == "sld" {
        SLIDE_XML_PASSES.with(|count| count.set(count.get() + 1));
    }
}

/// Number of `p:sld` document roots this thread has streamed through the
/// checked XML driver. Used to pin that each slide is parsed once.
#[cfg(test)]
pub(super) fn slide_xml_passes() -> usize {
    SLIDE_XML_PASSES.with(std::cell::Cell::get)
}

#[cfg(test)]
thread_local! {
    static ENTITY_RESOLUTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_entity_resolution() {
    ENTITY_RESOLUTIONS.with(|count| count.set(count.get() + 1));
}

/// Number of general entity references this thread has resolved through the
/// shared DTD-free resolver. Used to pin one resolution pass per reference.
#[cfg(test)]
pub(super) fn entity_resolutions() -> usize {
    ENTITY_RESOLUTIONS.with(std::cell::Cell::get)
}

/// The checked streaming XML reader.
pub(super) struct CheckedXml<'a> {
    reader: NsReader<&'a [u8]>,
    depth: usize,
    root_seen: bool,
    max_depth: Option<usize>,
}

impl<'a> CheckedXml<'a> {
    pub(super) fn new(xml: &'a [u8], max_depth: Option<usize>) -> Self {
        let xml = xml.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(xml);
        let mut reader = NsReader::from_reader(xml);
        reader.config_mut().enable_all_checks(true);
        Self {
            reader,
            depth: 0,
            root_seen: false,
            max_depth,
        }
    }

    /// The current open-element depth (0 before the root and after it closes).
    pub(super) fn depth(&self) -> usize {
        self.depth
    }

    pub(super) fn next_event(&mut self) -> Result<Option<XmlEvent<'a>>, XmlError> {
        loop {
            let (ns, event) = self
                .reader
                .read_resolved_event()
                .map_err(|err| XmlError::Malformed(err.to_string()))?;
            match event {
                Event::Start(element) => {
                    if self.depth == 0 {
                        if self.root_seen {
                            return Err(XmlError::MultipleRoots);
                        }
                        self.root_seen = true;
                    }
                    self.depth += 1;
                    if let Some(limit) = self.max_depth
                        && self.depth > limit
                    {
                        return Err(XmlError::TooDeep { limit });
                    }
                    let namespace = classify_namespace(ns);
                    #[cfg(test)]
                    if self.depth == 1 {
                        note_slide_xml_pass(namespace, &element);
                    }
                    let element = build_element(element, namespace, self.reader.resolver())?;
                    return Ok(Some(XmlEvent::Start(element)));
                }
                Event::Empty(element) => {
                    if self.depth == 0 {
                        if self.root_seen {
                            return Err(XmlError::MultipleRoots);
                        }
                        self.root_seen = true;
                    }
                    if let Some(limit) = self.max_depth
                        && self.depth.saturating_add(1) > limit
                    {
                        return Err(XmlError::TooDeep { limit });
                    }
                    let namespace = classify_namespace(ns);
                    #[cfg(test)]
                    if self.depth == 0 {
                        note_slide_xml_pass(namespace, &element);
                    }
                    let element = build_element(element, namespace, self.reader.resolver())?;
                    return Ok(Some(XmlEvent::Empty(element)));
                }
                Event::End(element) => {
                    self.depth = self.depth.saturating_sub(1);
                    let namespace = classify_namespace(ns);
                    return Ok(Some(XmlEvent::End(XmlEnd {
                        ns: namespace,
                        end: element,
                    })));
                }
                Event::Text(text) => {
                    let text = text.xml_content(XmlVersion::Implicit1_0);
                    if self.depth == 0 {
                        if text
                            .bytes()
                            .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
                        {
                            continue;
                        }
                        return Err(XmlError::TextOutsideRoot);
                    }
                    return Ok(Some(XmlEvent::Text(text)));
                }
                Event::CData(data) => {
                    if self.depth == 0 {
                        return Err(XmlError::CDataOutsideRoot);
                    }
                    return Ok(Some(XmlEvent::Text(
                        data.xml_content(XmlVersion::Implicit1_0),
                    )));
                }
                Event::GeneralRef(reference) => {
                    if self.depth == 0 {
                        return Err(XmlError::EntityOutsideRoot);
                    }
                    let resolved = resolve_without_a_dtd(reference.as_ref())
                        .map_err(XmlError::Malformed)?
                        .ok_or(XmlError::UnresolvedEntity)?;
                    return Ok(Some(XmlEvent::Text(resolved)));
                }
                Event::DocType(_) => return Err(XmlError::Doctype),
                Event::Comment(_) | Event::PI(_) | Event::Decl(_) => continue,
                Event::Eof => {
                    if self.depth != 0 {
                        return Err(XmlError::UnclosedElement);
                    }
                    if !self.root_seen {
                        return Err(XmlError::MissingRoot);
                    }
                    return Ok(None);
                }
            }
        }
    }
}

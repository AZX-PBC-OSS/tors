//! Shared relationship-driven media admission and XML attribute extraction
//! for the DOCX, PPTX, and XLSX image placement walkers.
//!
//! Every walker resolves an image relationship id through its part's `.rels`
//! map; this module owns the common skip rules (external, audio/video,
//! non-image), the request-scoped media cache admission with its stored-ZIP
//! oversize shortcut, and the recoverable diagnostics for missing targets.

use quick_xml::{XmlVersion, events::attributes::Attribute};

use crate::zip_audit::{CheckedPartOutcome, ZipPart};

use super::DocumentError;
use super::images::{ImageOrigin, ImagePlacement, ImagesCollector, SourceRead};
use super::opc::{
    OpcContentTypes, OpcIndex, OpcRels, PackageReader, PartSource,
    is_audio_or_video_relationship_type, is_image_relationship_type,
};
use super::xml::{XmlAttrNs, XmlElement};

/// Streaming markup-compatibility branch selection. Each AlternateContent
/// block is one visual shape: the first Choice with a recognized shape wins,
/// and Fallback is read only when no Choice yields one. Recognized shapes are
/// reported by the format walkers through [`Self::note_shape`].
#[derive(Default)]
pub(super) struct AlternateContentTracker {
    stack: Vec<AlternateContent>,
}

#[derive(Default)]
struct AlternateContent {
    depth: usize,
    in_branch: bool,
    choice_has_shape: bool,
    branch_suppressed: bool,
}

impl AlternateContentTracker {
    pub(super) fn start(&mut self, local: &str, element_depth: usize, empty: bool) {
        match local {
            "AlternateContent" => {
                if !empty {
                    self.stack.push(AlternateContent {
                        depth: element_depth,
                        ..AlternateContent::default()
                    });
                }
            }
            "Choice" | "Fallback" => {
                if !empty
                    && let Some(current) = self.stack.last_mut()
                    && element_depth == current.depth + 1
                {
                    current.in_branch = true;
                    current.branch_suppressed = current.choice_has_shape;
                }
            }
            _ => {}
        }
    }

    pub(super) fn end(&mut self, local: &str, closed_depth: usize) {
        match local {
            "AlternateContent" => {
                if self
                    .stack
                    .last()
                    .is_some_and(|current| current.depth == closed_depth)
                {
                    self.stack.pop();
                }
            }
            "Choice" | "Fallback" => {
                if let Some(current) = self.stack.last_mut()
                    && closed_depth == current.depth + 1
                {
                    current.in_branch = false;
                    current.branch_suppressed = false;
                }
            }
            _ => {}
        }
    }

    pub(super) fn skip_content(&self) -> bool {
        self.stack
            .iter()
            .any(|alternate| alternate.branch_suppressed)
    }

    pub(super) fn note_shape(&mut self) {
        if self.skip_content() {
            return;
        }
        for alternate in &mut self.stack {
            if alternate.in_branch && !alternate.branch_suppressed {
                alternate.choice_has_shape = true;
            }
        }
    }

    /// How many open transparent Markup Compatibility wrapper levels
    /// (`AlternateContent` plus an open direct-child `Choice`/`Fallback`) sit
    /// between a metadata list container and its entries.
    pub(super) fn open_wrapper_depth(&self) -> usize {
        self.stack
            .iter()
            .map(|alternate| 1 + usize::from(alternate.in_branch))
            .sum()
    }
}

/// The selected package metadata and one `.rels` map a walker resolves image
/// relationship ids through.
pub(super) struct OoxmlPackage<'a, 'n> {
    pub(super) parts: &'a [ZipPart<'n>],
    pub(super) index: &'a OpcIndex,
    pub(super) content_types: &'a OpcContentTypes,
    pub(super) rels: &'a OpcRels,
}

/// Admit one image placement identified by relationship id `rid`, returning
/// the emitted result index when the placement produced an image.
pub(super) fn admit_ooxml_placement<S: PartSource>(
    package: &OoxmlPackage<'_, '_>,
    reader: &mut PackageReader<S>,
    collector: &mut ImagesCollector,
    rid: &str,
    mut placement: ImagePlacement,
) -> Result<Option<usize>, DocumentError> {
    let Some(rel) = package.rels.get(rid) else {
        let diagnostic = format!("image relationship id '{}' is not declared", rid);
        // Synthetic cache keys start with NUL, which the strict OPC index
        // rejects in every real member name, so diagnostics cannot alias media.
        let key = format!("\0missing-rid:{}", rid);
        collector.admit_placement(
            &key,
            placement,
            ImageOrigin::Ooxml {
                declared_media_type: None,
            },
            |_| {
                Ok(SourceRead::Malformed {
                    inspected: 0,
                    diagnostic,
                })
            },
        )?;
        return Ok(None);
    };
    if rel.target.is_none()
        || is_audio_or_video_relationship_type(&rel.rel_type)
        || !is_image_relationship_type(&rel.rel_type)
    {
        return Ok(None);
    }
    let target = rel.target.as_deref().unwrap_or_default();
    let Some(part_index) = package.index.find(target) else {
        let diagnostic = format!(
            "image relationship target '{}' is missing from the package",
            target
        );
        let key = format!("\0missing-target:{}", target);
        collector.admit_placement(
            &key,
            placement,
            ImageOrigin::Ooxml {
                declared_media_type: None,
            },
            |_| {
                Ok(SourceRead::Malformed {
                    inspected: 0,
                    diagnostic,
                })
            },
        )?;
        return Ok(None);
    };
    let canonical = package.index.name(part_index).to_string();
    if package.content_types.declares_audio_or_video(&canonical) {
        return Ok(None);
    }
    let declared = package.content_types.lookup(&canonical).map(str::to_string);
    placement.source_path = Some(canonical.clone());
    let max_image_bytes = collector.limits().max_image_bytes;
    let part = &package.parts[part_index];
    let (_, emitted) = collector.admit_placement_tracked(
        &canonical,
        placement,
        ImageOrigin::Ooxml {
            declared_media_type: declared.as_deref(),
        },
        |read_cap| {
            let crate::zip_audit::CheckedPartRead { outcome, produced } =
                reader.read_part(part, read_cap)?;
            match outcome {
                CheckedPartOutcome::Complete(bytes) => Ok(SourceRead::Complete(bytes)),
                CheckedPartOutcome::ExceedsCap { stored_span_len } => {
                    if part.method == 0
                        && stored_span_len.is_some_and(|span| span > max_image_bytes as u64)
                    {
                        Ok(SourceRead::StoredOversize)
                    } else {
                        Ok(SourceRead::OverCap {
                            inspected: usize::try_from(produced).unwrap_or(usize::MAX),
                        })
                    }
                }
            }
        },
    )?;
    Ok(emitted)
}

/// Read the named attributes, matching both the resolved namespace and
/// local name (ASCII-case-insensitively) and unescaping only matching values.
/// Two attributes qualifying for the same requested slot refuse the part.
pub(super) fn attributes(
    element: &XmlElement<'_>,
    wanted: &[(XmlAttrNs, &str)],
) -> Result<Vec<Option<String>>, DocumentError> {
    let mut values: Vec<Option<String>> = vec![None; wanted.len()];
    for (index, attribute) in element.start.attributes().enumerate() {
        let attribute = attribute.map_err(attribute_error)?;
        let Some(namespace) = element.attribute_namespace(index) else {
            return Err(DocumentError::Convert(
                "document_images: OOXML part attribute namespace is missing".into(),
            ));
        };
        let local = attribute.key.local_name();
        let local = local.as_ref();
        let Some(slot) = wanted.iter().position(|(expected_ns, name)| {
            *expected_ns == namespace && local.eq_ignore_ascii_case(name)
        }) else {
            continue;
        };
        if values[slot].is_some() {
            return Err(DocumentError::Convert(format!(
                "document_images: OOXML part carries more than one '{}' attribute",
                wanted[slot].1
            )));
        }
        values[slot] = Some(unescape_attribute(&attribute)?);
    }
    Ok(values)
}

/// Read one attribute in the expected namespace by local name.
pub(super) fn attribute(
    element: &XmlElement<'_>,
    namespace: XmlAttrNs,
    wanted_local: &str,
) -> Result<Option<String>, DocumentError> {
    Ok(attributes(element, &[(namespace, wanted_local)])?
        .pop()
        .flatten())
}

/// Extract the legacy VML `v:imagedata` reference: relationships `r:id`
/// first, then office `o:relid`.
pub(super) fn imagedata_attributes(
    element: &XmlElement<'_>,
) -> Result<(Option<String>, Option<String>), DocumentError> {
    let mut values = attributes(
        element,
        &[
            (XmlAttrNs::Relationships, "id"),
            (XmlAttrNs::Office, "relid"),
        ],
    )?;
    let relid = values.pop().flatten();
    let id = values.pop().flatten();
    Ok((id, relid))
}

fn attribute_error(err: quick_xml::events::attributes::AttrError) -> DocumentError {
    DocumentError::Convert(format!(
        "document_images: OOXML part attribute did not parse: {err}"
    ))
}

fn unescape_attribute(attribute: &Attribute<'_>) -> Result<String, DocumentError> {
    attribute
        .normalized_value(XmlVersion::Implicit1_0)
        .map(|value| value.into_owned())
        .map_err(|err| {
            DocumentError::Convert(format!(
                "document_images: OOXML part attribute value did not unescape: {err}"
            ))
        })
}

//! Shared relationship-driven media admission and XML attribute extraction
//! for the DOCX, PPTX, and XLSX image placement walkers.
//!
//! Every walker resolves an image relationship id through its part's `.rels`
//! map; this module owns the common skip rules (external, audio/video,
//! non-image), the request-scoped media cache admission with its stored-ZIP
//! oversize shortcut, and the recoverable diagnostics for missing targets.

use quick_xml::events::BytesStart;
use quick_xml::{XmlVersion, events::attributes::Attribute};

use crate::zip_audit::{CheckedPartOutcome, ZipPart};

use super::DocumentError;
use super::images::{ImageOrigin, ImagePlacement, ImagesCollector, SourceRead};
use super::opc::{
    OpcContentTypes, OpcIndex, OpcRels, PackageReader, PartSource,
    is_audio_or_video_relationship_type, is_image_relationship_type,
};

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
    choice_has_shape: bool,
    branch_suppressed: bool,
}

impl AlternateContentTracker {
    pub(super) fn start(&mut self, local: &str, empty: bool) {
        match local {
            "AlternateContent" => {
                if !empty {
                    self.stack.push(AlternateContent::default());
                }
            }
            "Choice" | "Fallback" => {
                if let Some(current) = self.stack.last_mut() {
                    current.branch_suppressed = current.choice_has_shape;
                    if empty {
                        current.branch_suppressed = false;
                    }
                }
            }
            _ => {}
        }
    }

    pub(super) fn end(&mut self, local: &str) {
        match local {
            "AlternateContent" => {
                self.stack.pop();
            }
            "Choice" | "Fallback" => {
                if let Some(current) = self.stack.last_mut() {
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
        for alternate in &mut self.stack {
            if !alternate.branch_suppressed {
                alternate.choice_has_shape = true;
            }
        }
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

/// Read the named attributes (ASCII-case-insensitively by local name),
/// unescaping only matching values.
pub(super) fn attributes(
    element: &BytesStart<'_>,
    wanted: &[&str],
) -> Result<Vec<Option<String>>, DocumentError> {
    let mut values: Vec<Option<String>> = vec![None; wanted.len()];
    for attribute in element.attributes() {
        let attribute = attribute.map_err(attribute_error)?;
        let local = attribute.key.local_name();
        let local = local.as_ref();
        let Some(index) = wanted
            .iter()
            .position(|name| local.eq_ignore_ascii_case(name))
        else {
            continue;
        };
        values[index] = Some(unescape_attribute(&attribute)?);
    }
    Ok(values)
}

/// Read one prefixed attribute by local name, such as the `r:id` identifier
/// shared by PresentationML and SpreadsheetML references.
pub(super) fn prefixed_attribute(
    element: &BytesStart<'_>,
    wanted_local: &str,
) -> Result<Option<String>, DocumentError> {
    for attribute in element.attributes() {
        let attribute = attribute.map_err(attribute_error)?;
        if attribute.key.prefix().is_none() {
            continue;
        }
        let local = attribute.key.local_name();
        if local.as_ref().eq_ignore_ascii_case(wanted_local) {
            return Ok(Some(unescape_attribute(&attribute)?));
        }
    }
    Ok(None)
}

/// Extract the legacy VML `v:imagedata` reference: prefixed `r:id` first,
/// then `o:relid`.
pub(super) fn imagedata_attributes(
    element: &BytesStart<'_>,
) -> Result<(Option<String>, Option<String>), DocumentError> {
    let mut id = None;
    let mut relid = None;
    for attribute in element.attributes() {
        let attribute = attribute.map_err(attribute_error)?;
        let local = attribute.key.local_name();
        let local = local.as_ref();
        let is_prefixed = attribute.key.prefix().is_some();
        let slot = if is_prefixed && local.eq_ignore_ascii_case("id") {
            Some(&mut id)
        } else if local.eq_ignore_ascii_case("relid") {
            Some(&mut relid)
        } else {
            None
        };
        if let Some(slot) = slot {
            *slot = Some(unescape_attribute(&attribute)?);
        }
    }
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

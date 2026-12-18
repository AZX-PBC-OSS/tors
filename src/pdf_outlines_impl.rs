//! Bounded PDF outline (bookmark) extraction over the safe object layer.
//!
//! `pdf_oxide`'s high-level outline reader has several unsafe shapes on
//! untrusted input: unbounded `/Next` loops, recursive `/First` and indirect
//! `/Dest` self-cycles, a per-bookmark page scan, unvisited name-tree DAG
//! blowups, remote `/GoToR` misattribution, lossy UTF-8 mangling of raw
//! named-destination keys, fabricated `(No Title)` sentinels, and wrong
//! PDFDocEncoding. This module walks the outline graph iteratively with a
//! global visited set and the shared [`TraversalBudget`], resolves destinations
//! through a lazy single-pass named-destination index, and decodes text with
//! the exact ISO 32000-1 decoder.

use std::collections::{HashMap, HashSet};

use pdf_oxide::document::PdfDocument;
use pdf_oxide::object::{Object, ObjectRef};

use crate::pdf_impl::PdfError;
use crate::pdf_object_graph::{
    PageIndex, TraversalBudget, decode_pdf_text_string, decode_pdfdoc_string, resolve_indirect,
    resolve_indirect_with_visited,
};

/// One PDF bookmark in the flat preorder list `pdf_outlines` returns.
///
/// Owned so it stays readable after `PdfDocument.close()`.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdfOutlineItem {
    /// Decoded `/Title`, or `""` when absent or not a PDF text string.
    pub title: String,
    /// 0-based nesting depth (`0` for top-level items).
    pub level: usize,
    /// 0-based preorder index of the parent item; `None` exactly when
    /// `level == 0`, otherwise strictly less than this item's own index.
    pub parent: Option<usize>,
    /// Resolved 0-based physical page index; `None` when absent, dangling, or
    /// non-local (a URI or remote action).
    pub page_index: Option<usize>,
    /// `/A << /S /URI /URI (...) >>` target only; `None` for every other item.
    pub uri: Option<String>,
}

struct PendingOutline {
    object: Object,
    level: usize,
    parent: Option<usize>,
}

/// A name-tree or `/Dests` lookup keyed by raw PDF string bytes. Values are
/// the destination's first page reference, or `None` when the destination is
/// malformed/dangling; the key is never decoded through lossy UTF-8.
type NamedDestIndex = HashMap<Vec<u8>, Option<ObjectRef>>;

/// Walk the document's outline tree and return its items in exact preorder.
///
/// Returns an empty list (without touching `PageIndex` or the named-destination
/// index) when `/Outlines` is absent or `null`. Non-dictionary `/Outlines`,
/// cyclic or duplicated outline item references, and any graph-budget or
/// text-budget breach fail closed with `PdfError::InvalidPdf` and no partial
/// output.
pub(crate) fn extract_outlines(
    doc: &PdfDocument,
    expected_page_count: usize,
) -> Result<Vec<PdfOutlineItem>, PdfError> {
    let mut budget = TraversalBudget::new();
    let catalog = doc.catalog()?;
    let catalog_dict = catalog
        .as_dict()
        .ok_or_else(|| PdfError::InvalidPdf("malformed PDF: catalog is not a dictionary".into()))?;
    let Some(outlines_entry) = catalog_dict.get("Outlines") else {
        return Ok(Vec::new());
    };
    let Some(outlines_obj) = resolve_indirect(doc, outlines_entry, &mut budget)? else {
        return Ok(Vec::new());
    };
    let outlines_dict = match &outlines_obj {
        Object::Dictionary(dict) => dict,
        _ => {
            return Err(PdfError::InvalidPdf(
                "malformed PDF: /Outlines is not a dictionary".into(),
            ));
        }
    };
    let Some(first) = outlines_dict.get("First").cloned() else {
        return Ok(Vec::new());
    };

    let mut items: Vec<PdfOutlineItem> = Vec::new();
    let mut visited: HashSet<ObjectRef> = HashSet::new();
    let mut page_index: Option<PageIndex> = None;
    let mut named_destinations: Option<NamedDestIndex> = None;
    let mut stack: Vec<PendingOutline> = vec![PendingOutline {
        object: first,
        level: 0,
        parent: None,
    }];

    while let Some(pending) = stack.pop() {
        if pending.level > crate::pdf_object_graph::MAX_GRAPH_DEPTH {
            return Err(PdfError::InvalidPdf(format!(
                "malformed PDF outline tree: nesting depth exceeds {} levels",
                crate::pdf_object_graph::MAX_GRAPH_DEPTH
            )));
        }
        budget.charge_node()?;
        let item_obj = if let Some(reference) = pending.object.as_reference() {
            if visited.contains(&reference) {
                return Err(PdfError::InvalidPdf(format!(
                    "malformed PDF outline tree: cyclic or duplicate item reference {} {} R",
                    reference.id, reference.r#gen
                )));
            }
            match resolve_indirect_with_visited(doc, &pending.object, &mut budget, &mut visited)? {
                Some(obj) => obj,
                None => continue,
            }
        } else if pending.object.is_null() {
            // A null dictionary value is equivalent to an absent /First or
            // /Next link, just as an indirect chain ending in null already is.
            continue;
        } else {
            pending.object
        };
        let Some(item_dict) = item_obj.as_dict() else {
            return Err(PdfError::InvalidPdf(
                "malformed PDF outline tree: outline item is not a dictionary".into(),
            ));
        };

        let title = decode_optional_title(doc, item_dict.get("Title"), &mut budget)?;
        let (page_index_value, uri) = resolve_outline_target(
            doc,
            item_dict,
            expected_page_count,
            &mut budget,
            &mut page_index,
            &mut named_destinations,
        )?;
        let emitted_index = items.len();
        items.push(PdfOutlineItem {
            title,
            level: pending.level,
            parent: pending.parent,
            page_index: page_index_value,
            uri,
        });

        // Push `/Next` first, then `/First`, so LIFO pops the first child
        // before the sibling: exact child-before-sibling preorder.
        if let Some(next) = item_dict.get("Next") {
            stack.push(PendingOutline {
                object: next.clone(),
                level: pending.level,
                parent: pending.parent,
            });
        }
        if let Some(child) = item_dict.get("First") {
            stack.push(PendingOutline {
                object: child.clone(),
                level: pending.level.saturating_add(1),
                parent: Some(emitted_index),
            });
        }
    }

    Ok(items)
}

fn decode_optional_title(
    doc: &PdfDocument,
    title: Option<&Object>,
    budget: &mut TraversalBudget,
) -> Result<String, PdfError> {
    let Some(title) = title else {
        return Ok(String::new());
    };
    let Some(resolved) = resolve_indirect(doc, title, budget)? else {
        return Ok(String::new());
    };
    match resolved {
        Object::String(bytes) => decode_pdf_text_string(&bytes, budget),
        _ => Ok(String::new()),
    }
}

fn resolve_outline_target(
    doc: &PdfDocument,
    item_dict: &HashMap<String, Object>,
    expected_page_count: usize,
    budget: &mut TraversalBudget,
    page_index: &mut Option<PageIndex>,
    named_destinations: &mut Option<NamedDestIndex>,
) -> Result<(Option<usize>, Option<String>), PdfError> {
    // `/Dest` wins whenever the key is present, even if it resolves to
    // nothing: the action must not resurrect a target the item overrode.
    if let Some(dest_entry) = item_dict.get("Dest") {
        let page = resolve_destination_entry(
            doc,
            dest_entry,
            expected_page_count,
            budget,
            page_index,
            named_destinations,
        )?;
        return Ok((page, None));
    }

    let Some(action_entry) = item_dict.get("A") else {
        return Ok((None, None));
    };
    let Some(action) = resolve_indirect(doc, action_entry, budget)? else {
        return Ok((None, None));
    };
    let Some(action_dict) = action.as_dict() else {
        return Ok((None, None));
    };
    let Some(action_type_entry) = action_dict.get("S") else {
        return Ok((None, None));
    };
    let action_type = resolve_indirect(doc, action_type_entry, budget)?;
    let Some(Object::Name(action_type)) = action_type else {
        return Ok((None, None));
    };
    match action_type.as_str() {
        "GoTo" => {
            let page = match action_dict.get("D") {
                Some(destination) => resolve_destination_entry(
                    doc,
                    destination,
                    expected_page_count,
                    budget,
                    page_index,
                    named_destinations,
                )?,
                None => None,
            };
            Ok((page, None))
        }
        "URI" => {
            let uri = match action_dict.get("URI") {
                Some(uri_entry) => match resolve_indirect(doc, uri_entry, budget)? {
                    Some(Object::String(bytes)) => Some(decode_uri_bytes(&bytes, budget)?),
                    _ => None,
                },
                None => None,
            };
            Ok((None, uri))
        }
        // Every other action (`GoToR`, `GoToE`, `Launch`, `Named`,
        // `JavaScript`, unknown, or missing) is isolated: no local page and
        // no web URI.
        _ => Ok((None, None)),
    }
}

fn resolve_destination_entry(
    doc: &PdfDocument,
    dest_entry: &Object,
    expected_page_count: usize,
    budget: &mut TraversalBudget,
    page_index: &mut Option<PageIndex>,
    named_destinations: &mut Option<NamedDestIndex>,
) -> Result<Option<usize>, PdfError> {
    let Some(destination) = resolve_indirect(doc, dest_entry, budget)? else {
        return Ok(None);
    };
    match destination {
        Object::Array(array) => {
            resolve_page_ref_from_array(doc, &array, expected_page_count, budget, page_index)
        }
        Object::String(raw) => resolve_named_destination(
            doc,
            &[raw.as_slice()],
            expected_page_count,
            budget,
            page_index,
            named_destinations,
        ),
        Object::Name(name) => {
            let raw_bytes = pdf_name_raw_bytes(&name);
            resolve_named_destination(
                doc,
                &[name.as_bytes(), raw_bytes.as_slice()],
                expected_page_count,
                budget,
                page_index,
                named_destinations,
            )
        }
        Object::Dictionary(dict) => {
            let Some(d_entry) = dict.get("D") else {
                return Ok(None);
            };
            let Some(Object::Array(array)) = resolve_indirect(doc, d_entry, budget)? else {
                return Ok(None);
            };
            resolve_page_ref_from_array(doc, &array, expected_page_count, budget, page_index)
        }
        _ => Ok(None),
    }
}

fn resolve_page_ref_from_array(
    doc: &PdfDocument,
    array: &[Object],
    expected_page_count: usize,
    budget: &mut TraversalBudget,
    page_index: &mut Option<PageIndex>,
) -> Result<Option<usize>, PdfError> {
    let Some(page_ref) = array.first().and_then(Object::as_reference) else {
        return Ok(None);
    };
    if page_index.is_none() {
        *page_index = Some(PageIndex::build(doc, expected_page_count, budget)?);
    }
    Ok(page_index
        .as_ref()
        .and_then(|index| index.page_of(page_ref)))
}

/// The raw byte sequence a PDF name's parsed string stands for. pdf_oxide
/// decodes `#XX` escapes into Latin-1 scalars (`#FF` -> `U+00FF`), so an
/// escaped high byte must be folded back to one byte to match a raw
/// name-tree string key; non-Latin characters keep their UTF-8 bytes.
fn pdf_name_raw_bytes(name: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len());
    let mut utf8 = [0u8; 4];
    for ch in name.chars() {
        if (ch as u32) <= 0xFF {
            out.push(ch as u8);
        } else {
            out.extend_from_slice(ch.encode_utf8(&mut utf8).as_bytes());
        }
    }
    out
}

fn resolve_named_destination(
    doc: &PdfDocument,
    keys: &[&[u8]],
    expected_page_count: usize,
    budget: &mut TraversalBudget,
    page_index: &mut Option<PageIndex>,
    named_destinations: &mut Option<NamedDestIndex>,
) -> Result<Option<usize>, PdfError> {
    if named_destinations.is_none() {
        *named_destinations = Some(build_named_dest_index(doc, budget)?);
    }
    let Some(page_ref) = named_destinations.as_ref().and_then(|index| {
        keys.iter().find_map(|key| match index.get(*key) {
            Some(Some(page_ref)) => Some(*page_ref),
            _ => None,
        })
    }) else {
        return Ok(None);
    };
    if page_index.is_none() {
        *page_index = Some(PageIndex::build(doc, expected_page_count, budget)?);
    }
    Ok(page_index
        .as_ref()
        .and_then(|index| index.page_of(page_ref)))
}

fn decode_uri_bytes(bytes: &[u8], budget: &mut TraversalBudget) -> Result<String, PdfError> {
    match std::str::from_utf8(bytes) {
        Ok(text) => {
            budget.charge_text_bytes(text.len())?;
            Ok(text.to_string())
        }
        Err(_) => decode_pdfdoc_string(bytes, budget),
    }
}

/// Build the raw-key named-destination index from catalog `/Dests` (PDF 1.1)
/// and `/Names -> /Dests` (PDF 1.2+). Walked once, iteratively, with a visited
/// set over name-tree references and the shared graph budget.
fn build_named_dest_index(
    doc: &PdfDocument,
    budget: &mut TraversalBudget,
) -> Result<NamedDestIndex, PdfError> {
    let mut index: NamedDestIndex = HashMap::new();
    let catalog = doc.catalog()?;
    let catalog_dict = catalog
        .as_dict()
        .ok_or_else(|| PdfError::InvalidPdf("malformed PDF: catalog is not a dictionary".into()))?;

    if let Some(dests_entry) = catalog_dict.get("Dests")
        && let Some(dests_obj) = resolve_indirect(doc, dests_entry, budget)?
        && let Some(dests_dict) = dests_obj.as_dict()
    {
        for (key, value) in dests_dict {
            budget.charge_node()?;
            let target = resolve_named_dest_value(doc, value, budget)?;
            index.insert(key.as_bytes().to_vec(), target);
            // A raw string destination must also match #XX-escaped name keys.
            // Keep an existing mapping on the rare alias collision.
            index.entry(pdf_name_raw_bytes(key)).or_insert(target);
        }
    }

    if let Some(names_entry) = catalog_dict.get("Names")
        && let Some(names_obj) = resolve_indirect(doc, names_entry, budget)?
        && let Some(names_dict) = names_obj.as_dict()
        && let Some(dests_root) = names_dict.get("Dests")
    {
        walk_name_tree(doc, dests_root, budget, &mut index)?;
    }
    Ok(index)
}

fn resolve_named_dest_value(
    doc: &PdfDocument,
    value: &Object,
    budget: &mut TraversalBudget,
) -> Result<Option<ObjectRef>, PdfError> {
    let Some(value) = resolve_indirect(doc, value, budget)? else {
        return Ok(None);
    };
    let array = match value {
        Object::Array(array) => array,
        Object::Dictionary(dict) => {
            let Some(d_entry) = dict.get("D") else {
                return Ok(None);
            };
            match resolve_indirect(doc, d_entry, budget)? {
                Some(Object::Array(array)) => array,
                _ => return Ok(None),
            }
        }
        _ => return Ok(None),
    };
    Ok(array.first().and_then(Object::as_reference))
}

fn walk_name_tree(
    doc: &PdfDocument,
    root: &Object,
    budget: &mut TraversalBudget,
    index: &mut NamedDestIndex,
) -> Result<(), PdfError> {
    let mut visited: HashSet<ObjectRef> = HashSet::new();
    let mut stack: Vec<(Object, usize)> = Vec::new();
    budget.charge_node()?;
    stack.push((root.clone(), 0));

    while let Some((node_obj, depth)) = stack.pop() {
        TraversalBudget::check_depth(depth)?;
        let resolved = if let Some(reference) = node_obj.as_reference() {
            if visited.contains(&reference) {
                return Err(PdfError::InvalidPdf(format!(
                    "malformed PDF name tree: cyclic or duplicate node reference {} {} R",
                    reference.id, reference.r#gen
                )));
            }
            resolve_indirect_with_visited(doc, &node_obj, budget, &mut visited)?
        } else {
            Some(node_obj)
        };
        let Some(resolved) = resolved else {
            continue;
        };
        let Some(node_dict) = resolved.as_dict() else {
            return Err(PdfError::InvalidPdf(
                "malformed PDF name tree: node is not a dictionary".into(),
            ));
        };

        if let Some(names_entry) = node_dict.get("Names")
            && let Some(Object::Array(pairs)) = resolve_indirect(doc, names_entry, budget)?
        {
            let mut cursor = 0;
            while cursor + 1 < pairs.len() {
                budget.charge_node()?;
                let key = match resolve_indirect(doc, &pairs[cursor], budget)? {
                    Some(Object::String(raw)) => Some(raw),
                    Some(Object::Name(name)) => Some(name.into_bytes()),
                    _ => None,
                };
                if let Some(key) = key {
                    let target = resolve_named_dest_value(doc, &pairs[cursor + 1], budget)?;
                    index.insert(key, target);
                }
                cursor += 2;
            }
        }

        if let Some(kids_entry) = node_dict.get("Kids") {
            match resolve_indirect(doc, kids_entry, budget)? {
                Some(Object::Array(kids)) => {
                    if kids.len() > budget.remaining_nodes() {
                        return Err(PdfError::InvalidPdf(format!(
                            "malformed PDF name tree: children exceed the {}-node traversal budget",
                            crate::pdf_object_graph::MAX_GRAPH_NODES
                        )));
                    }
                    for kid in kids.iter().rev() {
                        // Charge on enqueue so queued siblings cannot
                        // multiply the pending stack beyond the work cap.
                        budget.charge_node()?;
                        stack.push((kid.clone(), depth.saturating_add(1)));
                    }
                }
                Some(_) => {
                    return Err(PdfError::InvalidPdf(
                        "malformed PDF name tree: /Kids is not an array".into(),
                    ));
                }
                None => {}
            }
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "documents"))]
mod tests {
    use super::*;
    use crate::pdf_object_graph::test_objects_pdf;

    fn base_objects(outlines: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
        let mut objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
        ];
        objects.extend(outlines);
        objects
    }

    fn extract(bytes: Vec<u8>) -> Result<Vec<PdfOutlineItem>, PdfError> {
        let doc = PdfDocument::from_bytes(bytes)?;
        extract_outlines(&doc, 2)
    }

    #[test]
    fn absent_outlines_returns_empty_without_page_work() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        assert_eq!(extract_outlines(&doc, 1).unwrap(), Vec::new());
    }

    #[test]
    fn preorder_levels_and_parents_follow_child_before_sibling() {
        // 5 = root outline, 6/7 top-level siblings, 8 child of 6, 9
        // grandchild of 8, 10 second child of 6.
        let objects = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R /Last 7 0 R >>".to_vec(),
            b"<< /Title (Top A) /Parent 5 0 R /Next 7 0 R /First 8 0 R /Dest [3 0 R /Fit] >>".to_vec(),
            b"<< /Title (Top B) /Parent 5 0 R /Prev 6 0 R /A << /S /GoTo /D [4 0 R /Fit] >> >>".to_vec(),
            b"<< /Title (Child) /Parent 6 0 R /Next 10 0 R /First 9 0 R /Dest [4 0 R /Fit] >>".to_vec(),
            b"<< /Title (Grandchild) /Parent 8 0 R /Dest [3 0 R /Fit] >>".to_vec(),
            b"<< /Title (Child 2) /Parent 6 0 R /Prev 8 0 R /A << /S /URI /URI (https://example.com/) >> >>".to_vec(),
        ]);
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let items = extract(test_objects_pdf(&refs)).unwrap();
        type OutlineShape<'a> = (
            &'a str,
            usize,
            Option<usize>,
            Option<usize>,
            Option<&'a str>,
        );
        let shape: Vec<OutlineShape<'_>> = items
            .iter()
            .map(|item| {
                (
                    item.title.as_str(),
                    item.level,
                    item.parent,
                    item.page_index,
                    item.uri.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                ("Top A", 0, None, Some(0), None),
                ("Child", 1, Some(0), Some(1), None),
                ("Grandchild", 2, Some(1), Some(0), None),
                ("Child 2", 1, Some(0), None, Some("https://example.com/")),
                ("Top B", 0, None, Some(1), None),
            ]
        );
    }

    #[test]
    fn cycles_and_shared_outline_items_fail_closed() {
        // Next self-cycle.
        let cycle = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R >>".to_vec(),
            b"<< /Title (A) /Next 6 0 R >>".to_vec(),
        ]);
        let refs: Vec<&[u8]> = cycle.iter().map(Vec::as_slice).collect();
        assert!(extract(test_objects_pdf(&refs)).is_err());

        // DAG: two top-level entries both point at item 12.
        let dag = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R >>".to_vec(),
            b"<< /Title (A) /Next 7 0 R /First 8 0 R >>".to_vec(),
            b"<< /Title (B) /First 8 0 R >>".to_vec(),
            b"<< /Title (Shared) >>".to_vec(),
        ]);
        let refs: Vec<&[u8]> = dag.iter().map(Vec::as_slice).collect();
        let err = extract(test_objects_pdf(&refs)).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
    }

    #[test]
    fn non_dictionary_outlines_fails_closed() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R /Outlines [1 2 3] >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        assert!(extract_outlines(&doc, 1).is_err());
    }

    #[test]
    fn action_isolation_and_named_destinations_work_by_raw_key() {
        // PDF 1.1 /Dests with an indirect /D wrapper, and a /Names tree with a
        // raw non-UTF-8 key (queried both as a raw string and as an escaped
        // PDF name).
        let mut objects = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R >>".to_vec(),
            b"<< /Title (A) /Next 7 0 R /Dest /Legacy >>".to_vec(),
            b"<< /Title (B) /Next 8 0 R /Dest <A0FF> >>".to_vec(),
            b"<< /Title (C) /Next 9 0 R /A << /S /GoToR /D [3 0 R /Fit] >> >>".to_vec(),
            b"<< /Title (D) /Next 10 0 R /A << /S /GoTo /D (Named) >> >>".to_vec(),
            b"<< /Title (E) /Next 11 0 R /Dest /Missing /A << /S /URI /URI (https://ignored/) >> >>".to_vec(),
            b"<< /Title (F) /Next 12 0 R /Dest [99 0 R /Fit] >>".to_vec(),
            b"<< /Title (G) /Dest /A#FF >>".to_vec(),
        ]);
        // Catalog /Dests (PDF 1.1) plus /Names -> /Dests (PDF 1.2+); catalog
        // is object 1. The name tree carries a raw non-UTF-8 key, queried as
        // both a raw String and an escaped PDF Name.
        objects[0] = b"<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R \
            /Dests << /Legacy << /D [3 0 R /Fit] >> >> /Names << /Dests 13 0 R >> >>"
            .to_vec();
        objects.push(
            b"<< /Names [<A0FF> 14 0 R <41FF> [4 0 R /Fit] (Named) [4 0 R /Fit]] >>".to_vec(),
        );
        objects.push(b"<< /D [4 0 R /Fit] >>".to_vec());
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let items = extract(test_objects_pdf(&refs)).unwrap();
        assert_eq!(items[0].page_index, Some(0));
        assert_eq!(items[1].page_index, Some(1));
        assert_eq!(items[2].page_index, None);
        assert_eq!(items[2].uri, None);
        assert_eq!(items[3].page_index, Some(1));
        assert_eq!(items[4].page_index, None);
        assert_eq!(items[4].uri, None, "/Dest must win over /A");
        assert_eq!(items[5].page_index, None);
        assert_eq!(items[6].page_index, Some(1));
    }

    #[test]
    fn name_tree_node_cap_includes_queued_children() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let child = Object::Dictionary(HashMap::from([(
            "Kids".to_string(),
            Object::Array(vec![Object::Dictionary(HashMap::new()); 8]),
        )]));
        let root = Object::Dictionary(HashMap::from([(
            "Kids".to_string(),
            Object::Array(vec![child, Object::Dictionary(HashMap::new())]),
        )]));
        let mut budget = TraversalBudget::new();
        for _ in 0..crate::pdf_object_graph::MAX_GRAPH_NODES - 10 {
            budget.charge_node().unwrap();
        }

        let err = walk_name_tree(&doc, &root, &mut budget, &mut HashMap::new()).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert_eq!(budget.remaining_nodes(), 7);
    }

    #[test]
    fn name_tree_cycles_and_dag_sharing_fail_closed() {
        let mut objects = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R >>".to_vec(),
            b"<< /Title (A) /Dest (target) >>".to_vec(),
        ]);
        objects[0] =
            b"<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R /Names << /Dests 7 0 R >> >>".to_vec();
        // Self-referential name-tree node.
        objects.push(b"<< /Kids [7 0 R 7 0 R] >>".to_vec());
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        assert!(extract(test_objects_pdf(&refs)).is_err());
    }
}

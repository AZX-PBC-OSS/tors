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
    GraphCache, PageIndex, TraversalBudget, TraversalContext, decode_pdf_text_string,
    decode_pdfdoc_string, resolve_indirect, resolve_indirect_owned, resolve_unique_ref_owned,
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

enum PendingNode {
    Ref(ObjectRef),
    Null,
    Inline(Object),
}

impl PendingNode {
    fn from_owned(object: Object) -> Self {
        match object {
            Object::Reference(reference) => Self::Ref(reference),
            Object::Null => Self::Null,
            other => Self::Inline(other),
        }
    }

    fn from_ref(object: &Object) -> Self {
        match object {
            Object::Reference(reference) => Self::Ref(*reference),
            Object::Null => Self::Null,
            other => Self::Inline(other.clone()),
        }
    }
}

struct PendingOutline {
    node: PendingNode,
    level: usize,
    parent: Option<usize>,
}

/// A name-tree or `/Dests` lookup keyed by raw PDF string bytes. Values are
/// the destination's canonical terminal page reference, or `None` when the
/// destination is malformed/dangling; the key is never decoded through lossy
/// UTF-8.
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
    let mut cache = GraphCache::new();
    let catalog = doc.catalog()?;
    let mut catalog_dict = match catalog {
        Object::Dictionary(dict) | Object::Stream { dict, .. } => dict,
        _ => {
            return Err(PdfError::InvalidPdf(
                "malformed PDF: catalog is not a dictionary".into(),
            ));
        }
    };
    let Some(outlines_entry) = catalog_dict.remove("Outlines") else {
        return Ok(Vec::new());
    };
    let Some(outlines_obj) = resolve_indirect_owned(doc, outlines_entry, &mut budget, &mut cache)?
    else {
        return Ok(Vec::new());
    };
    let mut outlines_dict = match outlines_obj {
        Object::Dictionary(dict) => dict,
        _ => {
            return Err(PdfError::InvalidPdf(
                "malformed PDF: /Outlines is not a dictionary".into(),
            ));
        }
    };
    let Some(first) = outlines_dict.remove("First") else {
        return Ok(Vec::new());
    };

    let mut items: Vec<PdfOutlineItem> = Vec::new();
    let mut visited: HashSet<ObjectRef> = HashSet::new();
    let mut page_index: Option<PageIndex> = None;
    let mut named_destinations: Option<NamedDestIndex> = None;
    let mut stack: Vec<PendingOutline> = vec![PendingOutline {
        node: PendingNode::from_owned(first),
        level: 0,
        parent: None,
    }];

    while let Some(pending) = stack.pop() {
        TraversalContext::OUTLINE_ITEMS.check_depth(pending.level)?;
        budget.charge_node()?;
        let item_obj = match pending.node {
            PendingNode::Ref(reference) => {
                match resolve_unique_ref_owned(
                    doc,
                    reference,
                    &mut budget,
                    &mut cache,
                    &mut visited,
                    TraversalContext::OUTLINE_ITEMS,
                )? {
                    Some(obj) => obj,
                    None => continue,
                }
            }
            // A null dictionary value is equivalent to an absent /First or
            // /Next link, just as an indirect chain ending in null already is.
            PendingNode::Null => continue,
            PendingNode::Inline(obj) => obj,
        };
        let Object::Dictionary(mut item_dict) = item_obj else {
            return Err(PdfError::InvalidPdf(
                "malformed PDF outline tree: outline item is not a dictionary".into(),
            ));
        };

        let title = decode_optional_title(doc, item_dict.get("Title"), &mut budget, &mut cache)?;
        let (page_index_value, uri) = resolve_outline_target(
            doc,
            &item_dict,
            expected_page_count,
            &mut budget,
            &mut cache,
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
        if let Some(next) = item_dict.remove("Next") {
            stack.push(PendingOutline {
                node: PendingNode::from_owned(next),
                level: pending.level,
                parent: pending.parent,
            });
        }
        if let Some(child) = item_dict.remove("First") {
            stack.push(PendingOutline {
                node: PendingNode::from_owned(child),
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
    cache: &mut GraphCache,
) -> Result<String, PdfError> {
    let Some(title) = title else {
        return Ok(String::new());
    };
    let Some(resolved) = resolve_indirect(doc, title, budget, cache)? else {
        return Ok(String::new());
    };
    match &*resolved {
        Object::String(bytes) => decode_pdf_text_string(bytes, budget),
        _ => Ok(String::new()),
    }
}

fn resolve_outline_target(
    doc: &PdfDocument,
    item_dict: &HashMap<String, Object>,
    expected_page_count: usize,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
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
            cache,
            page_index,
            named_destinations,
        )?;
        return Ok((page, None));
    }

    let Some(action_entry) = item_dict.get("A") else {
        return Ok((None, None));
    };
    let Some(action) = resolve_indirect(doc, action_entry, budget, cache)? else {
        return Ok((None, None));
    };
    let Some(action_dict) = action.as_dict() else {
        return Ok((None, None));
    };
    let Some(action_type_entry) = action_dict.get("S") else {
        return Ok((None, None));
    };
    let Some(action_type) = resolve_indirect(doc, action_type_entry, budget, cache)? else {
        return Ok((None, None));
    };
    let Object::Name(action_type) = &*action_type else {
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
                    cache,
                    page_index,
                    named_destinations,
                )?,
                None => None,
            };
            Ok((page, None))
        }
        "URI" => {
            let uri = match action_dict.get("URI") {
                Some(uri_entry) => match resolve_indirect(doc, uri_entry, budget, cache)? {
                    Some(resolved) => match &*resolved {
                        Object::String(bytes) => Some(decode_uri_bytes(bytes, budget)?),
                        _ => None,
                    },
                    None => None,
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
    cache: &mut GraphCache,
    page_index: &mut Option<PageIndex>,
    named_destinations: &mut Option<NamedDestIndex>,
) -> Result<Option<usize>, PdfError> {
    let Some(destination) = resolve_indirect(doc, dest_entry, budget, cache)? else {
        return Ok(None);
    };
    match &*destination {
        Object::Array(array) => {
            resolve_page_ref_from_array(doc, array, expected_page_count, budget, cache, page_index)
        }
        Object::String(raw) => resolve_named_destination(
            doc,
            &[raw.as_slice()],
            expected_page_count,
            budget,
            cache,
            page_index,
            named_destinations,
        ),
        Object::Name(name) => {
            let raw_bytes = pdf_name_raw_bytes(name);
            resolve_named_destination(
                doc,
                &[name.as_bytes(), raw_bytes.as_slice()],
                expected_page_count,
                budget,
                cache,
                page_index,
                named_destinations,
            )
        }
        Object::Dictionary(dict) => {
            let Some(d_entry) = dict.get("D") else {
                return Ok(None);
            };
            let Some(resolved) = resolve_indirect(doc, d_entry, budget, cache)? else {
                return Ok(None);
            };
            let Object::Array(array) = &*resolved else {
                return Ok(None);
            };
            resolve_page_ref_from_array(doc, array, expected_page_count, budget, cache, page_index)
        }
        _ => Ok(None),
    }
}

fn resolve_page_ref_from_array(
    doc: &PdfDocument,
    array: &[Object],
    expected_page_count: usize,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
    page_index: &mut Option<PageIndex>,
) -> Result<Option<usize>, PdfError> {
    let Some(raw_page_ref) = array.first().and_then(Object::as_reference) else {
        return Ok(None);
    };
    if page_index.is_none() {
        *page_index = Some(PageIndex::build(doc, expected_page_count, budget, cache)?);
    }
    let index = page_index.as_ref().expect("page index was built above");
    if let Some(found) = index.page_of(raw_page_ref) {
        return Ok(Some(found));
    }
    let Some(terminal_ref) = cache.resolve_terminal_ref(doc, raw_page_ref, budget)? else {
        return Ok(None);
    };
    Ok(index.page_of(terminal_ref))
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
    cache: &mut GraphCache,
    page_index: &mut Option<PageIndex>,
    named_destinations: &mut Option<NamedDestIndex>,
) -> Result<Option<usize>, PdfError> {
    if named_destinations.is_none() {
        *named_destinations = Some(build_named_dest_index(doc, budget, cache)?);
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
        *page_index = Some(PageIndex::build(doc, expected_page_count, budget, cache)?);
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
    cache: &mut GraphCache,
) -> Result<NamedDestIndex, PdfError> {
    let mut index: NamedDestIndex = HashMap::new();
    let catalog = doc.catalog()?;
    let catalog_dict = catalog
        .as_dict()
        .ok_or_else(|| PdfError::InvalidPdf("malformed PDF: catalog is not a dictionary".into()))?;

    if let Some(dests_entry) = catalog_dict.get("Dests")
        && let Some(dests_obj) = resolve_indirect(doc, dests_entry, budget, cache)?
        && let Some(dests_dict) = dests_obj.as_dict()
    {
        for (key, value) in dests_dict {
            budget.charge_node()?;
            let target = resolve_named_dest_value(doc, value, budget, cache)?;
            index.insert(key.as_bytes().to_vec(), target);
            // A raw string destination must also match #XX-escaped name keys.
            // Keep an existing mapping on the rare alias collision.
            index.entry(pdf_name_raw_bytes(key)).or_insert(target);
        }
    }

    if let Some(names_entry) = catalog_dict.get("Names")
        && let Some(names_obj) = resolve_indirect(doc, names_entry, budget, cache)?
        && let Some(names_dict) = names_obj.as_dict()
        && let Some(dests_root) = names_dict.get("Dests")
    {
        walk_name_tree(doc, dests_root, budget, cache, &mut index)?;
    }
    Ok(index)
}

fn resolve_named_dest_value(
    doc: &PdfDocument,
    value: &Object,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<Option<ObjectRef>, PdfError> {
    let Some(value) = resolve_indirect(doc, value, budget, cache)? else {
        return Ok(None);
    };
    let raw_page_ref = match &*value {
        Object::Array(array) => array.first().and_then(Object::as_reference),
        Object::Dictionary(dict) => {
            let Some(d_entry) = dict.get("D") else {
                return Ok(None);
            };
            match resolve_indirect(doc, d_entry, budget, cache)? {
                Some(resolved) => match &*resolved {
                    Object::Array(array) => array.first().and_then(Object::as_reference),
                    _ => return Ok(None),
                },
                None => return Ok(None),
            }
        }
        _ => return Ok(None),
    };
    let Some(raw_page_ref) = raw_page_ref else {
        return Ok(None);
    };
    cache.resolve_terminal_ref(doc, raw_page_ref, budget)
}

fn walk_name_tree(
    doc: &PdfDocument,
    root: &Object,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
    index: &mut NamedDestIndex,
) -> Result<(), PdfError> {
    let mut visited: HashSet<ObjectRef> = HashSet::new();
    let mut stack: Vec<(PendingNode, usize)> = Vec::new();
    budget.charge_node()?;
    stack.push((PendingNode::from_ref(root), 0));

    while let Some((node_entry, depth)) = stack.pop() {
        TraversalContext::NAME_TREE.check_depth(depth)?;
        let resolved = match node_entry {
            PendingNode::Ref(reference) => resolve_unique_ref_owned(
                doc,
                reference,
                budget,
                cache,
                &mut visited,
                TraversalContext::NAME_TREE,
            )?,
            PendingNode::Null => Some(Object::Null),
            PendingNode::Inline(obj) => Some(obj),
        };
        let Some(resolved) = resolved else {
            continue;
        };
        let Object::Dictionary(mut node_dict) = resolved else {
            return Err(PdfError::InvalidPdf(
                "malformed PDF name tree: node is not a dictionary".into(),
            ));
        };

        if let Some(names_entry) = node_dict.get("Names")
            && let Some(resolved_names) = resolve_indirect(doc, names_entry, budget, cache)?
            && let Object::Array(pairs) = &*resolved_names
        {
            let mut cursor = 0;
            while cursor + 1 < pairs.len() {
                budget.charge_node()?;
                let key = match resolve_indirect(doc, &pairs[cursor], budget, cache)? {
                    Some(resolved_key) => match &*resolved_key {
                        Object::String(raw) => Some(raw.clone()),
                        Object::Name(name) => Some(name.as_bytes().to_vec()),
                        _ => None,
                    },
                    None => None,
                };
                if let Some(key) = key {
                    let target = resolve_named_dest_value(doc, &pairs[cursor + 1], budget, cache)?;
                    index.insert(key, target);
                }
                cursor += 2;
            }
        }

        if let Some(kids_entry) = node_dict.remove("Kids") {
            match kids_entry {
                Object::Array(kids) => {
                    enqueue_name_tree_kids(
                        kids.len(),
                        kids.into_iter().rev().map(PendingNode::from_owned),
                        budget,
                        &mut stack,
                        depth,
                    )?;
                }
                Object::Null => {}
                other => {
                    if let Some(resolved_kids) = resolve_indirect(doc, &other, budget, cache)? {
                        let Object::Array(kids) = &*resolved_kids else {
                            return Err(PdfError::InvalidPdf(
                                "malformed PDF name tree: /Kids is not an array".into(),
                            ));
                        };
                        enqueue_name_tree_kids(
                            kids.len(),
                            kids.iter().rev().map(PendingNode::from_ref),
                            budget,
                            &mut stack,
                            depth,
                        )?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn enqueue_name_tree_kids(
    count: usize,
    kids: impl Iterator<Item = PendingNode>,
    budget: &mut TraversalBudget,
    stack: &mut Vec<(PendingNode, usize)>,
    depth: usize,
) -> Result<(), PdfError> {
    if count > budget.remaining_nodes() {
        return Err(PdfError::InvalidPdf(format!(
            "malformed PDF name tree: children exceed the {}-node traversal budget",
            crate::pdf_object_graph::MAX_GRAPH_NODES
        )));
    }
    for kid in kids {
        // Charge on enqueue so queued siblings cannot multiply the pending
        // stack beyond the work cap.
        budget.charge_node()?;
        stack.push((kid, depth.saturating_add(1)));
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
        let err = extract(test_objects_pdf(&refs)).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string()
                .contains("malformed PDF outline tree: cyclic or duplicate item reference 6 0 R"),
            "{err}"
        );

        // DAG: two top-level entries both point at item 8.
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
        let mut cache = GraphCache::new();
        for _ in 0..crate::pdf_object_graph::MAX_GRAPH_NODES - 10 {
            budget.charge_node().unwrap();
        }

        let err =
            walk_name_tree(&doc, &root, &mut budget, &mut cache, &mut HashMap::new()).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert_eq!(budget.remaining_nodes(), 7);
    }

    #[test]
    fn aliased_destination_page_references_resolve_and_cycles_fail_closed() {
        let mut objects = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R >>".to_vec(),
            b"<< /Title (Explicit alias) /Next 7 0 R /Dest [9 0 R /Fit] >>".to_vec(),
            b"<< /Title (Named alias) /Next 8 0 R /Dest (aliased) >>".to_vec(),
            b"<< /Title (Dest-only alias) /Dest [10 0 R /Fit] >>".to_vec(),
            b"3 0 R".to_vec(),
            b"4 0 R".to_vec(),
            b"<< /Names [(aliased) [9 0 R /Fit]] >>".to_vec(),
        ]);
        objects[0] =
            b"<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R /Names << /Dests 11 0 R >> >>"
                .to_vec();
        objects[1] = b"<< /Type /Pages /Kids [9 0 R 4 0 R] /Count 2 >>".to_vec();
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let items = extract(test_objects_pdf(&refs)).unwrap();
        assert_eq!(items[0].page_index, Some(0));
        assert_eq!(items[1].page_index, Some(0));
        assert_eq!(items[2].page_index, Some(1));

        let cyclic = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R >>".to_vec(),
            b"<< /Title (Cyclic page ref) /Dest [7 0 R /Fit] >>".to_vec(),
            b"7 0 R".to_vec(),
        ]);
        let refs: Vec<&[u8]> = cyclic.iter().map(Vec::as_slice).collect();
        let err = extract(test_objects_pdf(&refs)).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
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
        let err = extract(test_objects_pdf(&refs)).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string()
                .contains("malformed PDF name tree: cyclic or duplicate node reference 7 0 R"),
            "{err}"
        );
    }

    #[test]
    fn indirect_alias_cycles_preserve_generic_refusal_messages() {
        let outline_cycle = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R >>".to_vec(),
            b"7 0 R".to_vec(),
            b"6 0 R".to_vec(),
        ]);
        let refs: Vec<&[u8]> = outline_cycle.iter().map(Vec::as_slice).collect();
        let err = extract(test_objects_pdf(&refs)).unwrap_err();
        assert!(
            matches!(
                err,
                PdfError::InvalidPdf(ref message)
                    if message == "malformed PDF: circular or duplicate indirect reference 6 0 R"
            ),
            "{err}"
        );

        let mut name_tree_cycle = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R >>".to_vec(),
            b"<< /Title (A) /Dest (target) >>".to_vec(),
            b"8 0 R".to_vec(),
            b"7 0 R".to_vec(),
        ]);
        name_tree_cycle[0] =
            b"<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R /Names << /Dests 7 0 R >> >>".to_vec();
        let refs: Vec<&[u8]> = name_tree_cycle.iter().map(Vec::as_slice).collect();
        let err = extract(test_objects_pdf(&refs)).unwrap_err();
        assert!(
            matches!(
                err,
                PdfError::InvalidPdf(ref message)
                    if message == "malformed PDF: circular or duplicate indirect reference 7 0 R"
            ),
            "{err}"
        );
    }

    #[test]
    fn outline_nesting_depth_enforces_cap_and_preserves_refusal_message() {
        fn nested_outline_pdf(levels: usize) -> Vec<u8> {
            let mut objects = base_objects(Vec::new());
            objects.push(b"<< /Type /Outlines /First 6 0 R >>".to_vec());
            for level in 0..levels {
                let object_number = 6 + level;
                if level + 1 < levels {
                    objects.push(
                        format!("<< /Title (n{level}) /First {} 0 R >>", object_number + 1)
                            .into_bytes(),
                    );
                } else {
                    objects.push(format!("<< /Title (n{level}) >>").into_bytes());
                }
            }
            let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
            test_objects_pdf(&refs)
        }

        let cap_items = extract(nested_outline_pdf(
            crate::pdf_object_graph::MAX_GRAPH_DEPTH + 1,
        ))
        .unwrap();
        assert_eq!(
            cap_items.len(),
            crate::pdf_object_graph::MAX_GRAPH_DEPTH + 1
        );
        assert_eq!(
            cap_items.last().map(|item| item.level),
            Some(crate::pdf_object_graph::MAX_GRAPH_DEPTH)
        );

        let err = extract(nested_outline_pdf(
            crate::pdf_object_graph::MAX_GRAPH_DEPTH + 2,
        ))
        .unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string()
                .contains("malformed PDF outline tree: nesting depth exceeds 100 levels"),
            "{err}"
        );
    }

    #[test]
    fn name_tree_walks_indirect_kids_arrays_and_rejects_non_arrays() {
        let mut objects = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R >>".to_vec(),
            b"<< /Title (A) /Dest (indirect) >>".to_vec(),
        ]);
        objects[0] =
            b"<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R /Names << /Dests 7 0 R >> >>".to_vec();
        objects.push(b"<< /Kids 8 0 R >>".to_vec());
        objects.push(b"[<< /Names [(indirect) [3 0 R /Fit]] >>]".to_vec());
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        let items = extract(test_objects_pdf(&refs)).unwrap();
        assert_eq!(items[0].page_index, Some(0));

        let mut broken = base_objects(vec![
            b"<< /Type /Outlines /First 6 0 R >>".to_vec(),
            b"<< /Title (A) /Dest (indirect) >>".to_vec(),
        ]);
        broken[0] =
            b"<< /Type /Catalog /Pages 2 0 R /Outlines 5 0 R /Names << /Dests 7 0 R >> >>".to_vec();
        broken.push(b"<< /Kids 8 0 R >>".to_vec());
        broken.push(b"42".to_vec());
        let refs: Vec<&[u8]> = broken.iter().map(Vec::as_slice).collect();
        let err = extract(test_objects_pdf(&refs)).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string()
                .contains("malformed PDF name tree: /Kids is not an array"),
            "{err}"
        );
    }
}

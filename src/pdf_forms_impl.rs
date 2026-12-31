//! Bounded PDF AcroForm terminal-field and widget extraction over the safe
//! object layer.
//!
//! `pdf_oxide`'s high-level form extractors recurse without a cycle bound,
//! miss `/FT`/`/Ff`/`/V` inheritance, omit widget page placement and normalized
//! geometry, coerce checkbox `/No` to `false`, and emit non-terminal container
//! rows. This module walks the field tree iteratively with a global visited
//! set and the shared [`TraversalBudget`], propagates only `/FT`/`/Ff`/`/V`
//! down `/Kids`, resolves widget placement through a lazy [`PageIndex`] with
//! a single `/Annots` fallback scan, and transforms widget `/Rect` boxes
//! through `pdf_impl`'s existing [`RenderFrame`].

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use pdf_oxide::document::PdfDocument;
use pdf_oxide::object::{Object, ObjectRef};

use crate::pdf_impl::{PdfError, RenderFrame};
use crate::pdf_object_graph::{
    GraphCache, MAX_GRAPH_NODES, PageIndex, ResolvedObject, TraversalBudget, TraversalContext,
    decode_pdf_text_string, resolve_indirect, resolve_indirect_owned,
    resolve_indirect_with_terminal_ref, resolve_shared_reference,
    resolve_unique_ref_owned_and_chain,
};

/// The kind of an AcroForm terminal field.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormFieldType {
    /// `/FT /Tx`.
    Text,
    /// `/FT /Btn` with neither the radio nor pushbutton flag.
    Checkbox,
    /// `/FT /Btn` with the radio flag (`1 << 15`).
    Radio,
    /// `/FT /Btn` with the pushbutton flag (`1 << 16`).
    PushButton,
    /// `/FT /Ch` with the combo flag (`1 << 17`).
    ComboBox,
    /// `/FT /Ch` without the combo flag.
    ListBox,
    /// `/FT /Sig`.
    Signature,
    /// Missing or unrecognized `/FT`.
    Unknown,
}

/// The extracted value of an AcroForm terminal field.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormFieldValue {
    /// The field carries no readable value (including stream-valued text).
    None,
    /// A text, radio, choice, or unknown-field string value.
    Text(String),
    /// A checkbox or signature-presence value.
    Bool(bool),
    /// A multi-select choice value in source order.
    List(Vec<String>),
}

/// One visual widget attached to an AcroForm field.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct PdfFormWidget {
    /// Resolved 0-based physical page index; `None` when the widget has no
    /// resolvable `/P` and no page `/Annots` array names it.
    pub page_index: Option<usize>,
    /// Render-space `(x, y, w, h)` transformed through the page's visible box
    /// and `/Rotate`; `None` when unplaced, `/Rect` is absent/non-finite, or
    /// the page frame is invalid. Zero-width and zero-height boxes are valid.
    pub bbox: Option<(f32, f32, f32, f32)>,
    /// Raw `/AS` appearance state name.
    pub appearance_state: Option<String>,
    /// Deterministic non-`"Off"` appearance key from `/AP /N`.
    pub on_state: Option<String>,
}

/// One AcroForm terminal field with all its visual widgets.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq)]
pub struct PdfFormField {
    /// Dot-qualified `/T` chain; `None` when no ancestor carries `/T`.
    pub name: Option<String>,
    /// The field's effective type.
    pub field_type: FormFieldType,
    /// The field's effective value.
    pub value: FormFieldValue,
    /// Local `/TU` tooltip.
    pub tooltip: Option<String>,
    /// Local choice `/Opt` entries as `(export_value, display_label)`.
    pub options: Vec<(String, String)>,
    /// Effective unsigned 32-bit `/Ff` flags (`0` when absent or present-`null`).
    pub flags: u32,
    /// Visual widgets in `/Kids` order (a merged field+widget carries itself).
    pub widgets: Vec<PdfFormWidget>,
}

impl PdfFormField {
    /// ISO 32000-1 Table 221 bit 1: the field is read-only.
    pub fn read_only(&self) -> bool {
        self.flags & 1 != 0
    }

    /// ISO 32000-1 Table 221 bit 2: the field is required.
    pub fn required(&self) -> bool {
        self.flags & 2 != 0
    }

    /// The first widget's resolved page index, or `None` when headless or
    /// unplaced.
    pub fn page_index(&self) -> Option<usize> {
        self.widgets.first().and_then(|widget| widget.page_index)
    }

    /// The first widget's render-space box, or `None` when headless, unplaced,
    /// or without a valid box.
    pub fn bbox(&self) -> Option<(f32, f32, f32, f32)> {
        self.widgets.first().and_then(|widget| widget.bbox)
    }
}

/// Field context inherited down `/Kids`: only `/FT`, `/Ff`, `/V`, and the
/// composed `/T` name chain propagate; `/TU` and `/Opt` stay local.
struct PendingField {
    dict: HashMap<String, Object>,
    identities: Vec<ObjectRef>,
    inherited_ft: Option<Arc<str>>,
    inherited_ff: Option<u32>,
    /// Shared across pending children; deep-cloning a composite `/V` per
    /// child would let a wide inherited value bypass the budgets.
    inherited_v: Option<Arc<Object>>,
    /// Shared across child pushes; cloning the composite ancestor name per
    /// child would multiply transient text work across a wide field tree.
    parent_name: Option<Arc<str>>,
    depth: usize,
}

struct WidgetSource {
    identities: Vec<ObjectRef>,
    dict: HashMap<String, Object>,
}

struct RawWidget {
    identities: Vec<ObjectRef>,
    page_ref: Option<ObjectRef>,
    rect: Option<(f32, f32, f32, f32)>,
    page_index: Option<usize>,
    bbox: Option<(f32, f32, f32, f32)>,
    appearance_state: Option<String>,
    on_state: Option<String>,
}

struct RawField {
    name: Option<String>,
    field_type: FormFieldType,
    value: FormFieldValue,
    tooltip: Option<String>,
    options: Vec<(String, String)>,
    flags: u32,
    widgets: Vec<RawWidget>,
}

/// Field dictionaries that carry any terminal-field or hierarchy key cannot be
/// collapsed into a bare visual widget of their parent: even without `/T`, a
/// merged field+widget child may override `/FT`, `/V`, `/Ff`, `/Opt`, or `/TU`.
fn has_terminal_field_key(dict: &HashMap<String, Object>) -> bool {
    dict.contains_key("T")
        || dict.contains_key("Kids")
        || dict.contains_key("FT")
        || dict.contains_key("V")
        || dict.contains_key("Ff")
        || dict.contains_key("Opt")
        || dict.contains_key("TU")
}

fn has_widget_key(dict: &HashMap<String, Object>) -> bool {
    dict.contains_key("Rect")
        || dict.contains_key("P")
        || dict.contains_key("AS")
        || dict.contains_key("AP")
        || dict.contains_key("Subtype")
}

/// Extract the document's AcroForm terminal fields in document preorder.
///
/// Returns an empty list without building a [`PageIndex`] or scanning page
/// `/Annots` arrays when `/AcroForm` or `/AcroForm /Fields` is absent or
/// `null`. An absent `/Ff` inherits from its parent (defaulting to `0` at
/// root), while a present `null` `/Ff` overrides inherited flags to `0`.
/// Non-dictionary `/AcroForm`, non-array `/Fields`, cyclic or shared
/// field/container references, contradictory radio+pushbutton `/Btn` flags,
/// every other non-integer, negative, or `> u32::MAX` `/Ff` value, and
/// graph/text budget breaches fail closed with `PdfError::InvalidPdf` and no
/// partial output.
pub(crate) fn extract_form_fields(
    doc: &PdfDocument,
    expected_page_count: usize,
) -> Result<Vec<PdfFormField>, PdfError> {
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
    let Some(acroform_entry) = catalog_dict.remove("AcroForm") else {
        return Ok(Vec::new());
    };
    let Some(acroform_obj) = resolve_indirect_owned(doc, acroform_entry, &mut budget, &mut cache)?
    else {
        return Ok(Vec::new());
    };
    let Object::Dictionary(mut acroform_dict) = acroform_obj else {
        return Err(PdfError::InvalidPdf(
            "malformed PDF: /AcroForm is not a dictionary".into(),
        ));
    };
    let Some(fields_entry) = acroform_dict.remove("Fields") else {
        return Ok(Vec::new());
    };
    let Some(fields_obj) = resolve_indirect_owned(doc, fields_entry, &mut budget, &mut cache)?
    else {
        return Ok(Vec::new());
    };
    let Object::Array(root_fields) = fields_obj else {
        return Err(PdfError::InvalidPdf(
            "malformed PDF: /AcroForm /Fields is not an array".into(),
        ));
    };

    let mut visited: HashSet<ObjectRef> = HashSet::new();
    let mut visited_kids: HashSet<ObjectRef> = HashSet::new();
    budget.ensure_node_budget(root_fields.len())?;
    let mut roots: Vec<PendingField> = Vec::with_capacity(root_fields.len());
    for entry in root_fields {
        if entry.is_null() {
            budget.charge_node()?;
            continue;
        }
        if let Some(node) = resolve_field_node(doc, entry, &mut budget, &mut cache, &mut visited)? {
            budget.charge_node()?;
            roots.push(PendingField {
                dict: node.dict,
                identities: node.identities,
                inherited_ft: None,
                inherited_ff: None,
                inherited_v: None,
                parent_name: None,
                depth: 0,
            });
        }
    }
    let mut stack: Vec<PendingField> = roots.into_iter().rev().collect();
    let mut fields: Vec<RawField> = Vec::new();
    let mut appearance_smallest_on_state: HashMap<AppearanceStatesKey, Option<Arc<str>>> =
        HashMap::new();

    while let Some(pending) = stack.pop() {
        TraversalBudget::check_depth(pending.depth)?;
        let PendingField {
            mut dict,
            identities,
            inherited_ft,
            inherited_ff,
            inherited_v,
            parent_name,
            depth,
        } = pending;

        let local_title = match resolved_key(doc, &dict, "T", &mut budget, &mut cache)? {
            Some(resolved) => match &*resolved {
                Object::String(bytes) => Some(decode_pdf_text_string(bytes, &mut budget)?),
                _ => None,
            },
            None => None,
        };
        let has_local_title = local_title.is_some();
        let full_name = compose_name(parent_name, local_title, &mut budget)?;

        let local_ft = match resolved_key(doc, &dict, "FT", &mut budget, &mut cache)? {
            Some(resolved) => match &*resolved {
                Object::Name(name) => Some(Arc::<str>::from(name.as_str())),
                _ => Some(Arc::from("")),
            },
            None => None,
        };
        let effective_ft = if dict.contains_key("FT") {
            local_ft
        } else {
            inherited_ft
        };

        let local_ff = match resolved_key(doc, &dict, "Ff", &mut budget, &mut cache)? {
            Some(resolved) => match &*resolved {
                Object::Integer(value) => {
                    if *value < 0 || *value > i64::from(u32::MAX) {
                        return Err(PdfError::InvalidPdf(format!(
                            "malformed PDF: form field /Ff value {value} is outside the \
                             unsigned 32-bit range"
                        )));
                    }
                    Some(*value as u32)
                }
                // `resolve_indirect` already maps `null` to the `None` arm
                // below, where a present-`null` `/Ff` overrides inherited
                // flags to `0`. Every other non-integer object reaching here
                // is malformed: never let an invalid flags value masquerade
                // as `0`. Some junk values, including integers beyond `i64`,
                // arrive as another object type through the engine's lenient
                // recovery (for example `/Name`), so every non-integer type
                // fails closed here.
                _ => {
                    return Err(PdfError::InvalidPdf(
                        "malformed PDF: form field /Ff value is not an unsigned 32-bit integer"
                            .into(),
                    ));
                }
            },
            None => None,
        };
        let effective_ff = if dict.contains_key("Ff") {
            local_ff
        } else {
            inherited_ff
        }
        .unwrap_or(0);

        let local_v = dict.remove("V");
        let has_local_v = local_v.is_some();
        let effective_v = match local_v {
            Some(Object::Reference(reference)) => Some(
                resolve_shared_reference(doc, reference, &mut budget, &mut cache)?
                    .unwrap_or_else(|| Arc::new(Object::Null)),
            ),
            Some(Object::Null) => Some(Arc::new(Object::Null)),
            Some(other) => Some(Arc::new(other)),
            None => inherited_v,
        };

        let field_type = classify_field_type(effective_ft.as_deref(), effective_ff)?;

        let mut field_kids: Vec<PendingField> = Vec::new();
        let mut pure_widgets: Vec<WidgetSource> = Vec::new();
        if let Some(kids_entry) = dict.remove("Kids") {
            let resolved_kids = match kids_entry {
                Object::Reference(reference) => {
                    match resolve_unique_ref_owned_and_chain(
                        doc,
                        reference,
                        &mut budget,
                        &mut cache,
                        &mut visited_kids,
                        TraversalContext::OBJECT_GRAPH,
                    )? {
                        Some((Object::Array(kids), chain)) => {
                            if kids.is_empty() {
                                for ref_in_chain in chain {
                                    visited_kids.remove(&ref_in_chain);
                                }
                            }
                            Some(kids)
                        }
                        Some(_) => {
                            return Err(PdfError::InvalidPdf(
                                "malformed PDF: form field /Kids is not an array".into(),
                            ));
                        }
                        None => None,
                    }
                }
                Object::Null => None,
                Object::Array(kids) => Some(kids),
                _ => {
                    return Err(PdfError::InvalidPdf(
                        "malformed PDF: form field /Kids is not an array".into(),
                    ));
                }
            };
            if let Some(kids) = resolved_kids {
                budget.ensure_node_budget(kids.len())?;
                for kid in kids {
                    if kid.is_null() {
                        budget.charge_node()?;
                        continue;
                    }
                    let Some(node) =
                        resolve_field_node(doc, kid, &mut budget, &mut cache, &mut visited)?
                    else {
                        continue;
                    };
                    let has_field_key = has_terminal_field_key(&node.dict);
                    let anonymous_junk = !has_field_key && !has_widget_key(&node.dict);
                    // Charge every examined child dictionary, including
                    // junk and pure-widget children.
                    budget.charge_node()?;
                    if anonymous_junk {
                        continue;
                    }
                    let pure_widget = !has_field_key;
                    if pure_widget {
                        TraversalBudget::check_depth(depth.saturating_add(1))?;
                        pure_widgets.push(WidgetSource {
                            identities: node.identities,
                            dict: node.dict,
                        });
                    } else {
                        field_kids.push(PendingField {
                            dict: node.dict,
                            identities: node.identities,
                            inherited_ft: effective_ft.as_ref().map(Arc::clone),
                            inherited_ff: Some(effective_ff),
                            inherited_v: effective_v.as_ref().map(Arc::clone),
                            parent_name: full_name.as_ref().map(Arc::clone),
                            depth: depth.saturating_add(1),
                        });
                    }
                }
            }
        }
        let has_field_kids = !field_kids.is_empty();
        let has_rect = dict.contains_key("Rect");
        let has_local_identity = has_rect
            || has_local_v
            || dict.contains_key("T")
            || dict.contains_key("FT")
            || dict.contains_key("Ff")
            || dict.contains_key("Opt")
            || dict.contains_key("TU");
        let emit_self =
            has_rect || !pure_widgets.is_empty() || (!has_field_kids && has_local_identity);

        if emit_self {
            let tooltip = match resolved_key(doc, &dict, "TU", &mut budget, &mut cache)? {
                Some(resolved) => match &*resolved {
                    Object::String(bytes) => Some(decode_pdf_text_string(bytes, &mut budget)?),
                    _ => None,
                },
                None => None,
            };
            let options = if matches!(field_type, FormFieldType::ComboBox | FormFieldType::ListBox)
            {
                local_choice_options(doc, &dict, &mut budget, &mut cache)?
            } else {
                Vec::new()
            };

            let mut raw_widgets: Vec<RawWidget> = Vec::new();
            if has_rect {
                // A merged field+widget also performs widget work after its
                // field-node admission; pure widgets were charged above.
                budget.charge_node()?;
                raw_widgets.push(process_widget(
                    doc,
                    &dict,
                    identities,
                    &mut budget,
                    &mut cache,
                    &mut appearance_smallest_on_state,
                )?);
            }
            for source in pure_widgets {
                raw_widgets.push(process_widget(
                    doc,
                    &source.dict,
                    source.identities,
                    &mut budget,
                    &mut cache,
                    &mut appearance_smallest_on_state,
                )?);
            }
            let value = compute_field_value(
                doc,
                &field_type,
                effective_v.as_deref(),
                &raw_widgets,
                &mut budget,
                &mut cache,
            )?;
            fields.push(RawField {
                name: emit_field_name(full_name, has_local_title, &mut budget)?,
                field_type,
                value,
                tooltip,
                options,
                flags: effective_ff,
                widgets: raw_widgets,
            });
        }

        for kid in field_kids.into_iter().rev() {
            stack.push(kid);
        }
    }

    place_widgets(doc, fields, expected_page_count, &mut budget, &mut cache)
}

fn compose_name(
    parent: Option<Arc<str>>,
    local: Option<String>,
    budget: &mut TraversalBudget,
) -> Result<Option<Arc<str>>, PdfError> {
    match (parent, local) {
        (Some(parent), Some(local)) => {
            // The decoded local title was already charged; charge only the
            // copied ancestor prefix and separator that this join adds.
            budget.charge_text_bytes(parent.len() + 1)?;
            let mut full = String::with_capacity(parent.len() + 1 + local.len());
            full.push_str(&parent);
            full.push('.');
            full.push_str(&local);
            Ok(Some(Arc::from(full)))
        }
        (None, Some(local)) => Ok(Some(Arc::from(local))),
        (Some(parent), None) => Ok(Some(parent)),
        (None, None) => Ok(None),
    }
}

/// Materialize an emitted field name as an owned string. A freshly composed
/// name was already charged as it was decoded and joined; an inherited name is
/// charged on each emission so wide fan-out cannot bypass `MAX_TEXT_BYTES`,
/// while non-emitting containers pay nothing for sharing it.
fn emit_field_name(
    name: Option<Arc<str>>,
    has_local_title: bool,
    budget: &mut TraversalBudget,
) -> Result<Option<String>, PdfError> {
    let Some(name) = name else {
        return Ok(None);
    };
    if !has_local_title {
        budget.charge_text_bytes(name.len())?;
    }
    Ok(Some(name.to_string()))
}

fn resolved_key<'a>(
    doc: &PdfDocument,
    dict: &'a HashMap<String, Object>,
    key: &str,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<Option<ResolvedObject<'a>>, PdfError> {
    let Some(entry) = dict.get(key) else {
        return Ok(None);
    };
    resolve_indirect(doc, entry, budget, cache)
}

struct ResolvedFieldNode {
    dict: HashMap<String, Object>,
    identities: Vec<ObjectRef>,
}

fn resolve_field_node(
    doc: &PdfDocument,
    object: Object,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
    visited: &mut HashSet<ObjectRef>,
) -> Result<Option<ResolvedFieldNode>, PdfError> {
    match object {
        Object::Reference(reference) => {
            let Some((resolved, identities)) = resolve_unique_ref_owned_and_chain(
                doc,
                reference,
                budget,
                cache,
                visited,
                TraversalContext::OBJECT_GRAPH,
            )?
            else {
                return Ok(None);
            };
            match resolved {
                Object::Dictionary(dict) => Ok(Some(ResolvedFieldNode { dict, identities })),
                _ => Err(PdfError::InvalidPdf(format!(
                    "malformed PDF: form field object {} {} R is not a dictionary",
                    reference.id, reference.r#gen
                ))),
            }
        }
        Object::Null => Ok(None),
        Object::Dictionary(dict) => Ok(Some(ResolvedFieldNode {
            dict,
            identities: Vec::new(),
        })),
        _ => Err(PdfError::InvalidPdf(
            "malformed PDF: form field entry is not a dictionary".into(),
        )),
    }
}

fn classify_field_type(ft: Option<&str>, flags: u32) -> Result<FormFieldType, PdfError> {
    match ft {
        Some("Tx") => Ok(FormFieldType::Text),
        Some("Btn") => {
            let radio = flags & (1 << 15) != 0;
            let push_button = flags & (1 << 16) != 0;
            if radio && push_button {
                return Err(PdfError::InvalidPdf(
                    "malformed PDF: /FT /Btn field sets both radio and pushbutton flags".into(),
                ));
            }
            if push_button {
                Ok(FormFieldType::PushButton)
            } else if radio {
                Ok(FormFieldType::Radio)
            } else {
                Ok(FormFieldType::Checkbox)
            }
        }
        Some("Ch") => {
            if flags & (1 << 17) != 0 {
                Ok(FormFieldType::ComboBox)
            } else {
                Ok(FormFieldType::ListBox)
            }
        }
        Some("Sig") => Ok(FormFieldType::Signature),
        _ => Ok(FormFieldType::Unknown),
    }
}

fn local_choice_options(
    doc: &PdfDocument,
    dict: &HashMap<String, Object>,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<Vec<(String, String)>, PdfError> {
    let Some(opt_obj) = resolved_key(doc, dict, "Opt", budget, cache)? else {
        return Ok(Vec::new());
    };
    let Object::Array(items) = &*opt_obj else {
        return Ok(Vec::new());
    };
    let mut options = Vec::new();
    for item in items {
        budget.charge_node()?;
        let Some(resolved) = resolve_indirect(doc, item, budget, cache)? else {
            continue;
        };
        match &*resolved {
            Object::String(bytes) => {
                let value = decode_pdf_text_string(bytes, budget)?;
                // Both emitted strings retain the decoded text, so charge the
                // clone as well as the decoded value.
                budget.charge_text_bytes(value.len())?;
                options.push((value.clone(), value));
            }
            Object::Name(name) => {
                let value = retain_name(name, budget)?;
                budget.charge_text_bytes(value.len())?;
                options.push((value.clone(), value));
            }
            Object::Array(pair) => {
                if pair.len() < 2 {
                    continue;
                }
                let export = pair
                    .first()
                    .map(|item| resolve_indirect(doc, item, budget, cache))
                    .transpose()?
                    .flatten();
                let display = pair
                    .get(1)
                    .map(|item| resolve_indirect(doc, item, budget, cache))
                    .transpose()?
                    .flatten();
                let export = export
                    .as_deref()
                    .map(|value| decode_string_or_name(value, budget))
                    .transpose()?
                    .flatten();
                let display = display
                    .as_deref()
                    .map(|value| decode_string_or_name(value, budget))
                    .transpose()?
                    .flatten();
                if let (Some(export), Some(display)) = (export, display) {
                    options.push((export, display));
                }
            }
            _ => {}
        }
    }
    Ok(options)
}

/// Decode a string/name value; returns `Ok(None)` for other object types.
fn decode_string_or_name(
    value: &Object,
    budget: &mut TraversalBudget,
) -> Result<Option<String>, PdfError> {
    match value {
        Object::String(bytes) => Ok(Some(decode_pdf_text_string(bytes, budget)?)),
        Object::Name(name) => Ok(Some(retain_name(name, budget)?)),
        _ => Ok(None),
    }
}

/// Decode a `/V` array, charging one unit of the unified graph-work budget
/// per entry, including direct `null`s, as `/Opt` and `/AP /N` entries do.
fn decode_value_list(
    doc: &PdfDocument,
    items: &[Object],
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<Vec<String>, PdfError> {
    let mut out = Vec::new();
    for item in items {
        budget.charge_node()?;
        let Some(resolved) = resolve_indirect(doc, item, budget, cache)? else {
            continue;
        };
        match &*resolved {
            Object::String(bytes) => out.push(decode_pdf_text_string(bytes, budget)?),
            Object::Name(name) => out.push(retain_name(name, budget)?),
            _ => {}
        }
    }
    Ok(out)
}

/// Request-scoped memo key identifying a shared `/AP /N` states dictionary so
/// its invariant smallest non-`"Off"` key is scanned and charged once.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum AppearanceStatesKey {
    /// Indirect `/AP /N` resolved to its terminal `ObjectRef`.
    StatesRef(ObjectRef),
    /// Direct `/N` dictionary stored inside an indirect `/AP` at its terminal `ObjectRef`.
    InlineInApRef(ObjectRef),
}

fn process_widget(
    doc: &PdfDocument,
    dict: &HashMap<String, Object>,
    identities: Vec<ObjectRef>,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
    appearance_smallest_on_state: &mut HashMap<AppearanceStatesKey, Option<Arc<str>>>,
) -> Result<RawWidget, PdfError> {
    let appearance_state = match resolved_key(doc, dict, "AS", budget, cache)? {
        Some(resolved) => match &*resolved {
            Object::Name(name) => Some(retain_name(name, budget)?),
            _ => None,
        },
        None => None,
    };
    // Keep the terminal page reference, not the loaded page dictionary, so
    // an alias chain still produces the `(id, gen)` key `PageIndex` matches.
    let page_ref = match dict.get("P") {
        Some(Object::Reference(reference)) => {
            cache.resolve_terminal_ref(doc, *reference, budget)?
        }
        _ => None,
    };
    let rect = match resolved_key(doc, dict, "Rect", budget, cache)? {
        Some(resolved) => match &*resolved {
            Object::Array(items) => parse_rect(doc, items, budget, cache)?,
            _ => None,
        },
        None => None,
    };
    let on_state = derive_on_state(
        doc,
        dict,
        appearance_state.as_deref(),
        budget,
        cache,
        appearance_smallest_on_state,
    )?;
    Ok(RawWidget {
        identities,
        page_ref,
        rect,
        page_index: None,
        bbox: None,
        appearance_state,
        on_state,
    })
}

fn parse_rect(
    doc: &PdfDocument,
    items: &[Object],
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<Option<(f32, f32, f32, f32)>, PdfError> {
    if items.len() != 4 {
        return Ok(None);
    }
    let mut values = [0.0f32; 4];
    for (slot, item) in values.iter_mut().zip(items) {
        let Some(resolved) = resolve_indirect(doc, item, budget, cache)? else {
            return Ok(None);
        };
        let number = match &*resolved {
            Object::Integer(value) => *value as f64,
            Object::Real(value) => *value,
            _ => return Ok(None),
        };
        if !number.is_finite() {
            return Ok(None);
        }
        let narrowed = number as f32;
        if !narrowed.is_finite() {
            return Ok(None);
        }
        *slot = narrowed;
    }
    let [x1, y1, x2, y2] = values;
    let x = x1.min(x2);
    let y = y1.min(y2);
    let width = (x2 - x1).abs();
    let height = (y2 - y1).abs();
    if !width.is_finite() || !height.is_finite() {
        return Ok(None);
    }
    Ok(Some((x, y, width, height)))
}

fn derive_on_state(
    doc: &PdfDocument,
    dict: &HashMap<String, Object>,
    active_as: Option<&str>,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
    appearance_smallest_on_state: &mut HashMap<AppearanceStatesKey, Option<Arc<str>>>,
) -> Result<Option<String>, PdfError> {
    let Some(ap_entry) = dict.get("AP") else {
        return Ok(None);
    };
    let Some((ap_obj, ap_terminal_ref)) =
        resolve_indirect_with_terminal_ref(doc, ap_entry, budget, cache)?
    else {
        return Ok(None);
    };
    let Object::Dictionary(ap_dict) = &*ap_obj else {
        return Ok(None);
    };
    let Some(n_entry) = ap_dict.get("N") else {
        return Ok(None);
    };
    let Some((n_obj, n_terminal_ref)) =
        resolve_indirect_with_terminal_ref(doc, n_entry, budget, cache)?
    else {
        return Ok(None);
    };
    let Object::Dictionary(states) = &*n_obj else {
        return Ok(None);
    };

    if let Some(active) = active_as
        && !active.is_empty()
        && active != "Off"
        && states.contains_key(active)
    {
        return Ok(Some(retain_name(active, budget)?));
    }

    let memo_key = match (n_terminal_ref, ap_terminal_ref) {
        (Some(n_ref), _) => Some(AppearanceStatesKey::StatesRef(n_ref)),
        (None, Some(ap_ref)) => Some(AppearanceStatesKey::InlineInApRef(ap_ref)),
        (None, None) => None,
    };
    if let Some(key) = memo_key
        && let Some(cached) = appearance_smallest_on_state.get(&key)
    {
        return match cached {
            Some(state) => Ok(Some(retain_name(state, budget)?)),
            None => Ok(None),
        };
    }

    let mut smallest: Option<&str> = None;
    for key in states.keys() {
        budget.charge_node()?;
        if key.is_empty() || key == "Off" {
            continue;
        }
        if smallest.is_none_or(|current| key.as_str() < current) {
            smallest = Some(key.as_str());
        }
    }
    let result = match smallest {
        Some(key) => Some(retain_name(key, budget)?),
        None => None,
    };
    if let Some(key) = memo_key
        && appearance_smallest_on_state.len() < MAX_GRAPH_NODES
    {
        appearance_smallest_on_state.insert(key, result.as_deref().map(Arc::from));
    }
    Ok(result)
}

fn compute_field_value(
    doc: &PdfDocument,
    field_type: &FormFieldType,
    value: Option<&Object>,
    widgets: &[RawWidget],
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<FormFieldValue, PdfError> {
    match field_type {
        FormFieldType::Text => match value {
            Some(Object::String(bytes)) => {
                Ok(FormFieldValue::Text(decode_pdf_text_string(bytes, budget)?))
            }
            _ => Ok(FormFieldValue::None),
        },
        FormFieldType::Checkbox => {
            let checked = match value {
                Some(Object::Name(name)) => !name.is_empty() && name != "Off",
                Some(Object::Boolean(flag)) => *flag,
                Some(_) => false,
                None => widgets.iter().any(|widget| {
                    widget
                        .appearance_state
                        .as_deref()
                        .is_some_and(|state| !state.is_empty() && state != "Off")
                }),
            };
            Ok(FormFieldValue::Bool(checked))
        }
        FormFieldType::Radio => {
            if let Some(value) = value {
                match value {
                    Object::Name(name) => {
                        if name.is_empty() || name == "Off" {
                            Ok(FormFieldValue::None)
                        } else {
                            Ok(FormFieldValue::Text(retain_name(name, budget)?))
                        }
                    }
                    Object::String(bytes) => {
                        Ok(FormFieldValue::Text(decode_pdf_text_string(bytes, budget)?))
                    }
                    _ => Ok(FormFieldValue::None),
                }
            } else {
                for widget in widgets {
                    if let Some(state) = widget.appearance_state.as_deref()
                        && !state.is_empty()
                        && state != "Off"
                    {
                        return Ok(FormFieldValue::Text(retain_name(state, budget)?));
                    }
                }
                Ok(FormFieldValue::None)
            }
        }
        FormFieldType::PushButton => Ok(FormFieldValue::None),
        FormFieldType::ComboBox | FormFieldType::ListBox => match value {
            None => Ok(FormFieldValue::None),
            Some(Object::String(bytes)) => {
                Ok(FormFieldValue::Text(decode_pdf_text_string(bytes, budget)?))
            }
            Some(Object::Name(name)) => Ok(FormFieldValue::Text(retain_name(name, budget)?)),
            Some(Object::Array(items)) => Ok(FormFieldValue::List(decode_value_list(
                doc, items, budget, cache,
            )?)),
            Some(_) => Ok(FormFieldValue::None),
        },
        FormFieldType::Signature => Ok(FormFieldValue::Bool(matches!(
            value,
            Some(Object::Dictionary(dict)) if !dict.is_empty()
        ))),
        FormFieldType::Unknown => match value {
            Some(Object::String(bytes)) => {
                Ok(FormFieldValue::Text(decode_pdf_text_string(bytes, budget)?))
            }
            Some(Object::Name(name)) => Ok(FormFieldValue::Text(retain_name(name, budget)?)),
            Some(Object::Boolean(flag)) => Ok(FormFieldValue::Bool(*flag)),
            Some(Object::Array(items)) => Ok(FormFieldValue::List(decode_value_list(
                doc, items, budget, cache,
            )?)),
            _ => Ok(FormFieldValue::None),
        },
    }
}

fn retain_name(name: &str, budget: &mut TraversalBudget) -> Result<String, PdfError> {
    budget.charge_text_bytes(name.len())?;
    Ok(name.to_string())
}

fn place_widgets(
    doc: &PdfDocument,
    mut fields: Vec<RawField>,
    expected_page_count: usize,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<Vec<PdfFormField>, PdfError> {
    let mut page_index: Option<PageIndex> = None;

    for field in &mut fields {
        for widget in &mut field.widgets {
            let Some(page_ref) = widget.page_ref else {
                continue;
            };
            let index =
                page_index_or_build(&mut page_index, doc, expected_page_count, budget, cache)?;
            widget.page_index = index.page_of(page_ref);
        }
    }

    let mut unresolved: HashMap<ObjectRef, (usize, usize)> = HashMap::new();
    for (field_index, field) in fields.iter().enumerate() {
        for (widget_index, widget) in field.widgets.iter().enumerate() {
            if widget.page_index.is_none() {
                for identity in &widget.identities {
                    unresolved.insert(*identity, (field_index, widget_index));
                }
            }
        }
    }

    if !unresolved.is_empty() {
        let index = page_index_or_build(&mut page_index, doc, expected_page_count, budget, cache)?;
        'pages: for (page_index_value, page_ref) in index.pages().iter().enumerate() {
            let Ok(page_obj) = cache.load_object(doc, *page_ref) else {
                continue;
            };
            let Some(page_dict) = page_obj.as_dict() else {
                continue;
            };
            let Some(annots_entry) = page_dict.get("Annots") else {
                continue;
            };
            let Some(annots_obj) = resolve_indirect(doc, annots_entry, budget, cache)? else {
                continue;
            };
            let Some(annots) = annots_obj.as_array() else {
                continue;
            };
            for annotation in annots {
                budget.charge_node()?;
                let Some(reference) = annotation.as_reference() else {
                    continue;
                };
                let mut matched = unresolved.remove(&reference);
                if matched.is_none() {
                    matched = cache
                        .resolve_reference_chain(doc, reference, budget)?
                        .and_then(|chain| {
                            chain
                                .iter()
                                .find_map(|identity| unresolved.remove(identity))
                        });
                }
                if let Some((field_index, widget_index)) = matched {
                    // One match locates the widget; retire every alias so the
                    // fallback stops as soon as all widgets are placed.
                    for identity in &fields[field_index].widgets[widget_index].identities {
                        unresolved.remove(identity);
                    }
                    fields[field_index].widgets[widget_index].page_index = Some(page_index_value);
                    if unresolved.is_empty() {
                        break 'pages;
                    }
                }
            }
        }
    }

    let mut frames: HashMap<usize, Option<RenderFrame>> = HashMap::new();
    for field in &mut fields {
        for widget in &mut field.widgets {
            let (Some(page_index_value), Some(rect)) = (widget.page_index, widget.rect) else {
                widget.bbox = None;
                continue;
            };
            let frame = match frames.get(&page_index_value) {
                Some(frame) => *frame,
                None => {
                    let read = RenderFrame::read(doc, page_index_value).ok().flatten();
                    frames.insert(page_index_value, read);
                    read
                }
            };
            widget.bbox = frame.map(|frame| frame.bbox(rect)).filter(|bbox| {
                bbox.0.is_finite() && bbox.1.is_finite() && bbox.2.is_finite() && bbox.3.is_finite()
            });
        }
    }

    Ok(fields
        .into_iter()
        .map(|field| PdfFormField {
            name: field.name,
            field_type: field.field_type,
            value: field.value,
            tooltip: field.tooltip,
            options: field.options,
            flags: field.flags,
            widgets: field
                .widgets
                .into_iter()
                .map(|widget| PdfFormWidget {
                    page_index: widget.page_index,
                    bbox: widget.bbox,
                    appearance_state: widget.appearance_state,
                    on_state: widget.on_state,
                })
                .collect(),
        })
        .collect())
}

fn page_index_or_build<'a>(
    slot: &'a mut Option<PageIndex>,
    doc: &PdfDocument,
    expected_page_count: usize,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<&'a PageIndex, PdfError> {
    if slot.is_none() {
        *slot = Some(PageIndex::build(doc, expected_page_count, budget, cache)?);
    }
    Ok(slot.as_ref().expect("page index was built above"))
}

#[cfg(all(test, feature = "documents"))]
mod tests {
    use super::*;
    use crate::pdf_object_graph::test_objects_pdf;

    fn one_page_form_with_roots(
        fields: Vec<Vec<u8>>,
        roots: &[usize],
        tail: Vec<Vec<u8>>,
        page_dict: &[u8],
    ) -> Vec<u8> {
        let refs = roots
            .iter()
            .map(|index| format!("{} 0 R", 5 + index))
            .collect::<Vec<_>>()
            .join(" ");
        let mut objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R /AcroForm 4 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            page_dict.to_vec(),
            format!("<< /Fields [{refs}] >>").into_bytes(),
        ];
        objects.extend(fields);
        objects.extend(tail);
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        test_objects_pdf(&refs)
    }

    fn one_page_form(fields: Vec<Vec<u8>>, tail: Vec<Vec<u8>>, page_dict: &[u8]) -> Vec<u8> {
        let roots: Vec<usize> = (0..fields.len()).collect();
        one_page_form_with_roots(fields, &roots, tail, page_dict)
    }

    fn default_page() -> &'static [u8] {
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>"
    }

    fn extract(bytes: Vec<u8>) -> Result<Vec<PdfFormField>, PdfError> {
        let doc = PdfDocument::from_bytes(bytes)?;
        extract_form_fields(&doc, 1)
    }

    #[test]
    fn absent_and_null_acroform_return_empty() {
        let absent = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            default_page(),
        ]);
        let doc = PdfDocument::from_bytes(absent).unwrap();
        assert_eq!(extract_form_fields(&doc, 1).unwrap(), Vec::new());

        let null = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R /AcroForm null >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            default_page(),
        ]);
        let doc = PdfDocument::from_bytes(null).unwrap();
        assert_eq!(extract_form_fields(&doc, 1).unwrap(), Vec::new());
    }

    #[test]
    fn inheritance_dot_join_and_local_choice_options() {
        let pdf = one_page_form_with_roots(
            vec![
                b"<< /T (form) /FT /Tx /Ff 3 /V (inherited) /Kids [6 0 R 8 0 R] >>".to_vec(),
                b"<< /T (child) /TU (tip) /Kids [7 0 R] >>".to_vec(),
                b"<< /Rect [10 20 110 40] /P 3 0 R >>".to_vec(),
                b"<< /T (override) /FT /Ch /Ff 131072 /V (local) \
                   /Opt [(A) [(exp) (Disp)] (B)] /Kids [9 0 R] >>"
                    .to_vec(),
                b"<< /Rect [5 6 25 36] /P 3 0 R >>".to_vec(),
            ],
            &[0],
            Vec::new(),
            default_page(),
        );
        let fields = extract(pdf).unwrap();
        assert_eq!(fields.len(), 2);
        let child = &fields[0];
        assert_eq!(child.name.as_deref(), Some("form.child"));
        assert_eq!(child.field_type, FormFieldType::Text);
        assert_eq!(child.value, FormFieldValue::Text("inherited".into()));
        assert_eq!(child.tooltip.as_deref(), Some("tip"));
        assert_eq!(child.flags, 3);
        assert!(child.read_only());
        assert!(child.required());
        assert!(child.options.is_empty());
        assert_eq!(child.widgets.len(), 1);
        assert_eq!(child.widgets[0].page_index, Some(0));
        assert_eq!(child.widgets[0].bbox, Some((10.0, 20.0, 100.0, 20.0)));
        assert_eq!(child.page_index(), Some(0));
        assert_eq!(child.bbox(), Some((10.0, 20.0, 100.0, 20.0)));

        let overridden = &fields[1];
        assert_eq!(overridden.name.as_deref(), Some("form.override"));
        assert_eq!(overridden.field_type, FormFieldType::ComboBox);
        assert_eq!(overridden.value, FormFieldValue::Text("local".into()));
        assert_eq!(overridden.tooltip, None);
        assert_eq!(overridden.flags, 131072);
        assert_eq!(
            overridden.options,
            vec![
                ("A".to_string(), "A".to_string()),
                ("exp".to_string(), "Disp".to_string()),
                ("B".to_string(), "B".to_string()),
            ]
        );
    }

    #[test]
    fn checkbox_radio_signature_and_unknown_values() {
        let pdf = one_page_form_with_roots(
            vec![
                b"<< /T (cb_no) /FT /Btn /V /No >>".to_vec(),
                b"<< /T (cb_off) /FT /Btn /V /Off >>".to_vec(),
                b"<< /T (cb_as) /FT /Btn /Kids [9 0 R] >>".to_vec(),
                b"<< /T (radio) /FT /Btn /Ff 32768 /Kids [10 0 R 11 0 R] >>".to_vec(),
                b"<< /AS /Yes >>".to_vec(),
                b"<< /AS /Off >>".to_vec(),
                b"<< /AS /Choice >>".to_vec(),
                b"<< /T (push) /FT /Btn /Ff 65536 /V /Yes >>".to_vec(),
                b"<< /T (sig) /FT /Sig /V << /Type /Sig /Name (n) >> >>".to_vec(),
                b"<< /T (empty_sig) /FT /Sig /V << >> >>".to_vec(),
                b"<< /T (unknown) /FT /Bogus /V (x) >>".to_vec(),
            ],
            &[0, 1, 2, 3, 7, 8, 9, 10],
            Vec::new(),
            default_page(),
        );
        let fields = extract(pdf).unwrap();
        assert_eq!(fields[0].value, FormFieldValue::Bool(true));
        assert_eq!(fields[1].value, FormFieldValue::Bool(false));
        assert_eq!(fields[2].value, FormFieldValue::Bool(true));
        assert_eq!(fields[3].field_type, FormFieldType::Radio);
        assert_eq!(fields[3].value, FormFieldValue::Text("Choice".into()));
        assert_eq!(fields[4].field_type, FormFieldType::PushButton);
        assert_eq!(fields[4].value, FormFieldValue::None);
        assert_eq!(fields[5].field_type, FormFieldType::Signature);
        assert_eq!(fields[5].value, FormFieldValue::Bool(true));
        assert_eq!(fields[6].value, FormFieldValue::Bool(false));
        assert_eq!(fields[7].field_type, FormFieldType::Unknown);
        assert_eq!(fields[7].value, FormFieldValue::Text("x".into()));
    }

    #[test]
    fn malformed_flags_and_radio_pushbutton_conflict_fail_closed() {
        let conflict = one_page_form(
            vec![b"<< /T (bad) /FT /Btn /Ff 98304 >>".to_vec()],
            Vec::new(),
            default_page(),
        );
        let err = extract(conflict).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("radio"), "{err}");

        for ff in [
            b"-1".as_slice(),
            b"4294967296".as_slice(),
            b"9223372036854775808".as_slice(),
        ] {
            let field = format!("<< /T (bad) /FT /Tx /Ff {} >>", String::from_utf8_lossy(ff));
            let pdf = one_page_form(vec![field.into_bytes()], Vec::new(), default_page());
            let err = extract(pdf).unwrap_err();
            assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        }

        for ff in [b"/ReadOnly".as_slice(), b"3.0".as_slice()] {
            let field = format!("<< /T (bad) /FT /Tx /Ff {} >>", String::from_utf8_lossy(ff));
            let pdf = one_page_form(vec![field.into_bytes()], Vec::new(), default_page());
            let err = extract(pdf).unwrap_err();
            assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        }
    }

    #[test]
    fn kids_cycle_and_binary_dag_fail_closed() {
        let cycle = one_page_form(
            vec![b"<< /T (a) /Kids [5 0 R] >>".to_vec()],
            Vec::new(),
            default_page(),
        );
        let err = extract(cycle).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");

        // 30-level binary DAG: each level's two nodes share the next pair.
        let mut fields: Vec<Vec<u8>> = Vec::new();
        for level in 0..30 {
            let next_a = 5 + 2 * (level + 1);
            let next_b = next_a + 1;
            for offset in 0..2 {
                let body = if level + 1 < 30 {
                    format!(
                        "<< /T (n{level}_{offset}) /FT /Tx /Kids [{next_a} 0 R {next_b} 0 R] >>"
                    )
                } else {
                    format!("<< /T (n{level}_{offset}) /FT /Tx >>")
                };
                fields.push(body.into_bytes());
            }
        }
        let dag = one_page_form_with_roots(fields, &[0], Vec::new(), default_page());
        let err = extract(dag).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
    }

    #[test]
    fn depth_cap_accepts_max_and_refuses_max_plus_one() {
        fn chain(length: usize) -> Vec<u8> {
            let mut fields = Vec::new();
            for index in 0..length {
                if index + 1 < length {
                    fields.push(
                        format!("<< /T (n{index}) /FT /Tx /Kids [{} 0 R] >>", 6 + index)
                            .into_bytes(),
                    );
                } else {
                    fields.push(format!("<< /T (leaf{index}) /FT /Tx >>").into_bytes());
                }
            }
            let roots: Vec<usize> = (0..fields.len()).collect();
            one_page_form_with_roots(fields, &roots[..1], Vec::new(), default_page())
        }

        let fields = extract(chain(101)).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].field_type, FormFieldType::Text);

        let err = extract(chain(102)).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("nesting depth"), "{err}");
    }

    #[test]
    fn text_budget_enforces_exact_cap_and_cap_plus_one() {
        let cap = crate::pdf_object_graph::MAX_TEXT_BYTES;
        let at_cap = format!("<< /FT /Tx /V <EFBBBF{}> >>", "61".repeat(cap));
        let pdf = one_page_form(vec![at_cap.into_bytes()], Vec::new(), default_page());
        let fields = extract(pdf).unwrap();
        assert_eq!(fields.len(), 1);
        assert!(matches!(
            &fields[0].value,
            FormFieldValue::Text(text) if text.len() == cap
        ));

        let over_cap = format!("<< /FT /Tx /V <EFBBBF{}> >>", "61".repeat(cap + 1));
        let pdf = one_page_form(vec![over_cap.into_bytes()], Vec::new(), default_page());
        let err = extract(pdf).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("text budget"), "{err}");
    }

    #[test]
    fn shared_ancestor_name_fan_out_does_not_charge_transient_clones() {
        let cap = crate::pdf_object_graph::MAX_TEXT_BYTES;
        // New accounting charges the ancestor title once plus each child's
        // joined prefix and local title (~10 MiB); re-charging the ancestor
        // string on every child push would exceed the 16 MiB budget.
        let parent_len = cap / 8;
        let parent_name = "p".repeat(parent_len);
        let mut fields = vec![
            format!("<< /T ({parent_name}) /FT /Tx /Kids [6 0 R 7 0 R 8 0 R 9 0 R] >>")
                .into_bytes(),
        ];
        for local in ["a", "b", "c", "d"] {
            fields.push(format!("<< /T ({local}) >>").into_bytes());
        }
        let pdf = one_page_form_with_roots(fields, &[0], Vec::new(), default_page());
        let extracted = extract(pdf).unwrap();

        assert_eq!(extracted.len(), 4);
        for (field, local) in extracted.iter().zip(["a", "b", "c", "d"]) {
            let name = field
                .name
                .as_deref()
                .expect("child inherits the field name");
            assert_eq!(name.len(), parent_len + 2);
            assert!(name.starts_with(&parent_name));
            assert!(name.ends_with(&format!(".{local}")));
            assert_eq!(field.field_type, FormFieldType::Text);
            assert_eq!(field.value, FormFieldValue::None);
        }
    }

    #[test]
    fn emitted_field_names_enforce_exact_text_budget_cap_and_cap_plus_one() {
        let cap = crate::pdf_object_graph::MAX_TEXT_BYTES;

        let at_cap = format!("<< /T ({}) /FT /Tx >>", "n".repeat(cap));
        let fields = extract(one_page_form(
            vec![at_cap.into_bytes()],
            Vec::new(),
            default_page(),
        ))
        .unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(
            fields[0].name.as_deref().map(str::len),
            Some(cap),
            "a field name at the decoded text cap is emitted"
        );

        let over_cap = format!("<< /T ({}) /FT /Tx >>", "n".repeat(cap + 1));
        let err = extract(one_page_form(
            vec![over_cap.into_bytes()],
            Vec::new(),
            default_page(),
        ))
        .unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("text budget"), "{err}");

        // An inherited name is charged for each emitted field that owns a copy
        // of it: two halves fill the budget, one byte more fails closed.
        let half = cap / 2;
        let inherited_cap = format!("<< /T ({}) /FT /Tx /Kids [6 0 R] >>", "p".repeat(half));
        let inherited = extract(one_page_form_with_roots(
            vec![inherited_cap.into_bytes(), b"<< /FT /Tx >>".to_vec()],
            &[0],
            Vec::new(),
            default_page(),
        ))
        .unwrap();
        assert_eq!(inherited.len(), 1);
        assert_eq!(inherited[0].name.as_deref().map(str::len), Some(half));

        let over_inherited = format!("<< /T ({}) /FT /Tx /Kids [6 0 R] >>", "p".repeat(half + 1));
        let err = extract(one_page_form_with_roots(
            vec![over_inherited.into_bytes(), b"<< /FT /Tx >>".to_vec()],
            &[0],
            Vec::new(),
            default_page(),
        ))
        .unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("text budget"), "{err}");
    }

    #[test]
    fn active_appearance_state_charges_both_widget_strings_against_text_budget() {
        let cap = crate::pdf_object_graph::MAX_TEXT_BYTES;
        let widget = |value_len: usize| {
            format!(
                "<< /FT /Tx /V <EFBBBF{}> /Rect [0 0 10 10] /P 3 0 R /AS /Yes \
                 /AP << /N << /Yes 1 >> >> >>",
                "61".repeat(value_len)
            )
            .into_bytes()
        };
        // `/AS` emits both `appearance_state` and `on_state` ("Yes" twice),
        // so the value has exactly six bytes of room.
        let fields = extract(one_page_form(
            vec![widget(cap - 6)],
            Vec::new(),
            default_page(),
        ))
        .unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].widgets.len(), 1);
        assert_eq!(
            fields[0].widgets[0].appearance_state.as_deref(),
            Some("Yes")
        );
        assert_eq!(fields[0].widgets[0].on_state.as_deref(), Some("Yes"));
        assert_eq!(fields[0].value, FormFieldValue::Text("a".repeat(cap - 6)));

        let err = extract(one_page_form(
            vec![widget(cap - 5)],
            Vec::new(),
            default_page(),
        ))
        .unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("text budget"), "{err}");
    }

    #[test]
    fn shared_indirect_appearance_states_emit_fallback_state_per_widget() {
        let pdf = one_page_form_with_roots(
            vec![
                b"<< /T (f) /FT /Btn /Kids [6 0 R 7 0 R] >>".to_vec(),
                b"<< /AS /Off /AP 8 0 R >>".to_vec(),
                b"<< /AS /Off /AP 8 0 R >>".to_vec(),
            ],
            &[0],
            vec![
                b"<< /N 9 0 R >>".to_vec(),
                b"<< /Off 1 0 R /Beta 2 0 R /Alpha 3 0 R >>".to_vec(),
            ],
            default_page(),
        );
        let fields = extract(pdf).unwrap();
        assert_eq!(fields.len(), 1);
        assert_eq!(fields[0].widgets.len(), 2);
        for widget in &fields[0].widgets {
            assert_eq!(widget.appearance_state.as_deref(), Some("Off"));
            assert_eq!(widget.on_state.as_deref(), Some("Alpha"));
        }
    }

    #[test]
    fn widget_placement_uses_annots_fallback_and_leaves_unplaced_none() {
        let pdf = one_page_form_with_roots(
            vec![
                b"<< /T (placed) /FT /Tx /Kids [6 0 R 7 0 R] >>".to_vec(),
                b"<< /Rect [0 0 10 10] /P 3 0 R >>".to_vec(),
                b"<< /Rect [0 0 20 20] >>".to_vec(),
                b"<< /T (orphan) /FT /Tx /Kids [9 0 R] >>".to_vec(),
                b"<< /Rect [0 0 30 30] >>".to_vec(),
            ],
            &[0, 3],
            Vec::new(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Annots [7 0 R] >>",
        );
        let fields = extract(pdf).unwrap();
        assert_eq!(fields[0].widgets[0].page_index, Some(0));
        assert_eq!(fields[0].widgets[1].page_index, Some(0));
        assert_eq!(fields[0].widgets[1].bbox, Some((0.0, 0.0, 20.0, 20.0)));
        assert_eq!(fields[1].widgets[0].page_index, None);
        assert_eq!(fields[1].widgets[0].bbox, None);
    }

    #[test]
    fn widget_bbox_matches_cropped_rotated_render_frame() {
        for rotation in [0, 90, 180, 270] {
            let page = format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
                 /CropBox [100 100 500 700] /Rotate {rotation} >>"
            );
            let pdf = one_page_form_with_roots(
                vec![
                    b"<< /T (f) /FT /Sig /Kids [6 0 R 7 0 R] >>".to_vec(),
                    b"<< /Rect [150 200 350 300] /P 3 0 R >>".to_vec(),
                    b"<< /Rect [120 200 120 200] /P 3 0 R >>".to_vec(),
                ],
                &[0],
                Vec::new(),
                page.as_bytes(),
            );
            let fields = extract(pdf).unwrap();
            let bbox = fields[0].widgets[0].bbox.unwrap();
            let expected = match rotation {
                90 => (100.0, 150.0, 100.0, 200.0),
                180 => (150.0, 400.0, 200.0, 100.0),
                270 => (400.0, 50.0, 100.0, 200.0),
                _ => (50.0, 100.0, 200.0, 100.0),
            };
            assert_eq!(bbox, expected, "rotation {rotation}");
            assert_eq!(
                fields[0].widgets[1].bbox,
                Some(match rotation {
                    90 => (100.0, 380.0, 0.0, 0.0),
                    180 => (380.0, 500.0, 0.0, 0.0),
                    270 => (500.0, 20.0, 0.0, 0.0),
                    _ => (20.0, 100.0, 0.0, 0.0),
                }),
                "zero-area rotation {rotation}"
            );
        }
    }

    #[test]
    fn on_state_prefers_active_then_smallest_non_off() {
        let pdf = one_page_form_with_roots(
            vec![
                b"<< /T (f) /FT /Btn /Kids [6 0 R 7 0 R 8 0 R] >>".to_vec(),
                b"<< /AS /Off /AP << /N << /Off 1 0 R /Yes 2 0 R /Alpha 3 0 R >> >> >>".to_vec(),
                b"<< /AS /Yes /AP << /N << /Off 1 0 R /Yes 2 0 R /Alpha 3 0 R >> >> >>".to_vec(),
                b"<< /AS /Missing /AP << /N << /Off 1 0 R /Beta 2 0 R >> >> >>".to_vec(),
            ],
            &[0],
            Vec::new(),
            default_page(),
        );
        let fields = extract(pdf).unwrap();
        assert_eq!(
            fields[0].widgets[0].appearance_state.as_deref(),
            Some("Off")
        );
        assert_eq!(fields[0].widgets[0].on_state.as_deref(), Some("Alpha"));
        assert_eq!(
            fields[0].widgets[1].appearance_state.as_deref(),
            Some("Yes")
        );
        assert_eq!(fields[0].widgets[1].on_state.as_deref(), Some("Yes"));
        assert_eq!(fields[0].widgets[2].on_state.as_deref(), Some("Beta"));
    }

    #[test]
    fn anonymous_merged_terminal_field_child_applies_local_overrides() {
        let cases = [
            (
                b"<< /T (group) /FT /Tx /Kids [6 0 R] >>".as_slice(),
                b"<< /V (child-value) /TU (tip) /Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>"
                    .as_slice(),
                Some("group"),
                FormFieldType::Text,
                FormFieldValue::Text("child-value".into()),
                0u32,
                Some("tip"),
                vec![],
            ),
            (
                b"<< /T (group) /FT /Tx /Kids [6 0 R] >>".as_slice(),
                b"<< /FT /Tx /Ff 1 /V (locked) /Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>"
                    .as_slice(),
                Some("group"),
                FormFieldType::Text,
                FormFieldValue::Text("locked".into()),
                1u32,
                None,
                vec![],
            ),
            (
                b"<< /T (cb) /FT /Btn /Kids [6 0 R] >>".as_slice(),
                b"<< /FT /Btn /V /Yes /Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>".as_slice(),
                Some("cb"),
                FormFieldType::Checkbox,
                FormFieldValue::Bool(true),
                0u32,
                None,
                vec![],
            ),
            (
                b"<< /T (choice) /FT /Ch /Ff 131072 /Kids [6 0 R] >>".as_slice(),
                b"<< /FT /Ch /Ff 131072 /V (pro) /Opt [(pro) (Pro)] \
                   /Subtype /Widget /Rect [0 0 10 10] /P 3 0 R >>"
                    .as_slice(),
                Some("choice"),
                FormFieldType::ComboBox,
                FormFieldValue::Text("pro".into()),
                131072u32,
                None,
                vec![
                    ("pro".to_string(), "pro".to_string()),
                    ("Pro".to_string(), "Pro".to_string()),
                ],
            ),
        ];

        for (parent, child, name, field_type, value, flags, tooltip, options) in cases {
            let pdf = one_page_form_with_roots(
                vec![parent.to_vec(), child.to_vec()],
                &[0],
                Vec::new(),
                default_page(),
            );
            let fields = extract(pdf).unwrap();
            assert_eq!(fields.len(), 1);
            let field = &fields[0];
            assert_eq!(field.name.as_deref(), name);
            assert_eq!(field.field_type, field_type);
            assert_eq!(field.value, value);
            assert_eq!(field.flags, flags);
            assert_eq!(field.tooltip.as_deref(), tooltip);
            assert_eq!(field.options, options);
            assert_eq!(field.widgets.len(), 1);
            assert_eq!(field.widgets[0].page_index, Some(0));
            assert_eq!(field.widgets[0].bbox, Some((0.0, 0.0, 10.0, 10.0)));
        }
    }
}

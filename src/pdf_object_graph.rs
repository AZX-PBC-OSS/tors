//! Request-scoped PDF object-graph primitives shared by the PDF inspection
//! surfaces.
//!
//! The `pdf_oxide` high-level outline walker is unsafe on untrusted documents
//! (unbounded `/Next` loops, recursive `/First` and indirect `/Dest` cycles,
//! quadratic page lookup, and lossy named-destination keys), so the inspection
//! surfaces resolve objects themselves over the engine's safe object layer
//! (`PdfDocument::catalog`, `PdfDocument::load_object`, `Object`,
//! `ObjectRef`). This module owns the bounded traversal machinery they share:
//!
//! - [`TraversalBudget`]: one per-call work and text budget.
//! - [`GraphCache`]: a request-scoped, node-budget-bounded cache of loaded
//!   objects (`Arc<Object>`) and resolved reference chains.
//! - [`resolve_indirect`]: zero-clone direct / `Arc`-shared indirect reference
//!   resolution bounded by depth and work budget.
//! - [`PageIndex`]: a lazy single-pass page-tree walk in exact document order,
//!   keyed by the full `ObjectRef { id, gen }`.
//! - [`decode_pdf_text_string`]: the exact ISO 32000-1 Table D.2 /
//!   UTF-16BE / UTF-16LE / UTF-8-BOM text-string decoder (never the engine's
//!   lossy helper).
//!
//! Everything here is request-scoped: nothing is cached across calls or stored
//! on `PdfDocumentHandle`, so one call's budget and traversal state die with
//! it.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ops::Deref;
use std::sync::Arc;

use pdf_oxide::document::PdfDocument;
use pdf_oxide::object::{Object, ObjectRef};

use crate::pdf_impl::PdfError;

/// Maximum graph nesting depth: outline `/First`, form `/Kids`, `/Parent`,
/// name-tree `/Kids`, and every indirect-reference chain. A walk at depth
/// `MAX_GRAPH_DEPTH` is accepted; `MAX_GRAPH_DEPTH + 1` is refused.
pub(crate) const MAX_GRAPH_DEPTH: usize = 100;

/// Combined per-call work budget covering page-tree nodes, outline items,
/// field/container/widget nodes, name-tree nodes, named destinations,
/// indirect resolutions, choice `/Opt` and `/V` array entries, `/AP /N`
/// entries, and every `/Annots` entry examined.
pub(crate) const MAX_GRAPH_NODES: usize = 200_000;

/// Cumulative decoded UTF-8 byte budget across emitted text values.
pub(crate) const MAX_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// Request-scoped work and text budget shared across one inspection call.
pub(crate) struct TraversalBudget {
    nodes_used: usize,
    text_bytes_used: usize,
}

impl TraversalBudget {
    pub(crate) fn new() -> Self {
        Self {
            nodes_used: 0,
            text_bytes_used: 0,
        }
    }

    /// Charge one unit of graph work. Fails closed at the cap.
    pub(crate) fn charge_node(&mut self) -> Result<(), PdfError> {
        let next = self
            .nodes_used
            .checked_add(1)
            .ok_or_else(graph_node_budget_refusal)?;
        if next > MAX_GRAPH_NODES {
            return Err(graph_node_budget_refusal());
        }
        self.nodes_used = next;
        Ok(())
    }

    /// Work units still available before the node cap.
    pub(crate) fn remaining_nodes(&self) -> usize {
        MAX_GRAPH_NODES.saturating_sub(self.nodes_used)
    }

    /// Refuse a batch of `count` upcoming work units when it cannot fit in
    /// the remaining node budget. Used before queuing a declared array so the
    /// pending stack cannot grow past the cap.
    pub(crate) fn ensure_node_budget(&self, count: usize) -> Result<(), PdfError> {
        if count > self.remaining_nodes() {
            return Err(graph_node_budget_refusal());
        }
        Ok(())
    }

    /// Charge decoded UTF-8 bytes before retaining text. Fails closed at the
    /// cap; the caller checks the exact output length first so no over-budget
    /// string is built.
    pub(crate) fn charge_text_bytes(&mut self, bytes: usize) -> Result<(), PdfError> {
        let next = self
            .text_bytes_used
            .checked_add(bytes)
            .ok_or_else(text_budget_refusal)?;
        if next > MAX_TEXT_BYTES {
            return Err(text_budget_refusal());
        }
        self.text_bytes_used = next;
        Ok(())
    }

    /// Decoded UTF-8 bytes still available before the text cap.
    pub(crate) fn remaining_text_bytes(&self) -> usize {
        MAX_TEXT_BYTES.saturating_sub(self.text_bytes_used)
    }

    /// Refuse a traversal depth past [`MAX_GRAPH_DEPTH`].
    pub(crate) fn check_depth(depth: usize) -> Result<(), PdfError> {
        TraversalContext::OBJECT_GRAPH.check_depth(depth)
    }
}

/// Surface-specific refusal wording shared by object-graph traversals.
///
/// Depth and duplicate-reference guards live once here and in the reference
/// resolvers; each surface supplies its established wording so consolidating
/// the guards never changes an observable refusal message.
#[derive(Clone, Copy)]
pub(crate) struct TraversalContext {
    depth_surface: &'static str,
    duplicate_ref_prefix: &'static str,
}

impl TraversalContext {
    /// Generic object-graph traversal wording.
    pub(crate) const OBJECT_GRAPH: Self = Self {
        depth_surface: "malformed PDF object graph",
        duplicate_ref_prefix: "malformed PDF: circular or duplicate indirect reference",
    };

    /// Outline item tree wording.
    pub(crate) const OUTLINE_ITEMS: Self = Self {
        depth_surface: "malformed PDF outline tree",
        duplicate_ref_prefix: "malformed PDF outline tree: cyclic or duplicate item reference",
    };

    /// Named-destination name-tree wording. Depth refusals keep the generic
    /// object-graph wording the name-tree walker has always emitted.
    pub(crate) const NAME_TREE: Self = Self {
        depth_surface: "malformed PDF object graph",
        duplicate_ref_prefix: "malformed PDF name tree: cyclic or duplicate node reference",
    };

    /// Refuse a traversal depth past [`MAX_GRAPH_DEPTH`].
    pub(crate) fn check_depth(self, depth: usize) -> Result<(), PdfError> {
        if depth > MAX_GRAPH_DEPTH {
            return Err(PdfError::InvalidPdf(format!(
                "{}: nesting depth exceeds {MAX_GRAPH_DEPTH} levels",
                self.depth_surface
            )));
        }
        Ok(())
    }

    fn duplicate_reference(self, reference: ObjectRef) -> PdfError {
        PdfError::InvalidPdf(format!(
            "{} {} {} R",
            self.duplicate_ref_prefix, reference.id, reference.r#gen
        ))
    }
}

fn graph_node_budget_refusal() -> PdfError {
    PdfError::InvalidPdf(format!(
        "malformed PDF object graph: work exceeds the {MAX_GRAPH_NODES}-node traversal budget"
    ))
}

fn chain_depth_refusal() -> PdfError {
    PdfError::InvalidPdf(format!(
        "malformed PDF object graph: indirect reference chain exceeds {MAX_GRAPH_DEPTH} hops"
    ))
}

fn text_budget_refusal() -> PdfError {
    PdfError::InvalidPdf(format!(
        "PDF text exceeds the {MAX_TEXT_BYTES}-byte decoded text budget"
    ))
}

/// A resolved PDF object that borrows inline values without cloning and shares
/// loaded indirect objects behind an `Arc`.
pub(crate) enum ResolvedObject<'a> {
    Borrowed(&'a Object),
    Shared(Arc<Object>),
}

impl Deref for ResolvedObject<'_> {
    type Target = Object;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(object) => object,
            Self::Shared(object) => object,
        }
    }
}

enum CachedObject {
    Present(Arc<Object>),
    Missing,
}

/// Request-scoped, bounded cache of loaded PDF objects and resolved reference
/// chains.
///
/// `pdf_oxide::PdfDocument::load_object` clones cached objects by value on
/// every call. Sharing each loaded `ObjectRef` behind an `Arc<Object>` ensures
/// `doc.load_object` runs at most once per distinct reference within one
/// inspection call, keeping repeated lookups of large shared dictionaries,
/// arrays, or strings O(1) instead of multiplying work by target size.
///
/// Every map is request-scoped (dropped when the call returns) and bounded by
/// [`MAX_GRAPH_NODES`].
pub(crate) struct GraphCache {
    objects: HashMap<ObjectRef, CachedObject>,
    chains: HashMap<ObjectRef, Option<Vec<ObjectRef>>>,
    terminal_refs: HashMap<ObjectRef, Option<ObjectRef>>,
    terminal_seen: Vec<ObjectRef>,
}

impl GraphCache {
    pub(crate) fn new() -> Self {
        Self {
            objects: HashMap::new(),
            chains: HashMap::new(),
            terminal_refs: HashMap::new(),
            terminal_seen: Vec::new(),
        }
    }

    /// Load one indirect object at most once per request, returning an `Arc`
    /// handle on cache hits without deep-cloning the underlying `Object`.
    pub(crate) fn load_object(
        &mut self,
        doc: &PdfDocument,
        reference: ObjectRef,
    ) -> Result<Arc<Object>, PdfError> {
        if let Some(cached) = self.objects.get(&reference) {
            return match cached {
                CachedObject::Present(object) => Ok(Arc::clone(object)),
                CachedObject::Missing => {
                    Err(PdfError::ObjectNotFound(reference.id, reference.r#gen))
                }
            };
        }
        match doc.load_object(reference) {
            Ok(object) => {
                let shared = Arc::new(object);
                if self.objects.len() < MAX_GRAPH_NODES {
                    self.objects
                        .insert(reference, CachedObject::Present(Arc::clone(&shared)));
                }
                Ok(shared)
            }
            Err(PdfError::ObjectNotFound(id, generation)) => {
                if self.objects.len() < MAX_GRAPH_NODES {
                    self.objects.insert(reference, CachedObject::Missing);
                }
                Err(PdfError::ObjectNotFound(id, generation))
            }
            Err(error) => Err(error),
        }
    }

    /// Resolve one reference's complete identity chain once per request.
    ///
    /// Missing and `null` targets are cached as absent; cycles, depth
    /// overflows, and work-budget breaches fail closed.
    pub(crate) fn resolve_reference_chain(
        &mut self,
        doc: &PdfDocument,
        reference: ObjectRef,
        budget: &mut TraversalBudget,
    ) -> Result<Option<&[ObjectRef]>, PdfError> {
        if !self.chains.contains_key(&reference) {
            let mut seen = HashSet::new();
            let chain = match resolve_ref_with_visited_and_chain(
                doc,
                reference,
                budget,
                self,
                &mut seen,
                TraversalContext::OBJECT_GRAPH,
            ) {
                Ok(Some((_, chain))) => Some(chain),
                Ok(None) | Err(PdfError::ObjectNotFound(_, _)) => None,
                Err(error) => return Err(error),
            };
            if self.chains.len() >= MAX_GRAPH_NODES {
                return Err(graph_node_budget_refusal());
            }
            self.chains.insert(reference, chain);
        }
        Ok(self
            .chains
            .get(&reference)
            .and_then(|entry| entry.as_deref()))
    }

    /// Resolve a reference to its terminal `(id, gen)` identity once per
    /// request, returning `Ok(None)` for missing or `null` targets and failing
    /// closed on cycles, depth overflows, or budget breaches.
    ///
    /// Terminal-only lookup reuses the bounded scratch chain rather than
    /// materializing a per-reference `Vec<ObjectRef>`.
    pub(crate) fn resolve_terminal_ref(
        &mut self,
        doc: &PdfDocument,
        reference: ObjectRef,
        budget: &mut TraversalBudget,
    ) -> Result<Option<ObjectRef>, PdfError> {
        if let Some(chain) = self.chains.get(&reference) {
            return Ok(chain.as_ref().and_then(|chain| chain.last().copied()));
        }
        if let Some(cached) = self.terminal_refs.get(&reference) {
            return Ok(*cached);
        }
        let terminal = self.with_terminal_scratch(|cache, scratch| {
            let mut membership = ScratchChain { seen: scratch };
            match resolve_ref_terminal_with(
                reference,
                budget,
                TraversalContext::OBJECT_GRAPH,
                &mut membership,
                |current| {
                    let loaded = cache.load_object(doc, current)?;
                    Ok(match &*loaded {
                        Object::Reference(next) => ChainStep::Reference(*next),
                        Object::Null => ChainStep::Null,
                        _ => ChainStep::Terminal(()),
                    })
                },
            ) {
                Ok(Some(((), terminal))) => Ok(Some(terminal)),
                Ok(None) | Err(PdfError::ObjectNotFound(_, _)) => Ok(None),
                Err(error) => Err(error),
            }
        })?;
        if self.terminal_refs.len() >= MAX_GRAPH_NODES {
            return Err(graph_node_budget_refusal());
        }
        self.terminal_refs.insert(reference, terminal);
        Ok(terminal)
    }

    /// Run a terminal-only reference resolution against the request-scoped
    /// bounded scratch storage, restoring its retained capacity afterwards.
    fn with_terminal_scratch<R>(
        &mut self,
        resolve: impl FnOnce(&mut GraphCache, &mut Vec<ObjectRef>) -> Result<R, PdfError>,
    ) -> Result<R, PdfError> {
        let mut scratch = std::mem::take(&mut self.terminal_seen);
        scratch.clear();
        if scratch.capacity() < MAX_GRAPH_DEPTH {
            scratch.reserve_exact(MAX_GRAPH_DEPTH);
        }
        let result = resolve(self, &mut scratch);
        scratch.clear();
        self.terminal_seen = scratch;
        result
    }

    fn resolve_shared_terminal_with_ref(
        &mut self,
        doc: &PdfDocument,
        reference: ObjectRef,
        budget: &mut TraversalBudget,
        context: TraversalContext,
    ) -> Result<Option<(Arc<Object>, ObjectRef)>, PdfError> {
        self.with_terminal_scratch(|cache, scratch| {
            let mut membership = ScratchChain { seen: scratch };
            resolve_ref_terminal_with(reference, budget, context, &mut membership, |current| {
                let loaded = cache.load_object(doc, current)?;
                Ok(match &*loaded {
                    Object::Reference(next) => ChainStep::Reference(*next),
                    Object::Null => ChainStep::Null,
                    _ => ChainStep::Terminal(loaded),
                })
            })
        })
    }

    fn resolve_unique_shared_terminal_with_ref(
        &mut self,
        doc: &PdfDocument,
        reference: ObjectRef,
        budget: &mut TraversalBudget,
        visited: &mut HashSet<ObjectRef>,
        context: TraversalContext,
    ) -> Result<Option<(Arc<Object>, ObjectRef)>, PdfError> {
        self.with_terminal_scratch(|cache, scratch| {
            let mut membership = VisitedChain {
                visited,
                added: scratch,
            };
            resolve_ref_terminal_with(reference, budget, context, &mut membership, |current| {
                let loaded = cache.load_object(doc, current)?;
                Ok(match &*loaded {
                    Object::Reference(next) => ChainStep::Reference(*next),
                    Object::Null => ChainStep::Null,
                    _ => ChainStep::Terminal(loaded),
                })
            })
        })
    }

    fn resolve_shared_terminal(
        &mut self,
        doc: &PdfDocument,
        reference: ObjectRef,
        budget: &mut TraversalBudget,
        context: TraversalContext,
    ) -> Result<Option<Arc<Object>>, PdfError> {
        Ok(self
            .resolve_shared_terminal_with_ref(doc, reference, budget, context)?
            .map(|(object, _)| object))
    }

    fn resolve_owned_terminal(
        &mut self,
        doc: &PdfDocument,
        reference: ObjectRef,
        budget: &mut TraversalBudget,
        context: TraversalContext,
    ) -> Result<Option<Object>, PdfError> {
        self.with_terminal_scratch(|cache, scratch| {
            let mut membership = ScratchChain { seen: scratch };
            Ok(
                resolve_ref_terminal_with(
                    reference,
                    budget,
                    context,
                    &mut membership,
                    |current| {
                        let loaded = match cache.objects.get(&current) {
                            Some(CachedObject::Missing) => {
                                return Err(PdfError::ObjectNotFound(current.id, current.r#gen));
                            }
                            Some(CachedObject::Present(shared)) => Cow::Borrowed(&**shared),
                            None => Cow::Owned(doc.load_object(current)?),
                        };
                        Ok(match &*loaded {
                            Object::Reference(next) => ChainStep::Reference(*next),
                            Object::Null => ChainStep::Null,
                            _ => ChainStep::Terminal(loaded.into_owned()),
                        })
                    },
                )?
                .map(|(object, _)| object),
            )
        })
    }

    fn resolve_unique_owned_terminal(
        &mut self,
        doc: &PdfDocument,
        reference: ObjectRef,
        budget: &mut TraversalBudget,
        visited: &mut HashSet<ObjectRef>,
        context: TraversalContext,
    ) -> Result<Option<Object>, PdfError> {
        self.with_terminal_scratch(|cache, scratch| {
            let mut membership = VisitedChain {
                visited,
                added: scratch,
            };
            Ok(
                resolve_ref_terminal_with(
                    reference,
                    budget,
                    context,
                    &mut membership,
                    |current| {
                        let loaded = match cache.objects.get(&current) {
                            Some(CachedObject::Missing) => {
                                return Err(PdfError::ObjectNotFound(current.id, current.r#gen));
                            }
                            Some(CachedObject::Present(shared)) => Cow::Borrowed(&**shared),
                            None => Cow::Owned(doc.load_object(current)?),
                        };
                        Ok(match &*loaded {
                            Object::Reference(next) => ChainStep::Reference(*next),
                            Object::Null => ChainStep::Null,
                            _ => ChainStep::Terminal(loaded.into_owned()),
                        })
                    },
                )?
                .map(|(object, _)| object),
            )
        })
    }
}

/// Resolve an indirect reference chain iteratively without cloning direct
/// values or repeatedly deep-cloning shared indirect targets.
///
/// Returns `Ok(None)` for `Object::Null` (directly or after a chain),
/// `Ok(Some(ResolvedObject::Borrowed(object)))` for any direct non-reference
/// object with zero cloning, `Ok(Some(ResolvedObject::Shared(arc)))` for an
/// indirect object loaded through `cache`, and `Err(PdfError::InvalidPdf)` on
/// a cycle, depth overflow, or work-budget exhaustion. Every reference hop is
/// charged to the shared [`TraversalBudget`].
pub(crate) fn resolve_indirect<'a>(
    doc: &PdfDocument,
    object: &'a Object,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<Option<ResolvedObject<'a>>, PdfError> {
    match object {
        Object::Reference(reference) => Ok(cache
            .resolve_shared_terminal(doc, *reference, budget, TraversalContext::OBJECT_GRAPH)?
            .map(ResolvedObject::Shared)),
        Object::Null => Ok(None),
        other => Ok(Some(ResolvedObject::Borrowed(other))),
    }
}

/// Resolve a shared indirect reference through the terminal-only scratch path,
/// mapping `null` to `None`.
pub(crate) fn resolve_shared_reference(
    doc: &PdfDocument,
    reference: ObjectRef,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<Option<Arc<Object>>, PdfError> {
    cache.resolve_shared_terminal(doc, reference, budget, TraversalContext::OBJECT_GRAPH)
}

/// Resolve an indirect reference while keeping its terminal `ObjectRef` for
/// memo keys, without materializing the alias chain.
pub(crate) fn resolve_indirect_with_terminal_ref<'a>(
    doc: &PdfDocument,
    object: &'a Object,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<Option<(ResolvedObject<'a>, Option<ObjectRef>)>, PdfError> {
    match object {
        Object::Reference(reference) => Ok(cache
            .resolve_shared_terminal_with_ref(
                doc,
                *reference,
                budget,
                TraversalContext::OBJECT_GRAPH,
            )?
            .map(|(object, terminal)| (ResolvedObject::Shared(object), Some(terminal)))),
        Object::Null => Ok(None),
        other => Ok(Some((ResolvedObject::Borrowed(other), None))),
    }
}

/// A shared indirect object paired with every reference in its resolution
/// chain, in source-to-terminal order.
pub(crate) type SharedObjectWithChain = (Arc<Object>, Vec<ObjectRef>);

enum ChainStep<T> {
    Reference(ObjectRef),
    Null,
    Terminal(T),
}

fn resolve_ref_chain_with<T>(
    reference: ObjectRef,
    budget: &mut TraversalBudget,
    seen: &mut HashSet<ObjectRef>,
    context: TraversalContext,
    mut load_step: impl FnMut(ObjectRef) -> Result<ChainStep<T>, PdfError>,
) -> Result<Option<(T, Vec<ObjectRef>)>, PdfError> {
    let mut current = reference;
    let mut depth = 0usize;
    let mut chain = Vec::new();
    loop {
        if !seen.insert(current) {
            return Err(context.duplicate_reference(current));
        }
        if depth >= MAX_GRAPH_DEPTH {
            return Err(chain_depth_refusal());
        }
        chain.push(current);
        budget.charge_node()?;
        match load_step(current)? {
            ChainStep::Reference(next) => {
                current = next;
                depth += 1;
            }
            ChainStep::Null => {
                // Null is an absent link, not a graph node. A shared
                // indirect null may terminate any number of siblings.
                for ref_in_chain in chain {
                    seen.remove(&ref_in_chain);
                }
                return Ok(None);
            }
            ChainStep::Terminal(value) => return Ok(Some((value, chain))),
        }
    }
}

/// Hops already entered by one terminal-only reference walk.
trait ChainMembership {
    /// Record a hop, refusing a cycle or duplicate in `context` wording.
    fn enter(&mut self, reference: ObjectRef, context: TraversalContext) -> Result<(), PdfError>;
    /// Undo every hop recorded by the walk that just ended in `null`.
    fn rollback(&mut self);
}

/// Fresh per-walk cycle membership held in the reused scratch storage.
struct ScratchChain<'a> {
    seen: &'a mut Vec<ObjectRef>,
}

impl ChainMembership for ScratchChain<'_> {
    fn enter(&mut self, reference: ObjectRef, context: TraversalContext) -> Result<(), PdfError> {
        // Cycle membership stays bounded by `MAX_GRAPH_DEPTH`; the linear scan
        // avoids a per-reference `HashSet` allocation.
        if self.seen.contains(&reference) {
            return Err(context.duplicate_reference(reference));
        }
        self.seen.push(reference);
        Ok(())
    }

    fn rollback(&mut self) {
        self.seen.clear();
    }
}

/// Caller-owned `visited` set plus the scratch hops needed to roll back a
/// null chain so shared indirect nulls remain reusable across siblings.
struct VisitedChain<'a> {
    visited: &'a mut HashSet<ObjectRef>,
    added: &'a mut Vec<ObjectRef>,
}

impl ChainMembership for VisitedChain<'_> {
    fn enter(&mut self, reference: ObjectRef, context: TraversalContext) -> Result<(), PdfError> {
        if !self.visited.insert(reference) {
            // Tree-entry duplicates use the surface's established wording;
            // duplicates discovered inside an alias chain retain the generic
            // resolver wording used before the guards were consolidated.
            let duplicate_context = if self.added.is_empty() {
                context
            } else {
                TraversalContext::OBJECT_GRAPH
            };
            return Err(duplicate_context.duplicate_reference(reference));
        }
        self.added.push(reference);
        Ok(())
    }

    fn rollback(&mut self) {
        for reference in self.added.drain(..) {
            self.visited.remove(&reference);
        }
    }
}

fn resolve_ref_terminal_with<T>(
    reference: ObjectRef,
    budget: &mut TraversalBudget,
    context: TraversalContext,
    membership: &mut impl ChainMembership,
    mut load_step: impl FnMut(ObjectRef) -> Result<ChainStep<T>, PdfError>,
) -> Result<Option<(T, ObjectRef)>, PdfError> {
    let mut current = reference;
    let mut depth = 0usize;
    loop {
        membership.enter(current, context)?;
        if depth >= MAX_GRAPH_DEPTH {
            return Err(chain_depth_refusal());
        }
        budget.charge_node()?;
        match load_step(current)? {
            ChainStep::Reference(next) => {
                current = next;
                depth += 1;
            }
            ChainStep::Null => {
                // Null is an absent link, not a graph node. A shared
                // indirect null may terminate any number of siblings.
                membership.rollback();
                return Ok(None);
            }
            ChainStep::Terminal(value) => return Ok(Some((value, current))),
        }
    }
}

/// Resolve an indirect reference through `cache` with caller-owned reference
/// identity tracking, returning the shared `Arc<Object>` and every reference
/// in source-to-terminal order.
pub(crate) fn resolve_ref_with_visited_and_chain(
    doc: &PdfDocument,
    reference: ObjectRef,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
    seen: &mut HashSet<ObjectRef>,
    context: TraversalContext,
) -> Result<Option<SharedObjectWithChain>, PdfError> {
    resolve_ref_chain_with(reference, budget, seen, context, |current| {
        let loaded = cache.load_object(doc, current)?;
        Ok(match &*loaded {
            Object::Reference(next) => ChainStep::Reference(*next),
            Object::Null => ChainStep::Null,
            _ => ChainStep::Terminal(loaded),
        })
    })
}

/// Resolve a one-shot owned object (such as `/AcroForm`, `/Fields`, or
/// `/Outlines`) without cloning inline subtrees or pinning unique container
/// trees in `cache`.
pub(crate) fn resolve_indirect_owned(
    doc: &PdfDocument,
    object: Object,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
) -> Result<Option<Object>, PdfError> {
    match object {
        Object::Reference(reference) => {
            cache.resolve_owned_terminal(doc, reference, budget, TraversalContext::OBJECT_GRAPH)
        }
        Object::Null => Ok(None),
        other => Ok(Some(other)),
    }
}

/// Resolve a unique `visited`-guarded tree node to its owned terminal object
/// without materializing a discarded reference chain. `seen` enforces that
/// each `ObjectRef` is visited at most once across the walk.
pub(crate) fn resolve_unique_ref_owned(
    doc: &PdfDocument,
    reference: ObjectRef,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
    seen: &mut HashSet<ObjectRef>,
    context: TraversalContext,
) -> Result<Option<Object>, PdfError> {
    cache.resolve_unique_owned_terminal(doc, reference, budget, seen, context)
}

/// Resolve a unique `visited`-guarded tree node taking ownership of the loaded
/// object so inline child forests can be moved without duplication or retained
/// cache copies. `seen` enforces that each `ObjectRef` is visited at most once
/// across the walk, and the chain is returned for callers that need alias
/// identities.
pub(crate) fn resolve_unique_ref_owned_and_chain(
    doc: &PdfDocument,
    reference: ObjectRef,
    budget: &mut TraversalBudget,
    cache: &mut GraphCache,
    seen: &mut HashSet<ObjectRef>,
    context: TraversalContext,
) -> Result<Option<(Object, Vec<ObjectRef>)>, PdfError> {
    resolve_ref_chain_with(reference, budget, seen, context, |current| {
        let loaded = match cache.objects.get(&current) {
            Some(CachedObject::Missing) => {
                return Err(PdfError::ObjectNotFound(current.id, current.r#gen));
            }
            Some(CachedObject::Present(shared)) => Cow::Borrowed(&**shared),
            None => Cow::Owned(doc.load_object(current)?),
        };
        Ok(match &*loaded {
            Object::Reference(next) => ChainStep::Reference(*next),
            Object::Null => ChainStep::Null,
            _ => ChainStep::Terminal(loaded.into_owned()),
        })
    })
}

/// A parsed page tree in exact document order.
///
/// Built lazily on first page-reference lookup: the walk pushes `/Kids` in
/// reverse order onto a LIFO stack so document order is preserved, keys every
/// leaf by the full `ObjectRef { id, gen }`, and fails closed if the leaf count
/// disagrees with the already checked page count.
pub(crate) struct PageIndex {
    pages: Vec<ObjectRef>,
    by_ref: HashMap<ObjectRef, usize>,
}

impl PageIndex {
    /// Walk `/Catalog /Pages` in document order, charging every page-tree node
    /// to `budget`, sharing loaded page dictionaries through `cache`, and
    /// failing closed on cycles, duplicate node references, over-deep trees,
    /// and a leaf count that disagrees with `expected_page_count`.
    pub(crate) fn build(
        doc: &PdfDocument,
        expected_page_count: usize,
        budget: &mut TraversalBudget,
        cache: &mut GraphCache,
    ) -> Result<Self, PdfError> {
        let catalog = doc.catalog()?;
        let catalog_dict = catalog.as_dict().ok_or_else(|| {
            PdfError::InvalidPdf("malformed PDF page tree: catalog is not a dictionary".into())
        })?;
        let root_ref = catalog_dict
            .get("Pages")
            .and_then(Object::as_reference)
            .ok_or_else(|| {
                PdfError::InvalidPdf(
                    "malformed PDF page tree: catalog has no /Pages reference".into(),
                )
            })?;

        let mut pages = Vec::new();
        let mut by_ref: HashMap<ObjectRef, usize> = HashMap::new();
        let mut visited: HashSet<ObjectRef> = HashSet::new();
        let mut stack: Vec<(ObjectRef, usize)> = Vec::new();
        budget.charge_node()?;
        stack.push((root_ref, 0));

        while let Some((node_ref, depth)) = stack.pop() {
            TraversalBudget::check_depth(depth)?;
            let Some((node, terminal_ref)) = cache.resolve_unique_shared_terminal_with_ref(
                doc,
                node_ref,
                budget,
                &mut visited,
                TraversalContext::OBJECT_GRAPH,
            )?
            else {
                return Err(PdfError::InvalidPdf(format!(
                    "malformed PDF page tree: node {} {} R is not a dictionary",
                    node_ref.id, node_ref.r#gen
                )));
            };
            let node_dict = node.as_dict().ok_or_else(|| {
                PdfError::InvalidPdf(format!(
                    "malformed PDF page tree: node {} {} R is not a dictionary",
                    node_ref.id, node_ref.r#gen
                ))
            })?;
            let is_page = node_dict.get("Type").and_then(Object::as_name) == Some("Page");
            let Some(kids_entry) = node_dict.get("Kids") else {
                if !is_page {
                    return Err(PdfError::InvalidPdf(format!(
                        "malformed PDF page tree: leaf node {} {} R is not a page",
                        node_ref.id, node_ref.r#gen
                    )));
                }
                let index = pages.len();
                pages.push(terminal_ref);
                by_ref.insert(terminal_ref, index);
                continue;
            };
            if is_page {
                let index = pages.len();
                pages.push(terminal_ref);
                by_ref.insert(terminal_ref, index);
                continue;
            }
            let Some(resolved_kids) = resolve_indirect(doc, kids_entry, budget, cache)? else {
                return Err(PdfError::InvalidPdf(format!(
                    "malformed PDF page tree: node {} {} R /Kids is not an array",
                    node_ref.id, node_ref.r#gen
                )));
            };
            let Object::Array(kids) = &*resolved_kids else {
                return Err(PdfError::InvalidPdf(format!(
                    "malformed PDF page tree: node {} {} R /Kids is not an array",
                    node_ref.id, node_ref.r#gen
                )));
            };
            if kids.len() > budget.remaining_nodes() {
                return Err(graph_node_budget_refusal());
            }
            for kid in kids.iter().rev() {
                // Every examined entry consumes work, including malformed
                // non-reference entries that cannot join the page index.
                budget.charge_node()?;
                let Some(kid_ref) = kid.as_reference() else {
                    continue;
                };
                stack.push((kid_ref, depth.saturating_add(1)));
            }
        }

        let index = Self { pages, by_ref };
        if index.pages.len() != expected_page_count {
            return Err(PdfError::InvalidPdf(format!(
                "malformed PDF page tree: walked {} leaf pages but the document reports {}",
                index.pages.len(),
                expected_page_count
            )));
        }
        Ok(index)
    }

    /// The 0-based document page index for a full `(id, gen)` reference, or
    /// `None` when the reference is not a page in this document.
    pub(crate) fn page_of(&self, reference: ObjectRef) -> Option<usize> {
        self.by_ref.get(&reference).copied()
    }

    /// Every page reference in exact document order.
    pub(crate) fn pages(&self) -> &[ObjectRef] {
        &self.pages
    }
}

/// Append one decoded character while enforcing the remaining text budget
/// before retention.
fn push_decoded_char(
    out: &mut String,
    ch: char,
    added: &mut usize,
    remaining: usize,
) -> Result<(), PdfError> {
    let next = added
        .checked_add(ch.len_utf8())
        .ok_or_else(text_budget_refusal)?;
    if next > remaining {
        return Err(text_budget_refusal());
    }
    out.push(ch);
    *added = next;
    Ok(())
}

/// Decode PDFDocEncoding without recognising a byte-order mark. URI actions
/// use this as their fallback rather than the BOM-aware text-string decoder.
pub(crate) fn decode_pdfdoc_string(
    bytes: &[u8],
    budget: &mut TraversalBudget,
) -> Result<String, PdfError> {
    let remaining = budget.remaining_text_bytes();
    let capacity = bytes.len().min(remaining);
    let mut out = String::with_capacity(capacity);
    let mut added = 0usize;
    for &byte in bytes {
        push_decoded_char(&mut out, pdfdoc_encoding_char(byte), &mut added, remaining)?;
    }
    budget.charge_text_bytes(added)?;
    Ok(out)
}

/// Exact ISO 32000-1 §7.9.2.2 / ISO 32000-2 §7.9.2.2.1 text-string decoder.
///
/// Recognises the UTF-16BE (`FE FF`), UTF-16LE (`FF FE`), and UTF-8
/// (`EF BB BF`) byte-order marks; BOM-less bytes are PDFDocEncoding only and
/// are never sniffed as UTF-8. Malformed UTF-16 surrogates and a trailing odd
/// byte decode to `U+FFFD`; UTF-8 BOM bytes are stripped. Every decoded UTF-8
/// byte is checked against the shared text budget before it is retained.
pub(crate) fn decode_pdf_text_string(
    bytes: &[u8],
    budget: &mut TraversalBudget,
) -> Result<String, PdfError> {
    let utf16be = bytes.starts_with(&[0xFE, 0xFF]);
    let utf16le = bytes.starts_with(&[0xFF, 0xFE]);
    let utf8 = bytes.starts_with(&[0xEF, 0xBB, 0xBF]);
    if !utf16be && !utf16le && !utf8 {
        return decode_pdfdoc_string(bytes, budget);
    }

    let remaining = budget.remaining_text_bytes();
    let capacity = bytes.len().min(remaining);
    let mut out = String::with_capacity(capacity);
    let mut added = 0usize;

    if utf16be || utf16le {
        decode_utf16(bytes, utf16be, &mut out, &mut added, remaining)?;
    } else {
        for chunk in bytes[3..].utf8_chunks() {
            for ch in chunk.valid().chars() {
                push_decoded_char(&mut out, ch, &mut added, remaining)?;
            }
            if !chunk.invalid().is_empty() {
                push_decoded_char(&mut out, '\u{FFFD}', &mut added, remaining)?;
            }
        }
    }

    budget.charge_text_bytes(added)?;
    Ok(out)
}

fn decode_utf16(
    bytes: &[u8],
    big_endian: bool,
    out: &mut String,
    added: &mut usize,
    remaining: usize,
) -> Result<(), PdfError> {
    let body = &bytes[2..];
    let (chunks, remainder) = body.as_chunks::<2>();
    let units = chunks.iter().map(|pair| {
        if big_endian {
            u16::from_be_bytes(*pair)
        } else {
            u16::from_le_bytes(*pair)
        }
    });
    for decoded in char::decode_utf16(units) {
        let ch = decoded.unwrap_or('\u{FFFD}');
        push_decoded_char(out, ch, added, remaining)?;
    }
    if !remainder.is_empty() {
        push_decoded_char(out, '\u{FFFD}', added, remaining)?;
    }
    Ok(())
}

/// One byte of ISO 32000-1 Annex D Table D.2 PDFDocEncoding. Undefined slots
/// (`0x7F`, `0x9F`, `0xAD`) map to `U+FFFD` rather than being dropped.
fn pdfdoc_encoding_char(byte: u8) -> char {
    match byte {
        0x18 => '\u{02D8}', // BREVE
        0x19 => '\u{02C7}', // CARON
        0x1A => '\u{02C6}', // MODIFIER LETTER CIRCUMFLEX ACCENT
        0x1B => '\u{02D9}', // DOT ABOVE
        0x1C => '\u{02DD}', // DOUBLE ACUTE ACCENT
        0x1D => '\u{02DB}', // OGONEK
        0x1E => '\u{02DA}', // RING ABOVE
        0x1F => '\u{02DC}', // SMALL TILDE
        0x80 => '\u{2022}', // BULLET
        0x81 => '\u{2020}', // DAGGER
        0x82 => '\u{2021}', // DOUBLE DAGGER
        0x83 => '\u{2026}', // HORIZONTAL ELLIPSIS
        0x84 => '\u{2014}', // EM DASH
        0x85 => '\u{2013}', // EN DASH
        0x86 => '\u{0192}', // LATIN SMALL LETTER F WITH HOOK
        0x87 => '\u{2044}', // FRACTION SLASH
        0x88 => '\u{2039}', // SINGLE LEFT-POINTING ANGLE QUOTATION MARK
        0x89 => '\u{203A}', // SINGLE RIGHT-POINTING ANGLE QUOTATION MARK
        0x8A => '\u{2212}', // MINUS SIGN
        0x8B => '\u{2030}', // PER MILLE SIGN
        0x8C => '\u{201E}', // DOUBLE LOW-9 QUOTATION MARK
        0x8D => '\u{201C}', // LEFT DOUBLE QUOTATION MARK
        0x8E => '\u{201D}', // RIGHT DOUBLE QUOTATION MARK
        0x8F => '\u{2018}', // LEFT SINGLE QUOTATION MARK
        0x90 => '\u{2019}', // RIGHT SINGLE QUOTATION MARK
        0x91 => '\u{201A}', // SINGLE LOW-9 QUOTATION MARK
        0x92 => '\u{2122}', // TRADE MARK SIGN
        0x93 => '\u{FB01}', // LATIN SMALL LIGATURE FI
        0x94 => '\u{FB02}', // LATIN SMALL LIGATURE FL
        0x95 => '\u{0141}', // LATIN CAPITAL LETTER L WITH STROKE
        0x96 => '\u{0152}', // LATIN CAPITAL LIGATURE OE
        0x97 => '\u{0160}', // LATIN CAPITAL LETTER S WITH CARON
        0x98 => '\u{0178}', // LATIN CAPITAL LETTER Y WITH DIAERESIS
        0x99 => '\u{017D}', // LATIN CAPITAL LETTER Z WITH CARON
        0x9A => '\u{0131}', // LATIN SMALL LETTER DOTLESS I
        0x9B => '\u{0142}', // LATIN SMALL LETTER L WITH STROKE
        0x9C => '\u{0153}', // LATIN SMALL LIGATURE OE
        0x9D => '\u{0161}', // LATIN SMALL LETTER S WITH CARON
        0x9E => '\u{017E}', // LATIN SMALL LETTER Z WITH CARON
        0xA0 => '\u{20AC}', // EURO SIGN
        0x7F | 0x9F | 0xAD => '\u{FFFD}',
        other => char::from(other),
    }
}

/// A deterministic minimal PDF writer shared by the object-graph unit tests.
#[cfg(all(test, feature = "documents"))]
pub(crate) fn test_objects_pdf(objects: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n");
    let mut offsets = vec![0usize];
    for (number, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", number + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets[1..] {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

#[cfg(all(test, feature = "documents"))]
mod tests {
    use super::*;

    fn decode(bytes: &[u8]) -> String {
        let mut budget = TraversalBudget::new();
        decode_pdf_text_string(bytes, &mut budget).unwrap()
    }

    #[test]
    fn pdfdoc_encoding_table_d2_maps_every_special_slot() {
        // ISO 32000-1 Table D.2 diacritics, special glyphs, Euro, and the
        // three undefined slots.
        let expected = [
            (0x18u8, '\u{02D8}'),
            (0x19, '\u{02C7}'),
            (0x1A, '\u{02C6}'),
            (0x1B, '\u{02D9}'),
            (0x1C, '\u{02DD}'),
            (0x1D, '\u{02DB}'),
            (0x1E, '\u{02DA}'),
            (0x1F, '\u{02DC}'),
            (0x7F, '\u{FFFD}'),
            (0x80, '\u{2022}'),
            (0x81, '\u{2020}'),
            (0x82, '\u{2021}'),
            (0x83, '\u{2026}'),
            (0x84, '\u{2014}'),
            (0x85, '\u{2013}'),
            (0x86, '\u{0192}'),
            (0x87, '\u{2044}'),
            (0x88, '\u{2039}'),
            (0x89, '\u{203A}'),
            (0x8A, '\u{2212}'),
            (0x8B, '\u{2030}'),
            (0x8C, '\u{201E}'),
            (0x8D, '\u{201C}'),
            (0x8E, '\u{201D}'),
            (0x8F, '\u{2018}'),
            (0x90, '\u{2019}'),
            (0x91, '\u{201A}'),
            (0x92, '\u{2122}'),
            (0x93, '\u{FB01}'),
            (0x94, '\u{FB02}'),
            (0x95, '\u{0141}'),
            (0x96, '\u{0152}'),
            (0x97, '\u{0160}'),
            (0x98, '\u{0178}'),
            (0x99, '\u{017D}'),
            (0x9A, '\u{0131}'),
            (0x9B, '\u{0142}'),
            (0x9C, '\u{0153}'),
            (0x9D, '\u{0161}'),
            (0x9E, '\u{017E}'),
            (0x9F, '\u{FFFD}'),
            (0xA0, '\u{20AC}'),
            (0xAD, '\u{FFFD}'),
        ];
        for (byte, ch) in expected {
            assert_eq!(decode(&[byte]), ch.to_string(), "byte 0x{byte:02X}");
        }
        // ASCII and Latin-1 identity slots stay identity.
        assert_eq!(decode(b"Az09"), "Az09");
        assert_eq!(
            decode(&[0xA1, 0xAC, 0xAE, 0xFF]),
            "\u{00A1}\u{00AC}\u{00AE}\u{00FF}"
        );
    }

    #[test]
    fn bomless_bytes_are_never_sniffed_as_utf8() {
        // UTF-8 for "é" is C3 A9; as BOM-less PDFDocEncoding it is two
        // Latin-1 scalars, never U+00E9.
        assert_eq!(decode(&[0xC3, 0xA9]), "\u{00C3}\u{00A9}");
    }

    #[test]
    fn utf16_decode_handles_both_endians_and_malformed_units() {
        // UTF-16BE "Hi".
        assert_eq!(decode(&[0xFE, 0xFF, 0x00, b'H', 0x00, b'i']), "Hi");
        // UTF-16LE "Hi".
        assert_eq!(decode(&[0xFF, 0xFE, b'H', 0x00, b'i', 0x00]), "Hi");
        // Unpaired high surrogate then 'A' -> replacement + 'A'.
        assert_eq!(decode(&[0xFE, 0xFF, 0xD8, 0x00, 0x00, b'A']), "\u{FFFD}A");
        // Unpaired low surrogate -> replacement.
        assert_eq!(decode(&[0xFF, 0xFE, 0x00, 0xDC]), "\u{FFFD}");
        // Odd trailing byte after a complete unit -> one replacement.
        assert_eq!(decode(&[0xFE, 0xFF, 0x00, b'A', 0x42]), "A\u{FFFD}");
        // Odd trailing byte even after an incomplete surrogate pair.
        assert_eq!(decode(&[0xFE, 0xFF, 0xD8, 0x00, 0x42]), "\u{FFFD}\u{FFFD}");
    }

    #[test]
    fn utf8_bom_is_stripped_and_invalid_bytes_become_replacement() {
        assert_eq!(decode(&[0xEF, 0xBB, 0xBF, b'O', b'K']), "OK");
        assert_eq!(decode(&[0xEF, 0xBB, 0xBF, 0xC3, 0xA9]), "é");
        assert_eq!(decode(&[0xEF, 0xBB, 0xBF, 0xFF, b'x']), "\u{FFFD}x");
        // U+FEFF without the BOM byte sequence in a PDFDocEncoding string is
        // just two Latin-1 chars; only the exact UTF-8 BOM is stripped.
        assert_eq!(decode(&[0xEF, 0xBB]), "\u{00EF}\u{00BB}");
    }

    #[test]
    fn text_budget_enforces_the_exact_cap_and_cap_plus_one() {
        let mut budget = TraversalBudget::new();
        let at_cap = vec![b'a'; MAX_TEXT_BYTES];
        assert_eq!(
            decode_pdf_text_string(&at_cap, &mut budget).unwrap().len(),
            MAX_TEXT_BYTES
        );
        let err = decode_pdf_text_string(b"b", &mut budget).unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains(&MAX_TEXT_BYTES.to_string()));

        // A fresh budget rejects one byte past the cap before retaining it.
        let mut fresh = TraversalBudget::new();
        let over_cap = vec![b'a'; MAX_TEXT_BYTES + 1];
        assert!(decode_pdf_text_string(&over_cap, &mut fresh).is_err());
        assert_eq!(fresh.remaining_text_bytes(), MAX_TEXT_BYTES);
    }

    #[test]
    fn node_budget_enforces_the_exact_cap_and_cap_plus_one() {
        let mut budget = TraversalBudget::new();
        for _ in 0..MAX_GRAPH_NODES {
            budget.charge_node().unwrap();
        }
        assert_eq!(budget.remaining_nodes(), 0);
        let err = budget.charge_node().unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains(&MAX_GRAPH_NODES.to_string()));
    }

    fn chain_pdf(length: usize) -> Vec<u8> {
        let mut objects: Vec<Vec<u8>> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>".to_vec(),
        ];
        for i in 0..length {
            let next = 4 + i + 1;
            if i + 1 == length {
                objects.push(b"(done)".to_vec());
            } else {
                objects.push(format!("{next} 0 R").into_bytes());
            }
        }
        let refs: Vec<&[u8]> = objects.iter().map(Vec::as_slice).collect();
        test_objects_pdf(&refs)
    }

    #[test]
    fn resolve_indirect_handles_null_and_detects_cycles() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"null",
            b"5 0 R",
            b"4 0 R",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();
        assert!(
            resolve_indirect(&doc, &Object::Null, &mut budget, &mut cache)
                .unwrap()
                .is_none()
        );
        assert!(
            resolve_indirect(
                &doc,
                &Object::Reference(ObjectRef::new(4, 0)),
                &mut budget,
                &mut cache,
            )
            .unwrap()
            .is_none()
        );
        let err = resolve_indirect(
            &doc,
            &Object::Reference(ObjectRef::new(5, 0)),
            &mut budget,
            &mut cache,
        )
        .err()
        .expect("self-cycle must fail closed");
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("circular"), "{err}");
    }

    #[test]
    fn resolve_indirect_borrows_direct_objects_and_shares_cached_indirects() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"<< /K (shared) >>",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();

        let direct = Object::String(b"inline".to_vec());
        let resolved_direct = resolve_indirect(&doc, &direct, &mut budget, &mut cache)
            .unwrap()
            .expect("direct object resolves");
        match resolved_direct {
            ResolvedObject::Borrowed(borrowed) => assert!(std::ptr::eq(borrowed, &direct)),
            ResolvedObject::Shared(_) => panic!("direct object must borrow without cloning"),
        }
        assert_eq!(budget.remaining_nodes(), MAX_GRAPH_NODES);

        let reference = Object::Reference(ObjectRef::new(4, 0));
        let first = resolve_indirect(&doc, &reference, &mut budget, &mut cache)
            .unwrap()
            .expect("first indirect load resolves");
        let second = resolve_indirect(&doc, &reference, &mut budget, &mut cache)
            .unwrap()
            .expect("second indirect load hits cache");
        match (first, second) {
            (ResolvedObject::Shared(a), ResolvedObject::Shared(b)) => {
                assert!(Arc::ptr_eq(&a, &b));
            }
            _ => panic!("indirect objects must share the cached Arc"),
        }
    }

    #[test]
    fn resolve_terminal_ref_canonicalizes_aliases_and_rejects_cycles() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"3 0 R",
            b"4 0 R",
            b"7 0 R",
            b"6 0 R",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();

        assert_eq!(
            cache
                .resolve_terminal_ref(&doc, ObjectRef::new(5, 0), &mut budget)
                .unwrap(),
            Some(ObjectRef::new(3, 0))
        );
        assert_eq!(
            cache
                .resolve_terminal_ref(&doc, ObjectRef::new(99, 0), &mut budget)
                .unwrap(),
            None
        );
        let err = cache
            .resolve_terminal_ref(&doc, ObjectRef::new(6, 0), &mut budget)
            .unwrap_err();
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("circular"), "{err}");
    }

    #[test]
    fn terminal_resolution_handles_multi_hop_chains_and_repeated_shared_null_chains() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"5 0 R",
            b"6 0 R",
            b"(terminal)",
            b"8 0 R",
            b"null",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();

        let start = Object::Reference(ObjectRef::new(4, 0));
        let first = resolve_indirect(&doc, &start, &mut budget, &mut cache)
            .unwrap()
            .expect("multi-hop alias resolves");
        assert_eq!(first.as_string(), Some(&b"terminal"[..]));
        assert_eq!(
            cache
                .resolve_terminal_ref(&doc, ObjectRef::new(4, 0), &mut budget)
                .unwrap(),
            Some(ObjectRef::new(6, 0))
        );
        assert_eq!(
            cache
                .resolve_terminal_ref(&doc, ObjectRef::new(5, 0), &mut budget)
                .unwrap(),
            Some(ObjectRef::new(6, 0))
        );

        // A shared indirect null chain can terminate repeated resolutions,
        // including a second lookup cached after the first.
        let null_chain = Object::Reference(ObjectRef::new(7, 0));
        for _ in 0..2 {
            assert!(
                resolve_indirect(&doc, &null_chain, &mut budget, &mut cache)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                cache
                    .resolve_terminal_ref(&doc, ObjectRef::new(7, 0), &mut budget)
                    .unwrap(),
                None
            );
        }
    }

    #[test]
    fn resolve_indirect_enforces_the_exact_depth_cap_and_cap_plus_one() {
        let at_cap = chain_pdf(MAX_GRAPH_DEPTH);
        let doc = PdfDocument::from_bytes(at_cap).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();
        let start = Object::Reference(ObjectRef::new(4, 0));
        let resolved = resolve_indirect(&doc, &start, &mut budget, &mut cache)
            .unwrap()
            .expect("the cap-length chain resolves");
        assert_eq!(resolved.as_string(), Some(&b"done"[..]));

        let over_cap = chain_pdf(MAX_GRAPH_DEPTH + 1);
        let doc = PdfDocument::from_bytes(over_cap).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();
        let err = resolve_indirect(
            &doc,
            &Object::Reference(ObjectRef::new(4, 0)),
            &mut budget,
            &mut cache,
        )
        .err()
        .expect("cap + 1 hops must fail closed");
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(
            err.to_string().contains(&MAX_GRAPH_DEPTH.to_string()),
            "{err}"
        );
    }

    #[test]
    fn resolve_indirect_charges_the_shared_node_budget() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"(ok)",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();
        for _ in 0..MAX_GRAPH_NODES - 1 {
            budget.charge_node().unwrap();
        }
        assert!(
            resolve_indirect(
                &doc,
                &Object::Reference(ObjectRef::new(4, 0)),
                &mut budget,
                &mut cache,
            )
            .unwrap()
            .is_some()
        );
        assert_eq!(budget.remaining_nodes(), 0);
        let err = resolve_indirect(
            &doc,
            &Object::Reference(ObjectRef::new(4, 0)),
            &mut budget,
            &mut cache,
        )
        .err()
        .expect("exhausted budget must refuse even cached references");
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
    }

    #[test]
    fn resolve_unique_ref_owned_uses_warm_cache_for_aliases_null_and_missing() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"5 0 R",
            b"<< /K (warm) >>",
            b"7 0 R",
            b"null",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();

        // Warm the cache for an alias chain, a null chain, and a missing ref.
        let alias_ref = Object::Reference(ObjectRef::new(4, 0));
        let warmed = resolve_indirect(&doc, &alias_ref, &mut budget, &mut cache)
            .unwrap()
            .expect("alias chain warms cache");
        assert!(warmed.as_dict().is_some());
        assert!(
            resolve_indirect(
                &doc,
                &Object::Reference(ObjectRef::new(6, 0)),
                &mut budget,
                &mut cache,
            )
            .unwrap()
            .is_none()
        );
        let missing_ref = ObjectRef::new(99, 0);
        cache.objects.insert(missing_ref, CachedObject::Missing);

        let mut seen = HashSet::new();
        let (owned, chain) = resolve_unique_ref_owned_and_chain(
            &doc,
            ObjectRef::new(4, 0),
            &mut budget,
            &mut cache,
            &mut seen,
            TraversalContext::OBJECT_GRAPH,
        )
        .unwrap()
        .expect("warm cached alias resolves to owned terminal");
        assert_eq!(
            owned
                .as_dict()
                .and_then(|d| d.get("K"))
                .and_then(Object::as_string),
            Some(&b"warm"[..])
        );
        assert_eq!(chain, vec![ObjectRef::new(4, 0), ObjectRef::new(5, 0)]);

        // Re-visiting a cached terminal or alias fails closed on duplicate ref.
        let dup_err = resolve_unique_ref_owned_and_chain(
            &doc,
            ObjectRef::new(5, 0),
            &mut budget,
            &mut cache,
            &mut seen,
            TraversalContext::OBJECT_GRAPH,
        )
        .unwrap_err();
        assert!(matches!(dup_err, PdfError::InvalidPdf(_)), "{dup_err}");
        assert!(
            dup_err.to_string().contains("circular or duplicate"),
            "{dup_err}"
        );

        // Warm cached null chain returns None and rolls back `seen` so siblings
        // may reuse it.
        assert!(
            resolve_unique_ref_owned_and_chain(
                &doc,
                ObjectRef::new(6, 0),
                &mut budget,
                &mut cache,
                &mut seen,
                TraversalContext::OBJECT_GRAPH,
            )
            .unwrap()
            .is_none()
        );
        assert!(
            resolve_unique_ref_owned_and_chain(
                &doc,
                ObjectRef::new(6, 0),
                &mut budget,
                &mut cache,
                &mut seen,
                TraversalContext::OBJECT_GRAPH,
            )
            .unwrap()
            .is_none()
        );

        // Warm cached missing ref surfaces ObjectNotFound.
        let missing_err = resolve_unique_ref_owned_and_chain(
            &doc,
            missing_ref,
            &mut budget,
            &mut cache,
            &mut seen,
            TraversalContext::OBJECT_GRAPH,
        )
        .unwrap_err();
        assert!(
            matches!(missing_err, PdfError::ObjectNotFound(99, 0)),
            "{missing_err}"
        );
    }

    #[test]
    fn unique_terminal_resolution_keeps_visited_guards_and_rolls_back_null_chains() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            b"5 0 R",
            b"<< /K (terminal) >>",
            b"7 0 R",
            b"null",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();
        let mut visited = HashSet::new();

        let owned = resolve_unique_ref_owned(
            &doc,
            ObjectRef::new(4, 0),
            &mut budget,
            &mut cache,
            &mut visited,
            TraversalContext::OBJECT_GRAPH,
        )
        .unwrap()
        .expect("multi-hop alias resolves to its owned terminal");
        assert_eq!(
            owned
                .as_dict()
                .and_then(|dict| dict.get("K"))
                .and_then(Object::as_string),
            Some(&b"terminal"[..])
        );

        let duplicate = resolve_unique_ref_owned(
            &doc,
            ObjectRef::new(4, 0),
            &mut budget,
            &mut cache,
            &mut visited,
            TraversalContext::OBJECT_GRAPH,
        )
        .unwrap_err();
        assert!(matches!(duplicate, PdfError::InvalidPdf(_)), "{duplicate}");
        assert!(
            duplicate
                .to_string()
                .contains("malformed PDF: circular or duplicate indirect reference 4 0 R"),
            "{duplicate}"
        );

        for _ in 0..2 {
            assert!(
                resolve_unique_ref_owned(
                    &doc,
                    ObjectRef::new(6, 0),
                    &mut budget,
                    &mut cache,
                    &mut visited,
                    TraversalContext::OBJECT_GRAPH,
                )
                .unwrap()
                .is_none()
            );
        }
    }

    #[test]
    fn page_index_preserves_document_order_across_nested_kids() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 4 >>",
            b"<< /Type /Pages /Parent 2 0 R /Kids [5 0 R 6 0 R] /Count 2 >>",
            b"<< /Type /Pages /Parent 2 0 R /Kids [7 0 R 8 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Page /Parent 4 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Page /Parent 4 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();
        let index = PageIndex::build(&doc, 4, &mut budget, &mut cache).unwrap();
        assert_eq!(
            index.pages,
            vec![
                ObjectRef::new(5, 0),
                ObjectRef::new(6, 0),
                ObjectRef::new(7, 0),
                ObjectRef::new(8, 0),
            ]
        );
        for (expected, reference) in index.pages.iter().enumerate() {
            assert_eq!(index.page_of(*reference), Some(expected));
        }
        assert_eq!(index.page_of(ObjectRef::new(3, 0)), None);
    }

    #[test]
    fn page_index_keys_full_object_reference_including_generation() {
        // Two page entries share object id 3 with different generations; the
        // full `(id, gen)` key distinguishes them.
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 3 1 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();
        let index = PageIndex::build(&doc, 2, &mut budget, &mut cache).unwrap();
        assert_eq!(index.page_of(ObjectRef::new(3, 0)), Some(0));
        assert_eq!(index.page_of(ObjectRef::new(3, 1)), Some(1));
        assert_eq!(index.page_of(ObjectRef::new(3, 2)), None);
        assert_eq!(
            index.pages,
            vec![ObjectRef::new(3, 0), ObjectRef::new(3, 1)]
        );
    }

    #[test]
    fn page_index_rejects_a_non_page_leaf() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Pages >>",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();
        let err = PageIndex::build(&doc, 1, &mut budget, &mut cache)
            .err()
            .expect("a non-/Page dictionary must not become a leaf page");
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("not a page"), "{err}");
    }

    #[test]
    fn page_index_refuses_a_non_array_kids_entry() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids null /Count 1 >>",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();
        let err = PageIndex::build(&doc, 1, &mut budget, &mut cache)
            .err()
            .expect("a present /Kids that is null must not become a leaf page");
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("/Kids is not an array"), "{err}");
    }

    #[test]
    fn page_index_charges_examined_non_reference_kids() {
        let nulls = "null ".repeat(100_000);
        let first = format!("<< /Type /Pages /Parent 2 0 R /Kids [{nulls}5 0 R] /Count 1 >>");
        let second = format!("<< /Type /Pages /Parent 2 0 R /Kids [{nulls}6 0 R] /Count 1 >>");
        let objects: Vec<&[u8]> = vec![
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
            first.as_bytes(),
            second.as_bytes(),
            b"<< /Type /Page /Parent 3 0 R /MediaBox [0 0 612 792] >>",
            b"<< /Type /Page /Parent 4 0 R /MediaBox [0 0 612 792] >>",
        ];
        let doc = PdfDocument::from_bytes(test_objects_pdf(&objects)).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();

        let err = PageIndex::build(&doc, 2, &mut budget, &mut cache)
            .err()
            .expect("examined null entries must consume the shared work budget");

        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("traversal budget"), "{err}");
    }

    #[test]
    fn page_index_fails_closed_on_checked_page_count_mismatch() {
        let pdf = test_objects_pdf(&[
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 2 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]);
        let doc = PdfDocument::from_bytes(pdf).unwrap();
        let mut budget = TraversalBudget::new();
        let mut cache = GraphCache::new();
        let err = PageIndex::build(&doc, 2, &mut budget, &mut cache)
            .err()
            .expect("a leaf count mismatch must fail closed");
        assert!(matches!(err, PdfError::InvalidPdf(_)), "{err}");
        assert!(err.to_string().contains("leaf pages"), "{err}");
    }
}

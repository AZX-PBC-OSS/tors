//! Zero-DOM streaming hyperlink extraction: one `html5ever` tokenizer pass
//! over the shared bounded decoded chunks, shared HTML5 context tracking, and
//! the shared structure budget, followed by WHATWG URL resolution through
//! `url` once the scan has seen the first in-document `<base href>`.
//!
//! Only HTML-namespace `<a>` and `<area>` elements carrying an `href`
//! attribute are links. Document order and duplicates are preserved verbatim;
//! `<a>` text is the normalized visible text of its child text nodes,
//! `<area>` text is the normalized `alt` attribute, and raw attribute values
//! are the tokenizer's single attribute-mode entity decode. Links are retained
//! during the scan and resolved after it so a late `<base href>` applies
//! uniformly to earlier links.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, VecDeque};

use html5ever::LocalName;
use html5ever::tokenizer::{Tag, TagKind, Token, TokenSink, TokenSinkResult};
use url::Url;

use super::super::budget::{Admission, StructureBudget, cap_field};
use super::super::types::is_base_capable_url;
use super::super::{
    DocumentError, HtmlLink, HtmlLinksOptions, HtmlLinksResult, MAX_STRUCTURE_ENTRIES,
    MAX_STRUCTURE_TEXT_BYTES,
};
use super::context::{
    ForeignTagAction, HtmlContextStack, HtmlTextNormalizer, ImplicitCloseStack, NoscriptMode,
    RawTextMode, StartTagOutcome, classify_rawtext_tag, is_foreign_scope_tag,
    is_html_scope_barrier,
};
use super::stream::run_streamed;
use crate::html_encoding::{HtmlDecoding, html_decoding, is_html_whitespace};

/// Maximum simultaneously open element frames (active elements plus middle
/// tombstones, across both `ImplicitCloseStack` and `HtmlContextStack`) that
/// `html_links` tracks before failing closed. Flat and properly closed pages
/// of any size stay near constant depth, while pathological unclosed-tag
/// floods (`<div>` or `<a href=x><object>` chains) refuse in small bounded
/// memory instead of amplifying the stack into hundreds of MiB.
pub(crate) const MAX_HTML_LINKS_OPEN_FRAMES: usize = 4_096;

fn depth_ceiling_error() -> DocumentError {
    DocumentError::Convert(format!(
        "html_links refused: open element stack exceeded the ceiling (max {MAX_HTML_LINKS_OPEN_FRAMES} frames)"
    ))
}

/// Extract clickable HTML links from `bytes` under `options`.
///
/// The pass is streaming (`html/stream.rs`) and zero-DOM: the decoded bytes
/// are fed to one `html5ever` tokenizer in bounded windows, and no tree is
/// built. `options`' caller base URL was validated when the options were
/// constructed; an explicit `max_bytes` binds before the scan runs, and
/// pathological nesting exceeding [`MAX_HTML_LINKS_OPEN_FRAMES`] open frames
/// fails closed.
pub fn html_links(
    bytes: &[u8],
    options: &HtmlLinksOptions,
) -> Result<HtmlLinksResult, DocumentError> {
    if let Some(limit) = options.max_bytes() {
        if limit == 0 {
            return Err(DocumentError::Convert("max_bytes must be positive".into()));
        }
        if bytes.len() > limit {
            return Err(super::super::ceiling_refusal(
                "html_links",
                "max_bytes binds before the HTML link scan",
                bytes.len(),
                limit,
            ));
        }
    }
    let max_links = options
        .max_links()
        .unwrap_or(MAX_STRUCTURE_ENTRIES)
        .min(MAX_STRUCTURE_ENTRIES);
    let budget = StructureBudget::with_ceilings(max_links, MAX_STRUCTURE_TEXT_BYTES);
    scan_html_links(html_decoding(bytes), options.base_url(), budget)
}

/// The same scan with an injected budget, so unit tests can pin exact
/// cumulative text and entry boundaries at fixture scale.
#[cfg(test)]
pub(crate) fn html_links_with_budget(
    bytes: &[u8],
    options: &HtmlLinksOptions,
    budget: StructureBudget,
) -> HtmlLinksResult {
    scan_html_links(html_decoding(bytes), options.base_url(), budget)
        .expect("budget fixture stays within the open-element ceiling")
}

fn scan_html_links(
    decoding: HtmlDecoding<'_>,
    caller_base: Option<&Url>,
    budget: StructureBudget,
) -> Result<HtmlLinksResult, DocumentError> {
    let sink = run_streamed(LinksTokenSink::new(budget), decoding, |sink| {
        sink.done.get()
    });
    sink.finish(caller_base)
}

/// The raw tokenizer-decoded value of the first attribute named `name` in
/// the empty namespace.
fn attr<'a>(tag: &'a Tag, name: &str) -> Option<&'a str> {
    tag.attrs
        .iter()
        .find(|attr| attr.name.ns.is_empty() && &*attr.name.local == name)
        .map(|attr| &*attr.value)
}

fn cap_optional_attr(tag: &Tag, name: &str) -> (Option<String>, bool) {
    match attr(tag, name) {
        None => (None, false),
        Some(value) => {
            let (capped, cut) = cap_field(value);
            (Some(capped.to_string()), cut)
        }
    }
}

/// Which in-body/raw-text mode the tokenizer is in for link purposes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RawText {
    None,
    /// Character data inside a non-excluded raw-text/RCDATA/plaintext element:
    /// text nodes still contribute to an open anchor's visible text.
    Capture,
    /// Script and style raw text: excluded from visible text.
    Ignore,
}

/// The first HTML-namespace `<base>` element carrying `href`, once seen. A
/// truncated href consumes the slot but is unusable.
enum DocBase {
    Unseen,
    /// `Some(raw)` is the attribute value (within the field cap) to resolve
    /// after the scan; `None` marks a value cut at the field cap.
    Captured(Option<String>),
}

/// One link record before post-scan URL resolution.
struct LinkRecord {
    tag: &'static str,
    text: String,
    href: String,
    rel: Option<String>,
    title: Option<String>,
    href_truncated: bool,
}

/// The metadata of an open `<a href>` element before its text is finalized.
struct AnchorMeta {
    href: String,
    rel: Option<String>,
    title: Option<String>,
    href_truncated: bool,
    field_truncated: bool,
}

impl AnchorMeta {
    fn field_text_bytes(&self) -> usize {
        self.href
            .len()
            .saturating_add(self.rel.as_deref().map_or(0, str::len))
            .saturating_add(self.title.as_deref().map_or(0, str::len))
    }
}

/// One open `<a href>` element: its document-order output slot and the point
/// in the shared normalized text log where its text begins.
struct OpenLink {
    slot: usize,
    meta: AnchorMeta,
    text_start: usize,
}

/// One open HTML `<a>` element. An anchor without an `href` still participates
/// in HTML5 anchor nesting and scope rules, so it is tracked with `link: None`.
struct OpenAnchor {
    link: Option<OpenLink>,
    /// For an anchor suspended behind a scope barrier (`<table>` and friends),
    /// the id of the barrier frame whose close ends its DOM subtree. `None`
    /// while the anchor is still open on the element stack.
    barrier_id: Option<usize>,
}

/// Anchor text as a slice of the shared normalized text log, or an owned
/// normalized `<area>` `alt` value.
enum LinkText {
    Span { start: usize, end: usize },
    Owned(String),
}

/// One link before budget admission and URL resolution.
struct LinkDraft {
    tag: &'static str,
    text: LinkText,
    href: String,
    rel: Option<String>,
    title: Option<String>,
    href_truncated: bool,
    field_truncated: bool,
}

fn span_text(log: &str, start: usize, end: usize) -> &str {
    log[start..end].trim_matches(' ')
}

impl LinkDraft {
    fn text<'a>(&'a self, log: &'a str) -> &'a str {
        match &self.text {
            LinkText::Span { start, end } => span_text(log, *start, *end),
            LinkText::Owned(text) => text.as_str(),
        }
    }

    fn record_text_bytes(&self, log: &str) -> usize {
        self.text(log)
            .len()
            .saturating_add(self.href.len())
            .saturating_add(self.rel.as_deref().map_or(0, str::len))
            .saturating_add(self.title.as_deref().map_or(0, str::len))
    }

    fn into_record(self, log: &str) -> LinkRecord {
        let text = self.text(log).to_string();
        LinkRecord {
            tag: self.tag,
            text,
            href: self.href,
            rel: self.rel,
            title: self.title,
            href_truncated: self.href_truncated,
        }
    }
}

/// One document-order output position. Admission happens strictly from the
/// front so stop-at-first-omission and the shared text budget stay exact.
enum LinkSlot {
    Pending,
    Ready(Box<LinkDraft>),
    Overflow,
}

enum AreaRecord {
    Record(LinkDraft),
    Overflow,
}

/// One HTML element frame mirrored from [`ImplicitCloseStack`], carrying the
/// anchor attached to an `<a>` frame, whether the frame is a scope barrier,
/// and a stable id so suspensions survive frame insertions and removals.
struct FrameSlot {
    id: usize,
    anchor: Option<usize>,
    barrier: bool,
}

struct LinkScanState {
    context: HtmlContextStack,
    stack: ImplicitCloseStack,
    frames: Vec<FrameSlot>,
    barrier_indices: BTreeSet<usize>,
    next_frame_id: usize,
    open_anchors: Vec<OpenAnchor>,
    open_link_anchors: usize,
    first_open_link_anchor: Option<usize>,
    shared_text: HtmlTextNormalizer,
    slots: VecDeque<LinkSlot>,
    ready_slot_ids: BTreeSet<usize>,
    staged_ready_bytes: usize,
    next_admit: usize,
    drain_halted: bool,
    rawtext: RawText,
    rawtext_tracked: bool,
    doc_base: DocBase,
    budget: StructureBudget,
    retained: Vec<LinkRecord>,
    capture_disabled: bool,
    error: Option<DocumentError>,
}

impl LinkScanState {
    fn new(budget: StructureBudget) -> Self {
        Self {
            context: HtmlContextStack::default(),
            stack: ImplicitCloseStack::new(),
            frames: Vec::new(),
            barrier_indices: BTreeSet::new(),
            next_frame_id: 0,
            open_anchors: Vec::new(),
            open_link_anchors: 0,
            first_open_link_anchor: None,
            shared_text: HtmlTextNormalizer::new(None),
            slots: VecDeque::new(),
            ready_slot_ids: BTreeSet::new(),
            staged_ready_bytes: 0,
            next_admit: 0,
            drain_halted: false,
            rawtext: RawText::None,
            rawtext_tracked: false,
            doc_base: DocBase::Unseen,
            budget,
            retained: Vec::new(),
            capture_disabled: false,
            error: None,
        }
    }

    fn check_context_depth(&mut self) -> bool {
        if self.context.len() > MAX_HTML_LINKS_OPEN_FRAMES {
            if self.error.is_none() {
                self.error = Some(depth_ceiling_error());
            }
            return false;
        }
        true
    }

    fn process_token(&mut self, token: Token) -> TokenSinkResult<()> {
        if self.error.is_some() {
            return TokenSinkResult::Continue;
        }
        if self.rawtext != RawText::None {
            match token {
                Token::CharacterTokens(text) => {
                    if self.rawtext == RawText::Capture {
                        self.push_visible_text(&text);
                    }
                }
                Token::NullCharacterToken => {
                    if self.rawtext == RawText::Capture {
                        self.push_visible_text("\u{fffd}");
                    }
                }
                Token::TagToken(Tag {
                    kind: TagKind::EndTag,
                    name,
                    ..
                }) => {
                    self.rawtext = RawText::None;
                    let tracked = self.rawtext_tracked;
                    self.rawtext_tracked = false;
                    if tracked {
                        self.end_element(&name, true);
                    }
                }
                Token::TagToken(_)
                | Token::CommentToken(_)
                | Token::DoctypeToken(_)
                | Token::EOFToken
                | Token::ParseError(_) => {}
            }
            return TokenSinkResult::Continue;
        }

        let foreign = self.context.is_foreign_token(&token);
        match token {
            Token::CharacterTokens(text) => {
                if !foreign {
                    if !self.context.in_template()
                        && self.stack.current_is_html_colgroup()
                        && text.bytes().any(|byte| !is_html_whitespace(byte))
                        && let Some(depth) = self.stack.pop_current_colgroup()
                    {
                        self.pop_frames_to(depth);
                    }
                    self.push_visible_text(&text);
                }
                TokenSinkResult::Continue
            }
            Token::NullCharacterToken => {
                if !foreign {
                    if !self.context.in_template()
                        && let Some(depth) = self.stack.pop_current_colgroup()
                    {
                        self.pop_frames_to(depth);
                    }
                    self.push_visible_text("\u{fffd}");
                }
                TokenSinkResult::Continue
            }
            Token::TagToken(tag) => {
                let in_template = self.context.in_template();
                let is_template = &*tag.name == "template";
                let track_stack = !in_template || is_template;
                let (html, popped_foreign) = if foreign {
                    match self.context.process_foreign_tag_ref(&tag) {
                        ForeignTagAction::Consumed => (false, 0),
                        ForeignTagAction::Breakout { popped_foreign } => (true, popped_foreign),
                        ForeignTagAction::ReprocessInHtml => (true, 0),
                    }
                } else {
                    (true, 0)
                };
                if !in_template && popped_foreign > 0 {
                    let target_depth = self.stack.pop_foreign_breakout(popped_foreign);
                    self.pop_frames_to(target_depth);
                }
                if tag.kind == TagKind::EndTag {
                    if html {
                        self.context.process_html_end_tag(&tag.name);
                        if track_stack {
                            self.end_element(&tag.name, true);
                        }
                    } else if track_stack {
                        self.end_element(&tag.name, false);
                    }
                    TokenSinkResult::Continue
                } else if html {
                    self.process_html_start_tag(tag, track_stack)
                } else {
                    if !self.check_context_depth() {
                        return TokenSinkResult::Continue;
                    }
                    if track_stack {
                        self.begin_element(&tag.name, tag.self_closing, false);
                    }
                    TokenSinkResult::Continue
                }
            }
            Token::CommentToken(_)
            | Token::DoctypeToken(_)
            | Token::EOFToken
            | Token::ParseError(_) => TokenSinkResult::Continue,
        }
    }

    fn process_html_start_tag(&mut self, tag: Tag, track_stack: bool) -> TokenSinkResult<()> {
        let in_template = self.context.in_template();
        let name = tag.name.clone();
        // Scripting-enabled HTML5 model (matching `html_title`); main-content
        // passes use `NoscriptMode::Markup` to match `legible`.
        if let Some(mode) = classify_rawtext_tag(&name, NoscriptMode::RawText) {
            if track_stack {
                self.begin_element(&name, false, true);
                if self.error.is_some() {
                    return TokenSinkResult::Continue;
                }
            }
            self.rawtext = match mode {
                RawTextMode::Script | RawTextMode::Style => RawText::Ignore,
                RawTextMode::Rcdata | RawTextMode::RawText | RawTextMode::Plaintext => {
                    RawText::Capture
                }
            };
            self.rawtext_tracked = track_stack;
            return mode.to_sink_result();
        }
        if &*name == "base"
            && !in_template
            && matches!(self.doc_base, DocBase::Unseen)
            && let Some(href) = attr(&tag, "href")
        {
            let (capped, cut) = cap_field(href);
            if cut {
                self.budget.note_text_truncated();
                self.doc_base = DocBase::Captured(None);
            } else {
                self.doc_base = DocBase::Captured(Some(capped.to_string()));
            }
        } else if &*name == "area" && !in_template {
            self.observe_area(&tag);
        }

        let entered_foreign = self.context.push_html_start_tag(&name, tag.self_closing);
        if !self.check_context_depth() {
            return TokenSinkResult::Continue;
        }
        let stack_html = !entered_foreign;
        let self_closing = tag.self_closing && !stack_html;
        if track_stack {
            let outcome = self.begin_element(&name, self_closing, stack_html);
            if self.error.is_some() {
                return TokenSinkResult::Continue;
            }
            if &*name == "a" && !in_template && outcome.pushed {
                self.open_anchor(&tag, outcome.depth_before_push);
            }
        }
        TokenSinkResult::Continue
    }

    fn tombstone_frame(&mut self, index: usize) -> (usize, Option<usize>, bool) {
        let frame = &mut self.frames[index];
        let was_barrier = std::mem::replace(&mut frame.barrier, false);
        if was_barrier {
            self.barrier_indices.remove(&index);
        }
        (frame.id, frame.anchor.take(), was_barrier)
    }

    fn pop_frames_to(&mut self, target_depth: usize) {
        while self.frames.len() > target_depth {
            let index = self.frames.len() - 1;
            let frame = self.frames.pop().expect("frame mirror tracks the stack");
            if frame.barrier {
                self.barrier_indices.remove(&index);
            }
            if let Some(anchor_index) = frame.anchor {
                let anchor = self.remove_open_anchor(anchor_index);
                self.finalize_anchor(anchor);
            }
            if frame.barrier {
                self.finalize_suspended_for_barrier(frame.id);
            }
        }
    }

    /// Keep the mirrored frame/anchor bookkeeping in step with one start tag
    /// on [`ImplicitCloseStack`], releasing anchors whose frames close or are
    /// removed by the HTML5 anchor rules.
    fn begin_element(
        &mut self,
        name: &LocalName,
        self_closing: bool,
        html: bool,
    ) -> StartTagOutcome {
        let outcome = self.stack.start(name, self_closing, html);
        self.pop_frames_to(outcome.depth_before_push);
        if let Some(removed_index) = outcome.removed_index {
            let (removed_id, removed_anchor, removed_barrier) = self.tombstone_frame(removed_index);
            if removed_barrier {
                self.finalize_suspended_for_barrier(removed_id);
            }
            if let Some(anchor_index) = removed_anchor {
                let barrier_id = self
                    .barrier_indices
                    .range(removed_index..)
                    .next()
                    .map(|&index| self.frames[index].id);
                match barrier_id {
                    Some(barrier_id)
                        if self
                            .open_anchors
                            .get(anchor_index)
                            .is_some_and(|anchor| anchor.barrier_id.is_none()) =>
                    {
                        self.open_anchors[anchor_index].barrier_id = Some(barrier_id);
                    }
                    _ => {
                        let anchor = self.remove_open_anchor(anchor_index);
                        self.finalize_anchor(anchor);
                    }
                }
            }
        }
        debug_assert_eq!(self.frames.len(), outcome.depth_before_push);
        if outcome.pushed {
            if self.stack.physical_depth() > MAX_HTML_LINKS_OPEN_FRAMES {
                if self.error.is_none() {
                    self.error = Some(depth_ceiling_error());
                }
                return outcome;
            }
            let id = self.next_frame_id;
            self.next_frame_id += 1;
            let barrier = if html {
                is_html_scope_barrier(name.as_ref())
            } else {
                is_foreign_scope_tag(name.as_ref())
            };
            let index = self.frames.len();
            if barrier {
                self.barrier_indices.insert(index);
            }
            self.frames.push(FrameSlot {
                id,
                anchor: None,
                barrier,
            });
        }
        outcome
    }

    /// Keep the mirrored frame/anchor bookkeeping in step with one end tag.
    fn end_element(&mut self, name: &LocalName, html: bool) {
        let outcome = self.stack.end(name, html);
        self.pop_frames_to(outcome.depth);
        if let Some(removed_index) = outcome.removed_index {
            let (removed_id, removed_anchor, removed_barrier) = self.tombstone_frame(removed_index);
            if removed_barrier {
                self.finalize_suspended_for_barrier(removed_id);
            }
            if let Some(anchor_index) = removed_anchor {
                let anchor = self.remove_open_anchor(anchor_index);
                self.finalize_anchor(anchor);
            }
        }
    }

    fn remove_open_anchor(&mut self, index: usize) -> OpenAnchor {
        let anchor = self.open_anchors.remove(index);
        if anchor.link.is_some() {
            self.open_link_anchors -= 1;
        }
        if let Some(first) = self.first_open_link_anchor {
            if index == first {
                self.first_open_link_anchor = if self.open_link_anchors == 0 {
                    None
                } else {
                    self.open_anchors[index..]
                        .iter()
                        .position(|anchor| anchor.link.is_some())
                        .map(|offset| index + offset)
                };
            } else if index < first {
                self.first_open_link_anchor = Some(first - 1);
            }
        }
        if index < self.open_anchors.len() {
            for frame in &mut self.frames {
                if let Some(anchor_index) = frame.anchor
                    && anchor_index > index
                {
                    frame.anchor = Some(anchor_index - 1);
                }
            }
        }
        anchor
    }

    fn finalize_suspended_for_barrier(&mut self, barrier_id: usize) {
        while self
            .open_anchors
            .last()
            .is_some_and(|anchor| anchor.barrier_id == Some(barrier_id))
        {
            let index = self.open_anchors.len() - 1;
            let anchor = self.remove_open_anchor(index);
            self.finalize_anchor(anchor);
        }
    }

    fn push_visible_text(&mut self, text: &str) {
        if self.context.in_template() || self.open_link_anchors == 0 {
            return;
        }
        self.shared_text.push_str(text);
        let open_cost = self.earliest_open_link_cost().unwrap_or(0);
        let remaining = self.budget.remaining_text_bytes();
        while open_cost.saturating_add(self.staged_ready_bytes) > remaining {
            if open_cost > remaining || !self.overflow_last_ready_link() {
                self.overflow_open_links();
                break;
            }
        }
    }

    /// A later staged link no longer fits alongside the earliest open link.
    /// Overflow from the back so every earlier ready link still gets its
    /// admission attempt; the front-ordered drain stops at the first omission.
    fn overflow_last_ready_link(&mut self) -> bool {
        let Some(slot_id) = self.ready_slot_ids.pop_last() else {
            return false;
        };
        let index = slot_id - self.next_admit;
        let cost = match self.slots.get(index) {
            Some(LinkSlot::Ready(draft)) => draft.record_text_bytes(self.shared_text.as_str()),
            _ => unreachable!("ready_slot_ids tracks ready slots"),
        };
        self.staged_ready_bytes = self.staged_ready_bytes.saturating_sub(cost);
        self.slots[index] = LinkSlot::Overflow;
        self.capture_disabled = true;
        true
    }

    fn earliest_open_link_cost(&self) -> Option<usize> {
        let index = self.first_open_link_anchor?;
        let link = self.open_anchors.get(index)?.link.as_ref()?;
        let log = self.shared_text.as_str();
        let text_bytes = span_text(log, link.text_start, log.len()).len();
        Some(link.meta.field_text_bytes().saturating_add(text_bytes))
    }

    fn overflow_open_links(&mut self) {
        if let Some(index) = self.first_open_link_anchor
            && let Some(slot_id) = self
                .open_anchors
                .get(index)
                .and_then(|anchor| anchor.link.as_ref())
                .map(|link| link.slot)
            && let Some(offset) = slot_id.checked_sub(self.next_admit)
            && let Some(slot) = self.slots.get_mut(offset)
        {
            *slot = LinkSlot::Overflow;
            self.ready_slot_ids.remove(&slot_id);
        }
        self.open_anchors.clear();
        self.open_link_anchors = 0;
        self.first_open_link_anchor = None;
        for frame in &mut self.frames {
            frame.anchor = None;
        }
        self.capture_disabled = true;
        self.drain_links();
    }

    fn open_anchor(&mut self, tag: &Tag, frame_index: usize) {
        let link = self.begin_anchor_link(tag);
        let anchor_index = self.open_anchors.len();
        if link.is_some() {
            if self.open_link_anchors == 0 {
                self.first_open_link_anchor = Some(anchor_index);
            }
            self.open_link_anchors += 1;
        }
        self.open_anchors.push(OpenAnchor {
            link,
            barrier_id: None,
        });
        self.frames[frame_index].anchor = Some(anchor_index);
    }

    fn begin_anchor_link(&mut self, tag: &Tag) -> Option<OpenLink> {
        let href = attr(tag, "href")?;
        if self.capture_disabled {
            return None;
        }
        if self.slots.len() >= self.budget.remaining_entries() {
            self.budget.note_entries_truncated();
            self.capture_disabled = true;
            return None;
        }
        let (href, href_cut) = cap_field(href);
        let href = href.to_string();
        let (rel, rel_cut) = cap_optional_attr(tag, "rel");
        let (title, title_cut) = cap_optional_attr(tag, "title");
        let slot = self.next_admit + self.slots.len();
        self.slots.push_back(LinkSlot::Pending);
        Some(OpenLink {
            slot,
            meta: AnchorMeta {
                href,
                rel,
                title,
                href_truncated: href_cut,
                field_truncated: href_cut || rel_cut || title_cut,
            },
            text_start: self.shared_text.byte_len(),
        })
    }

    fn finalize_anchor(&mut self, anchor: OpenAnchor) {
        let Some(link) = anchor.link else {
            return;
        };
        if self.drain_halted {
            return;
        }
        let draft = LinkDraft {
            tag: "a",
            text: LinkText::Span {
                start: link.text_start,
                end: self.shared_text.byte_len(),
            },
            href: link.meta.href,
            rel: link.meta.rel,
            title: link.meta.title,
            href_truncated: link.meta.href_truncated,
            field_truncated: link.meta.field_truncated,
        };
        self.staged_ready_bytes = self
            .staged_ready_bytes
            .saturating_add(draft.record_text_bytes(self.shared_text.as_str()));
        if let Some(offset) = link.slot.checked_sub(self.next_admit)
            && let Some(slot) = self.slots.get_mut(offset)
        {
            debug_assert!(matches!(slot, LinkSlot::Pending));
            *slot = LinkSlot::Ready(Box::new(draft));
            self.ready_slot_ids.insert(link.slot);
        }
        self.drain_links();
    }

    fn close_all_open_anchors(&mut self) {
        while !self.open_anchors.is_empty() {
            let index = self.open_anchors.len() - 1;
            let anchor = self.remove_open_anchor(index);
            self.finalize_anchor(anchor);
        }
    }

    fn observe_area(&mut self, tag: &Tag) {
        let Some(href) = attr(tag, "href") else {
            return;
        };
        if self.capture_disabled {
            return;
        }
        if self.slots.len() >= self.budget.remaining_entries() {
            self.budget.note_entries_truncated();
            self.capture_disabled = true;
            return;
        }
        let remaining_text_bytes = self
            .budget
            .remaining_text_bytes()
            .saturating_sub(self.staged_ready_bytes)
            .saturating_sub(self.earliest_open_link_cost().unwrap_or(0));
        match build_area_record(tag, href, remaining_text_bytes) {
            AreaRecord::Record(draft) => {
                let slot_id = self.next_admit + self.slots.len();
                self.staged_ready_bytes = self
                    .staged_ready_bytes
                    .saturating_add(draft.record_text_bytes(""));
                self.slots.push_back(LinkSlot::Ready(Box::new(draft)));
                self.ready_slot_ids.insert(slot_id);
                self.drain_links();
            }
            AreaRecord::Overflow => {
                self.slots.push_back(LinkSlot::Overflow);
                self.capture_disabled = true;
                self.drain_links();
            }
        }
    }

    fn drain_links(&mut self) {
        if self.drain_halted {
            return;
        }
        let Self {
            shared_text,
            slots,
            ready_slot_ids,
            staged_ready_bytes,
            next_admit,
            budget,
            retained,
            capture_disabled,
            drain_halted,
            ..
        } = self;
        let log = shared_text.as_str();
        while let Some(front) = slots.front() {
            match front {
                LinkSlot::Pending => break,
                LinkSlot::Overflow => {
                    budget.note_text_overflow();
                    *capture_disabled = true;
                    *drain_halted = true;
                    break;
                }
                LinkSlot::Ready(draft) => {
                    let cost = draft.record_text_bytes(log);
                    let field_truncated = draft.field_truncated;
                    match budget.admit(cost, field_truncated) {
                        Admission::Admitted => {
                            let Some(LinkSlot::Ready(draft)) = slots.pop_front() else {
                                unreachable!("front was a ready link");
                            };
                            ready_slot_ids.remove(next_admit);
                            *staged_ready_bytes = staged_ready_bytes.saturating_sub(cost);
                            retained.push(draft.into_record(log));
                            *next_admit += 1;
                        }
                        Admission::EntryCapReached | Admission::TextBudgetReached => {
                            *capture_disabled = true;
                            *drain_halted = true;
                            break;
                        }
                    }
                }
            }
        }
        if *drain_halted {
            slots.clear();
            ready_slot_ids.clear();
            *staged_ready_bytes = 0;
        }
    }

    fn stop_when_settled(&self) -> bool {
        self.capture_disabled
            && self.open_anchors.is_empty()
            && !matches!(self.doc_base, DocBase::Unseen)
    }
}

fn build_area_record(tag: &Tag, href: &str, remaining_text_bytes: usize) -> AreaRecord {
    let (href_capped, href_cut) = cap_field(href);
    let href_capped = href_capped.to_string();
    let (rel, rel_cut) = cap_optional_attr(tag, "rel");
    let (title, title_cut) = cap_optional_attr(tag, "title");
    let text = match attr(tag, "alt") {
        Some(alt) => {
            let mut normalizer = HtmlTextNormalizer::with_byte_limit(None, remaining_text_bytes);
            normalizer.push_str(alt);
            if normalizer.byte_overflowed() {
                return AreaRecord::Overflow;
            }
            normalizer.finish().unwrap_or_default()
        }
        None => String::new(),
    };
    let draft = LinkDraft {
        tag: "area",
        text: LinkText::Owned(text),
        href: href_capped,
        rel,
        title,
        href_truncated: href_cut,
        field_truncated: href_cut || rel_cut || title_cut,
    };
    if draft.record_text_bytes("") > remaining_text_bytes {
        AreaRecord::Overflow
    } else {
        AreaRecord::Record(draft)
    }
}

struct LinksTokenSink {
    state: RefCell<LinkScanState>,
    done: Cell<bool>,
}

impl LinksTokenSink {
    fn new(budget: StructureBudget) -> Self {
        Self {
            state: RefCell::new(LinkScanState::new(budget)),
            done: Cell::new(false),
        }
    }

    fn finish(self, caller_base: Option<&Url>) -> Result<HtmlLinksResult, DocumentError> {
        let mut state = self.state.into_inner();
        if let Some(error) = state.error {
            return Err(error);
        }
        state.close_all_open_anchors();
        state.drain_links();
        let LinkScanState {
            doc_base,
            mut budget,
            retained,
            ..
        } = state;

        let base = effective_base(caller_base, &doc_base);
        let base_url = match base.as_ref() {
            Some(url) => {
                let (capped, cut) = cap_field(url.as_str());
                if cut {
                    budget.note_text_truncated();
                }
                Some(capped.to_string())
            }
            None => None,
        };

        let mut links = Vec::with_capacity(retained.len());
        for record in retained {
            let mut resolved_href = None;
            if !record.href_truncated
                && let Some(url) = resolve_link(base.as_ref(), &record.href)
            {
                // A truncated resolved URL is never emitted: keep the raw href
                // intact, report text truncation, and leave resolution None.
                let (capped, cut) = cap_field(url.as_str());
                if cut || capped.len() > budget.remaining_text_bytes() {
                    budget.note_text_truncated();
                } else if budget.charge_text(capped.len(), false) {
                    resolved_href = Some(capped.to_string());
                }
            }
            links.push(HtmlLink {
                tag: record.tag,
                text: record.text,
                href: record.href,
                resolved_href,
                rel: record.rel,
                title: record.title,
            });
        }

        Ok(HtmlLinksResult {
            links,
            base_url,
            entries_truncated: budget.entries_truncated(),
            text_truncated: budget.text_truncated(),
        })
    }
}

impl TokenSink for LinksTokenSink {
    type Handle = ();

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.state.borrow().context.in_foreign_namespace()
    }

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        if self.done.get() {
            return TokenSinkResult::Continue;
        }
        let mut state = self.state.borrow_mut();
        let result = state.process_token(token);
        if state.error.is_some() || state.stop_when_settled() {
            self.done.set(true);
            if state.error.is_some() {
                return TokenSinkResult::Continue;
            }
        }
        result
    }

    fn end(&self) {
        let mut state = self.state.borrow_mut();
        if state.error.is_none() {
            state.close_all_open_anchors();
        }
    }
}

fn has_allowed_scheme(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https" | "mailto" | "tel")
}

/// The effective document base URL: the first in-document `<base href>`
/// resolved against the caller fallback base URL (or parsed as an absolute URL
/// when there is no fallback), falling back to the caller base URL when that
/// fails or is not base-capable. A later `<base>` is never tried.
fn effective_base(caller: Option<&Url>, doc_base: &DocBase) -> Option<Url> {
    if let DocBase::Captured(Some(raw)) = doc_base {
        let candidate = match caller {
            Some(fallback) => fallback.join(raw).ok(),
            None => Url::parse(raw).ok(),
        };
        if let Some(url) = candidate
            && is_base_capable_url(&url)
        {
            return Some(url);
        }
    }
    caller.cloned()
}

fn resolve_link(base: Option<&Url>, href: &str) -> Option<Url> {
    let url = match base {
        Some(base) => base.join(href).ok()?,
        None => Url::parse(href).ok()?,
    };
    has_allowed_scheme(&url).then_some(url)
}

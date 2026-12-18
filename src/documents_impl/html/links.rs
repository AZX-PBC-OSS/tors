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

use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use url::Url;

use super::super::budget::{Admission, StructureBudget, cap_field};
use super::super::types::is_base_capable_url;
use super::super::{
    DocumentError, HtmlLink, HtmlLinksOptions, HtmlLinksResult, MAX_STRUCTURE_ENTRIES,
    MAX_STRUCTURE_TEXT_BYTES,
};
use super::context::{ForeignNs, HtmlContextStack, HtmlTextNormalizer};
use super::stream::{feed_chunk, stream_decoded};
use crate::html_encoding::{HtmlDecoding, html_decoding};

/// Extract clickable HTML links from `bytes` under `options`.
///
/// The pass is streaming (`html/stream.rs`) and zero-DOM: the decoded bytes
/// are fed to one `html5ever` tokenizer in bounded windows, and no tree is
/// built. `options`' caller base URL was validated when the options were
/// constructed; an explicit `max_bytes` binds before the scan runs.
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
    Ok(scan_html_links(
        html_decoding(bytes),
        options.base_url(),
        budget,
    ))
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
}

fn scan_html_links(
    decoding: HtmlDecoding<'_>,
    caller_base: Option<&Url>,
    budget: StructureBudget,
) -> HtmlLinksResult {
    let tokenizer = Tokenizer::new(
        LinksTokenSink::new(budget),
        // The document's one BOM was already stripped by `html_decoding`; each
        // bounded feed is a fresh `BufferQueue`, so leaving tokenizer BOM
        // discard on would drop a U+FEFF landing at a feed boundary.
        TokenizerOpts {
            discard_bom: false,
            ..Default::default()
        },
    );
    stream_decoded(decoding, |chunk| {
        feed_chunk(&tokenizer, chunk);
        !tokenizer.sink.done.get()
    });
    if !tokenizer.sink.done.get() {
        tokenizer.end();
    }
    tokenizer.sink.finish(caller_base)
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
    field_truncated: bool,
}

fn record_text_bytes(record: &LinkRecord) -> usize {
    record
        .text
        .len()
        .saturating_add(record.href.len())
        .saturating_add(record.rel.as_deref().map_or(0, str::len))
        .saturating_add(record.title.as_deref().map_or(0, str::len))
}

/// An `<area>` observed inside an open `<a>`, queued to keep document order
/// and the budget's stop-at-first-omission rule.
enum PendingLink {
    Record(LinkRecord),
    /// The area's normalized text exceeded the remaining text budget; the
    /// entry (and all later ones) will be omitted once the enclosing anchor
    /// has been admitted.
    Overflow,
}

enum AreaRecord {
    Record(LinkRecord),
    Overflow,
}

struct OpenAnchor {
    href: String,
    rel: Option<String>,
    title: Option<String>,
    href_truncated: bool,
    field_truncated: bool,
    text: HtmlTextNormalizer,
    /// Metadata for the anchor and complete costs of its queued areas. The
    /// anchor's normalized text is read separately from the normalizer.
    pending_text_bytes: usize,
    pending: Vec<PendingLink>,
}

struct LinkScanState {
    context: HtmlContextStack,
    rawtext: RawText,
    open_anchor: Option<OpenAnchor>,
    doc_base: DocBase,
    budget: StructureBudget,
    retained: Vec<LinkRecord>,
    capture_disabled: bool,
}

impl LinkScanState {
    fn new(budget: StructureBudget) -> Self {
        Self {
            context: HtmlContextStack::default(),
            rawtext: RawText::None,
            open_anchor: None,
            doc_base: DocBase::Unseen,
            budget,
            retained: Vec::new(),
            capture_disabled: false,
        }
    }

    fn process_token(&mut self, token: Token) -> TokenSinkResult<()> {
        if self.rawtext != RawText::None {
            match token {
                Token::CharacterTokens(text) => {
                    if self.rawtext == RawText::Capture {
                        self.push_anchor_text(&text);
                    }
                }
                Token::NullCharacterToken => {
                    if self.rawtext == RawText::Capture {
                        self.push_anchor_text("\u{fffd}");
                    }
                }
                Token::TagToken(Tag {
                    kind: TagKind::EndTag,
                    ..
                }) => {
                    self.rawtext = RawText::None;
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
                    self.push_anchor_text(&text);
                }
                TokenSinkResult::Continue
            }
            Token::NullCharacterToken => {
                if !foreign {
                    self.push_anchor_text("\u{fffd}");
                }
                TokenSinkResult::Continue
            }
            Token::TagToken(tag) => {
                let html_tag = if foreign {
                    self.context.process_foreign_tag(tag)
                } else {
                    Some(tag)
                };
                match html_tag {
                    Some(tag) => self.process_html_tag(tag),
                    None => TokenSinkResult::Continue,
                }
            }
            Token::CommentToken(_)
            | Token::DoctypeToken(_)
            | Token::EOFToken
            | Token::ParseError(_) => TokenSinkResult::Continue,
        }
    }

    fn process_html_tag(&mut self, tag: Tag) -> TokenSinkResult<()> {
        if tag.kind == TagKind::EndTag {
            match &*tag.name {
                "template" => self.context.process_html_end_tag(&tag.name),
                "a" => {
                    if !self.context.in_template() {
                        self.close_open_anchor();
                    }
                    self.context.process_html_end_tag(&tag.name);
                }
                _ => self.context.process_html_end_tag(&tag.name),
            }
            return TokenSinkResult::Continue;
        }

        let in_template = self.context.in_template();
        let name = tag.name.clone();
        match &*name {
            "template" => {
                self.context.push_template();
                return TokenSinkResult::Continue;
            }
            "svg" | "math" => {
                if !tag.self_closing {
                    let ns = if &*name == "svg" {
                        ForeignNs::Svg
                    } else {
                        ForeignNs::MathMl
                    };
                    self.context.push_foreign_root(ns, name);
                }
                return TokenSinkResult::Continue;
            }
            "script" => {
                self.rawtext = RawText::Ignore;
                return TokenSinkResult::RawData(RawKind::ScriptData);
            }
            "style" => {
                self.rawtext = RawText::Ignore;
                return TokenSinkResult::RawData(RawKind::Rawtext);
            }
            "title" | "textarea" => {
                self.rawtext = RawText::Capture;
                return TokenSinkResult::RawData(RawKind::Rcdata);
            }
            "xmp" | "iframe" | "noembed" | "noframes" | "noscript" => {
                self.rawtext = RawText::Capture;
                return TokenSinkResult::RawData(RawKind::Rawtext);
            }
            "plaintext" => {
                self.rawtext = RawText::Capture;
                return TokenSinkResult::Plaintext;
            }
            "base" => {
                if !in_template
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
                }
                self.context.push_html_element_if_in_foreign(tag.name);
                return TokenSinkResult::Continue;
            }
            "a" => {
                if !in_template {
                    self.observe_anchor(&tag);
                }
                self.context.push_html_element_if_in_foreign(tag.name);
                return TokenSinkResult::Continue;
            }
            "area" => {
                if !in_template {
                    self.observe_area(&tag);
                }
                self.context.push_html_element_if_in_foreign(tag.name);
                return TokenSinkResult::Continue;
            }
            _ => {}
        }
        self.context.push_html_element_if_in_foreign(tag.name);
        TokenSinkResult::Continue
    }

    fn push_anchor_text(&mut self, text: &str) {
        if self.context.in_template() {
            return;
        }
        let remaining_text = self.budget.remaining_text_bytes();
        let overflow = match self.open_anchor.as_mut() {
            Some(anchor) => {
                anchor.text.push_str(text);
                anchor.text.byte_overflowed()
                    || anchor
                        .text
                        .byte_len()
                        .saturating_add(anchor.pending_text_bytes)
                        > remaining_text
            }
            None => false,
        };
        if overflow {
            self.open_anchor = None;
            self.budget.note_text_overflow();
            self.capture_disabled = true;
        }
    }

    fn observe_anchor(&mut self, tag: &Tag) {
        // HTML5 in-body rules implicitly close an open `<a>` before opening
        // another, whether or not the new element carries an `href`.
        self.close_open_anchor();
        let Some(href) = attr(tag, "href") else {
            return;
        };
        if self.capture_disabled {
            return;
        }
        if self.budget.remaining_entries() == 0 {
            self.budget.note_entries_truncated();
            self.capture_disabled = true;
            return;
        }
        let (href, href_cut) = cap_field(href);
        let href = href.to_string();
        let (rel, rel_cut) = cap_optional_attr(tag, "rel");
        let (title, title_cut) = cap_optional_attr(tag, "title");
        let pending_text_bytes = href
            .len()
            .saturating_add(rel.as_deref().map_or(0, str::len))
            .saturating_add(title.as_deref().map_or(0, str::len));
        let byte_limit = self
            .budget
            .remaining_text_bytes()
            .saturating_sub(pending_text_bytes);
        self.open_anchor = Some(OpenAnchor {
            href,
            rel,
            title,
            href_truncated: href_cut,
            field_truncated: href_cut || rel_cut || title_cut,
            text: HtmlTextNormalizer::with_byte_limit(None, byte_limit),
            pending_text_bytes,
            pending: Vec::new(),
        });
    }

    fn observe_area(&mut self, tag: &Tag) {
        let Some(href) = attr(tag, "href") else {
            return;
        };
        if self.capture_disabled {
            return;
        }
        let pending_slots = match self.open_anchor.as_ref() {
            Some(anchor) => 1 + anchor.pending.len(),
            None => 0,
        };
        if pending_slots >= self.budget.remaining_entries() {
            self.budget.note_entries_truncated();
            self.capture_disabled = true;
            return;
        }
        let staged_text = self.open_anchor.as_ref().map_or(0, |anchor| {
            anchor
                .pending_text_bytes
                .saturating_add(anchor.text.byte_len())
        });
        let remaining_text = self
            .budget
            .remaining_text_bytes()
            .saturating_sub(staged_text);
        match build_area_record(tag, href, remaining_text) {
            AreaRecord::Record(record) => {
                if let Some(anchor) = self.open_anchor.as_mut() {
                    anchor.pending_text_bytes = anchor
                        .pending_text_bytes
                        .saturating_add(record_text_bytes(&record));
                    anchor.pending.push(PendingLink::Record(record));
                } else {
                    self.admit_record(record);
                }
            }
            AreaRecord::Overflow => {
                if let Some(anchor) = self.open_anchor.as_mut() {
                    anchor.pending.push(PendingLink::Overflow);
                } else {
                    self.budget.note_text_overflow();
                }
                self.capture_disabled = true;
            }
        }
    }

    fn admit_record(&mut self, record: LinkRecord) -> bool {
        match self
            .budget
            .admit(record_text_bytes(&record), record.field_truncated)
        {
            Admission::Admitted => {
                self.retained.push(record);
                true
            }
            Admission::EntryCapReached | Admission::TextBudgetReached => {
                self.capture_disabled = true;
                false
            }
        }
    }

    fn close_open_anchor(&mut self) {
        let Some(anchor) = self.open_anchor.take() else {
            return;
        };
        if anchor.text.byte_overflowed() {
            self.budget.note_text_overflow();
            self.capture_disabled = true;
            return;
        }
        let record = LinkRecord {
            tag: "a",
            text: anchor.text.finish().unwrap_or_default(),
            href: anchor.href,
            rel: anchor.rel,
            title: anchor.title,
            href_truncated: anchor.href_truncated,
            field_truncated: anchor.field_truncated,
        };
        if !self.admit_record(record) {
            return;
        }
        for pending in anchor.pending {
            match pending {
                PendingLink::Record(record) => {
                    if !self.admit_record(record) {
                        return;
                    }
                }
                PendingLink::Overflow => {
                    self.budget.note_text_overflow();
                    self.capture_disabled = true;
                    return;
                }
            }
        }
    }

    fn stop_when_settled(&self) -> bool {
        self.capture_disabled
            && self.open_anchor.is_none()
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
    let record = LinkRecord {
        tag: "area",
        text,
        href: href_capped,
        rel,
        title,
        href_truncated: href_cut,
        field_truncated: href_cut || rel_cut || title_cut,
    };
    if record_text_bytes(&record) > remaining_text_bytes {
        AreaRecord::Overflow
    } else {
        AreaRecord::Record(record)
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

    fn finish(self, caller_base: Option<&Url>) -> HtmlLinksResult {
        let mut state = self.state.into_inner();
        state.close_open_anchor();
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

        HtmlLinksResult {
            links,
            base_url,
            entries_truncated: budget.entries_truncated(),
            text_truncated: budget.text_truncated(),
        }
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
        if state.stop_when_settled() {
            self.done.set(true);
        }
        result
    }

    fn end(&self) {
        self.state.borrow_mut().close_open_anchor();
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

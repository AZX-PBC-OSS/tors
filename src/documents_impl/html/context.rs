//! Shared HTML5 tree-context tracking and text normalization for the
//! zero-DOM HTML passes: foreign-namespace and integration-point state, the
//! `<template>` barrier, the void-element table, and the common text cleaner.

use std::collections::HashMap;

use html5ever::LocalName;
use html5ever::tokenizer::{Tag, TagKind, Token};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ForeignNs {
    Svg,
    MathMl,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IntegrationPoint {
    None,
    SvgHtml,
    MathMlText,
    MathMlHtmlXml,
    MathMlOtherXml,
}

enum HtmlContextFrame {
    HtmlTemplate,
    Foreign {
        ns: ForeignNs,
        name: LocalName,
        integration: IntegrationPoint,
    },
    HtmlInForeign(LocalName),
}

/// Shared O(1)-indexed HTML5 foreign-content, integration-point, and
/// `<template>` context stack used by every zero-DOM HTML pass so their
/// namespace/integration tracking cannot diverge.
#[derive(Default)]
pub(super) struct HtmlContextStack {
    stack: Vec<HtmlContextFrame>,
    template_indices: Vec<usize>,
    html_indices: Vec<usize>,
    special_html_indices: Vec<usize>,
    foreign_indices: Vec<usize>,
    foreign_positions: HashMap<LocalName, Vec<usize>>,
    html_in_foreign_positions: HashMap<LocalName, Vec<usize>>,
}

fn is_mathml_html_annotation_xml(tag: &Tag) -> bool {
    tag.attrs
        .iter()
        .find(|attr| attr.name.ns.is_empty() && &*attr.name.local == "encoding")
        .is_some_and(|attr| {
            attr.value.eq_ignore_ascii_case("text/html")
                || attr.value.eq_ignore_ascii_case("application/xhtml+xml")
        })
}

fn foreign_integration_point(ns: ForeignNs, tag: &Tag) -> IntegrationPoint {
    match ns {
        ForeignNs::Svg => match &*tag.name {
            "foreignobject" | "desc" | "title" => IntegrationPoint::SvgHtml,
            _ => IntegrationPoint::None,
        },
        ForeignNs::MathMl => match &*tag.name {
            "mi" | "mo" | "mn" | "ms" | "mtext" => IntegrationPoint::MathMlText,
            "annotation-xml" => {
                if is_mathml_html_annotation_xml(tag) {
                    IntegrationPoint::MathMlHtmlXml
                } else {
                    IntegrationPoint::MathMlOtherXml
                }
            }
            _ => IntegrationPoint::None,
        },
    }
}

fn is_foreign_breakout_start_tag(tag: &Tag) -> bool {
    matches!(
        &*tag.name,
        "b" | "big"
            | "blockquote"
            | "body"
            | "br"
            | "center"
            | "code"
            | "dd"
            | "div"
            | "dl"
            | "dt"
            | "em"
            | "embed"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "head"
            | "hr"
            | "i"
            | "img"
            | "li"
            | "listing"
            | "menu"
            | "meta"
            | "nobr"
            | "ol"
            | "p"
            | "pre"
            | "ruby"
            | "s"
            | "small"
            | "span"
            | "strong"
            | "strike"
            | "sub"
            | "sup"
            | "table"
            | "tt"
            | "u"
            | "ul"
            | "var"
    ) || (&*tag.name == "font"
        && tag.attrs.iter().any(|attr| {
            attr.name.ns.is_empty() && matches!(&*attr.name.local, "color" | "face" | "size")
        }))
}

fn is_html_void_tag(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "basefont"
            | "bgsound"
            | "br"
            | "col"
            | "embed"
            | "frame"
            | "hr"
            | "img"
            | "input"
            | "keygen"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

/// HTML elements in the WHATWG special category. A generic in-body end tag
/// stops at one of these instead of closing an ordinary ancestor above it.
fn is_html_special_tag(name: &str) -> bool {
    matches!(
        name,
        "address"
            | "applet"
            | "area"
            | "article"
            | "aside"
            | "base"
            | "basefont"
            | "bgsound"
            | "blockquote"
            | "body"
            | "br"
            | "button"
            | "caption"
            | "center"
            | "col"
            | "colgroup"
            | "dd"
            | "details"
            | "dir"
            | "div"
            | "dl"
            | "dt"
            | "embed"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "frame"
            | "frameset"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "head"
            | "header"
            | "hgroup"
            | "hr"
            | "html"
            | "iframe"
            | "img"
            | "input"
            | "keygen"
            | "li"
            | "link"
            | "listing"
            | "main"
            | "marquee"
            | "menu"
            | "meta"
            | "nav"
            | "noembed"
            | "noframes"
            | "noscript"
            | "object"
            | "ol"
            | "p"
            | "param"
            | "plaintext"
            | "pre"
            | "script"
            | "search"
            | "section"
            | "select"
            | "source"
            | "style"
            | "summary"
            | "table"
            | "tbody"
            | "td"
            | "template"
            | "textarea"
            | "tfoot"
            | "th"
            | "thead"
            | "title"
            | "tr"
            | "track"
            | "ul"
            | "wbr"
            | "xmp"
    )
}

/// Whether an end tag uses the generic in-body algorithm rather than one of
/// the element-specific scope, adoption-agency, or formatting rules.
fn is_generic_html_end_tag(name: &str) -> bool {
    !matches!(
        name,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "button"
            | "center"
            | "details"
            | "dialog"
            | "dir"
            | "div"
            | "dl"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "header"
            | "hgroup"
            | "listing"
            | "main"
            | "menu"
            | "nav"
            | "ol"
            | "pre"
            | "search"
            | "section"
            | "select"
            | "summary"
            | "ul"
            | "form"
            | "p"
            | "li"
            | "dd"
            | "dt"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "a"
            | "b"
            | "big"
            | "code"
            | "em"
            | "font"
            | "i"
            | "nobr"
            | "s"
            | "small"
            | "strike"
            | "strong"
            | "tt"
            | "u"
            | "applet"
            | "marquee"
            | "object"
            | "br"
            | "body"
            | "html"
            | "table"
            | "frameset"
    )
}

/// Start tags that do not push an element under the in-body rules. The table
/// elements are ignored there; `html` and `body` only merge attributes into
/// their existing elements.
fn html_start_tag_pushes_no_element_in_body(name: &str) -> bool {
    matches!(
        name,
        "html"
            | "body"
            | "caption"
            | "col"
            | "colgroup"
            | "frame"
            | "head"
            | "tbody"
            | "td"
            | "tfoot"
            | "th"
            | "thead"
            | "tr"
    )
}

impl HtmlContextStack {
    pub(super) fn in_foreign_namespace(&self) -> bool {
        matches!(self.stack.last(), Some(HtmlContextFrame::Foreign { .. }))
    }

    pub(super) fn in_template(&self) -> bool {
        !self.template_indices.is_empty()
    }

    fn push_frame(&mut self, frame: HtmlContextFrame) {
        let idx = self.stack.len();
        match &frame {
            HtmlContextFrame::HtmlTemplate => {
                self.template_indices.push(idx);
                self.html_indices.push(idx);
            }
            HtmlContextFrame::Foreign { name, .. } => {
                self.foreign_indices.push(idx);
                self.foreign_positions
                    .entry(name.clone())
                    .or_default()
                    .push(idx);
            }
            HtmlContextFrame::HtmlInForeign(name) => {
                self.html_indices.push(idx);
                if is_html_special_tag(name) {
                    self.special_html_indices.push(idx);
                }
                self.html_in_foreign_positions
                    .entry(name.clone())
                    .or_default()
                    .push(idx);
            }
        }
        self.stack.push(frame);
    }

    fn pop_frame(&mut self) {
        let Some(frame) = self.stack.pop() else {
            return;
        };
        match frame {
            HtmlContextFrame::HtmlTemplate => {
                self.template_indices.pop();
                self.html_indices.pop();
            }
            HtmlContextFrame::Foreign { name, .. } => {
                self.foreign_indices.pop();
                if let Some(positions) = self.foreign_positions.get_mut(&name) {
                    positions.pop();
                    if positions.is_empty() {
                        self.foreign_positions.remove(&name);
                    }
                }
            }
            HtmlContextFrame::HtmlInForeign(name) => {
                self.html_indices.pop();
                if is_html_special_tag(&name) {
                    self.special_html_indices.pop();
                }
                if let Some(positions) = self.html_in_foreign_positions.get_mut(&name) {
                    positions.pop();
                    if positions.is_empty() {
                        self.html_in_foreign_positions.remove(&name);
                    }
                }
            }
        }
    }

    fn pop_to(&mut self, len: usize) {
        while self.stack.len() > len {
            self.pop_frame();
        }
    }

    pub(super) fn push_template(&mut self) {
        self.push_frame(HtmlContextFrame::HtmlTemplate);
    }

    pub(super) fn push_foreign_root(&mut self, ns: ForeignNs, name: LocalName) {
        self.push_frame(HtmlContextFrame::Foreign {
            ns,
            name,
            integration: IntegrationPoint::None,
        });
    }

    pub(super) fn push_html_element_if_in_foreign(&mut self, name: LocalName) {
        if !self.foreign_indices.is_empty()
            && !is_html_void_tag(&name)
            && !html_start_tag_pushes_no_element_in_body(&name)
        {
            self.push_frame(HtmlContextFrame::HtmlInForeign(name));
        }
    }

    pub(super) fn is_foreign_token(&self, token: &Token) -> bool {
        let Some(HtmlContextFrame::Foreign { integration, .. }) = self.stack.last() else {
            return false;
        };
        match integration {
            IntegrationPoint::None => true,
            IntegrationPoint::SvgHtml | IntegrationPoint::MathMlHtmlXml => !matches!(
                token,
                Token::CharacterTokens(_)
                    | Token::NullCharacterToken
                    | Token::TagToken(Tag {
                        kind: TagKind::StartTag,
                        ..
                    })
            ),
            IntegrationPoint::MathMlText => match token {
                Token::CharacterTokens(_) | Token::NullCharacterToken => false,
                Token::TagToken(Tag {
                    kind: TagKind::StartTag,
                    name,
                    ..
                }) => matches!(&**name, "mglyph" | "malignmark"),
                _ => true,
            },
            IntegrationPoint::MathMlOtherXml => !matches!(
                token,
                Token::TagToken(Tag {
                    kind: TagKind::StartTag,
                    name,
                    ..
                }) if &**name == "svg"
            ),
        }
    }

    fn breakout_foreign(&mut self) {
        while matches!(
            self.stack.last(),
            Some(HtmlContextFrame::Foreign {
                integration: IntegrationPoint::None | IntegrationPoint::MathMlOtherXml,
                ..
            })
        ) {
            self.pop_frame();
        }
    }

    /// Process a tag when [`Self::is_foreign_token`] returned `true`.
    /// Returns `None` if consumed in foreign content, or `Some(tag)` when HTML5
    /// rules break out of foreign content or reprocess the tag in HTML.
    pub(super) fn process_foreign_tag(&mut self, tag: Tag) -> Option<Tag> {
        if tag.kind == TagKind::StartTag {
            if is_foreign_breakout_start_tag(&tag) {
                self.breakout_foreign();
                return Some(tag);
            }
            if !tag.self_closing
                && let Some(&HtmlContextFrame::Foreign { ns, .. }) = self.stack.last()
            {
                let integration = foreign_integration_point(ns, &tag);
                self.push_frame(HtmlContextFrame::Foreign {
                    ns,
                    name: tag.name,
                    integration,
                });
            }
            return None;
        }

        if matches!(&*tag.name, "br" | "p") {
            self.breakout_foreign();
            return Some(tag);
        }

        let top_html = self.html_indices.last().copied();
        if let Some(idx) = self
            .foreign_positions
            .get(&tag.name)
            .and_then(|v| v.last())
            .copied()
            && top_html.is_none_or(|h| idx > h)
        {
            self.pop_to(idx);
            return None;
        }
        // Unmatched foreign end tag: walk reached an HTML element (either an
        // explicit frame or the implicit document `body`), so reprocess in HTML.
        Some(tag)
    }

    pub(super) fn process_html_end_tag(&mut self, name: &LocalName) {
        if &**name == "template" {
            if let Some(&idx) = self.template_indices.last() {
                self.pop_to(idx);
            }
            return;
        }
        if !self.foreign_indices.is_empty() {
            let barrier = self
                .foreign_indices
                .last()
                .copied()
                .into_iter()
                .chain(self.template_indices.last().copied())
                .max();
            if let Some(idx) = self
                .html_in_foreign_positions
                .get(name)
                .and_then(|v| v.last())
                .copied()
                && barrier.is_none_or(|b| idx > b)
            {
                if is_generic_html_end_tag(name)
                    && self
                        .special_html_indices
                        .last()
                        .is_some_and(|&special_idx| special_idx > idx)
                {
                    return;
                }
                self.pop_to(idx);
            }
        }
    }
}

/// Streaming form of [`normalize_html_text`]: appends entity-decoded text in
/// bounded chunks and applies the same sanitization, whitespace collapse,
/// trimming, and scalar ceiling, so a caller can stop appending once a byte
/// allowance is spent without first materializing the raw text.
pub(super) struct HtmlTextNormalizer {
    out: String,
    emitted: usize,
    pending_space: bool,
    limit: usize,
    byte_limit: usize,
    byte_overflow: bool,
}

impl HtmlTextNormalizer {
    /// A normalizer bounded by `max_chars` Unicode scalar values and no byte
    /// ceiling.
    pub(super) fn new(max_chars: Option<usize>) -> Self {
        Self::with_byte_limit(max_chars, usize::MAX)
    }

    /// A normalizer bounded by `max_chars` scalar values and `max_bytes` UTF-8
    /// bytes. Once the emitted output would exceed `max_bytes`, the normalizer
    /// stops appending and reports [`Self::byte_overflowed`].
    pub(super) fn with_byte_limit(max_chars: Option<usize>, max_bytes: usize) -> Self {
        Self {
            out: String::new(),
            emitted: 0,
            pending_space: false,
            limit: max_chars.unwrap_or(usize::MAX),
            byte_limit: max_bytes,
            byte_overflow: false,
        }
    }

    pub(super) fn push_str(&mut self, text: &str) {
        if self.byte_overflow || self.emitted >= self.limit {
            return;
        }
        for ch in text.chars() {
            let ch = if ch.is_ascii_control() { ' ' } else { ch };
            if ch.is_whitespace() {
                self.pending_space = self.emitted > 0;
                continue;
            }
            let needed = usize::from(self.pending_space) + 1;
            if self.emitted + needed > self.limit {
                break;
            }
            let byte_needed = usize::from(self.pending_space) + ch.len_utf8();
            if self.out.len() + byte_needed > self.byte_limit {
                self.byte_overflow = true;
                return;
            }
            if self.pending_space {
                self.out.push(' ');
                self.emitted += 1;
                self.pending_space = false;
            }
            self.out.push(ch);
            self.emitted += 1;
        }
    }

    /// The normalized UTF-8 bytes emitted so far.
    pub(super) fn byte_len(&self) -> usize {
        self.out.len()
    }

    /// Whether appending stopped because the output would exceed the byte
    /// ceiling.
    pub(super) fn byte_overflowed(&self) -> bool {
        self.byte_overflow
    }

    /// The normalized text, or `None` when nothing but whitespace/controls was
    /// present.
    pub(super) fn finish(self) -> Option<String> {
        (!self.out.is_empty()).then_some(self.out)
    }
}

/// Normalize an HTML text value for a database column or link anchor: C0
/// controls and DEL replaced with spaces (PostgreSQL cannot store a NUL, and a
/// control character in a title is noise, not identity), Unicode whitespace
/// collapsed to single spaces and trimmed, then truncated at `max_chars`
/// Unicode scalar values. `None` when nothing but whitespace/controls was left.
///
/// The text arrives entity-decoded exactly once: a second decode would turn
/// the literal `&amp;amp;` into `&`.
pub(super) fn normalize_html_text(text: &str, max_chars: Option<usize>) -> Option<String> {
    let mut normalizer = HtmlTextNormalizer::new(max_chars);
    normalizer.push_str(text);
    normalizer.finish()
}

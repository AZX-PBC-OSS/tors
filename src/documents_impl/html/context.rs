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
        if !self.foreign_indices.is_empty() && !is_html_void_tag(&name) {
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
                integration: IntegrationPoint::None
                    | IntegrationPoint::MathMlHtmlXml
                    | IntegrationPoint::MathMlOtherXml,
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
                self.pop_to(idx);
            }
        }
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
    let limit = max_chars.unwrap_or(usize::MAX);
    // A codepoint is at most four UTF-8 bytes, so this reserves the whole
    // output without ever allocating past the caller's budget.
    let mut out = String::with_capacity(text.len().min(limit.saturating_mul(4)));
    let mut emitted = 0usize;
    let mut pending_space = false;
    for ch in text.chars() {
        let ch = if ch.is_ascii_control() { ' ' } else { ch };
        if ch.is_whitespace() {
            pending_space = emitted > 0;
            continue;
        }
        let needed = usize::from(pending_space) + 1;
        if emitted + needed > limit {
            break;
        }
        if pending_space {
            out.push(' ');
            emitted += 1;
            pending_space = false;
        }
        out.push(ch);
        emitted += 1;
    }
    (!out.is_empty()).then_some(out)
}

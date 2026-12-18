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

/// One open element on [`ImplicitCloseStack`].
struct ImplicitCloseFrame {
    name: LocalName,
    /// Whether this element contributes to the `blockquote`/`ul`/`ol`
    /// Markdown prefix nesting depth.
    prefix: bool,
}

/// The result of starting one element on [`ImplicitCloseStack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StartTagOutcome {
    /// Stack depth after implicit closes and before this element is pushed.
    pub(super) depth_before_push: usize,
    /// Whether the element itself remains open on the stack.
    pub(super) pushed: bool,
    /// An outer anchor removed below a preserved special furthest block.
    pub(super) removed_index: Option<usize>,
}

/// The result of ending one element on [`ImplicitCloseStack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EndTagOutcome {
    pub(super) depth: usize,
    /// The matching frame's index before any stack mutation.
    pub(super) matched_index: Option<usize>,
    /// A formatting frame removed below a preserved special furthest block.
    pub(super) removed_index: Option<usize>,
}

/// The compact HTML5 in-body element stack shared by the main-content
/// preflight and the pre-`legible` `exclude_tags` filter.
///
/// It tracks only what those two streaming passes need: the current element
/// nesting depth, the active `blockquote`/`ul`/`ol` Markdown prefix depth for
/// the preflight amplification guard, and the HTML5 implicit-close rules for
/// omitted end tags (`p` on block starts, list items, definition items, ruby
/// annotations, table rows/cells/sections, options/optgroups, headings, and
/// nested anchors). Void and self-closing elements never push a frame.
#[derive(Default)]
pub(super) struct ImplicitCloseStack {
    frames: Vec<ImplicitCloseFrame>,
    prefix_depth: usize,
}

/// Start tags the HTML5 in-body rules treat as closing an open `p`.
fn closes_paragraph(name: &str) -> bool {
    matches!(
        name,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "center"
            | "details"
            | "dialog"
            | "dir"
            | "div"
            | "dl"
            | "dt"
            | "dd"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "header"
            | "hgroup"
            | "hr"
            | "li"
            | "listing"
            | "main"
            | "menu"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "search"
            | "section"
            | "summary"
            | "table"
            | "ul"
            | "xmp"
            | "plaintext"
    )
}

fn is_heading(name: &str) -> bool {
    matches!(name, "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
}

fn is_table_section(name: &str) -> bool {
    matches!(name, "thead" | "tbody" | "tfoot")
}

impl ImplicitCloseStack {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn depth(&self) -> usize {
        self.frames.len()
    }

    pub(super) fn prefix_depth(&self) -> usize {
        self.prefix_depth
    }

    fn pop_one(&mut self) -> Option<ImplicitCloseFrame> {
        let frame = self.frames.pop()?;
        if frame.prefix {
            self.prefix_depth -= 1;
        }
        Some(frame)
    }

    fn pop_through_index(&mut self, index: usize) {
        while self.frames.len() > index {
            self.pop_one();
        }
    }

    fn remove_index(&mut self, index: usize) {
        let frame = self.frames.remove(index);
        if frame.prefix {
            self.prefix_depth -= 1;
        }
    }

    /// Pop through the nearest matching element that occurs before any of
    /// `boundaries` scanning from the current innermost element outward.
    fn close_nearest_before(&mut self, matches_open: impl Fn(&str) -> bool, boundaries: &[&str]) {
        let mut found = None;
        for (index, frame) in self.frames.iter().enumerate().rev() {
            let name = frame.name.as_ref();
            if matches_open(name) {
                found = Some(index);
                break;
            }
            if boundaries.contains(&name) {
                break;
            }
        }
        if let Some(index) = found {
            self.pop_through_index(index);
        }
    }

    fn pop_current_if(&mut self, matches_open: impl Fn(&str) -> bool) {
        if self
            .frames
            .last()
            .is_some_and(|frame| matches_open(&frame.name))
        {
            self.pop_one();
        }
    }

    /// Close an item without crossing the HTML5 special elements that
    /// terminate its start-tag scan. `scannable_special` names the exceptions
    /// the algorithm permits it to scan through.
    fn close_before_special(
        &mut self,
        matches_open: impl Fn(&str) -> bool,
        scannable_special: &[&str],
    ) {
        let mut found = None;
        for (index, frame) in self.frames.iter().enumerate().rev() {
            let name = frame.name.as_ref();
            if matches_open(name) {
                found = Some(index);
                break;
            }
            if is_html_special_tag(name) && !scannable_special.contains(&name) {
                break;
            }
        }
        if let Some(index) = found {
            self.pop_through_index(index);
        }
    }

    fn pop_implied_end_tags(&mut self) {
        while self.frames.last().is_some_and(|frame| {
            matches!(
                frame.name.as_ref(),
                "dd" | "dt" | "li" | "optgroup" | "option" | "p" | "rb" | "rp" | "rt" | "rtc"
            )
        }) {
            self.pop_one();
        }
    }

    /// Run the compact adoption-agency stack operation for a formatting end
    /// tag or a nested anchor start. Returns the matched frame and, when a
    /// special furthest block stays open, the middle frame removed.
    fn close_adoption_agency(&mut self, name: &LocalName) -> (Option<usize>, Option<usize>) {
        let mut special_above = false;
        let mut matched = None;
        for (index, frame) in self.frames.iter().enumerate().rev() {
            if &frame.name == name {
                matched = Some((index, special_above));
                break;
            }
            if is_html_special_tag(&frame.name) {
                special_above = true;
            }
        }
        let mut removed_index = None;
        if let Some((index, above_special)) = matched {
            if above_special {
                self.remove_index(index);
                removed_index = Some(index);
            } else {
                self.pop_through_index(index);
            }
        }
        (matched.map(|(index, _)| index), removed_index)
    }

    fn close_implied_for_start(&mut self, name: &str) {
        if closes_paragraph(name) {
            self.close_nearest_before(
                |open| open == "p",
                &["table", "td", "th", "button", "template"],
            );
        }
        match name {
            "li" => self.close_before_special(|open| open == "li", &["address", "div", "p"]),
            "dt" | "dd" => {
                self.close_before_special(
                    |open| matches!(open, "dt" | "dd"),
                    &["address", "div", "p"],
                );
            }
            "rt" | "rp" => self.pop_implied_end_tags(),
            "option" => self.pop_current_if(|open| open == "option"),
            "optgroup" => {
                self.pop_current_if(|open| open == "option");
                self.pop_current_if(|open| open == "optgroup");
            }
            "tr" => {
                self.close_nearest_before(|open| open == "tr", &["table", "template"]);
            }
            "td" | "th" => {
                self.close_nearest_before(
                    |open| matches!(open, "td" | "th"),
                    &["tr", "table", "template"],
                );
            }
            "thead" | "tbody" | "tfoot" => {
                self.close_nearest_before(is_table_section, &["table", "template"]);
            }
            _ if is_heading(name) => self.pop_current_if(is_heading),
            _ => {}
        }
    }

    /// Apply the implicit-close rules for starting `name` and push the new
    /// element unless it is a void HTML element or self-closing.
    pub(super) fn start(
        &mut self,
        name: &LocalName,
        self_closing: bool,
        html_namespace: bool,
    ) -> StartTagOutcome {
        let removed_index = if html_namespace && name == "a" {
            self.close_adoption_agency(name).1
        } else {
            if html_namespace {
                self.close_implied_for_start(name.as_ref());
            }
            None
        };
        let depth_before_push = self.frames.len();
        let pushed = !self_closing && !(html_namespace && is_html_void_tag(name));
        if pushed {
            let prefix = html_namespace && matches!(name.as_ref(), "blockquote" | "ul" | "ol");
            if prefix {
                self.prefix_depth += 1;
            }
            self.frames.push(ImplicitCloseFrame {
                name: name.clone(),
                prefix,
            });
        }
        StartTagOutcome {
            depth_before_push,
            pushed,
            removed_index,
        }
    }

    /// Apply an end tag. Generic HTML end tags stop at a special element.
    /// Adoption-agency end tags remove their formatting element below a
    /// special furthest block while leaving that block open.
    pub(super) fn end(&mut self, name: &LocalName, html_namespace: bool) -> EndTagOutcome {
        if html_namespace && is_adoption_agency_end_tag(name) {
            let (matched_index, removed_index) = self.close_adoption_agency(name);
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index,
            };
        }

        let generic = html_namespace && is_generic_html_end_tag(name);
        let mut matched_index = None;
        for (index, frame) in self.frames.iter().enumerate().rev() {
            if &frame.name == name {
                matched_index = Some(index);
                break;
            }
            if generic && is_html_special_tag(&frame.name) {
                break;
            }
        }
        if let Some(index) = matched_index {
            self.pop_through_index(index);
        }
        EndTagOutcome {
            depth: self.frames.len(),
            matched_index,
            removed_index: None,
        }
    }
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

/// Formatting end tags whose adoption-agency algorithm preserves a special
/// furthest block instead of simply popping the formatting element through it.
fn is_adoption_agency_end_tag(name: &str) -> bool {
    matches!(
        name,
        "a" | "b"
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

    /// Whether a tag token would be processed under foreign content rules,
    /// avoiding a token clone for callers that already hold the `Tag`.
    pub(super) fn is_foreign_tag(&self, tag: &Tag) -> bool {
        let Some(HtmlContextFrame::Foreign { integration, .. }) = self.stack.last() else {
            return false;
        };
        match integration {
            IntegrationPoint::None => true,
            IntegrationPoint::SvgHtml | IntegrationPoint::MathMlHtmlXml => {
                !matches!(tag.kind, TagKind::StartTag)
            }
            IntegrationPoint::MathMlText => {
                if matches!(tag.kind, TagKind::EndTag) {
                    true
                } else {
                    matches!(&*tag.name, "mglyph" | "malignmark")
                }
            }
            IntegrationPoint::MathMlOtherXml => {
                !(matches!(tag.kind, TagKind::StartTag) && &*tag.name == "svg")
            }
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
        if self.process_foreign_tag_ref(&tag) {
            Some(tag)
        } else {
            None
        }
    }

    /// [`Self::process_foreign_tag`] over a borrowed tag, returning whether the
    /// tag must be reprocessed under the HTML rules. Callers that still need
    /// the original token for serialization or depth tracking use this entry.
    pub(super) fn process_foreign_tag_ref(&mut self, tag: &Tag) -> bool {
        if tag.kind == TagKind::StartTag {
            if is_foreign_breakout_start_tag(tag) {
                self.breakout_foreign();
                return true;
            }
            if !tag.self_closing
                && let Some(&HtmlContextFrame::Foreign { ns, .. }) = self.stack.last()
            {
                let integration = foreign_integration_point(ns, tag);
                self.push_frame(HtmlContextFrame::Foreign {
                    ns,
                    name: tag.name.clone(),
                    integration,
                });
            }
            return false;
        }

        if matches!(&*tag.name, "br" | "p") {
            self.breakout_foreign();
            return true;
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
            return false;
        }
        // Unmatched foreign end tag: walk reached an HTML element (either an
        // explicit frame or the implicit document `body`), so reprocess in HTML.
        true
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

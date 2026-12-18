//! Shared HTML5 tree-context tracking and text normalization for the
//! zero-DOM HTML passes: foreign-namespace and integration-point state, the
//! `<template>` barrier, the void-element table, and the common text cleaner.

use std::collections::{BTreeSet, HashMap};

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
    /// Whether the element is in the HTML namespace. Namespace selects the
    /// HTML or foreign-content matching and scope rules for this frame.
    html: bool,
    /// Middle removals leave a tombstone so frame positions stay stable.
    active: bool,
}

/// The result of starting one element on [`ImplicitCloseStack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StartTagOutcome {
    /// Physical frame count after implicit closes and before this element is
    /// pushed. Tombstones included, matching the link mirror.
    pub(super) depth_before_push: usize,
    /// Whether the element itself remains open on the stack.
    pub(super) pushed: bool,
    /// An outer anchor removed below a preserved special furthest block.
    pub(super) removed_index: Option<usize>,
}

/// The result of ending one element on [`ImplicitCloseStack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct EndTagOutcome {
    /// Physical frame count after the end-tag operation, tombstones included.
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
    /// Open-frame positions by element name, built only at meaningful depth.
    positions: Option<HashMap<LocalName, [BTreeSet<usize>; 2]>>,
    /// Open positions of HTML5 special elements, for constant-time
    /// furthest-block and generic-end-tag barrier checks.
    special_indices: BTreeSet<usize>,
    /// Number of frames that remain open, excluding tombstones.
    active_frames: usize,
    /// Number of open HTML anchors, so ordinary link starts do not rescan
    /// every containing element looking for a predecessor.
    open_anchor_count: usize,
    prefix_depth: usize,
}

/// Below this depth a linear stack scan is cheaper than maintaining an index.
const POSITION_INDEX_DEPTH: usize = 256;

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
            | "form"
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

/// HTML5's ordinary scope barriers.
const HTML_SCOPE_BARRIERS: &[&str] = &[
    "applet", "caption", "html", "table", "td", "th", "marquee", "object", "select", "template",
];

/// Whether an HTML element name is one of HTML5's ordinary scope barriers.
pub(super) fn is_html_scope_barrier(name: &str) -> bool {
    HTML_SCOPE_BARRIERS.contains(&name)
}

/// HTML5's button-scope barriers, shared by paragraph and button end tags.
const BUTTON_SCOPE_BARRIERS: &[&str] = &[
    "applet", "caption", "html", "table", "td", "th", "marquee", "object", "select", "template",
    "button",
];

/// HTML5's list-item-scope barriers.
const LIST_ITEM_SCOPE_BARRIERS: &[&str] = &[
    "applet", "caption", "html", "table", "td", "th", "marquee", "object", "select", "template",
    "ol", "ul",
];

fn is_heading(name: &str) -> bool {
    matches!(name, "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
}

const HEADING_TAGS: &[&str] = &["h1", "h2", "h3", "h4", "h5", "h6"];
const TABLE_SECTION_TAGS: &[&str] = &["thead", "tbody", "tfoot"];
const FOREIGN_SCOPE_TAGS: &[&str] = &[
    "mi",
    "mo",
    "mn",
    "ms",
    "mtext",
    "annotation-xml",
    "foreignobject",
    "desc",
    "title",
];

impl ImplicitCloseStack {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn depth(&self) -> usize {
        self.active_frames
    }

    /// Physical frame count, including tombstones, for drop-scope and
    /// heading positions shared with the link mirror.
    pub(super) fn physical_depth(&self) -> usize {
        self.frames.len()
    }

    pub(super) fn prefix_depth(&self) -> usize {
        self.prefix_depth
    }

    fn pop_one(&mut self) -> Option<ImplicitCloseFrame> {
        let index = self.frames.len().checked_sub(1)?;
        let frame = self.frames.pop()?;
        if !frame.active {
            return Some(frame);
        }
        self.active_frames -= 1;
        self.special_indices.remove(&index);
        if let Some(positions) = self.positions.as_mut() {
            if let Some(frame_positions) = positions
                .get_mut(&frame.name)
                .map(|positions| &mut positions[usize::from(frame.html)])
            {
                frame_positions.remove(&index);
            }
            if positions
                .get(&frame.name)
                .is_some_and(|positions| positions.iter().all(BTreeSet::is_empty))
            {
                positions.remove(&frame.name);
            }
        }
        if frame.html && &*frame.name == "a" {
            self.open_anchor_count -= 1;
        }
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
        if index + 1 == self.frames.len() {
            self.pop_one();
            return;
        }
        let (name, html, prefix, special) = {
            let frame = &self.frames[index];
            (
                frame.name.clone(),
                frame.html,
                frame.prefix,
                is_special_frame(frame),
            )
        };
        if let Some(positions) = self.positions.as_mut() {
            if let Some(frame_positions) = positions
                .get_mut(&name)
                .map(|positions| &mut positions[usize::from(html)])
            {
                frame_positions.remove(&index);
            }
            if positions
                .get(&name)
                .is_some_and(|positions| positions.iter().all(BTreeSet::is_empty))
            {
                positions.remove(&name);
            }
        }
        if special {
            self.special_indices.remove(&index);
        }
        self.frames[index].active = false;
        self.active_frames -= 1;
        if html && &*name == "a" {
            self.open_anchor_count -= 1;
        }
        if prefix {
            self.prefix_depth -= 1;
        }
    }

    fn positions(&mut self) -> &mut HashMap<LocalName, [BTreeSet<usize>; 2]> {
        self.positions.get_or_insert_with(|| {
            let mut positions: HashMap<LocalName, [BTreeSet<usize>; 2]> =
                HashMap::with_capacity(self.frames.len());
            for (index, frame) in self.frames.iter().enumerate() {
                if frame.active {
                    positions.entry(frame.name.clone()).or_default()[usize::from(frame.html)]
                        .insert(index);
                }
            }
            positions
        })
    }

    fn matching_any_frame_index(&mut self, names: &[&str], html: bool) -> Option<usize> {
        if self.frames.len() >= POSITION_INDEX_DEPTH {
            let positions = self.positions();
            return names
                .iter()
                .filter_map(|name| {
                    positions
                        .get(&LocalName::from(*name))
                        .and_then(|indices| indices[usize::from(html)].last().copied())
                })
                .max();
        }
        self.frames.iter().rposition(|frame| {
            frame.active && frame.html == html && names.contains(&frame.name.as_ref())
        })
    }

    fn matching_frame_index(&mut self, name: &LocalName, html: bool) -> Option<usize> {
        if self.frames.len() >= POSITION_INDEX_DEPTH {
            let positions = self.positions();
            return positions
                .get(name)
                .and_then(|indices| indices[usize::from(html)].last().copied());
        }
        self.frames
            .iter()
            .rposition(|frame| frame.active && frame.html == html && &frame.name == name)
    }

    fn has_special_after(&self, index: usize) -> bool {
        self.special_indices
            .last()
            .is_some_and(|special| *special > index)
    }

    fn has_scope_barrier_after(&mut self, index: usize, boundaries: &[&str]) -> bool {
        self.matching_any_frame_index(boundaries, true)
            .into_iter()
            .chain(self.matching_any_frame_index(FOREIGN_SCOPE_TAGS, false))
            .any(|barrier| barrier > index)
    }

    /// Pop through the nearest matching element that occurs before any of
    /// `boundaries`, using the lazy name index instead of rescanning the whole
    /// open-element stack for every block start or end tag.
    fn close_nearest_before(
        &mut self,
        matches_open: &[&str],
        boundaries: &[&str],
    ) -> Option<usize> {
        let found = self
            .matching_any_frame_index(matches_open, true)
            .filter(|index| !self.has_scope_barrier_after(*index, boundaries));
        if let Some(index) = found {
            self.pop_through_index(index);
        }
        found
    }

    fn close_end_scope(&mut self, name: &LocalName, boundaries: &[&str]) -> Option<usize> {
        self.close_nearest_before(&[name.as_ref()], boundaries)
    }

    fn pop_current_if(&mut self, matches_open: impl Fn(&str) -> bool) {
        let current = self.frames.iter().rposition(|frame| frame.active);
        if let Some(index) = current
            && self.frames[index].html
            && matches_open(&self.frames[index].name)
        {
            self.pop_through_index(index);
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
            if frame.active && frame.html && matches_open(name) {
                found = Some(index);
                break;
            }
            if is_special_frame(frame) && !scannable_special.contains(&name) {
                break;
            }
        }
        if let Some(index) = found {
            self.pop_through_index(index);
        }
    }

    fn pop_implied_end_tags(&mut self, except: &[&str]) {
        loop {
            let current = self.frames.iter().rposition(|frame| frame.active);
            let Some(index) = current else {
                break;
            };
            let implied = {
                let frame = &self.frames[index];
                frame.html
                    && matches!(
                        frame.name.as_ref(),
                        "dd" | "dt"
                            | "li"
                            | "optgroup"
                            | "option"
                            | "p"
                            | "rb"
                            | "rp"
                            | "rt"
                            | "rtc"
                    )
                    && !except.contains(&frame.name.as_ref())
            };
            if !implied {
                break;
            }
            self.pop_through_index(index);
        }
    }

    /// Whether the frame at `index` is in HTML5's default element scope.
    fn frame_in_default_scope(&mut self, index: usize) -> bool {
        !self.has_scope_barrier_after(index, HTML_SCOPE_BARRIERS)
    }

    /// Run the compact adoption-agency stack operation for a formatting end
    /// tag or a nested anchor start. Returns the matched frame and, when a
    /// special furthest block stays open, the middle frame removed.
    ///
    /// Formatting end tags stop without mutating when their formatting
    /// element is outside the default scope; nested anchor starts still remove
    /// the outer anchor from the stack and active formatting list, matching
    /// the HTML5 misnested-anchor rule.
    fn close_adoption_agency(
        &mut self,
        name: &LocalName,
        require_scope: bool,
    ) -> (Option<usize>, Option<usize>) {
        if name == "a" && self.open_anchor_count == 0 {
            return (None, None);
        }
        let matched = self
            .matching_frame_index(name, true)
            .map(|index| (index, self.has_special_after(index)));
        if let Some((index, _)) = matched
            && require_scope
            && !self.frame_in_default_scope(index)
        {
            return (None, None);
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
            self.close_nearest_before(&["p"], BUTTON_SCOPE_BARRIERS);
        }
        match name {
            "button" => {
                self.close_nearest_before(&["button"], BUTTON_SCOPE_BARRIERS);
            }
            "li" => self.close_before_special(|open| open == "li", &["address", "div", "p"]),
            "dt" | "dd" => {
                self.close_before_special(
                    |open| matches!(open, "dt" | "dd"),
                    &["address", "div", "p"],
                );
            }
            "rb" | "rtc" => self.pop_implied_end_tags(&[]),
            "rt" | "rp" => self.pop_implied_end_tags(&["rtc"]),
            "option" => self.pop_current_if(|open| open == "option"),
            "optgroup" => {
                self.pop_current_if(|open| open == "option");
                self.pop_current_if(|open| open == "optgroup");
            }
            "tr" => {
                self.close_nearest_before(&["tr"], &["table", "template"]);
            }
            "td" | "th" => {
                self.close_nearest_before(&["td", "th"], &["tr", "table", "template"]);
            }
            "thead" | "tbody" | "tfoot" => {
                self.close_nearest_before(TABLE_SECTION_TAGS, &["table", "template"]);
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
        let removed_index = if html_namespace && matches!(&**name, "a" | "nobr") {
            self.close_adoption_agency(name, false).1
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
            if let Some(positions) = self.positions.as_mut() {
                positions.entry(name.clone()).or_default()[usize::from(html_namespace)]
                    .insert(self.frames.len());
            }
            let special = if html_namespace {
                is_html_special_tag(name)
            } else {
                is_foreign_scope_tag(name)
            };
            if special {
                self.special_indices.insert(self.frames.len());
            }
            self.frames.push(ImplicitCloseFrame {
                name: name.clone(),
                prefix,
                html: html_namespace,
                active: true,
            });
            self.active_frames += 1;
            if html_namespace && name == "a" {
                self.open_anchor_count += 1;
            }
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
        if html_namespace && name == "br" {
            // An end br tag is reprocessed as a start tag, which first closes
            // an open paragraph in button scope.
            let matched_index = self.close_nearest_before(&["p"], BUTTON_SCOPE_BARRIERS);
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index: None,
            };
        }
        if html_namespace && matches!(&**name, "p" | "button") {
            let matched_index = self.close_end_scope(name, BUTTON_SCOPE_BARRIERS);
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index: None,
            };
        }
        if html_namespace && name == "li" {
            let matched_index = self.close_end_scope(name, LIST_ITEM_SCOPE_BARRIERS);
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index: None,
            };
        }
        if html_namespace && is_heading(name) {
            // Every heading end tag closes the nearest open heading in scope,
            // not only a heading with the same spelling.
            let matched_index = self.close_nearest_before(HEADING_TAGS, HTML_SCOPE_BARRIERS);
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index: None,
            };
        }
        if html_namespace && name == "form" {
            if self
                .frames
                .iter()
                .any(|frame| frame.active && frame.html && &*frame.name == "template")
            {
                // The template form end-tag rule pops through the form.
                let matched_index = self.close_end_scope(name, HTML_SCOPE_BARRIERS);
                return EndTagOutcome {
                    depth: self.frames.len(),
                    matched_index,
                    removed_index: None,
                };
            }
            // Outside a template, the in-body rule removes only the form
            // element and preserves its still-open descendants.
            let matched_index = self
                .matching_frame_index(name, true)
                .filter(|index| self.frame_in_default_scope(*index));
            if let Some(index) = matched_index {
                self.remove_index(index);
            }
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index: matched_index,
            };
        }
        if html_namespace && matches!(&**name, "option" | "optgroup") {
            let mut current = self.frames.iter().rposition(|frame| frame.active);
            if name == "optgroup"
                && let Some(index) = current
                && &*self.frames[index].name == "option"
                && self.frames[..index]
                    .iter()
                    .rposition(|frame| frame.active)
                    .is_some_and(|previous| &*self.frames[previous].name == "optgroup")
            {
                self.pop_through_index(index);
                current = self.frames.iter().rposition(|frame| frame.active);
            }
            let matched_index = current.filter(|index| &*self.frames[*index].name == name);
            if let Some(index) = matched_index {
                self.pop_through_index(index);
            }
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index: None,
            };
        }
        if html_namespace && is_html_scope_end_tag(name) {
            let matched_index = self.close_end_scope(name, HTML_SCOPE_BARRIERS);
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index: None,
            };
        }
        if html_namespace && is_adoption_agency_end_tag(name) {
            let (matched_index, removed_index) = self.close_adoption_agency(name, true);
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index,
            };
        }

        let generic = html_namespace && is_generic_html_end_tag(name);
        let matched_index = self
            .matching_frame_index(name, html_namespace)
            .filter(|index| !generic || !self.has_special_after(*index));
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

/// Foreign integration elements in HTML5's special and ordinary-scope
/// categories. Other foreign elements never borrow the HTML rules for an
/// element that happens to share their local name.
pub(super) fn is_foreign_scope_tag(name: &str) -> bool {
    FOREIGN_SCOPE_TAGS.contains(&name)
}

fn is_special_frame(frame: &ImplicitCloseFrame) -> bool {
    if !frame.active {
        return false;
    }
    if frame.html {
        is_html_special_tag(&frame.name)
    } else {
        is_foreign_scope_tag(&frame.name)
    }
}

/// End tags whose in-body container rule closes only within ordinary scope.
fn is_html_scope_end_tag(name: &str) -> bool {
    !is_generic_html_end_tag(name)
        && !is_adoption_agency_end_tag(name)
        && !matches!(name, "p" | "button" | "li" | "br")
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

    /// The normalized text emitted so far.
    pub(super) fn as_str(&self) -> &str {
        &self.out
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

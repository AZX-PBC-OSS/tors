//! Shared HTML5 tree-context tracking and text normalization for the
//! zero-DOM HTML passes: foreign-namespace and integration-point state, the
//! `<template>` barrier, the void-element table, and the common text cleaner.

use std::collections::{BTreeSet, HashMap};

use html5ever::LocalName;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{Tag, TagKind, Token, TokenSinkResult};

use crate::html_encoding::is_html_whitespace;

/// Maximum simultaneously open HTML context frames `html_links` and
/// `document_images` track before failing closed instead of amplifying the
/// stack.
pub(crate) const MAX_HTML_OPEN_FRAMES: usize = 4_096;

/// How `<noscript>` is parsed in a given zero-DOM HTML pass.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum NoscriptMode {
    /// Scripting-enabled HTML5 mode: `<noscript>` enters raw text.
    RawText,
    /// Scripting-disabled HTML5 mode: `<noscript>` parses as ordinary markup.
    Markup,
}

/// HTML5 raw-text, RCDATA, and plaintext tokenizer modes triggered by HTML
/// start tags.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RawTextMode {
    Script,
    Style,
    Rcdata,
    RawText,
    Plaintext,
}

impl RawTextMode {
    pub(super) fn to_sink_result<H>(self) -> TokenSinkResult<H> {
        match self {
            Self::Script => TokenSinkResult::RawData(RawKind::ScriptData),
            Self::Style | Self::RawText => TokenSinkResult::RawData(RawKind::Rawtext),
            Self::Rcdata => TokenSinkResult::RawData(RawKind::Rcdata),
            Self::Plaintext => TokenSinkResult::Plaintext,
        }
    }

    /// Whether character data emitted in this mode was entity-decoded on parse
    /// and therefore must be entity-escaped when re-serialized back to HTML.
    pub(super) fn needs_text_escape(self) -> bool {
        matches!(self, Self::Rcdata)
    }
}

/// Classify an HTML-namespace start tag name that switches the tokenizer out
/// of the data state.
pub(super) fn classify_rawtext_tag(name: &str, noscript: NoscriptMode) -> Option<RawTextMode> {
    if name.eq_ignore_ascii_case("script") {
        Some(RawTextMode::Script)
    } else if name.eq_ignore_ascii_case("style") {
        Some(RawTextMode::Style)
    } else if name.eq_ignore_ascii_case("title") || name.eq_ignore_ascii_case("textarea") {
        Some(RawTextMode::Rcdata)
    } else if name.eq_ignore_ascii_case("xmp")
        || name.eq_ignore_ascii_case("iframe")
        || name.eq_ignore_ascii_case("noembed")
        || name.eq_ignore_ascii_case("noframes")
    {
        Some(RawTextMode::RawText)
    } else if name.eq_ignore_ascii_case("noscript") {
        match noscript {
            NoscriptMode::RawText => Some(RawTextMode::RawText),
            NoscriptMode::Markup => None,
        }
    } else if name.eq_ignore_ascii_case("plaintext") {
        Some(RawTextMode::Plaintext)
    } else {
        None
    }
}

/// Outcome of processing a tag token while in foreign content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ForeignTagAction {
    /// The tag was consumed in the foreign namespace.
    Consumed,
    /// HTML5 foreign-content breakout popped `popped_foreign` foreign frames
    /// and the tag must now be processed in the HTML namespace.
    Breakout { popped_foreign: usize },
    /// The foreign end tag matched no open foreign element above the nearest
    /// HTML element and must be reprocessed in the HTML namespace.
    ReprocessInHtml,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ForeignNs {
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
    /// Middle removal of an HTML frame (adoption agency or non-template
    /// `</form>`) leaves a tombstone so existing frame indices stay valid;
    /// trailing tombstones are trimmed immediately on pop/remove so
    /// `stack.last()` is always an active frame.
    Tombstone,
}

/// Shared O(log D)-indexed HTML5 foreign-content, integration-point, and
/// `<template>` context stack used by every zero-DOM HTML pass so their
/// namespace/integration tracking cannot diverge.
#[derive(Default)]
pub(super) struct HtmlContextStack {
    stack: Vec<HtmlContextFrame>,
    template_indices: Vec<usize>,
    html_indices: BTreeSet<usize>,
    /// Active HTML5 special elements (HTML templates, special HTML elements
    /// inside foreign subtrees, and foreign integration/scope points).
    special_indices: BTreeSet<usize>,
    /// Active HTML5 default-scope barriers (HTML templates, HTML default-scope
    /// barriers inside foreign subtrees, and foreign integration/scope points).
    default_scope_barrier_indices: BTreeSet<usize>,
    /// Active HTML `<button>` frames inside foreign subtrees (button scope).
    button_indices: BTreeSet<usize>,
    /// Active HTML `<ol>`/`<ul>` frames inside foreign subtrees (list scope).
    list_barrier_indices: BTreeSet<usize>,
    foreign_indices: Vec<usize>,
    foreign_positions: HashMap<LocalName, Vec<usize>>,
    html_in_foreign_positions: HashMap<LocalName, BTreeSet<usize>>,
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
    /// The matching frame's index, which stays valid across top pops and
    /// in-place tombstones performed by [`ImplicitCloseStack::end`].
    pub(super) matched_index: Option<usize>,
    /// A formatting frame removed below a preserved special furthest block.
    pub(super) removed_index: Option<usize>,
}

/// The compact HTML5 in-body element stack shared by the link scanner
/// (`links.rs`), the main-content preflight, and the pre-`legible`
/// `exclude_tags` filter.
///
/// It tracks only what those streaming passes need: the current element
/// nesting depth, the active `blockquote`/`ul`/`ol` Markdown prefix depth for
/// the preflight amplification guard, scope barriers and anchor nesting, and
/// the HTML5 implicit-close rules for omitted end tags (`p` on block starts,
/// list items, definition items, ruby annotations, table elements including
/// captions/colgroups/rows/cells/sections, templates, options/optgroups,
/// headings, and nested anchors). Void and self-closing elements never push a
/// frame.
#[derive(Default)]
pub(super) struct ImplicitCloseStack {
    frames: Vec<ImplicitCloseFrame>,
    /// Open-frame positions by element name, built only at meaningful depth.
    positions: Option<HashMap<LocalName, [BTreeSet<usize>; 2]>>,
    /// Open positions of all active frames (excluding tombstones).
    active_indices: BTreeSet<usize>,
    /// Open positions of HTML5 special elements, for O(log D) furthest-block
    /// and generic-end-tag barrier checks.
    special_indices: BTreeSet<usize>,
    /// Open positions of special elements that terminate the `<li>`/`<dt>`/`<dd>`
    /// start-tag scan (every active special frame except HTML `address`, `div`,
    /// and `p`).
    list_item_stop_indices: BTreeSet<usize>,
    /// Number of open HTML `<template>` frames.
    open_template_count: usize,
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

/// HTML5's table-scope barriers.
const TABLE_SCOPE_BARRIERS: &[&str] = &["html", "table", "template"];

/// HTML5 barriers that put the parser inside a cell, caption, or nested
/// template rather than table structure (`InTable`/`InTableBody`/`InRow`), so
/// a following `<table>` start tag nests instead of closing the enclosing table.
const TABLE_START_BARRIERS: &[&str] = &["html", "table", "template", "caption", "td", "th"];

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
        self.active_indices.len()
    }

    /// Physical frame count, including tombstones, for drop-scope and
    /// heading positions shared with the link mirror.
    pub(super) fn physical_depth(&self) -> usize {
        self.frames.len()
    }

    pub(super) fn prefix_depth(&self) -> usize {
        self.prefix_depth
    }

    /// Whether the current active node is an HTML `<colgroup>` element.
    fn current_is_html_colgroup(&self) -> bool {
        self.frames
            .last()
            .is_some_and(|frame| frame.active && frame.html && &*frame.name == "colgroup")
    }

    /// Close the current HTML `<colgroup>` element (HTML5's "in column group"
    /// implicit close before reprocessing a non-`col`/non-`template`/non-whitespace
    /// token in "in table" mode), returning the post-pop physical depth when a
    /// frame was popped.
    pub(super) fn pop_current_colgroup(&mut self) -> Option<usize> {
        if self.current_is_html_colgroup() {
            self.pop_one();
            Some(self.frames.len())
        } else {
            None
        }
    }

    /// Close the current HTML `<colgroup>` element when `text` contains any
    /// non-HTML-whitespace byte, returning the post-pop physical depth when a
    /// frame was popped.
    pub(super) fn pop_colgroup_for_text(&mut self, text: &str) -> Option<usize> {
        if self.current_is_html_colgroup() && text.bytes().any(|byte| !is_html_whitespace(byte)) {
            self.pop_one();
            Some(self.frames.len())
        } else {
            None
        }
    }

    /// Pop `count` active foreign frames from the top of the stack after a
    /// foreign-content breakout, skipping any tombstones in between. Stops
    /// early if an active HTML frame is reached or the stack empties, and
    /// returns the new physical frame count.
    pub(super) fn pop_foreign_breakout(&mut self, mut count: usize) -> usize {
        while count > 0 {
            match self.frames.last() {
                None => break,
                Some(frame) if !frame.active => {
                    self.pop_one();
                }
                Some(frame) if !frame.html => {
                    self.pop_one();
                    count -= 1;
                }
                Some(_) => break,
            }
        }
        self.frames.len()
    }

    fn trim_trailing_tombstones(&mut self) {
        while self.frames.last().is_some_and(|frame| !frame.active) {
            self.frames.pop();
        }
    }

    fn pop_one(&mut self) -> Option<ImplicitCloseFrame> {
        let index = self.frames.len().checked_sub(1)?;
        let frame = self.frames.pop()?;
        if !frame.active {
            self.trim_trailing_tombstones();
            return Some(frame);
        }
        self.active_indices.remove(&index);
        self.special_indices.remove(&index);
        self.list_item_stop_indices.remove(&index);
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
        if frame.html && &*frame.name == "template" {
            self.open_template_count -= 1;
        }
        if frame.html && &*frame.name == "a" {
            self.open_anchor_count -= 1;
        }
        if frame.prefix {
            self.prefix_depth -= 1;
        }
        self.trim_trailing_tombstones();
        Some(frame)
    }

    fn pop_through_index(&mut self, index: usize) {
        while self.frames.len() > index {
            self.pop_one();
        }
    }

    /// Remove `index` from the stack. Returns `true` when `index` was a middle
    /// frame turned into a tombstone, or `false` when it sat at the top and
    /// was popped cleanly.
    fn remove_index(&mut self, index: usize) -> bool {
        if index + 1 == self.frames.len() {
            self.pop_one();
            return false;
        }
        let (name, html, prefix, special) = {
            let frame = &self.frames[index];
            debug_assert!(frame.active);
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
        self.active_indices.remove(&index);
        if special {
            self.special_indices.remove(&index);
            self.list_item_stop_indices.remove(&index);
        }
        self.frames[index].active = false;
        if html && &*name == "template" {
            self.open_template_count -= 1;
        }
        if html && &*name == "a" {
            self.open_anchor_count -= 1;
        }
        if prefix {
            self.prefix_depth -= 1;
        }
        true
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

    fn has_html_barrier_after(&mut self, index: usize, boundaries: &[&str]) -> bool {
        self.matching_any_frame_index(boundaries, true)
            .is_some_and(|barrier| barrier > index)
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

    /// Pop through the nearest matching HTML element that occurs before any
    /// HTML-namespace barrier in `boundaries` (HTML5's table scope ignores
    /// foreign scope tags).
    fn close_nearest_before_html(
        &mut self,
        matches_open: &[&str],
        boundaries: &[&str],
    ) -> Option<usize> {
        let found = self
            .matching_any_frame_index(matches_open, true)
            .filter(|index| !self.has_html_barrier_after(*index, boundaries));
        if let Some(index) = found {
            self.pop_through_index(index);
        }
        found
    }

    fn close_end_scope(&mut self, name: &LocalName, boundaries: &[&str]) -> Option<usize> {
        self.close_nearest_before(&[name.as_ref()], boundaries)
    }

    fn pop_current_if(&mut self, matches_open: impl Fn(&str) -> bool) {
        if let Some(index) = self.active_indices.last().copied()
            && self.frames[index].html
            && matches_open(&self.frames[index].name)
        {
            self.pop_through_index(index);
        }
    }

    /// Close a list or definition item without crossing any HTML5 special
    /// element other than HTML `address`, `div`, or `p`.
    fn close_before_special(&mut self, matches_open: &[&str]) {
        if let Some(found) = self.matching_any_frame_index(matches_open, true)
            && self
                .list_item_stop_indices
                .last()
                .is_none_or(|&stop| found >= stop)
        {
            self.pop_through_index(found);
        }
    }

    fn pop_implied_end_tags(&mut self, except: &[&str]) {
        while let Some(index) = self.active_indices.last().copied() {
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
                if self.remove_index(index) {
                    removed_index = Some(index);
                }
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
            "li" => self.close_before_special(&["li"]),
            "dt" | "dd" => self.close_before_special(&["dt", "dd"]),
            "rb" | "rtc" => self.pop_implied_end_tags(&[]),
            "rt" | "rp" => self.pop_implied_end_tags(&["rtc"]),
            "option" => self.pop_current_if(|open| open == "option"),
            "optgroup" => {
                self.pop_current_if(|open| open == "option");
                self.pop_current_if(|open| open == "optgroup");
            }
            "table" => {
                self.close_nearest_before_html(&["table"], TABLE_START_BARRIERS);
            }
            "caption" | "colgroup" | "col" | "thead" | "tbody" | "tfoot" => {
                self.close_nearest_before_html(&["caption"], TABLE_SCOPE_BARRIERS);
                self.close_nearest_before_html(TABLE_SECTION_TAGS, TABLE_SCOPE_BARRIERS);
                self.close_nearest_before_html(&["tr"], TABLE_SCOPE_BARRIERS);
                self.close_nearest_before_html(&["td", "th"], TABLE_SCOPE_BARRIERS);
            }
            "tr" => {
                self.close_nearest_before_html(&["caption"], TABLE_SCOPE_BARRIERS);
                self.close_nearest_before_html(&["tr"], TABLE_SCOPE_BARRIERS);
                self.close_nearest_before_html(&["td", "th"], TABLE_SCOPE_BARRIERS);
            }
            "td" | "th" => {
                self.close_nearest_before_html(&["caption"], TABLE_SCOPE_BARRIERS);
                self.close_nearest_before_html(&["td", "th"], TABLE_SCOPE_BARRIERS);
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
        // HTML5 "in column group" implicitly closes an open `<colgroup>`
        // before reprocessing any start tag other than `<col>` or `<template>`.
        if !(html_namespace && matches!(&**name, "col" | "template")) {
            self.pop_current_colgroup();
        }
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
            let index = self.frames.len();
            let prefix = html_namespace && matches!(name.as_ref(), "blockquote" | "ul" | "ol");
            if prefix {
                self.prefix_depth += 1;
            }
            if let Some(positions) = self.positions.as_mut() {
                positions.entry(name.clone()).or_default()[usize::from(html_namespace)]
                    .insert(index);
            }
            let special = if html_namespace {
                is_html_special_tag(name)
            } else {
                is_foreign_scope_tag(name)
            };
            self.active_indices.insert(index);
            if special {
                self.special_indices.insert(index);
                if !(html_namespace && matches!(name.as_ref(), "address" | "div" | "p")) {
                    self.list_item_stop_indices.insert(index);
                }
            }
            self.frames.push(ImplicitCloseFrame {
                name: name.clone(),
                prefix,
                html: html_namespace,
                active: true,
            });
            if html_namespace && name == "template" {
                self.open_template_count += 1;
            }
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
        // HTML5 "in column group" implicitly closes an open `<colgroup>`
        // before reprocessing any end tag other than `</colgroup>`, `</col>`,
        // or `</template>`.
        if !(html_namespace && matches!(&**name, "colgroup" | "col" | "template")) {
            self.pop_current_colgroup();
        }
        if html_namespace && name == "br" {
            // HTML5 in-body rules reprocess `</br>` as a `<br>` start tag,
            // which inserts a void break element without closing an open `<p>`.
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index: None,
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
            if self.open_template_count > 0 {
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
            let removed_index = matched_index.filter(|&index| self.remove_index(index));
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index,
            };
        }
        if html_namespace && matches!(&**name, "option" | "optgroup") {
            let mut current = self.active_indices.last().copied();
            if name == "optgroup"
                && let Some(index) = current
                && self.frames[index].html
                && &*self.frames[index].name == "option"
                && self
                    .active_indices
                    .range(..index)
                    .next_back()
                    .copied()
                    .is_some_and(|previous| {
                        self.frames[previous].html && &*self.frames[previous].name == "optgroup"
                    })
            {
                self.pop_through_index(index);
                current = self.active_indices.last().copied();
            }
            let matched_index = current
                .filter(|&index| self.frames[index].html && &*self.frames[index].name == name);
            if let Some(index) = matched_index {
                self.pop_through_index(index);
            }
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index: None,
            };
        }
        if html_namespace && name == "template" {
            let matched_index = if self.open_template_count > 0 {
                let found = self.matching_frame_index(name, true);
                if let Some(index) = found {
                    self.pop_through_index(index);
                }
                found
            } else {
                None
            };
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index: None,
            };
        }
        if html_namespace
            && matches!(
                &**name,
                "table" | "caption" | "tbody" | "thead" | "tfoot" | "tr" | "td" | "th"
            )
        {
            let matched_index =
                self.close_nearest_before_html(&[name.as_ref()], TABLE_SCOPE_BARRIERS);
            return EndTagOutcome {
                depth: self.frames.len(),
                matched_index,
                removed_index: None,
            };
        }
        if html_namespace && name == "colgroup" {
            let matched_index = self.active_indices.last().copied().filter(|&index| {
                self.frames[index].html && &*self.frames[index].name == "colgroup"
            });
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
        && !matches!(
            name,
            "p" | "button"
                | "li"
                | "br"
                | "table"
                | "template"
                | "caption"
                | "colgroup"
                | "tbody"
                | "thead"
                | "tfoot"
                | "tr"
                | "td"
                | "th"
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
            | "template"
            | "caption"
            | "colgroup"
            | "tbody"
            | "thead"
            | "tfoot"
            | "tr"
            | "td"
            | "th"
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
    pub(super) fn len(&self) -> usize {
        self.stack.len()
    }

    pub(super) fn in_foreign_namespace(&self) -> bool {
        matches!(self.stack.last(), Some(HtmlContextFrame::Foreign { .. }))
    }

    /// Whether any foreign-namespace element is currently open on the stack.
    pub(super) fn has_foreign_element(&self) -> bool {
        !self.foreign_indices.is_empty()
    }

    /// Whether the active foreign-content frame is an SVG element. Callers
    /// that already tested [`Self::is_foreign_token`] use this to distinguish
    /// SVG elements such as `<image>` from same-named MathML elements.
    pub(super) fn in_svg_foreign_content(&self) -> bool {
        matches!(
            self.stack.last(),
            Some(HtmlContextFrame::Foreign {
                ns: ForeignNs::Svg,
                ..
            })
        )
    }

    pub(super) fn in_template(&self) -> bool {
        !self.template_indices.is_empty()
    }

    fn trim_trailing_tombstones(&mut self) {
        while matches!(self.stack.last(), Some(HtmlContextFrame::Tombstone)) {
            self.stack.pop();
        }
    }

    fn push_frame(&mut self, frame: HtmlContextFrame) {
        let idx = self.stack.len();
        match &frame {
            HtmlContextFrame::HtmlTemplate => {
                self.template_indices.push(idx);
                self.html_indices.insert(idx);
                self.special_indices.insert(idx);
                self.default_scope_barrier_indices.insert(idx);
            }
            HtmlContextFrame::Foreign {
                name, integration, ..
            } => {
                self.foreign_indices.push(idx);
                self.foreign_positions
                    .entry(name.clone())
                    .or_default()
                    .push(idx);
                if *integration != IntegrationPoint::None {
                    self.special_indices.insert(idx);
                    self.default_scope_barrier_indices.insert(idx);
                }
            }
            HtmlContextFrame::HtmlInForeign(name) => {
                self.html_indices.insert(idx);
                if is_html_special_tag(name) {
                    self.special_indices.insert(idx);
                }
                if is_html_scope_barrier(name) {
                    self.default_scope_barrier_indices.insert(idx);
                }
                if &**name == "button" {
                    self.button_indices.insert(idx);
                }
                if matches!(&**name, "ol" | "ul") {
                    self.list_barrier_indices.insert(idx);
                }
                self.html_in_foreign_positions
                    .entry(name.clone())
                    .or_default()
                    .insert(idx);
            }
            HtmlContextFrame::Tombstone => {}
        }
        self.stack.push(frame);
    }

    fn unindex_html_in_foreign(&mut self, idx: usize, name: &LocalName) {
        self.html_indices.remove(&idx);
        self.special_indices.remove(&idx);
        self.default_scope_barrier_indices.remove(&idx);
        self.button_indices.remove(&idx);
        self.list_barrier_indices.remove(&idx);
        if let Some(positions) = self.html_in_foreign_positions.get_mut(name) {
            positions.remove(&idx);
            if positions.is_empty() {
                self.html_in_foreign_positions.remove(name);
            }
        }
    }

    fn pop_frame(&mut self) {
        let Some(idx) = self.stack.len().checked_sub(1) else {
            return;
        };
        let Some(frame) = self.stack.pop() else {
            return;
        };
        match frame {
            HtmlContextFrame::HtmlTemplate => {
                self.template_indices.pop();
                self.html_indices.remove(&idx);
                self.special_indices.remove(&idx);
                self.default_scope_barrier_indices.remove(&idx);
            }
            HtmlContextFrame::Foreign {
                name, integration, ..
            } => {
                self.foreign_indices.pop();
                if integration != IntegrationPoint::None {
                    self.special_indices.remove(&idx);
                    self.default_scope_barrier_indices.remove(&idx);
                }
                if let Some(positions) = self.foreign_positions.get_mut(&name) {
                    positions.pop();
                    if positions.is_empty() {
                        self.foreign_positions.remove(&name);
                    }
                }
            }
            HtmlContextFrame::HtmlInForeign(name) => {
                self.unindex_html_in_foreign(idx, &name);
            }
            HtmlContextFrame::Tombstone => {}
        }
        self.trim_trailing_tombstones();
    }

    fn tombstone_html_frame(&mut self, idx: usize) {
        if idx + 1 == self.stack.len() {
            self.pop_frame();
            return;
        }
        let frame = std::mem::replace(&mut self.stack[idx], HtmlContextFrame::Tombstone);
        if let HtmlContextFrame::HtmlInForeign(name) = frame {
            self.unindex_html_in_foreign(idx, &name);
        } else {
            debug_assert!(false, "only HtmlInForeign frames may be tombstoned");
        }
    }

    fn pop_to(&mut self, len: usize) {
        while self.stack.len() > len {
            self.pop_frame();
        }
    }

    fn last_html_in_foreign(&self, name: &LocalName) -> Option<usize> {
        self.html_in_foreign_positions
            .get(name)
            .and_then(|positions| positions.last().copied())
    }

    fn has_default_scope_barrier_after(&self, idx: usize) -> bool {
        self.default_scope_barrier_indices
            .last()
            .is_some_and(|&barrier| barrier > idx)
    }

    fn has_button_scope_barrier_after(&self, idx: usize) -> bool {
        self.has_default_scope_barrier_after(idx)
            || self
                .button_indices
                .last()
                .is_some_and(|&barrier| barrier > idx)
    }

    fn has_list_scope_barrier_after(&self, idx: usize) -> bool {
        self.has_default_scope_barrier_after(idx)
            || self
                .list_barrier_indices
                .last()
                .is_some_and(|&barrier| barrier > idx)
    }

    fn has_special_after(&self, idx: usize) -> bool {
        self.special_indices
            .last()
            .is_some_and(|&special_idx| special_idx > idx)
    }

    fn close_p_in_button_scope(&mut self) {
        let p = LocalName::from("p");
        if let Some(idx) = self.last_html_in_foreign(&p)
            && !self.has_button_scope_barrier_after(idx)
        {
            self.pop_to(idx);
        }
    }

    fn push_template(&mut self) {
        self.push_frame(HtmlContextFrame::HtmlTemplate);
    }

    fn push_foreign_root(&mut self, ns: ForeignNs, name: LocalName) {
        self.push_frame(HtmlContextFrame::Foreign {
            ns,
            name,
            integration: IntegrationPoint::None,
        });
    }

    fn push_html_element_if_in_foreign(&mut self, name: LocalName) {
        if !self.foreign_indices.is_empty() {
            if closes_paragraph(&name) {
                self.close_p_in_button_scope();
            }
            if !is_html_void_tag(&name) && !html_start_tag_pushes_no_element_in_body(&name) {
                self.push_frame(HtmlContextFrame::HtmlInForeign(name));
            }
        }
    }

    /// Record an HTML-namespace start tag in the context stack.
    ///
    /// Returns `true` when the tag enters a foreign namespace (`<svg>` or
    /// `<math>`), even when `self_closing` is set so callers can tag the
    /// matching `ImplicitCloseStack` entry with the foreign namespace.
    pub(super) fn push_html_start_tag(&mut self, name: &LocalName, self_closing: bool) -> bool {
        match name.as_ref() {
            "template" => {
                self.push_template();
                false
            }
            "svg" => {
                if !self_closing {
                    self.push_foreign_root(ForeignNs::Svg, name.clone());
                }
                true
            }
            "math" => {
                if !self_closing {
                    self.push_foreign_root(ForeignNs::MathMl, name.clone());
                }
                true
            }
            _ => {
                self.push_html_element_if_in_foreign(name.clone());
                false
            }
        }
    }

    pub(super) fn is_foreign_token(&self, token: &Token) -> bool {
        if let Token::TagToken(tag) = token {
            return self.is_foreign_tag(tag);
        }
        let Some(HtmlContextFrame::Foreign { integration, .. }) = self.stack.last() else {
            return false;
        };
        match integration {
            IntegrationPoint::None | IntegrationPoint::MathMlOtherXml => true,
            IntegrationPoint::SvgHtml
            | IntegrationPoint::MathMlHtmlXml
            | IntegrationPoint::MathMlText => {
                !matches!(token, Token::CharacterTokens(_) | Token::NullCharacterToken)
            }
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
                matches!(tag.kind, TagKind::EndTag) || matches!(&*tag.name, "mglyph" | "malignmark")
            }
            IntegrationPoint::MathMlOtherXml => {
                !(matches!(tag.kind, TagKind::StartTag) && &*tag.name == "svg")
            }
        }
    }

    fn breakout_foreign(&mut self) -> usize {
        let mut popped = 0;
        while matches!(
            self.stack.last(),
            Some(HtmlContextFrame::Foreign {
                integration: IntegrationPoint::None | IntegrationPoint::MathMlOtherXml,
                ..
            })
        ) {
            self.pop_frame();
            popped += 1;
        }
        popped
    }

    /// Process a tag when [`Self::is_foreign_token`] returned `true`.
    /// Returns `None` if consumed in foreign content, or `Some(tag)` when HTML5
    /// rules break out of foreign content or reprocess the tag in HTML.
    pub(super) fn process_foreign_tag(&mut self, tag: Tag) -> Option<Tag> {
        let action = self.process_foreign_tag_ref(&tag);
        (!matches!(action, ForeignTagAction::Consumed)).then_some(tag)
    }

    /// [`Self::process_foreign_tag`] over a borrowed tag, reporting whether the
    /// tag was consumed in foreign content, broke out of foreign frames, or
    /// must be reprocessed in HTML. Callers that still need the original token
    /// for serialization or depth tracking use this entry.
    pub(super) fn process_foreign_tag_ref(&mut self, tag: &Tag) -> ForeignTagAction {
        if tag.kind == TagKind::StartTag {
            if is_foreign_breakout_start_tag(tag) {
                let popped_foreign = self.breakout_foreign();
                return ForeignTagAction::Breakout { popped_foreign };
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
            return ForeignTagAction::Consumed;
        }

        if matches!(&*tag.name, "br" | "p") {
            let popped_foreign = self.breakout_foreign();
            return ForeignTagAction::Breakout { popped_foreign };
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
            return ForeignTagAction::Consumed;
        }
        // Unmatched foreign end tag: walk reached an HTML element (either an
        // explicit frame or the implicit document `body`), so reprocess in HTML.
        ForeignTagAction::ReprocessInHtml
    }

    pub(super) fn process_html_end_tag(&mut self, name: &LocalName) {
        if &**name == "template" {
            if let Some(&idx) = self.template_indices.last() {
                self.pop_to(idx);
            }
            return;
        }
        if self.foreign_indices.is_empty() {
            return;
        }
        if &**name == "br" {
            return;
        }
        if &**name == "table" {
            if let Some(idx) = self.last_html_in_foreign(name)
                && !self.template_indices.last().is_some_and(|&t| t > idx)
            {
                self.pop_to(idx);
            }
            return;
        }
        if matches!(
            &**name,
            "caption" | "colgroup" | "tbody" | "thead" | "tfoot" | "tr" | "td" | "th"
        ) {
            return;
        }
        if matches!(&**name, "p" | "button") {
            if let Some(idx) = self.last_html_in_foreign(name)
                && !self.has_button_scope_barrier_after(idx)
            {
                self.pop_to(idx);
            }
            return;
        }
        if &**name == "li" {
            if let Some(idx) = self.last_html_in_foreign(name)
                && !self.has_list_scope_barrier_after(idx)
            {
                self.pop_to(idx);
            }
            return;
        }
        if is_heading(name) {
            let found = HEADING_TAGS
                .iter()
                .filter_map(|tag| self.last_html_in_foreign(&LocalName::from(*tag)))
                .max();
            if let Some(idx) = found
                && !self.has_default_scope_barrier_after(idx)
            {
                self.pop_to(idx);
            }
            return;
        }
        if &**name == "form" {
            if let Some(idx) = self.last_html_in_foreign(name)
                && !self.has_default_scope_barrier_after(idx)
            {
                if !self.template_indices.is_empty() {
                    self.pop_to(idx);
                } else {
                    self.tombstone_html_frame(idx);
                }
            }
            return;
        }
        if matches!(&**name, "option" | "optgroup") {
            if &**name == "optgroup"
                && let Some(top) = self.stack.len().checked_sub(1)
                && matches!(
                    &self.stack[top],
                    HtmlContextFrame::HtmlInForeign(open) if &**open == "option"
                )
                && let Some(prev) = self.html_indices.range(..top).next_back().copied()
                && self
                    .foreign_indices
                    .last()
                    .is_none_or(|&foreign| prev > foreign)
                && matches!(
                    &self.stack[prev],
                    HtmlContextFrame::HtmlInForeign(open) if &**open == "optgroup"
                )
            {
                self.pop_frame();
            }
            if matches!(
                self.stack.last(),
                Some(HtmlContextFrame::HtmlInForeign(open)) if open == name
            ) {
                self.pop_frame();
            }
            return;
        }
        if is_html_scope_end_tag(name) {
            if let Some(idx) = self.last_html_in_foreign(name)
                && !self.has_default_scope_barrier_after(idx)
            {
                self.pop_to(idx);
            }
            return;
        }
        if is_adoption_agency_end_tag(name) {
            if let Some(idx) = self.last_html_in_foreign(name)
                && !self.has_default_scope_barrier_after(idx)
            {
                if self.has_special_after(idx) {
                    self.tombstone_html_frame(idx);
                } else {
                    self.pop_to(idx);
                }
            }
            return;
        }
        // Generic HTML end tag: pop through the nearest matching HTML frame
        // unless an HTML5 special element (HTML special or foreign scope
        // barrier) sits above it.
        if let Some(idx) = self.last_html_in_foreign(name)
            && !self.has_special_after(idx)
        {
            self.pop_to(idx);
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
pub(in crate::documents_impl) fn normalize_html_text(
    text: &str,
    max_chars: Option<usize>,
) -> Option<String> {
    let mut normalizer = HtmlTextNormalizer::new(max_chars);
    normalizer.push_str(text);
    normalizer.finish()
}

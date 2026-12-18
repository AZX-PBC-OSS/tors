//! Main-content extraction: a private `legible` adapter behind the shared
//! zero-DOM streaming passes. The raw title is scanned before this module
//! runs; this module optionally filters source-HTML subtrees for
//! `exclude_tags`, enforces the bounded preflight ceilings before `legible`
//! allocates its DOM, and then converts only `legible`'s cleaned article
//! fragment through the existing HTML Markdown lane.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashSet;

use html5ever::LocalName;
use html5ever::tokenizer::{Doctype, Tag, TagKind, Token, TokenSink, TokenSinkResult};

use super::super::{Convert, DocumentError};
use super::context::{
    ForeignTagAction, HtmlContextStack, ImplicitCloseStack, NoscriptMode, RawTextMode,
    classify_rawtext_tag,
};
use super::html_markdown_from_str;
use super::stream::run_streamed;
use crate::html_encoding::HtmlDecoding;

pub(crate) const MAX_MAIN_CONTENT_ELEMENTS: usize = 200_000;
pub(crate) const MAX_MAIN_CONTENT_DEPTH: usize = 256;
pub(crate) const MAX_MAIN_CONTENT_HEADINGS: usize = 256;
pub(crate) const MAX_MAIN_CONTENT_METAS: usize = 256;
pub(crate) const MAX_MAIN_CONTENT_HEADING_CHARS: usize = 4_096;
pub(crate) const MAX_MAIN_CONTENT_PREFIX_DEPTH: usize = 32;
pub(crate) const MAX_MAIN_CONTENT_PREFIX_AMPLIFICATION_BYTES: u64 = 64 * 1024 * 1024;

/// Ceiling on the serialized HTML the exclusion filter may emit. A 32 MiB
/// input can expand at most 6x through attribute entity escaping (`&quot;`);
/// 256 MiB keeps that headroom while bounding a caller-raised input ceiling.
const MAX_FILTER_OUTPUT_BYTES: usize = 256 * 1024 * 1024;

fn filter_error(what: &str) -> DocumentError {
    Convert(format!("html main-content exclude filter refused: {what}"))
}

fn preflight_error(what: &str) -> DocumentError {
    Convert(format!("html main-content preflight refused: {what}"))
}

/// Extract main-content GFM markdown from already-decoded HTML. `exclude_tags`
/// was validated by the caller; an empty list skips the source-HTML filter.
pub(super) fn extract_markdown(
    html: &str,
    exclude_tags: &[String],
) -> Result<String, DocumentError> {
    if exclude_tags.is_empty() {
        preflight_html(html)?;
        return extract_with_legible(html);
    }
    let filtered = filter_html(html, exclude_tags)?;
    let empty_body =
        filtered.removed_content && !filtered.kept_visible_text && !filtered.kept_media_or_script;
    if empty_body {
        return Ok(String::new());
    }
    preflight_html(&filtered.html)?;
    extract_with_legible(&filtered.html)
}

fn extract_with_legible(html: &str) -> Result<String, DocumentError> {
    let options = legible::Options::new()
        .max_elems_to_parse(MAX_MAIN_CONTENT_ELEMENTS)
        .nb_top_candidates(5)
        .char_threshold(500)
        .keep_classes(true)
        .disable_json_ld(true)
        .link_density_modifier(0.0)
        .debug(false);
    let document = legible::Document::new(html);
    let article = document
        .parse(None, Some(options))
        .map_err(map_legible_error)?;
    let legible::Article { content, .. } = article;
    html_markdown_from_str(&content, &[])
}

fn map_legible_error(error: legible::Error) -> DocumentError {
    match error {
        legible::Error::NoBody | legible::Error::NoContent => {
            Convert("html main-content extraction found no readable content".into())
        }
        legible::Error::TooManyElements(found, max) => Convert(format!(
            "html main-content extraction exceeded the element ceiling ({found} elements, max {max})"
        )),
        legible::Error::InvalidUrl(err) => Convert(format!(
            "html main-content extraction base URL was invalid: {err}"
        )),
    }
}

// ---------------------------------------------------------------------------
// Source-HTML exclude_tags subtree filter
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum DropScope {
    None,
    /// The drop root is open at this 1-based stack depth.
    Element {
        depth: usize,
    },
    /// A dropped raw-text element: its body runs to the raw-text end tag.
    RawText,
}

struct FilterState {
    exclusions: HashSet<String>,
    context: HtmlContextStack,
    stack: ImplicitCloseStack,
    rawtext: Option<RawTextSpec>,
    drop_scope: DropScope,
    elements: usize,
    output: String,
    scratch: String,
    removed_any: bool,
    removed_content: bool,
    kept_visible_text: bool,
    kept_media_or_script: bool,
    in_body: bool,
    error: Option<DocumentError>,
}

#[derive(Clone, Copy)]
struct RawTextSpec {
    mode: RawTextMode,
    visible: bool,
}

fn filter_rawtext_spec(name: &str) -> Option<RawTextSpec> {
    // `legible` parses with scripting disabled, so `noscript` contents
    // are markup rather than raw text in both main-content passes.
    let mode = classify_rawtext_tag(name, NoscriptMode::Markup)?;
    let visible = !matches!(name, "script" | "style" | "title");
    Some(RawTextSpec { mode, visible })
}

fn is_content_media_tag(name: &str) -> bool {
    matches!(
        name,
        "img"
            | "picture"
            | "video"
            | "audio"
            | "canvas"
            | "iframe"
            | "embed"
            | "object"
            | "svg"
            | "math"
    )
}

fn is_media_or_script_tag(name: &str) -> bool {
    is_content_media_tag(name) || matches!(name, "script" | "style")
}

struct FilteredHtml<'a> {
    html: Cow<'a, str>,
    removed_content: bool,
    kept_visible_text: bool,
    kept_media_or_script: bool,
}

impl FilterState {
    fn new(exclusions: HashSet<String>, input_len: usize) -> Self {
        Self {
            exclusions,
            context: HtmlContextStack::default(),
            stack: ImplicitCloseStack::new(),
            rawtext: None,
            drop_scope: DropScope::None,
            elements: 0,
            output: String::with_capacity(input_len.min(1024 * 1024)),
            scratch: String::new(),
            removed_any: false,
            removed_content: false,
            kept_visible_text: false,
            kept_media_or_script: false,
            in_body: false,
            error: None,
        }
    }

    fn fail(&mut self, what: &str) {
        if self.error.is_none() {
            self.error = Some(filter_error(what));
        }
    }

    fn append_output(&mut self, text: &str) {
        if self.error.is_some() {
            return;
        }
        let Some(next) = self.output.len().checked_add(text.len()) else {
            self.fail("serialized output size overflowed");
            return;
        };
        if next > MAX_FILTER_OUTPUT_BYTES {
            self.fail("serialized output exceeded the ceiling");
            return;
        }
        self.output.push_str(text);
    }

    fn append_scratch(&mut self) {
        if self.error.is_some() {
            return;
        }
        let scratch = std::mem::take(&mut self.scratch);
        self.append_output(&scratch);
        self.scratch = scratch;
    }

    fn scratch_fits(&mut self, bound: usize) -> bool {
        if self.error.is_some() {
            return false;
        }
        if bound > MAX_FILTER_OUTPUT_BYTES.saturating_sub(self.output.len()) {
            self.fail("serialized output exceeded the ceiling");
            return false;
        }
        true
    }

    fn serialize_start_tag(&mut self, tag: &Tag) {
        let mut bound = tag.name.len().saturating_add(3);
        for attr in &tag.attrs {
            bound = bound
                .saturating_add(1)
                .saturating_add(attr.name.local.len())
                .saturating_add(attr.name.prefix.as_ref().map_or(0, |p| p.len() + 1))
                .saturating_add(3)
                .saturating_add(attr.value.len().saturating_mul(6));
        }
        if !self.scratch_fits(bound) {
            return;
        }
        self.scratch.clear();
        self.scratch.push('<');
        self.scratch.push_str(tag.name.as_ref());
        for attr in &tag.attrs {
            self.scratch.push(' ');
            if let Some(prefix) = &attr.name.prefix {
                self.scratch.push_str(prefix.as_ref());
                self.scratch.push(':');
            }
            self.scratch.push_str(attr.name.local.as_ref());
            self.scratch.push_str("=\"");
            escape_html_attr_into(&mut self.scratch, attr.value.as_ref());
            self.scratch.push('"');
        }
        if tag.self_closing {
            self.scratch.push_str("/>");
        } else {
            self.scratch.push('>');
        }
        self.append_scratch();
    }

    fn serialize_end_tag(&mut self, name: &LocalName) {
        if !self.scratch_fits(name.len().saturating_add(3)) {
            return;
        }
        self.scratch.clear();
        self.scratch.push_str("</");
        self.scratch.push_str(name.as_ref());
        self.scratch.push('>');
        self.append_scratch();
    }

    fn serialize_comment(&mut self, text: &str) {
        if !self.scratch_fits(text.len().saturating_add(7)) {
            return;
        }
        self.scratch.clear();
        self.scratch.push_str("<!--");
        self.scratch.push_str(text);
        self.scratch.push_str("-->");
        self.append_scratch();
    }

    fn serialize_doctype(&mut self, doctype: &Doctype) {
        let name = doctype.name.as_deref().unwrap_or("html");
        if !self.scratch_fits(name.len().saturating_add(11)) {
            return;
        }
        self.scratch.clear();
        self.scratch.push_str("<!DOCTYPE ");
        self.scratch.push_str(name);
        self.scratch.push('>');
        self.append_scratch();
    }

    fn observe_text(&mut self, text: &str, rawtext: Option<RawTextSpec>) {
        let has_non_whitespace = text.chars().any(|ch| !ch.is_whitespace());
        if rawtext.is_none() && has_non_whitespace && !self.context.in_template() {
            self.in_body = true;
        }
        let visible = rawtext.is_none_or(|spec| spec.visible)
            && self.in_body
            && !self.context.in_template()
            && has_non_whitespace;
        match self.drop_scope {
            DropScope::None => {
                if visible {
                    self.kept_visible_text = true;
                }
                let escape = rawtext.is_none_or(|spec| spec.mode.needs_text_escape());
                let bound = if escape {
                    text.len().saturating_mul(5)
                } else {
                    text.len()
                };
                if !self.scratch_fits(bound) {
                    return;
                }
                self.scratch.clear();
                if escape {
                    escape_html_text_into(&mut self.scratch, text);
                } else {
                    self.scratch.push_str(text);
                }
                self.append_scratch();
            }
            DropScope::Element { .. } | DropScope::RawText => {
                if visible {
                    self.removed_content = true;
                }
            }
        }
    }

    fn mark_media_or_script(&mut self, name: &str) {
        if self.in_body && !self.context.in_template() && is_media_or_script_tag(name) {
            self.kept_media_or_script = true;
        }
    }

    fn is_dropped(&self) -> bool {
        !matches!(self.drop_scope, DropScope::None)
    }

    fn process_token(&mut self, token: Token) -> TokenSinkResult<()> {
        if self.error.is_some() {
            return TokenSinkResult::Continue;
        }
        if let Some(rawtext) = self.rawtext {
            match token {
                Token::CharacterTokens(text) => self.observe_text(&text, Some(rawtext)),
                Token::NullCharacterToken => self.observe_text("\u{fffd}", Some(rawtext)),
                Token::TagToken(tag) => return self.process_tag(tag),
                Token::CommentToken(_)
                | Token::DoctypeToken(_)
                | Token::EOFToken
                | Token::ParseError(_) => {}
            }
            return TokenSinkResult::Continue;
        }

        match token {
            Token::CharacterTokens(text) => self.observe_text(&text, None),
            Token::NullCharacterToken => self.observe_text("\u{fffd}", None),
            Token::CommentToken(text) => {
                if !self.is_dropped() {
                    self.serialize_comment(&text);
                }
            }
            Token::DoctypeToken(doctype) => {
                if !self.is_dropped() {
                    self.serialize_doctype(&doctype);
                }
            }
            Token::TagToken(tag) => return self.process_tag(tag),
            Token::EOFToken | Token::ParseError(_) => {}
        }
        TokenSinkResult::Continue
    }

    fn process_tag(&mut self, tag: Tag) -> TokenSinkResult<()> {
        let foreign = self.context.is_foreign_tag(&tag);
        let (html, popped_foreign) = if foreign {
            match self.context.process_foreign_tag_ref(&tag) {
                ForeignTagAction::Consumed => (false, 0),
                ForeignTagAction::Breakout { popped_foreign } => (true, popped_foreign),
                ForeignTagAction::ReprocessInHtml => (true, 0),
            }
        } else {
            (true, 0)
        };
        if popped_foreign > 0 {
            let depth = self.stack.pop_foreign_breakout(popped_foreign);
            if let DropScope::Element { depth: drop_depth } = self.drop_scope
                && depth < drop_depth
            {
                self.drop_scope = DropScope::None;
            }
        }

        if tag.kind == TagKind::EndTag {
            if html {
                self.context.process_html_end_tag(&tag.name);
            }
            let scope_before = self.drop_scope;
            let rawtext_ended = self.rawtext.take().is_some();
            let outcome = self.stack.end(&tag.name, html);
            let matched_index = outcome.matched_index;
            let removed_index = outcome.removed_index;
            if let DropScope::Element { depth } = scope_before
                && (matched_index.is_some_and(|index| index + 1 == depth)
                    || (removed_index.is_none()
                        && matched_index.is_some_and(|index| index + 1 < depth)))
            {
                self.drop_scope = DropScope::None;
            }
            if rawtext_ended && matches!(scope_before, DropScope::RawText) {
                self.drop_scope = DropScope::None;
            }
            let keep_token = match scope_before {
                DropScope::None => true,
                DropScope::RawText => false,
                DropScope::Element { depth } => {
                    matched_index.is_some_and(|index| index + 1 < depth)
                }
            };
            if keep_token {
                self.serialize_end_tag(&tag.name);
            }
            return TokenSinkResult::Continue;
        }

        // Start tag: count toward the filter's own element ceiling.
        self.elements += 1;
        if self.elements > MAX_MAIN_CONTENT_ELEMENTS {
            self.fail("element ceiling exceeded");
            return TokenSinkResult::Continue;
        }

        let name = tag.name.clone();
        let name_str: &str = name.as_ref();
        let excluded = html && self.exclusions.contains(name_str);
        let rawtext = if html {
            filter_rawtext_spec(name_str)
        } else {
            None
        };
        let entered_foreign = if html {
            let head_allowed = matches!(
                name_str,
                "html"
                    | "head"
                    | "base"
                    | "basefont"
                    | "bgsound"
                    | "link"
                    | "meta"
                    | "title"
                    | "style"
                    | "script"
                    | "noscript"
                    | "noframes"
                    | "template"
            );
            if !head_allowed {
                self.in_body = true;
            }
            self.context.push_html_start_tag(&name, tag.self_closing)
        } else {
            false
        };

        // HTML5 ignores the self-closing slash on every non-void HTML element.
        // Only foreign self-closing elements (`<svg/>`, `<math/>`, `<rect/>`)
        // close immediately; HTML void elements are handled by the stack's
        // void-element table.
        let stack_html = html && !entered_foreign;
        let self_closing = tag.self_closing && !stack_html;
        let outcome = self.stack.start(&name, self_closing, stack_html);
        let open_depth_before_push = outcome.depth_before_push;
        if self.stack.depth() > MAX_MAIN_CONTENT_DEPTH {
            self.fail("element depth ceiling exceeded");
            return TokenSinkResult::Continue;
        }
        if let DropScope::Element { depth } = self.drop_scope
            && (outcome.removed_index == Some(depth - 1) || open_depth_before_push < depth)
        {
            self.drop_scope = DropScope::None;
        }

        let already_dropped = self.is_dropped();
        if already_dropped || excluded {
            self.removed_any = true;
            if html && self.in_body && !self.context.in_template() && is_content_media_tag(name_str)
            {
                self.removed_content = true;
            }
            if !already_dropped {
                match (rawtext, outcome.pushed) {
                    (Some(_), true) => self.drop_scope = DropScope::RawText,
                    (Some(_), false) => {}
                    (None, true) => {
                        self.drop_scope = DropScope::Element {
                            depth: self.stack.physical_depth(),
                        };
                    }
                    (None, false) => {}
                }
            }
            if let Some(spec) = rawtext {
                if outcome.pushed {
                    self.rawtext = Some(spec);
                    return spec.mode.to_sink_result();
                }
                return TokenSinkResult::Continue;
            }
            return TokenSinkResult::Continue;
        }

        self.serialize_start_tag(&tag);
        if html {
            self.mark_media_or_script(name_str);
        }
        if let Some(spec) = rawtext {
            self.rawtext = Some(spec);
            return spec.mode.to_sink_result();
        }
        TokenSinkResult::Continue
    }
}

fn escape_html_text_into(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

fn escape_html_attr_into(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
}

struct FilterSink {
    state: RefCell<FilterState>,
    done: Cell<bool>,
}

impl TokenSink for FilterSink {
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
        if state.error.is_some() {
            self.done.set(true);
            return TokenSinkResult::Continue;
        }
        result
    }
}

fn filter_html<'a>(
    html: &'a str,
    exclude_tags: &[String],
) -> Result<FilteredHtml<'a>, DocumentError> {
    let exclusions: HashSet<String> = exclude_tags
        .iter()
        .map(|tag| tag.to_ascii_lowercase())
        .collect();
    let state = FilterState::new(exclusions, html.len());
    let sink = run_streamed(
        FilterSink {
            state: RefCell::new(state),
            done: Cell::new(false),
        },
        HtmlDecoding::Borrowed(html),
        |sink| sink.done.get(),
    );
    let state = sink.state.into_inner();
    if let Some(error) = state.error {
        return Err(error);
    }
    let FilterState {
        output,
        removed_any,
        removed_content,
        kept_visible_text,
        kept_media_or_script,
        ..
    } = state;
    Ok(FilteredHtml {
        html: if removed_any {
            Cow::Owned(output)
        } else {
            Cow::Borrowed(html)
        },
        removed_content,
        kept_visible_text,
        kept_media_or_script,
    })
}

// ---------------------------------------------------------------------------
// Zero-DOM main-content preflight
// ---------------------------------------------------------------------------

struct ActiveHeading {
    depth: usize,
    start_scalars: u64,
}

struct PreflightState {
    context: HtmlContextStack,
    stack: ImplicitCloseStack,
    elements: usize,
    headings: usize,
    metas: usize,
    active_headings: Vec<ActiveHeading>,
    total_scalars: u64,
    prefix_amplification_bytes: u64,
    error: Option<DocumentError>,
}

impl PreflightState {
    fn new() -> Self {
        Self {
            context: HtmlContextStack::default(),
            stack: ImplicitCloseStack::new(),
            elements: 0,
            headings: 0,
            metas: 0,
            active_headings: Vec::new(),
            total_scalars: 0,
            prefix_amplification_bytes: 0,
            error: None,
        }
    }

    fn fail(&mut self, what: &str) {
        if self.error.is_none() {
            self.error = Some(preflight_error(what));
        }
    }

    fn drop_headings_deeper_than(&mut self, depth: usize) {
        while self
            .active_headings
            .last()
            .is_some_and(|heading| heading.depth > depth)
        {
            self.active_headings.pop();
        }
    }

    fn note_scalars(&mut self, count: u64) {
        if self.error.is_some() {
            return;
        }
        self.total_scalars = self.total_scalars.saturating_add(count);
        if let Some(oldest) = self.active_headings.first()
            && self.total_scalars.saturating_sub(oldest.start_scalars)
                > MAX_MAIN_CONTENT_HEADING_CHARS as u64
        {
            self.fail("heading or title character ceiling exceeded");
        }
    }

    fn note_prefix_amplification(&mut self, amount: u64) {
        if self.error.is_some() || amount == 0 {
            return;
        }
        let Some(next) = self.prefix_amplification_bytes.checked_add(amount) else {
            self.fail("prefix amplification overflowed");
            return;
        };
        if next > MAX_MAIN_CONTENT_PREFIX_AMPLIFICATION_BYTES {
            self.fail("prefix amplification ceiling exceeded");
            return;
        }
        self.prefix_amplification_bytes = next;
    }

    fn note_prefix_element(&mut self) {
        let prefix_depth = self.stack.prefix_depth() as u64;
        if prefix_depth > 0 {
            if let Some(amount) = prefix_depth.checked_mul(2) {
                self.note_prefix_amplification(amount);
            } else {
                self.fail("prefix amplification overflowed");
            }
        }
    }

    fn note_character_text(&mut self, text: &str) {
        let scalars = text.chars().count() as u64;
        self.note_scalars(scalars);
        let prefix_depth = self.stack.prefix_depth() as u64;
        if prefix_depth > 0 {
            let newlines = text
                .bytes()
                .filter(|byte| matches!(byte, b'\n' | b'\r'))
                .count() as u64;
            if newlines > 0 {
                let Some(amount) = newlines
                    .checked_mul(prefix_depth)
                    .and_then(|value| value.checked_mul(2))
                else {
                    self.fail("prefix amplification overflowed");
                    return;
                };
                self.note_prefix_amplification(amount);
            }
        }
    }

    fn process_token(&mut self, token: Token) -> TokenSinkResult<()> {
        if self.error.is_some() {
            return TokenSinkResult::Continue;
        }
        let foreign = self.context.is_foreign_token(&token);
        match token {
            Token::CharacterTokens(text) => {
                self.note_character_text(&text);
                TokenSinkResult::Continue
            }
            Token::NullCharacterToken => {
                self.note_scalars(1);
                TokenSinkResult::Continue
            }
            Token::TagToken(tag) => self.process_tag(tag, foreign),
            Token::CommentToken(_)
            | Token::DoctypeToken(_)
            | Token::EOFToken
            | Token::ParseError(_) => TokenSinkResult::Continue,
        }
    }

    fn process_tag(&mut self, tag: Tag, foreign: bool) -> TokenSinkResult<()> {
        let (html, popped_foreign) = if foreign {
            match self.context.process_foreign_tag_ref(&tag) {
                ForeignTagAction::Consumed => (false, 0),
                ForeignTagAction::Breakout { popped_foreign } => (true, popped_foreign),
                ForeignTagAction::ReprocessInHtml => (true, 0),
            }
        } else {
            (true, 0)
        };
        if popped_foreign > 0 {
            let depth = self.stack.pop_foreign_breakout(popped_foreign);
            self.drop_headings_deeper_than(depth);
        }
        if tag.kind == TagKind::EndTag {
            if html {
                self.context.process_html_end_tag(&tag.name);
            }
            let outcome = self.stack.end(&tag.name, html);
            if html
                && (&*tag.name == "br" || (&*tag.name == "p" && outcome.matched_index.is_none()))
            {
                // HTML5 turns `</br>` into a start tag and creates a paragraph
                // for `</p>` when no paragraph is open in button scope.
                self.note_prefix_element();
            }
            if outcome.removed_index.is_none() {
                self.drop_headings_deeper_than(outcome.depth);
            }
            return TokenSinkResult::Continue;
        }

        self.elements += 1;
        if self.elements > MAX_MAIN_CONTENT_ELEMENTS {
            self.fail("element ceiling exceeded");
            return TokenSinkResult::Continue;
        }

        let name = tag.name.as_ref();
        let entered_foreign = html
            && self
                .context
                .push_html_start_tag(&tag.name, tag.self_closing);

        // HTML5 ignores the self-closing slash on every non-void HTML
        // element. Only foreign self-closing elements (including `<svg/>` and
        // `<math/>`) close immediately; HTML void elements are handled by the
        // stack's void-element table.
        let stack_html = html && !entered_foreign;
        let self_closing = tag.self_closing && !stack_html;
        let outcome = self.stack.start(&tag.name, self_closing, stack_html);
        let open_depth_before_push = outcome.depth_before_push;
        self.drop_headings_deeper_than(open_depth_before_push);
        if self.stack.depth() > MAX_MAIN_CONTENT_DEPTH {
            self.fail("element depth ceiling exceeded");
            return TokenSinkResult::Continue;
        }
        if self.stack.prefix_depth() > MAX_MAIN_CONTENT_PREFIX_DEPTH {
            self.fail("Markdown prefix nesting ceiling exceeded");
            return TokenSinkResult::Continue;
        }

        if html {
            match name {
                "h1" | "h2" => {
                    self.headings += 1;
                    if self.headings > MAX_MAIN_CONTENT_HEADINGS {
                        self.fail("heading count ceiling exceeded");
                        return TokenSinkResult::Continue;
                    }
                    self.active_headings.push(ActiveHeading {
                        depth: self.stack.physical_depth() + usize::from(!outcome.pushed),
                        start_scalars: self.total_scalars,
                    });
                }
                "meta" => {
                    self.metas += 1;
                    if self.metas > MAX_MAIN_CONTENT_METAS {
                        self.fail("meta count ceiling exceeded");
                        return TokenSinkResult::Continue;
                    }
                }
                "title" => {
                    self.active_headings.push(ActiveHeading {
                        depth: self.stack.physical_depth() + usize::from(!outcome.pushed),
                        start_scalars: self.total_scalars,
                    });
                }
                _ => {}
            }
            if matches!(name, "br" | "p" | "li" | "div") {
                self.note_prefix_element();
            }
            // `legible` parses with scripting disabled, so `<noscript>` parses
            // as markup here (matching `FilterState`, unlike `html_links`).
            if let Some(mode) = classify_rawtext_tag(name, NoscriptMode::Markup) {
                return mode.to_sink_result();
            }
        }
        TokenSinkResult::Continue
    }
}

struct PreflightSink {
    state: RefCell<PreflightState>,
    done: Cell<bool>,
}

impl TokenSink for PreflightSink {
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
        if state.error.is_some() {
            self.done.set(true);
            return TokenSinkResult::Continue;
        }
        result
    }
}

pub(crate) fn preflight_html(html: &str) -> Result<(), DocumentError> {
    let sink = run_streamed(
        PreflightSink {
            state: RefCell::new(PreflightState::new()),
            done: Cell::new(false),
        },
        HtmlDecoding::Borrowed(html),
        |sink| sink.done.get(),
    );
    let state = sink.state.into_inner();
    if let Some(error) = state.error {
        return Err(error);
    }
    Ok(())
}

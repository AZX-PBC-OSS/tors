//! Main-content extraction: a private `legible` adapter behind the shared
//! zero-DOM streaming passes. The raw title is scanned before this module
//! runs; this module optionally filters source-HTML subtrees for
//! `exclude_tags`, enforces the bounded preflight ceilings before `legible`
//! allocates its DOM, and then converts only `legible`'s cleaned article
//! fragment through the existing HTML Markdown lane.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};

use html5ever::LocalName;
use html5ever::tokenizer::{Doctype, Tag, TagKind, Token, TokenSink, TokenSinkResult};
use memchr::memchr_iter;

use super::super::{Convert, DocumentError};
use super::context::{
    ForeignTagAction, HtmlContextStack, ImplicitCloseStack, NoscriptMode, RawTextMode,
    classify_rawtext_tag,
};
use super::html_markdown_from_str;
use super::stream::run_streamed;
use crate::html_encoding::{HtmlDecoding, is_html_whitespace};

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

/// HTML5 end tags that parser rules turn into newly synthesized DOM elements:
/// `</br>` is reprocessed as a `<br>` start tag, and `</p>` with no paragraph
/// open in button scope creates and closes a paragraph.
fn is_synthesized_end_tag(html: bool, name: &LocalName, matched_index: Option<usize>) -> bool {
    html && (&**name == "br" || (&**name == "p" && matched_index.is_none()))
}

/// Extract main-content GFM markdown from already-decoded HTML. `exclude_tags`
/// was validated by the caller; a document with no candidate excluded start
/// tag skips the source-HTML filter and its serialization buffer entirely.
pub(super) fn extract_markdown(
    html: &str,
    exclude_tags: &[String],
) -> Result<String, DocumentError> {
    let exclusions = ExcludedTags::from_slice(exclude_tags);
    if !exclusions.may_contain(html) {
        preflight_html(html)?;
        return extract_with_legible(html);
    }
    let filtered = filter_html(html, exclusions)?;
    let empty_body =
        filtered.removed_content && !filtered.kept_visible_text && !filtered.kept_media_or_script;
    if empty_body {
        return Ok(String::new());
    }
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
enum FrameState {
    Kept,
    Dropped,
    Tombstone,
}

/// The caller's normalized `exclude_tags` set plus the conservative
/// start-tag pre-check that lets a document with no excluded-tag candidate
/// skip the source-HTML filter and its serialization buffer entirely.
struct ExcludedTags {
    /// ASCII-lowercased, sorted, deduplicated candidate tag names.
    tags: Vec<String>,
    /// Bitmask over `b'a'..=b'z'` of candidate names whose first byte is ASCII
    /// alphabetic (HTML5 enters the tag-name state only on an ASCII letter).
    first_letter_mask: u32,
    min_len: usize,
    max_len: usize,
    has_non_ascii: bool,
}

impl ExcludedTags {
    fn from_slice(exclude_tags: &[String]) -> Self {
        let mut tags: Vec<String> = exclude_tags
            .iter()
            .filter(|tag| !tag.is_empty())
            .map(|tag| tag.to_ascii_lowercase())
            .collect();
        tags.sort_unstable();
        tags.dedup();
        let mut first_letter_mask = 0u32;
        let mut min_len = usize::MAX;
        let mut max_len = 0usize;
        let mut has_non_ascii = false;
        for tag in &tags {
            let bytes = tag.as_bytes();
            let Some(&first) = bytes.first() else {
                continue;
            };
            if !first.is_ascii_alphabetic() {
                continue;
            }
            first_letter_mask |= 1u32 << (first.to_ascii_lowercase() - b'a');
            min_len = min_len.min(bytes.len());
            max_len = max_len.max(bytes.len());
            if !tag.is_ascii() {
                has_non_ascii = true;
            }
        }
        Self {
            tags,
            first_letter_mask,
            min_len: if min_len == usize::MAX { 0 } else { min_len },
            max_len,
            has_non_ascii,
        }
    }

    fn contains(&self, name: &str) -> bool {
        self.contains_bytes(name.as_bytes())
    }

    fn contains_bytes(&self, candidate: &[u8]) -> bool {
        self.tags
            .binary_search_by(|tag| tag.as_bytes().cmp(candidate))
            .is_ok()
    }

    /// Conservative zero-false-negative pre-check: whether `html` has a `<`
    /// that can open an HTML5 start tag whose name matches an excluded tag. A
    /// false positive merely runs the filter; a false negative would skip an
    /// exclusion.
    fn may_contain(&self, html: &str) -> bool {
        if self.tags.is_empty() {
            return false;
        }
        if self.has_non_ascii {
            return true;
        }
        let bytes = html.as_bytes();
        for lt in memchr_iter(b'<', bytes) {
            let start = lt + 1;
            let Some(&first) = bytes.get(start) else {
                continue;
            };
            if !first.is_ascii_alphabetic() {
                continue;
            }
            if self.first_letter_mask & (1u32 << (first.to_ascii_lowercase() - b'a')) == 0 {
                continue;
            }
            // WHATWG tag-name state: the name runs to a whitespace, `/`, `>`,
            // or EOF terminator; a run longer than `max_len` cannot match.
            // Conservatively run the filter for longer candidates so one probe
            // stays bounded and never allocates, even for a huge Rust-side
            // exclusion name.
            let remaining = &bytes[start..];
            let mut len = 0usize;
            let mut terminated = false;
            while len <= self.max_len {
                match remaining.get(len) {
                    Some(&byte) if is_html_tag_name_terminator(byte) => {
                        terminated = true;
                        break;
                    }
                    Some(_) if len == 64 && self.max_len > 64 => return true,
                    Some(_) => len += 1,
                    None => {
                        terminated = true;
                        break;
                    }
                }
            }
            if !terminated || len < self.min_len || len > self.max_len {
                continue;
            }
            let mut lowered = [0u8; 64];
            debug_assert!(len <= lowered.len());
            for (slot, byte) in lowered.iter_mut().zip(&remaining[..len]) {
                *slot = byte.to_ascii_lowercase();
            }
            if self.contains_bytes(&lowered[..len]) {
                return true;
            }
        }
        false
    }
}

fn is_html_tag_name_terminator(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0c | b'/' | b'>')
}

#[cfg(test)]
pub(crate) fn may_contain_excluded_tag(html: &str, exclude_tags: &[String]) -> bool {
    ExcludedTags::from_slice(exclude_tags).may_contain(html)
}

struct FilterState {
    exclusions: ExcludedTags,
    context: HtmlContextStack,
    stack: ImplicitCloseStack,
    frames: Vec<FrameState>,
    active_dropped: usize,
    rawtext: Option<RawTextSpec>,
    preflight: PreflightState,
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
    escape_text: bool,
}

fn filter_rawtext_spec(name: &str) -> Option<RawTextSpec> {
    // `legible` parses with scripting disabled, so `noscript` contents
    // are markup rather than raw text in both main-content passes.
    let mode = classify_rawtext_tag(name, NoscriptMode::Markup)?;
    let visible = !matches!(name, "script" | "style" | "title");
    Some(RawTextSpec {
        mode,
        visible,
        escape_text: mode.needs_text_escape(),
    })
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
    fn new(exclusions: ExcludedTags, input_len: usize) -> Self {
        Self {
            exclusions,
            context: HtmlContextStack::default(),
            stack: ImplicitCloseStack::new(),
            frames: Vec::new(),
            active_dropped: 0,
            rawtext: None,
            preflight: PreflightState::new(),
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
        if rawtext.is_none()
            && self.stack.current_is_html_colgroup()
            && text.bytes().any(|byte| !is_html_whitespace(byte))
            && let Some(depth) = self.stack.pop_current_colgroup()
        {
            self.pop_frames_to(depth);
            self.debug_assert_mirror();
        }
        let has_non_whitespace = text.chars().any(|ch| !ch.is_whitespace());
        if rawtext.is_none() && has_non_whitespace && !self.context.in_template() {
            self.in_body = true;
        }
        let visible = rawtext.is_none_or(|spec| spec.visible)
            && self.in_body
            && !self.context.in_template()
            && has_non_whitespace;
        if self.is_dropped() {
            if visible {
                self.removed_content = true;
            }
            return;
        }
        if visible {
            self.kept_visible_text = true;
        }
        let escape = rawtext.is_none_or(|spec| spec.escape_text);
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
        if self.error.is_none() {
            self.preflight.note_character_text(text);
        }
    }

    fn mark_media_or_script(&mut self, name: &str) {
        if self.in_body && !self.context.in_template() && is_media_or_script_tag(name) {
            self.kept_media_or_script = true;
        }
    }

    fn is_dropped(&self) -> bool {
        self.active_dropped > 0
    }

    fn tombstone_frame(&mut self, index: usize) {
        if self.frames[index] == FrameState::Dropped {
            self.active_dropped -= 1;
        }
        self.frames[index] = FrameState::Tombstone;
    }

    fn pop_frames_to(&mut self, target_depth: usize) {
        while self.frames.len() > target_depth {
            if self.frames.pop() == Some(FrameState::Dropped) {
                self.active_dropped -= 1;
            }
        }
    }

    fn debug_assert_mirror(&self) {
        debug_assert_eq!(self.frames.len(), self.stack.physical_depth());
        debug_assert_eq!(
            self.active_dropped,
            self.frames
                .iter()
                .filter(|&&frame| frame == FrameState::Dropped)
                .count()
        );
    }

    fn process_token(&mut self, token: Token) -> TokenSinkResult<()> {
        if self.error.is_some() || self.preflight.error.is_some() {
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
            self.pop_frames_to(depth);
            self.debug_assert_mirror();
        }

        if tag.kind == TagKind::EndTag {
            if html {
                self.context.process_html_end_tag(&tag.name);
            }
            self.rawtext = None;
            let outcome = self.stack.end(&tag.name, html);
            let matched_state = outcome.matched_index.map(|index| self.frames[index]);
            if is_synthesized_end_tag(html, &tag.name, outcome.matched_index) {
                self.elements += 1;
                if self.elements > MAX_MAIN_CONTENT_ELEMENTS {
                    self.fail("element ceiling exceeded");
                    return TokenSinkResult::Continue;
                }
            }
            self.pop_frames_to(outcome.depth);
            if let Some(removed_index) = outcome.removed_index {
                self.tombstone_frame(removed_index);
            }
            self.debug_assert_mirror();
            let keep_token = match matched_state {
                Some(FrameState::Kept) => true,
                Some(FrameState::Dropped | FrameState::Tombstone) => false,
                None => !self.is_dropped(),
            };
            if keep_token {
                self.serialize_end_tag(&tag.name);
                if self.error.is_none() {
                    let _ = self.preflight.process_kept_tag(&tag);
                }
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
        self.pop_frames_to(outcome.depth_before_push);
        if let Some(removed_index) = outcome.removed_index {
            self.tombstone_frame(removed_index);
        }
        let dropped = self.is_dropped() || excluded;
        if outcome.pushed {
            if dropped {
                self.active_dropped += 1;
            }
            self.frames.push(if dropped {
                FrameState::Dropped
            } else {
                FrameState::Kept
            });
        }
        self.debug_assert_mirror();
        if self.stack.depth() > MAX_MAIN_CONTENT_DEPTH {
            self.fail("element depth ceiling exceeded");
            return TokenSinkResult::Continue;
        }

        if dropped {
            self.removed_any = true;
            if html && self.in_body && !self.context.in_template() && is_content_media_tag(name_str)
            {
                self.removed_content = true;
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
        let output_tokenizer = if self.error.is_none() {
            self.preflight.process_kept_tag(&tag)
        } else {
            TokenSinkResult::Continue
        };
        if html {
            self.mark_media_or_script(name_str);
        }
        if let Some(mut spec) = rawtext {
            if matches!(output_tokenizer, TokenSinkResult::Continue) {
                // An omitted foreign-content breakout can leave this kept
                // HTML raw-text element inside foreign content in the output.
                // Escape its body so reparsing cannot turn raw text into tags.
                spec.escape_text = true;
            }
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
        if state.error.is_some() || state.preflight.error.is_some() {
            self.done.set(true);
            return TokenSinkResult::Continue;
        }
        result
    }
}

fn filter_html<'a>(
    html: &'a str,
    exclusions: ExcludedTags,
) -> Result<FilteredHtml<'a>, DocumentError> {
    let state = FilterState::new(exclusions, html.len());
    let sink = run_streamed(
        FilterSink {
            state: RefCell::new(state),
            done: Cell::new(false),
        },
        HtmlDecoding::Borrowed(html),
        |sink| sink.done.get(),
    );
    let FilterState {
        output,
        removed_any,
        removed_content,
        kept_visible_text,
        kept_media_or_script,
        error,
        preflight,
        ..
    } = sink.state.into_inner();
    if let Some(error) = error.or(preflight.error) {
        return Err(error);
    }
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
        if self.stack.current_is_html_colgroup()
            && text.bytes().any(|byte| !is_html_whitespace(byte))
            && let Some(depth) = self.stack.pop_current_colgroup()
        {
            self.drop_headings_deeper_than(depth);
        }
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
                if !foreign && let Some(depth) = self.stack.pop_current_colgroup() {
                    self.drop_headings_deeper_than(depth);
                }
                self.note_scalars(1);
                TokenSinkResult::Continue
            }
            Token::TagToken(tag) => self.process_tag(&tag, foreign),
            Token::CommentToken(_)
            | Token::DoctypeToken(_)
            | Token::EOFToken
            | Token::ParseError(_) => TokenSinkResult::Continue,
        }
    }

    /// Process one tag from the kept-token stream of [`FilterState`], so this
    /// preflight observes exactly the post-filter DOM `legible` will parse.
    fn process_kept_tag(&mut self, tag: &Tag) -> TokenSinkResult<()> {
        if self.error.is_some() {
            return TokenSinkResult::Continue;
        }
        let foreign = self.context.is_foreign_tag(tag);
        self.process_tag(tag, foreign)
    }

    fn process_tag(&mut self, tag: &Tag, foreign: bool) -> TokenSinkResult<()> {
        let (html, popped_foreign) = if foreign {
            match self.context.process_foreign_tag_ref(tag) {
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
            if is_synthesized_end_tag(html, &tag.name, outcome.matched_index) {
                self.elements += 1;
                if self.elements > MAX_MAIN_CONTENT_ELEMENTS {
                    self.fail("element ceiling exceeded");
                    return TokenSinkResult::Continue;
                }
                self.note_prefix_element();
            }
            self.drop_headings_deeper_than(outcome.depth);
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

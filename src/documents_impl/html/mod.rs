//! The HTML surfaces: the markdown conversion lane, the fused title plus
//! markdown extraction, the zero-DOM streaming title scanner, and the zero-DOM
//! streaming link extractor. Byte-boundary decoding lives in
//! `crate::html_encoding`; `stream` owns the shared bounded feed window and
//! `context` owns the shared HTML5 context tracking and text normalization.

mod context;
mod links;
mod stream;

use std::borrow::Cow;
use std::cell::{Cell, RefCell};

use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use memchr::memchr;

use crate::html_encoding::{HtmlDecoding, html_decoding, html_text, is_html_whitespace};

use self::context::{ForeignNs, HtmlContextStack, normalize_html_text};
pub use self::links::html_links;
mod main_content;
#[cfg(test)]
pub(super) use self::links::html_links_with_budget;
#[cfg(test)]
pub(super) use self::main_content::{
    MAX_MAIN_CONTENT_DEPTH, MAX_MAIN_CONTENT_ELEMENTS, MAX_MAIN_CONTENT_HEADING_CHARS,
    MAX_MAIN_CONTENT_HEADINGS, MAX_MAIN_CONTENT_METAS, MAX_MAIN_CONTENT_PREFIX_AMPLIFICATION_BYTES,
    MAX_MAIN_CONTENT_PREFIX_DEPTH, preflight_html,
};
#[cfg(test)]
pub(super) use self::stream::FEED_CHUNK;
use self::stream::{feed_chunk, stream_decoded};

use super::DocumentError::Convert;
use super::{
    Backend, ConvertOptions, DocumentError, Engine, HtmlExtractOptions, HtmlExtracted, route,
};

/// The HTML conversion: html-to-markdown-rs under the options the lane
/// measured with. `extract_metadata: false` suppresses the YAML frontmatter
/// its default configuration emits for `<title>`/`<meta>`: the body is the
/// IR, and the title is not body content (a document's own `<h1>` carries
/// the identity). [`html_text`] decodes bytes at the door (BOM sniffing for
/// UTF-8/UTF-16LE/UTF-16BE with BOM stripping, 1,024-byte WHATWG `<meta>`
/// prescan, valid UTF-8 fast path, and bounded `chardetng` fallback): a BOM
/// is an encoding signature, not content, and left in place it would ride
/// into the markdown as an invisible U+FEFF.
///
/// `exclude_tags` are the caller's element exclusions (validated bare tag
/// names), handed to the engine as `exclude_selectors`: its DOM-walk pass
/// drops every matching element together with its nested descendants, and
/// `TierStrategy::Auto` routes a non-empty list to that pass by itself
/// (the Tier-1 byte scanner cannot evaluate selectors). The engine treats
/// an unparseable selector as matching nothing, which is why the names are
/// validated at the boundary rather than passed through.
pub(super) fn html_markdown(
    bytes: &[u8],
    exclude_tags: &[String],
) -> Result<String, DocumentError> {
    let html = html_text(bytes);
    html_markdown_from_str(&html, exclude_tags)
}

pub(super) fn html_markdown_from_str(
    html: &str,
    exclude_tags: &[String],
) -> Result<String, DocumentError> {
    let prepared = close_unterminated_script_or_style(html);
    let options = html_to_markdown_rs::ConversionOptions {
        extract_metadata: false,
        exclude_selectors: exclude_tags.to_vec(),
        ..Default::default()
    };
    html_to_markdown_rs::convert(&prepared, options)
        .map_err(|e| Convert(format!("html-to-markdown-rs: {e}")))
        .and_then(|result| {
            result
                .content
                .ok_or_else(|| Convert("html-to-markdown-rs: no content".into()))
        })
}

/// The HTML lane's decoded text, with any unterminated HTML-namespace
/// `<script>` or `<style>` raw-text block closed at EOF so the converter
/// drops its body under WHATWG raw-text rules instead of leaking raw JS/CSS
/// source as document text.
pub(super) fn html_prepared(bytes: &[u8]) -> Cow<'_, str> {
    match html_text(bytes) {
        Cow::Borrowed(text) => close_unterminated_script_or_style(text),
        Cow::Owned(text) => match close_unterminated_script_or_style(&text) {
            Cow::Borrowed(_) => Cow::Owned(text),
            Cow::Owned(closed) => Cow::Owned(closed),
        },
    }
}

/// Fast pre-filter: skip HTML5 tokenization altogether on pages that contain
/// no `<script` or `<style` tag prefix.
fn may_contain_script_or_style(html: &str) -> bool {
    let bytes = html.as_bytes();
    let mut at = 0;
    while let Some(offset) = memchr(b'<', &bytes[at..]) {
        let start = at + offset + 1;
        if let Some(rest) = bytes.get(start..)
            && ((rest.len() >= 6 && rest[..6].eq_ignore_ascii_case(b"script"))
                || (rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"style")))
        {
            return true;
        }
        at = start;
    }
    false
}

fn rawtext_for_start_tag(name: &str) -> Option<main_content::RawTextSpec> {
    match name {
        "script" => Some(main_content::RawTextSpec {
            visible: false,
            escape: false,
        }),
        "style" => Some(main_content::RawTextSpec {
            visible: false,
            escape: false,
        }),
        "title" => Some(main_content::RawTextSpec {
            visible: false,
            escape: true,
        }),
        "textarea" => Some(main_content::RawTextSpec {
            visible: true,
            escape: true,
        }),
        // `legible` parses with scripting disabled, so `noscript` contents
        // are markup rather than raw text in both main-content passes.
        "xmp" | "iframe" | "noembed" | "noframes" => Some(main_content::RawTextSpec {
            visible: true,
            escape: false,
        }),
        "plaintext" => Some(main_content::RawTextSpec {
            visible: true,
            escape: false,
        }),
        _ => None,
    }
}

#[derive(Default)]
struct UnclosedScriptStyleState {
    context: HtmlContextStack,
    in_rawtext: bool,
    open_rawtext: Option<&'static str>,
}

#[derive(Default)]
struct UnclosedScriptStyleSink {
    state: RefCell<UnclosedScriptStyleState>,
}

impl TokenSink for UnclosedScriptStyleSink {
    type Handle = ();

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.state.borrow().context.in_foreign_namespace()
    }

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        let mut state = self.state.borrow_mut();
        if state.in_rawtext {
            if matches!(
                token,
                Token::TagToken(Tag {
                    kind: TagKind::EndTag,
                    ..
                })
            ) {
                state.in_rawtext = false;
                state.open_rawtext = None;
            }
            return TokenSinkResult::Continue;
        }
        let foreign = state.context.is_foreign_token(&token);
        let Token::TagToken(tag) = token else {
            return TokenSinkResult::Continue;
        };
        let html_tag = if foreign {
            state.context.process_foreign_tag(tag)
        } else {
            Some(tag)
        };
        let Some(tag) = html_tag else {
            return TokenSinkResult::Continue;
        };
        if tag.kind == TagKind::EndTag {
            state.context.process_html_end_tag(&tag.name);
            return TokenSinkResult::Continue;
        }
        match &*tag.name {
            "template" => {
                state.context.push_template();
                TokenSinkResult::Continue
            }
            "svg" | "math" => {
                if !tag.self_closing {
                    let ns = if &*tag.name == "svg" {
                        ForeignNs::Svg
                    } else {
                        ForeignNs::MathMl
                    };
                    state.context.push_foreign_root(ns, tag.name);
                }
                TokenSinkResult::Continue
            }
            "script" => {
                state.in_rawtext = true;
                state.open_rawtext = Some("script");
                TokenSinkResult::RawData(RawKind::ScriptData)
            }
            "style" => {
                state.in_rawtext = true;
                state.open_rawtext = Some("style");
                TokenSinkResult::RawData(RawKind::Rawtext)
            }
            "title" | "textarea" => {
                state.in_rawtext = true;
                TokenSinkResult::RawData(RawKind::Rcdata)
            }
            "xmp" | "iframe" | "noembed" | "noframes" | "noscript" => {
                state.in_rawtext = true;
                TokenSinkResult::RawData(RawKind::Rawtext)
            }
            "plaintext" => TokenSinkResult::Plaintext,
            _ => {
                state.context.push_html_element_if_in_foreign(tag.name);
                TokenSinkResult::Continue
            }
        }
    }
}

/// If `html` reaches EOF inside an HTML-namespace `<script>` or `<style>`
/// raw-text element (according to WHATWG HTML5 tokenization), close that
/// element at EOF so downstream conversion strips its body instead of
/// emitting raw script/stylesheet text. Runs the zero-DOM `html5ever`
/// tokenizer (strictly linear in input length, immune to nesting depth) over
/// bounded [`FEED_CHUNK`] slices, so peak memory is one feed window rather
/// than a second copy of the document's tendril.
pub(super) fn close_unterminated_script_or_style(html: &str) -> Cow<'_, str> {
    if !may_contain_script_or_style(html) {
        return Cow::Borrowed(html);
    }
    let tokenizer = Tokenizer::new(
        UnclosedScriptStyleSink::default(),
        TokenizerOpts {
            discard_bom: false,
            ..Default::default()
        },
    );
    stream_decoded(HtmlDecoding::Borrowed(html), |chunk| {
        feed_chunk(&tokenizer, chunk);
        true
    });
    tokenizer.end();
    match tokenizer.sink.state.into_inner().open_rawtext {
        Some(tag) => {
            let mut closed = String::with_capacity(html.len() + tag.len() + 3);
            closed.push_str(html);
            closed.push_str("</");
            closed.push_str(tag);
            closed.push('>');
            Cow::Owned(closed)
        }
        None => Cow::Borrowed(html),
    }
}

/// One fused HTML pass: the document's own title and its
/// boilerplate-stripped GFM markdown from the same bytes.
///
/// The caller hands the bytes of an HTML document, no resolution step:
/// the function is the HTML lane's forced-format contract, exactly
/// `format="html"` on the conversion pair. The title is scanned from the
/// RAW input before `exclude_tags` reaches the converter, so excluding
/// `head`/`title` can never erase the very title the caller asked for.
/// The markdown is the HTML lane's conversion under
/// `ConvertOptions::exclude_tags` (validated names; `None` or empty is
/// the identity) with no YAML frontmatter: the page's `<title>` is `.title`,
/// not body content, and a body that legitimately opens with `---` keeps
/// its own rule.
///
/// One read, one decode, and one render: `route` enforces the lane's input
/// ceiling and the exclusion contract before either output is built,
/// `html_text` decodes the bytes once, and both the title scan and markdown
/// render borrow that decoded string.
/// `max_title_chars` bounds the title's codepoints (the binding validates
/// it as a positive int; `Some(0)` degenerates to `None`).
pub fn html_extract(
    bytes: Vec<u8>,
    max_title_chars: Option<usize>,
    options: ConvertOptions<'_>,
) -> Result<HtmlExtracted, DocumentError> {
    html_extract_with_options(
        bytes,
        max_title_chars,
        HtmlExtractOptions::new(options, false),
    )
}

/// [`html_extract`] with the HTML extraction knobs, including the
/// `main_content` switch. With `main_content = false` the call is
/// byte-identical to [`html_extract`]; with `main_content = true` the raw
/// `<title>` is scanned first, `exclude_tags` runs as a bounded source-HTML
/// subtree filter before extraction, a bounded zero-DOM preflight enforces
/// the resource ceilings, and `legible` selects the primary article body
/// before the existing HTML Markdown lane renders it.
pub fn html_extract_with_options(
    bytes: Vec<u8>,
    max_title_chars: Option<usize>,
    options: HtmlExtractOptions<'_>,
) -> Result<HtmlExtracted, DocumentError> {
    html_extract_with_options_cow(Cow::Owned(bytes), max_title_chars, options)
}

/// [`html_extract_with_options`], borrowing the caller's buffer instead of
/// taking ownership of it: the binding layer's entry, so a `data=` call
/// passes the caller's `PyBytes` through as [`Cow::Borrowed`]. The HTML lane
/// reads those bytes in place wherever the decoded text can borrow them.
#[doc(hidden)]
pub fn html_extract_with_options_cow(
    bytes: Cow<'_, [u8]>,
    max_title_chars: Option<usize>,
    options: HtmlExtractOptions<'_>,
) -> Result<HtmlExtracted, DocumentError> {
    let (_kind, engine, _resolved) = route(
        &bytes,
        None,
        Some("html"),
        Backend::Auto,
        None,
        &options.convert,
    )?;
    debug_assert_eq!(engine, Engine::Html2Md);
    let html = html_text(&bytes);
    let title = html_title_from_str(&html, max_title_chars);
    let exclude_tags = options.convert.exclude_tags.unwrap_or_default();
    let markdown = if options.main_content {
        main_content::extract_markdown(&html, exclude_tags)?
    } else {
        html_markdown_from_str(&html, exclude_tags)?
    };
    Ok(HtmlExtracted { title, markdown })
}

/// [`html_extract`], borrowing the caller's buffer: the fused HTML pass's
/// binding entry. The HTML lane reads the caller's bytes in place (the
/// decoded text may borrow them), so a `data=` call copies nothing.
#[doc(hidden)]
pub fn html_extract_cow(
    bytes: Cow<'_, [u8]>,
    max_title_chars: Option<usize>,
    options: ConvertOptions<'_>,
) -> Result<HtmlExtracted, DocumentError> {
    html_extract_with_options_cow(
        bytes,
        max_title_chars,
        HtmlExtractOptions::new(options, false),
    )
}

/// The first real HTML `<title>` element's text, or `None` when the
/// document has no title (or only an empty/whitespace/control one).
///
/// `max_chars` bounds the returned title's codepoints (the binding layer
/// validates it as a positive int before this runs; `Some(0)` degenerates
/// to `None`, the only answer zero codepoints admit).
///
/// Markup structure decides what is a title, driven directly on
/// [`html5ever::tokenizer::Tokenizer`] via a zero-DOM `TitleTokenSink`.
/// A `<title>` spelling is the document's title only as an HTML-namespace
/// `<title>` element in the document tree — never from a comment, a raw-text
/// element, a `<template>` fragment, a frameset document, or an
/// SVG/MathML-namespace `<title>` element. An HTML integration point's
/// children are HTML again, so a `<title>` under `<foreignObject>` (SVG) or
/// `<mtext>`/`text/html` `annotation-xml` (MathML) IS an HTML title, and
/// being first, the answer. Because ordinary HTML elements outside foreign
/// subtrees are never pushed onto a tree-builder stack and all foreign /
/// template stack lookups are indexed in O(1), scanning runs in strictly
/// O(n) time regardless of nesting depth, stopping immediately at the chunk
/// that closes the first `<title>` (or enters a frameset / `<plaintext>`).
///
/// A document the lane must transcode is decoded in bounded slices and the
/// scan stops as soon as it is done, so a title in the head never transcodes
/// the body; valid UTF-8 is scanned in place.
pub fn html_title(bytes: &[u8], max_chars: Option<usize>) -> Option<String> {
    let mut scanner = TitleScanner::new();
    scanner.scan(html_decoding(bytes));
    finalize_title(&scanner.finish()?, max_chars)
}

pub(super) fn html_title_from_str(html: &str, max_chars: Option<usize>) -> Option<String> {
    let mut scanner = TitleScanner::new();
    scanner.push_str(html);
    finalize_title(&scanner.finish()?, max_chars)
}

/// The caller's title from the scan's source-spelled RCDATA: strip its literal
/// markup first, then decode character references once.
/// [`TitleScanner`] returns the title element's text as the SOURCE spells it:
/// html5ever's own decode is neutralized at the feed, so stripping here cannot
/// see an entity-encoded `<` (`&lt;b&gt;` is character data, not license to
/// delete the text around it after decoding).
fn finalize_title(raw: &str, max_chars: Option<usize>) -> Option<String> {
    normalize_html_text(&crate::html_impl::unescape(&strip_markup(raw)), max_chars)
}

/// The first HTML-namespace `<title>` element's text, captured by
/// [`TitleTokenSink`] through [`html5ever::tokenizer::Tokenizer`] — spelled as
/// the source spells it. A pre-capture feed ends at the next `>`, committing
/// any title start token before its RCDATA; once captured, every `&` in a
/// title-text feed is escaped to `&amp;`, so html5ever's character-reference
/// decode runs on only the injected references and hands the sink the raw
/// RCDATA back verbatim. Attribute references keep their normal parser
/// semantics because pre-capture feeds are not rewritten. Decoding to the
/// caller's semantics (Python's `html.unescape`, legacy no-semicolon
/// references included) happens once, in [`finalize_title`], after markup
/// stripping.
///
/// Text is streamed in bounded [`FEED_CHUNK`] slices and stops immediately
/// once the captured title closes (or a frameset / `<plaintext>` rules out
/// any title), so a multi-MiB document with the title in its head never reads
/// the body.
struct TitleScanner {
    tokenizer: Tokenizer<TitleTokenSink>,
}

impl TitleScanner {
    fn new() -> Self {
        Self {
            tokenizer: Tokenizer::new(
                TitleTokenSink::default(),
                // `discard_bom` is a stream-once rule the tokenizer re-applies
                // at the head of every `BufferQueue` it is handed, and each
                // bounded feed is a fresh queue: left on, it would silently drop
                // a U+FEFF that happens to land at a feed boundary — out of the
                // captured title, and out of the token stream that decides
                // `frameset-ok`. The lane already stripped the document's one
                // BOM at the door, so this is the only BOM policy the parse
                // needs.
                TokenizerOpts {
                    discard_bom: false,
                    ..Default::default()
                },
            ),
        }
    }

    /// Scan `text`: any chunking is equivalent, because the tokenizer resumes
    /// its state across feeds.
    fn push_str(&mut self, text: &str) {
        self.scan(HtmlDecoding::Borrowed(text));
    }

    /// Stream a document: decode it in bounded slices, feeding each to the
    /// scan and stopping as soon as the scan is done, so a title in the head
    /// never transcodes the body.
    fn scan(&mut self, decoding: HtmlDecoding<'_>) {
        stream_decoded(decoding, |chunk| self.feed_window(chunk));
    }

    /// Feed one bounded decoded window, committing every possible title start
    /// tag before its RCDATA. Returns `false` once the scan has its answer.
    fn feed_window(&mut self, mut rest: &str) -> bool {
        while !rest.is_empty() {
            let capturing = self.tokenizer.sink.capturing.get();
            let mut end = rest.len();
            if !capturing && let Some(gt) = memchr(b'>', rest.as_bytes()) {
                // Commit every possible title start tag before feeding its
                // text. A `>` inside a quoted value merely adds one harmless
                // feed boundary; the real tag-closing `>` gets one too.
                end = gt + 1;
            }
            let (chunk, tail) = rest.split_at(end);
            // Only captured RCDATA needs its source spelling protected. The
            // replacement is a single-byte decision (`&` -> `&amp;`), so
            // chunks may split anywhere — even mid-reference; the escaped
            // source reference (`&amp;nbsp;` for `&nbsp;`) arrives intact and
            // decodes back to its own spelling. A window without `&` borrows;
            // an escaped window is at most five times `FEED_CHUNK`, never the
            // document.
            let chunk = if capturing && memchr(b'&', chunk.as_bytes()).is_some() {
                Cow::Owned(chunk.replace('&', "&amp;"))
            } else {
                Cow::Borrowed(chunk)
            };
            feed_chunk(&self.tokenizer, &chunk);
            if self.is_done() {
                return false;
            }
            rest = tail;
        }
        true
    }

    /// Whether the scan already has its answer, so a streaming caller can stop
    /// decoding the rest of the document.
    fn is_done(&self) -> bool {
        self.tokenizer.sink.done.get()
    }

    /// The captured title, spelled as the source spells it. Ends the token
    /// stream unless the scan already stopped at the title's end tag; `None`
    /// when the scan saw no such element.
    fn finish(self) -> Option<String> {
        if !self.is_done() {
            self.tokenizer.end();
        }
        self.tokenizer.sink.state.into_inner().title
    }
}

struct TitleScanState {
    context: HtmlContextStack,
    in_rawtext: bool,
    in_body: bool,
    frameset_ok: bool,
    title: Option<String>,
}

impl Default for TitleScanState {
    fn default() -> Self {
        Self {
            context: HtmlContextStack::default(),
            in_rawtext: false,
            in_body: false,
            frameset_ok: true,
            title: None,
        }
    }
}

/// A streaming [`TokenSink`] that captures the first HTML-namespace `<title>`
/// element's text in strictly O(n) time without building a DOM tree.
#[derive(Default)]
struct TitleTokenSink {
    state: RefCell<TitleScanState>,
    capturing: Cell<bool>,
    done: Cell<bool>,
}

fn any_not_html_whitespace(text: &str) -> bool {
    text.bytes().any(|b| !is_html_whitespace(b))
}

fn is_hidden_input(tag: &Tag) -> bool {
    tag.attrs
        .iter()
        .find(|attr| attr.name.ns.is_empty() && &*attr.name.local == "type")
        .is_some_and(|attr| attr.value.eq_ignore_ascii_case("hidden"))
}

fn clears_frameset_ok(name: &str) -> bool {
    matches!(
        name,
        "applet"
            | "area"
            | "body"
            | "br"
            | "button"
            | "dd"
            | "dt"
            | "embed"
            | "hr"
            | "iframe"
            | "image"
            | "img"
            | "keygen"
            | "li"
            | "listing"
            | "marquee"
            | "object"
            | "pre"
            | "select"
            | "table"
            | "textarea"
            | "wbr"
            | "xmp"
    )
}

impl TitleScanState {
    fn process_html_tag(
        &mut self,
        tag: Tag,
        capturing: &Cell<bool>,
        done: &Cell<bool>,
    ) -> TokenSinkResult<()> {
        if tag.kind == TagKind::EndTag {
            match &*tag.name {
                "br" => {
                    if !self.context.in_template() {
                        self.in_body = true;
                        self.frameset_ok = false;
                    }
                }
                "head" => {}
                _ => self.context.process_html_end_tag(&tag.name),
            }
            return TokenSinkResult::Continue;
        }

        let in_template = self.context.in_template();
        let name = &*tag.name;
        match name {
            "frameset" => {
                if !in_template && (!self.in_body || self.frameset_ok) {
                    done.set(true);
                }
                return TokenSinkResult::Continue;
            }
            "template" => {
                self.frameset_ok = false;
                self.context.push_template();
                return TokenSinkResult::Continue;
            }
            "title" => {
                if !in_template && self.title.is_none() {
                    self.title = Some(String::new());
                    capturing.set(true);
                }
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::Rcdata);
            }
            "script" => {
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::ScriptData);
            }
            "style" | "noscript" | "noframes" => {
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::Rawtext);
            }
            "noembed" => {
                if !in_template {
                    self.in_body = true;
                }
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::Rawtext);
            }
            "iframe" | "xmp" => {
                if !in_template {
                    self.in_body = true;
                    self.frameset_ok = false;
                }
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::Rawtext);
            }
            "textarea" => {
                if !in_template {
                    self.in_body = true;
                    self.frameset_ok = false;
                }
                self.in_rawtext = true;
                return TokenSinkResult::RawData(RawKind::Rcdata);
            }
            "plaintext" => {
                done.set(true);
                return TokenSinkResult::Plaintext;
            }
            "svg" | "math" => {
                if !in_template {
                    self.in_body = true;
                }
                if !tag.self_closing {
                    let ns = if name == "svg" {
                        ForeignNs::Svg
                    } else {
                        ForeignNs::MathMl
                    };
                    self.context.push_foreign_root(ns, tag.name);
                }
                return TokenSinkResult::Continue;
            }
            _ => {}
        }

        if !in_template
            && !matches!(
                name,
                "html" | "head" | "base" | "basefont" | "bgsound" | "link" | "meta"
            )
        {
            self.in_body = true;
            if name == "input" {
                if !is_hidden_input(&tag) {
                    self.frameset_ok = false;
                }
            } else if clears_frameset_ok(name) {
                self.frameset_ok = false;
            }
        }

        self.context.push_html_element_if_in_foreign(tag.name);

        TokenSinkResult::Continue
    }
}

impl TokenSink for TitleTokenSink {
    type Handle = ();

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.state.borrow().context.in_foreign_namespace()
    }

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        if self.done.get() {
            return TokenSinkResult::Continue;
        }
        let mut state = self.state.borrow_mut();
        if state.in_rawtext {
            match token {
                Token::CharacterTokens(text) => {
                    if self.capturing.get()
                        && let Some(buf) = state.title.as_mut()
                    {
                        buf.push_str(&text);
                    }
                }
                Token::NullCharacterToken => {
                    if self.capturing.get()
                        && let Some(buf) = state.title.as_mut()
                    {
                        buf.push('\u{fffd}');
                    }
                }
                Token::TagToken(Tag {
                    kind: TagKind::EndTag,
                    ..
                }) => {
                    state.in_rawtext = false;
                    if self.capturing.get() {
                        self.capturing.set(false);
                        self.done.set(true);
                    }
                }
                _ => {}
            }
            return TokenSinkResult::Continue;
        }

        let foreign = state.context.is_foreign_token(&token);
        match token {
            Token::CharacterTokens(text) => {
                if !state.context.in_template() && any_not_html_whitespace(&text) {
                    if !foreign {
                        state.in_body = true;
                    }
                    state.frameset_ok = false;
                }
                TokenSinkResult::Continue
            }
            Token::TagToken(tag) => {
                let html_tag = if foreign {
                    state.context.process_foreign_tag(tag)
                } else {
                    Some(tag)
                };
                match html_tag {
                    Some(tag) => state.process_html_tag(tag, &self.capturing, &self.done),
                    None => TokenSinkResult::Continue,
                }
            }
            Token::CommentToken(_)
            | Token::DoctypeToken(_)
            | Token::NullCharacterToken
            | Token::EOFToken
            | Token::ParseError(_) => TokenSinkResult::Continue,
        }
    }
}

fn skip_tag(bytes: &[u8], lt: usize) -> Option<usize> {
    crate::html_impl::scan_tag(bytes, lt).map(|tag| tag.end)
}

/// A title's raw text with any inline markup dropped: browsers keep tags
/// as RCDATA text, but a title carrying nested markup (`Q3 <b>Results</b>`)
/// reads as its text content. A `<` that starts no tag (`2 < 3`) stays
/// text.
fn strip_markup(text: &str) -> Cow<'_, str> {
    let bytes = text.as_bytes();
    if memchr(b'<', bytes).is_none() {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut i = 0;
    while let Some(offset) = memchr(b'<', &bytes[i..]) {
        let at = i + offset;
        let starts_tag =
            matches!(bytes.get(at + 1), Some(byte) if byte.is_ascii_alphabetic() || *byte == b'/');
        let close = if starts_tag {
            skip_tag(bytes, at)
        } else {
            None
        };
        let Some(close) = close else {
            if starts_tag {
                // EOF in a tag drops the whole unterminated tag. It also
                // proves no later `>` exists, so rescanning each remaining
                // `<` would be both wrong and quadratic.
                out.push_str(&text[last..at]);
                return Cow::Owned(out);
            }
            i = at + 1;
            continue;
        };
        out.push_str(&text[last..at]);
        last = close;
        i = close;
    }
    out.push_str(&text[last..]);
    Cow::Owned(out)
}

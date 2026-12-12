//! The HTML surfaces: the markdown conversion lane, the fused title plus
//! markdown extraction, and the zero-DOM streaming title scanner. Byte-boundary
//! decoding lives in `crate::html_encoding`; this module owns the tokenizer
//! work over it.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

use encoding_rs::{CoderResult, Encoding};
use html5ever::LocalName;
use html5ever::buffer_queue::BufferQueue;
use html5ever::interface::TokenizerResult;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    Tag, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use memchr::memchr;

use crate::html_encoding::{HtmlDecoding, html_decoding, html_text, is_html_whitespace};

use super::DocumentError::Convert;
use super::{Backend, ConvertOptions, DocumentError, Engine, HtmlExtracted, route};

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
            "xmp" | "iframe" | "noembed" | "noframes" => {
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
    let mut rest = html;
    while !rest.is_empty() {
        let end = feed_end(rest);
        let (chunk, tail) = rest.split_at(end);
        feed_chunk(&tokenizer, chunk);
        rest = tail;
    }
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

/// The lane's stream window: the tokenizer is fed — and a document the lane
/// must transcode is decoded — in slices of this size, so the parser's working
/// set and the decode buffer each stay at one 8 KiB window.
pub(super) const FEED_CHUNK: usize = 8 * 1024;

/// The end of the next bounded feed into a stream tokenizer: at most
/// [`FEED_CHUNK`] bytes, extended to the next character boundary so a feed is
/// always a whole `&str` slice (the tokenizer reads characters, not bytes).
fn feed_end(rest: &str) -> usize {
    let mut end = FEED_CHUNK.min(rest.len());
    while !rest.is_char_boundary(end) {
        end += 1;
    }
    end
}

/// Drive `tokenizer` to `Done` over one fresh [`BufferQueue`], so the queue
/// (and the tendril it owns) is released before the next feed.
fn feed_chunk<S: TokenSink>(tokenizer: &Tokenizer<S>, chunk: &str) {
    let queue = BufferQueue::default();
    queue.push_back(StrTendril::from(chunk));
    loop {
        match tokenizer.feed(&queue) {
            TokenizerResult::Done => return,
            // A script end tag suspends tokenization for the sink's handle;
            // this lane's sinks ignore the handle, so resume immediately.
            TokenizerResult::Script(..) | TokenizerResult::EncodingIndicator(..) => continue,
        }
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
    html_extract_cow(Cow::Owned(bytes), max_title_chars, options)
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
    let (_kind, engine, _resolved) =
        route(&bytes, None, Some("html"), Backend::Auto, None, &options)?;
    debug_assert_eq!(engine, Engine::Html2Md);
    let html = html_text(&bytes);
    let title = html_title_from_str(&html, max_title_chars);
    let markdown = html_markdown_from_str(&html, options.exclude_tags.unwrap_or_default())?;
    Ok(HtmlExtracted { title, markdown })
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
    match html_decoding(bytes) {
        HtmlDecoding::Borrowed(text) => scanner.push_str(text),
        HtmlDecoding::Transcoded(encoding, body) => scanner.push_decoded(encoding, body),
    }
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
    normalize_title(&crate::html_impl::unescape(&strip_markup(raw)), max_chars)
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
/// Text is fed in bounded [`FEED_CHUNK`] slices and stops immediately once the
/// captured title closes (or a frameset / `<plaintext>` rules out any title),
/// so a multi-MiB document with the title in its head never reads the body.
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
    fn push_str(&mut self, mut rest: &str) {
        while !rest.is_empty() {
            let capturing = self.tokenizer.sink.capturing.get();
            let mut end = feed_end(rest);
            if !capturing && let Some(gt) = memchr(b'>', &rest.as_bytes()[..end]) {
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
            // decodes back to its own spelling. The escaped chunk is at most
            // five times the FEED_CHUNK slice, never the document.
            let chunk = if capturing {
                Cow::Owned(chunk.replace('&', "&amp;"))
            } else {
                Cow::Borrowed(chunk)
            };
            feed_chunk(&self.tokenizer, &chunk);
            if self.is_done() {
                return;
            }
            rest = tail;
        }
    }

    /// Stream a document the lane must transcode: decode it in bounded slices,
    /// feeding each to the scan and stopping as soon as the scan is done, so a
    /// title in the head never transcodes the body.
    fn push_decoded(&mut self, encoding: &'static Encoding, body: &[u8]) {
        let mut decoder = encoding.new_decoder_without_bom_handling();
        // `decode_to_string` fills the string's spare capacity, so clearing
        // (not reallocating) each round keeps the decoded window at one
        // [`FEED_CHUNK`] while the scan consumes it.
        let mut decoded = String::with_capacity(FEED_CHUNK);
        let mut tail = body;
        'stream: loop {
            let end = tail.len().min(FEED_CHUNK);
            let is_last = end == tail.len();
            let (slice, rest) = tail.split_at(end);
            let mut src = slice;
            loop {
                decoded.clear();
                let (result, read, _replaced) =
                    decoder.decode_to_string(src, &mut decoded, is_last);
                src = &src[read..];
                self.push_str(&decoded);
                if self.is_done() {
                    break 'stream;
                }
                if result == CoderResult::InputEmpty {
                    break;
                }
            }
            if is_last {
                break;
            }
            tail = rest;
        }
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
}

/// Shared O(1)-indexed HTML5 foreign-content, integration-point, and
/// `<template>` context stack used by both [`TitleTokenSink`] and
/// [`UnclosedScriptStyleSink`] so their namespace/integration tracking cannot
/// diverge.
#[derive(Default)]
struct HtmlContextStack {
    stack: Vec<HtmlContextFrame>,
    template_indices: Vec<usize>,
    html_indices: Vec<usize>,
    foreign_indices: Vec<usize>,
    foreign_positions: HashMap<LocalName, Vec<usize>>,
    html_in_foreign_positions: HashMap<LocalName, Vec<usize>>,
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

impl HtmlContextStack {
    fn in_foreign_namespace(&self) -> bool {
        matches!(self.stack.last(), Some(HtmlContextFrame::Foreign { .. }))
    }

    fn in_template(&self) -> bool {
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
        if !self.foreign_indices.is_empty() && !is_html_void_tag(&name) {
            self.push_frame(HtmlContextFrame::HtmlInForeign(name));
        }
    }

    fn is_foreign_token(&self, token: &Token) -> bool {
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
    fn process_foreign_tag(&mut self, tag: Tag) -> Option<Tag> {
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

    fn process_html_end_tag(&mut self, name: &LocalName) {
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

/// The title's text content, sanitized for a database column: C0 controls
/// and DEL replaced with spaces (PostgreSQL cannot store a NUL, and a
/// control character in a title is noise, not identity), Unicode
/// whitespace collapsed to single spaces and trimmed, then truncated at
/// `max_chars` codepoints. `None` when nothing but whitespace/controls
/// was left.
///
/// The text arrives entity-decoded exactly once (`html_title` decoded it
/// after markup stripping): a second decode would turn the literal title
/// `&amp;amp;` into `&`, and stripping before the decode is what keeps an
/// entity-encoded `<` (`&lt;b&gt;`) from being read as markup.
fn normalize_title(text: &str, max_chars: Option<usize>) -> Option<String> {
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

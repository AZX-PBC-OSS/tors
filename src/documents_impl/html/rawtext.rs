//! EOF closing for HTML-namespace `<script>`/`<style>` raw-text elements.
//!
//! A lightweight linear structural scan proves that an ordinary document
//! reaches EOF outside a raw-text `<script>`/`<style>` element (skipping
//! comments, attribute values, other raw-text elements, and foreign/template
//! context), so the common case never runs a second full `html5ever`
//! tokenization pass. Anything the probe cannot prove safe — an unterminated
//! script/style, CDATA, or attribute-dependent foreign content — falls back to
//! the exact WHATWG tokenizer sink.

use std::borrow::Cow;
use std::cell::RefCell;

use html5ever::LocalName;
use html5ever::tokenizer::{Tag, TagKind, Token, TokenSink, TokenSinkResult};
use memchr::memchr;

use crate::html_encoding::HtmlDecoding;
use crate::html_impl::{scan_tag, skip_bogus, skip_comment, skip_raw_text, skip_script_data};

use super::context::{HtmlContextStack, NoscriptMode, RawTextMode, classify_rawtext_tag};
use super::stream::run_streamed;

/// Fast pre-filter: skip the structural probe altogether on pages that
/// contain no `<script` or `<style` tag prefix.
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

/// What a raw-text start tag means for the whole probe.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RawtextTail {
    /// Resume the structural scan after this offset.
    Resume(usize),
    /// The rest of the document is raw text or plaintext with no script/style
    /// element open, so it is proven safe.
    ProvenSafe,
    /// A `<script>`/`<style>` block runs to EOF; the exact tokenizer decides
    /// how to close it.
    NeedsTokenizer,
}

/// Outcome of the structural probe.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeOutcome {
    /// The document provably reaches EOF outside an HTML-namespace
    /// `<script>`/`<style>` raw-text element.
    ProvenSafe,
    /// The exact HTML5 tokenizer is needed to decide or repair EOF raw text.
    NeedsTokenizer,
}

fn rawtext_tail(html: &str, from: usize, name: &str, mode: RawTextMode) -> RawtextTail {
    let bytes = html.as_bytes();
    match mode {
        RawTextMode::Plaintext => RawtextTail::ProvenSafe,
        RawTextMode::Script => match skip_script_data(bytes, from) {
            Some(end) => RawtextTail::Resume(end),
            None => RawtextTail::NeedsTokenizer,
        },
        RawTextMode::Style => match skip_raw_text(bytes, from, name.as_bytes()) {
            Some(end) => RawtextTail::Resume(end),
            None => RawtextTail::NeedsTokenizer,
        },
        RawTextMode::Rcdata | RawTextMode::RawText => {
            match skip_raw_text(bytes, from, name.as_bytes()) {
                Some(end) => RawtextTail::Resume(end),
                None => RawtextTail::ProvenSafe,
            }
        }
    }
}

/// A tag token for [`HtmlContextStack`]'s foreign-content/template tracking.
/// Attribute-dependent foreign rules fall back to the exact tokenizer before
/// this is used, so an empty attribute list is faithful for every other tag.
fn context_tag(kind: TagKind, name: &str, self_closing: bool) -> Tag {
    Tag {
        kind,
        name: LocalName::from(name.to_ascii_lowercase()),
        self_closing,
        attrs: Vec::new(),
        had_duplicate_attributes: false,
    }
}

/// A script/style tag processed in the HTML namespace and its raw-text mode.
enum HtmlStart {
    /// Consumed or handled as ordinary markup; resume after this offset.
    Continue(usize),
    /// Raw-text tail decision from [`rawtext_tail`].
    Rawtext(RawtextTail),
}

fn handle_html_start(
    context: &mut HtmlContextStack,
    tag: Tag,
    rawtext: Option<RawTextMode>,
    html: &str,
    after_tag: usize,
) -> HtmlStart {
    match rawtext {
        Some(mode) => HtmlStart::Rawtext(rawtext_tail(html, after_tag, tag.name.as_ref(), mode)),
        None => {
            context.push_html_start_tag(&tag.name, tag.self_closing);
            HtmlStart::Continue(after_tag)
        }
    }
}

/// Prove a document reaches EOF outside an HTML-namespace `<script>`/`<style>`
/// raw-text element without running the full tokenizer, or report that the
/// exact tokenizer is needed.
///
/// The structural scan mirrors the tokenizer's tag boundaries (quoted
/// attribute values via the shared [`scan_tag`]), comment and declaration
/// endings, other raw-text/RCDATA elements, and the shared
/// [`HtmlContextStack`] foreign-content/template state. It is conservative:
/// anything unusual that could hide or alter a script/style element — CDATA,
/// vertical-tab tag-name whitespace, or attribute-dependent foreign content —
/// returns [`ProbeOutcome::NeedsTokenizer`].
fn probe_rawtext_eof(html: &str) -> ProbeOutcome {
    let bytes = html.as_bytes();
    // `scan_tag` treats vertical tab as whitespace while the HTML tokenizer
    // keeps it in a tag name; defer to the exact tokenizer so their tag
    // boundaries cannot diverge.
    if memchr(0x0B, bytes).is_some() {
        return ProbeOutcome::NeedsTokenizer;
    }
    let mut context = HtmlContextStack::default();
    let mut pos = 0usize;
    while let Some(offset) = memchr(b'<', &bytes[pos..]) {
        let lt = pos + offset;
        let rest = &bytes[lt..];
        let Some(&next) = rest.get(1) else {
            break;
        };
        match next {
            b'!' => {
                if rest.starts_with(b"<!--") {
                    pos = skip_comment(bytes, lt);
                } else if rest.len() >= 9 && rest[..9].eq_ignore_ascii_case(b"<![CDATA[") {
                    return ProbeOutcome::NeedsTokenizer;
                } else {
                    pos = skip_bogus(bytes, lt);
                }
                // A comment or bogus declaration running to EOF emits no
                // element tags after it.
                if pos >= bytes.len() {
                    return ProbeOutcome::ProvenSafe;
                }
            }
            b'?' => {
                pos = skip_bogus(bytes, lt);
                if pos >= bytes.len() {
                    return ProbeOutcome::ProvenSafe;
                }
            }
            b'/' => match rest.get(2).copied() {
                Some(byte) if byte.is_ascii_alphabetic() => {
                    let Some(tag) = scan_tag(bytes, lt) else {
                        break;
                    };
                    let name = &html[tag.name_start..tag.name_end];
                    pos = tag.end;
                    let foreign_active = context.has_foreign_element();
                    if !foreign_active && !name.eq_ignore_ascii_case("template") {
                        continue;
                    }
                    let token = context_tag(TagKind::EndTag, name, tag.self_closing);
                    let foreign = context.is_foreign_tag(&token);
                    let processed = if foreign {
                        context.process_foreign_tag(token)
                    } else {
                        Some(token)
                    };
                    if let Some(token) = processed {
                        context.process_html_end_tag(&token.name);
                    }
                }
                Some(b'>') => pos = lt + 3,
                _ => {
                    pos = skip_bogus(bytes, lt);
                    if pos >= bytes.len() {
                        return ProbeOutcome::ProvenSafe;
                    }
                }
            },
            b if b.is_ascii_alphabetic() => {
                let Some(tag) = scan_tag(bytes, lt) else {
                    break;
                };
                let name = &html[tag.name_start..tag.name_end];
                let after_tag = tag.end;
                let rawtext = classify_rawtext_tag(name, NoscriptMode::RawText);
                let foreign_active = context.has_foreign_element();
                let tracks_context = foreign_active
                    || name.eq_ignore_ascii_case("svg")
                    || name.eq_ignore_ascii_case("math")
                    || name.eq_ignore_ascii_case("template");
                if tracks_context {
                    if foreign_active
                        && (name.eq_ignore_ascii_case("font")
                            || name.eq_ignore_ascii_case("annotation-xml"))
                    {
                        return ProbeOutcome::NeedsTokenizer;
                    }
                    let token = context_tag(TagKind::StartTag, name, tag.self_closing);
                    let foreign = context.is_foreign_tag(&token);
                    let processed = if foreign {
                        context.process_foreign_tag(token)
                    } else {
                        Some(token)
                    };
                    let Some(token) = processed else {
                        pos = after_tag;
                        continue;
                    };
                    match handle_html_start(&mut context, token, rawtext, html, after_tag) {
                        HtmlStart::Continue(next) => pos = next,
                        HtmlStart::Rawtext(RawtextTail::Resume(next)) => pos = next,
                        HtmlStart::Rawtext(RawtextTail::ProvenSafe) => {
                            return ProbeOutcome::ProvenSafe;
                        }
                        HtmlStart::Rawtext(RawtextTail::NeedsTokenizer) => {
                            return ProbeOutcome::NeedsTokenizer;
                        }
                    }
                } else {
                    pos = after_tag;
                    if let Some(mode) = rawtext {
                        match rawtext_tail(html, after_tag, name, mode) {
                            RawtextTail::Resume(next) => pos = next,
                            RawtextTail::ProvenSafe => return ProbeOutcome::ProvenSafe,
                            RawtextTail::NeedsTokenizer => {
                                return ProbeOutcome::NeedsTokenizer;
                            }
                        }
                    }
                }
            }
            _ => pos = lt + 1,
        }
    }
    ProbeOutcome::ProvenSafe
}

/// Whether the lightweight structural probe needs the exact HTML5 tokenizer to
/// decide how this document ends.
fn rawtext_eof_needs_tokenizer(html: &str) -> bool {
    matches!(probe_rawtext_eof(html), ProbeOutcome::NeedsTokenizer)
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
        // Scripting-enabled HTML5 model (matching `html_title` and `html_links`).
        if let Some(mode) = classify_rawtext_tag(&tag.name, NoscriptMode::RawText) {
            match mode {
                RawTextMode::Script => {
                    state.in_rawtext = true;
                    state.open_rawtext = Some("script");
                }
                RawTextMode::Style => {
                    state.in_rawtext = true;
                    state.open_rawtext = Some("style");
                }
                RawTextMode::Rcdata | RawTextMode::RawText => {
                    state.in_rawtext = true;
                }
                RawTextMode::Plaintext => {}
            }
            return mode.to_sink_result();
        }
        state
            .context
            .push_html_start_tag(&tag.name, tag.self_closing);
        TokenSinkResult::Continue
    }
}

#[cfg(test)]
thread_local! {
    static TOKENIZER_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_tokenizer_pass() {
    TOKENIZER_PASSES.with(|count| count.set(count.get() + 1));
}

/// Number of `html5ever` tokenizer passes this thread has made to decide the
/// raw-text EOF closing. Used to pin that balanced pages skip the pass.
#[cfg(test)]
pub(in crate::documents_impl) fn script_style_tokenizer_passes() -> usize {
    TOKENIZER_PASSES.with(std::cell::Cell::get)
}

fn close_via_tokenizer(html: &str) -> Cow<'_, str> {
    #[cfg(test)]
    note_tokenizer_pass();
    let sink = run_streamed(
        UnclosedScriptStyleSink::default(),
        HtmlDecoding::Borrowed(html),
        |_| false,
    );
    match sink.state.into_inner().open_rawtext {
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

/// If `html` reaches EOF inside an HTML-namespace `<script>` or `<style>`
/// raw-text element (according to WHATWG HTML5 tokenization), close that
/// element at EOF so downstream conversion strips its body instead of
/// emitting raw script/stylesheet text.
///
/// The lightweight structural probe proves ordinary documents safe without
/// running the tokenizer; ambiguous or genuinely unterminated documents run
/// the zero-DOM `html5ever` tokenizer (strictly linear in input length, immune
/// to nesting depth) over bounded [`super::stream::FEED_CHUNK`] slices, so
/// peak memory is one feed window rather than a second copy of the document's
/// tendril.
pub(in crate::documents_impl) fn close_unterminated_script_or_style(html: &str) -> Cow<'_, str> {
    if !may_contain_script_or_style(html) || !rawtext_eof_needs_tokenizer(html) {
        return Cow::Borrowed(html);
    }
    close_via_tokenizer(html)
}

/// The tokenizer-only path the structural probe replaced, used by tests to
/// pin exact output parity between the fast and reference paths.
#[cfg(test)]
pub(in crate::documents_impl) fn close_unterminated_script_or_style_reference(
    html: &str,
) -> Cow<'_, str> {
    if !may_contain_script_or_style(html) {
        return Cow::Borrowed(html);
    }
    close_via_tokenizer(html)
}

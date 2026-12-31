//! Zero-DOM streaming extraction of inline `data:image/*` payloads from HTML.
//!
//! One `html5ever` tokenizer pass over the shared bounded decoded windows
//! (`html_encoding::html_decoding` + `html/stream.rs`) recognises exactly the
//! three HTML image-bearing element forms: HTML `<img src>`, HTML
//! `<input type="image" src>`, and SVG-namespace `<image href|xlink:href>`.
//! The shared context stack supplies foreign-namespace, integration-point, and
//! `<template>` state; raw-text and RCDATA contexts are entered through the
//! tokenizer's own state switches, so inert content is never mistaken for
//! markup. Each admitted `src` is decoded in one bounded pass through
//! `data-url` (private to this module) and handed to [`ImagesCollector`], which
//! owns the request-scoped source cache, the byte budgets, and classification.

use std::cell::{Cell, RefCell};

use data_url::DataUrl;
use data_url::DataUrlError;
use data_url::forgiving_base64::DecodeError as Base64DecodeError;
use html5ever::tokenizer::{Tag, TagKind, Token, TokenSink, TokenSinkResult};

use super::super::images::{
    ImageLimits, ImageOrigin, ImagePlacement, ImagesCollector, SourceKey, SourceRead,
    normalize_text_value,
};
use super::super::{DEFAULT_STRUCTURE_FIELD_CHARS, DocumentError, DocumentImagesResult};
use super::context::{
    ForeignTagAction, HtmlContextStack, HtmlTextNormalizer, MAX_HTML_OPEN_FRAMES, NoscriptMode,
    classify_rawtext_tag,
};
use super::stream::run_streamed;
use crate::html_encoding::html_decoding;

const MISSING_COMMA_DIAGNOSTIC: &str =
    "inline image URL is missing the comma separating its media type from its payload";

/// Extract every inline `data:image/*` placement from an HTML document.
pub(in crate::documents_impl) fn extract_html_images(
    bytes: &[u8],
    limits: &ImageLimits,
) -> Result<DocumentImagesResult, DocumentError> {
    let sink = run_streamed(HtmlImagesSink::new(*limits), html_decoding(bytes), |sink| {
        sink.done.get()
    });
    sink.finish()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ElementKind {
    Img,
    Input,
    SvgImage,
}

impl ElementKind {
    fn locator(self, ordinal: usize) -> String {
        let prefix = match self {
            Self::Img => "img",
            Self::Input => "input",
            Self::SvgImage => "svg-image",
        };
        format!("{prefix}[{ordinal}]")
    }
}

struct ActiveHeading {
    normalizer: HtmlTextNormalizer,
    images: Vec<usize>,
}

struct HtmlImageScanState {
    context: HtmlContextStack,
    collector: ImagesCollector,
    rawtext: bool,
    img_count: usize,
    input_count: usize,
    svg_image_count: usize,
    section: usize,
    heading: Option<String>,
    heading_cut: bool,
    active_heading: Option<ActiveHeading>,
    stopped: bool,
    error: Option<DocumentError>,
}

impl HtmlImageScanState {
    fn new(limits: ImageLimits) -> Self {
        Self {
            context: HtmlContextStack::default(),
            collector: ImagesCollector::new(limits),
            rawtext: false,
            img_count: 0,
            input_count: 0,
            svg_image_count: 0,
            section: 0,
            heading: None,
            heading_cut: false,
            active_heading: None,
            stopped: false,
            error: None,
        }
    }

    fn fail(&mut self, error: DocumentError) {
        if self.error.is_none() {
            self.error = Some(error);
        }
        self.stopped = true;
    }

    fn check_context_depth(&mut self) -> bool {
        if self.context.len() > MAX_HTML_OPEN_FRAMES {
            self.fail(DocumentError::Convert(format!(
                "document_images: HTML open element stack exceeded the ceiling (max {MAX_HTML_OPEN_FRAMES} frames)"
            )));
            return false;
        }
        true
    }

    fn process_token(&mut self, token: Token) -> TokenSinkResult<()> {
        if self.stopped || self.error.is_some() {
            return TokenSinkResult::Continue;
        }
        if self.rawtext {
            if matches!(
                token,
                Token::TagToken(Tag {
                    kind: TagKind::EndTag,
                    ..
                })
            ) {
                self.rawtext = false;
            }
            return TokenSinkResult::Continue;
        }

        let foreign = self.context.is_foreign_token(&token);
        match token {
            Token::CharacterTokens(text) => {
                if !foreign && !self.context.in_template() {
                    self.push_heading_text(&text);
                }
                TokenSinkResult::Continue
            }
            Token::NullCharacterToken => {
                if !foreign && !self.context.in_template() {
                    self.push_heading_text("\u{fffd}");
                }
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
        if foreign {
            let token_in_svg = self.context.in_svg_foreign_content();
            match self.context.process_foreign_tag_ref(&tag) {
                ForeignTagAction::Consumed => {
                    if !self.check_context_depth() {
                        return TokenSinkResult::Continue;
                    }
                    if token_in_svg
                        && tag.kind == TagKind::StartTag
                        && &*tag.name == "image"
                        && !self.context.in_template()
                    {
                        self.handle_svg_image(&tag);
                    }
                    return TokenSinkResult::Continue;
                }
                ForeignTagAction::Breakout { .. } | ForeignTagAction::ReprocessInHtml => {
                    if !self.check_context_depth() {
                        return TokenSinkResult::Continue;
                    }
                }
            }
        }

        if tag.kind == TagKind::EndTag {
            let in_template = self.context.in_template();
            if !in_template && is_heading_name(&tag.name) {
                self.finish_heading();
            }
            self.context.process_html_end_tag(&tag.name);
            return TokenSinkResult::Continue;
        }

        let in_template = self.context.in_template();
        let name = tag.name.clone();
        if let Some(mode) = classify_rawtext_tag(&name, NoscriptMode::RawText) {
            self.rawtext = true;
            return mode.to_sink_result();
        }
        if !in_template && !matches!(name.as_ref(), "template") {
            self.observe_html_start_tag(&name, &tag);
        }
        self.context.push_html_start_tag(&name, tag.self_closing);
        if !self.check_context_depth() {
            return TokenSinkResult::Continue;
        }
        TokenSinkResult::Continue
    }

    fn observe_html_start_tag(&mut self, name: &str, tag: &Tag) {
        match name {
            "img" => self.handle_html_image(tag, ElementKind::Img),
            "input" => {
                if attr(tag, "type").is_some_and(|value| value.eq_ignore_ascii_case("image")) {
                    self.handle_html_image(tag, ElementKind::Input);
                }
            }
            _ if is_heading_name(name) => {
                self.finish_heading();
                self.active_heading = Some(ActiveHeading {
                    // Retain only the bounded normalized form plus the two
                    // scalars of lookahead needed to detect truncation.
                    normalizer: HtmlTextNormalizer::new(Some(
                        DEFAULT_STRUCTURE_FIELD_CHARS.saturating_add(2),
                    )),
                    images: Vec::new(),
                });
            }
            _ => {}
        }
    }

    fn handle_html_image(&mut self, tag: &Tag, kind: ElementKind) {
        let ordinal = self.next_ordinal(kind);
        let Some(src) = attr(tag, "src") else {
            return;
        };
        let alt = attr(tag, "alt").map(str::to_string);
        if let Err(error) = self.emit_source(src, kind.locator(ordinal), alt) {
            self.fail(error);
        }
    }

    fn handle_svg_image(&mut self, tag: &Tag) {
        let ordinal = self.next_ordinal(ElementKind::SvgImage);
        let Some(src) = attr(tag, "href").or_else(|| attr(tag, "xlink:href")) else {
            return;
        };
        if let Err(error) = self.emit_source(src, ElementKind::SvgImage.locator(ordinal), None) {
            self.fail(error);
        }
    }

    fn next_ordinal(&mut self, kind: ElementKind) -> usize {
        let slot = match kind {
            ElementKind::Img => &mut self.img_count,
            ElementKind::Input => &mut self.input_count,
            ElementKind::SvgImage => &mut self.svg_image_count,
        };
        let ordinal = *slot;
        *slot = slot.saturating_add(1);
        ordinal
    }

    fn push_heading_text(&mut self, text: &str) {
        if let Some(active) = self.active_heading.as_mut() {
            active.normalizer.push_str(text);
        }
    }

    fn finish_heading(&mut self) {
        let Some(active) = self.active_heading.take() else {
            return;
        };
        let (normalized, cut) = normalize_text_value(active.normalizer.as_str(), false);
        if let Some(heading) = normalized {
            self.section = self.section.saturating_add(1);
            self.heading = Some(heading.clone());
            self.heading_cut = cut;
            for index in active.images {
                self.collector.assign_section(index, self.section);
                self.collector
                    .assign_heading(index, Some(heading.clone()), cut);
            }
        } else {
            let heading = self.heading.clone();
            let cut = self.heading_cut;
            for index in active.images {
                self.collector.assign_heading(index, heading.clone(), cut);
            }
        }
    }

    fn emit_source(
        &mut self,
        src: &str,
        location: String,
        alt_text: Option<String>,
    ) -> Result<(), DocumentError> {
        let inside_heading = self.active_heading.is_some();
        let placement = ImagePlacement {
            source_path: None,
            location: Some(location),
            section: self.section,
            section_label: None,
            // An image inside an open heading takes the resolved heading once
            // the heading closes; until then the previous heading is pending.
            heading: if inside_heading {
                None
            } else {
                self.heading.clone()
            },
            alt_text,
            caption: None,
            text_cut: if inside_heading {
                false
            } else {
                self.heading_cut
            },
        };

        let emitted = match DataUrl::process(src) {
            Ok(data_url) => {
                let mime = data_url.mime_type();
                if mime.type_ != "image" {
                    return Ok(());
                }
                let declared = format!("image/{}", mime.subtype);
                let (_, index) = self.collector.admit_placement_tracked(
                    SourceKey::html_url(src),
                    placement,
                    ImageOrigin::Html {
                        declared_media_type: &declared,
                    },
                    |read_cap| decode_data_url(&data_url, read_cap),
                )?;
                index
            }
            Err(DataUrlError::NoComma) => {
                let Some(declared) = image_header_without_comma(src) else {
                    return Ok(());
                };
                let (_, index) = self.collector.admit_placement_tracked(
                    SourceKey::html_url(src),
                    placement,
                    ImageOrigin::Html {
                        declared_media_type: &declared,
                    },
                    |_| {
                        Ok(SourceRead::Malformed {
                            inspected: 0,
                            diagnostic: MISSING_COMMA_DIAGNOSTIC.to_string(),
                        })
                    },
                )?;
                index
            }
            Err(DataUrlError::NotADataUrl) => return Ok(()),
        };

        if let Some(index) = emitted
            && let Some(active) = self.active_heading.as_mut()
        {
            active.images.push(index);
        }
        if self.collector.is_stopped() {
            self.stopped = true;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<DocumentImagesResult, DocumentError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        self.finish_heading();
        Ok(self.collector.finish("html"))
    }
}

struct HtmlImagesSink {
    state: RefCell<HtmlImageScanState>,
    done: Cell<bool>,
}

impl HtmlImagesSink {
    fn new(limits: ImageLimits) -> Self {
        Self {
            state: RefCell::new(HtmlImageScanState::new(limits)),
            done: Cell::new(false),
        }
    }

    fn finish(self) -> Result<DocumentImagesResult, DocumentError> {
        self.state.into_inner().finish()
    }
}

impl TokenSink for HtmlImagesSink {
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
        if state.stopped || state.error.is_some() {
            self.done.set(true);
        }
        result
    }
}

enum DecodeStop {
    Overflow,
    OutOfMemory,
}

fn decode_data_url(data_url: &DataUrl<'_>, read_cap: usize) -> Result<SourceRead, DocumentError> {
    let mut out: Vec<u8> = Vec::new();
    let mut written = 0usize;
    let decoded = data_url.decode::<_, DecodeStop>(|chunk| {
        let Some(next) = written.checked_add(chunk.len()) else {
            return Err(DecodeStop::Overflow);
        };
        if next > read_cap {
            return Err(DecodeStop::Overflow);
        }
        out.try_reserve(chunk.len())
            .map_err(|_| DecodeStop::OutOfMemory)?;
        out.extend_from_slice(chunk);
        written = next;
        Ok(())
    });
    match decoded {
        Ok(_) => Ok(SourceRead::Complete(out)),
        Err(Base64DecodeError::WriteError(DecodeStop::Overflow)) => Ok(SourceRead::OverCap {
            inspected: read_cap.saturating_add(1),
        }),
        Err(Base64DecodeError::WriteError(DecodeStop::OutOfMemory)) => {
            Err(DocumentError::Io(std::io::Error::new(
                std::io::ErrorKind::OutOfMemory,
                "inline image payload allocation failed",
            )))
        }
        Err(Base64DecodeError::InvalidBase64(_)) => Ok(SourceRead::Malformed {
            inspected: written,
            // Upstream's error Display includes the offending byte value;
            // diagnostics must not expose payload-derived content.
            diagnostic: "inline image payload is not valid base64".to_string(),
        }),
    }
}

/// Re-run the upstream `data:` header parser with a comma inserted before the
/// fragment, so the "missing comma" decision uses the same MIME parser as the
/// admitted path without echoing any raw URL text.
fn image_header_without_comma(input: &str) -> Option<String> {
    // Match the URL processor's trailing C0/space trim before inserting the
    // delimiter; a control before a fragment is not trailing and stays put.
    let input = input.trim_end_matches(|ch| ch <= ' ');
    let header_end = input.find('#').unwrap_or(input.len());
    let mut repaired = String::with_capacity(header_end.saturating_add(1));
    repaired.push_str(&input[..header_end]);
    repaired.push(',');
    let data_url = DataUrl::process(&repaired).ok()?;
    let mime = data_url.mime_type();
    if mime.type_ != "image" {
        return None;
    }
    Some(format!("image/{}", mime.subtype))
}

fn attr<'a>(tag: &'a Tag, name: &str) -> Option<&'a str> {
    tag.attrs
        .iter()
        .find(|attr| attr.name.ns.is_empty() && &*attr.name.local == name)
        .map(|attr| &*attr.value)
}

fn is_heading_name(name: &str) -> bool {
    matches!(name, "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
}

//! `tors::documents_impl::to_markdown_with` — the extraction core the
//! tors-documents payload wheel wraps, with the whole engine tree
//! (pdf_oxide, anydoc, office_oxide, html-to-markdown-rs) behind the
//! crate's `documents` feature — never panics on arbitrary bytes. Err is
//! the surface's job on hostile input (unknown format, input-ceiling
//! refusals, encrypted-PDF refusals); only a panic or a crash is a bug.
//! No name hint and no explicit format: resolution rests on the content
//! markers alone, the widest engine surface one target can reach in a
//! single call.
//!
//! The PDF lane is also checked differentially: whenever the conversion
//! resolves to `pdf`, the per-page surfaces (`pdf_impl::page_markdown` and
//! `pdf_impl::page_text`) and the interleaved combined surface
//! (`pdf_impl::extract`) must convert the same bytes, agree on page count,
//! and match `converted.output` / each other byte-for-byte. That pins
//! `pdf_page_markdown`'s join contract, `pdf_page_text`'s equality with
//! `pdf_extract`'s per-page text, and `pdf_extract`'s single-pass
//! interleaving against `to_markdown_all`.
//!
//! The two ordered layouts (`PdfTextLayout::Visual` and `Paragraphs`) are held
//! to the analysis they render: a page whose column verdict is published keeps
//! every span's ink exactly once, in the order `page_layout_with_analysis`
//! reports, and the paragraph rules only add block breaks to that same text; a
//! page the detector declines falls back to the engine's own assembly byte for
//! byte.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{Backend, ConvertOptions, to_markdown_with};
use tors::pdf_impl::{
    PAGE_SEPARATOR, PdfTextLayout, PdfTextOptions, extract, page_layout_with_analysis,
    page_markdown, page_text, page_text_with_options,
};

fuzz_target!(|data: &[u8]| {
    // Err is fine (see the header): there is no output to inspect. On Ok the
    // PDF lane is differential-checked below; every other format's output
    // is a String, valid UTF-8 by construction.
    let Ok(converted) = to_markdown_with(
        data.to_vec(),
        None,
        None,
        Backend::Auto,
        None,
        ConvertOptions::default(),
    ) else {
        return;
    };
    if converted.format != "pdf" {
        return;
    }
    let pages = page_markdown(data.to_vec(), None, None)
        .expect("the per-page surface must convert what the whole-document one did");
    assert_eq!(
        pages.join(PAGE_SEPARATOR),
        converted.output,
        "the per-page list does not join to the whole-document conversion"
    );
    let extracted = extract(data.to_vec(), None)
        .expect("pdf_extract must convert what the whole-document surface converted");
    assert_eq!(
        extracted.pages.len(),
        pages.len(),
        "pdf_extract page count drifted from page_markdown"
    );
    assert_eq!(
        extracted.markdown, converted.output,
        "pdf_extract markdown drifted from the whole-document conversion"
    );
    let text = page_text(data.to_vec(), None, None)
        .expect("pdf_page_text must convert what the whole-document surface did");
    assert_eq!(
        text, extracted.pages,
        "pdf_page_text drifted from pdf_extract's per-page text"
    );
    assert_eq!(
        text.len(),
        pages.len(),
        "pdf_page_text page count drifted from page_markdown"
    );

    let visual = ordered_text(data, PdfTextLayout::Visual);
    let paragraphs = ordered_text(data, PdfTextLayout::Paragraphs);
    assert_eq!(
        visual.len(),
        text.len(),
        "the visual layout changed the page count"
    );
    assert_eq!(
        paragraphs.len(),
        text.len(),
        "the paragraph layout changed the page count"
    );

    // The full layout probe also reads lines and image handles. Either can
    // legitimately fail on a PDF whose text surfaces convert cleanly, so only
    // the analysis-dependent invariants below are conditional on its success.
    let Ok(analyzed) = page_layout_with_analysis(data.to_vec(), None, None, "pdf") else {
        return;
    };
    assert_eq!(
        analyzed.len(),
        text.len(),
        "the analysis changed the page count"
    );
    for (page, ((visual, paragraphs), (raw, entry))) in visual
        .iter()
        .zip(paragraphs.iter())
        .zip(text.iter().zip(analyzed.iter()))
        .enumerate()
    {
        if entry.columns.is_none() {
            // A declined page reads raw, byte for byte, in both ordered modes.
            assert_eq!(visual, raw, "page {page}: visual did not fall back to raw");
            assert_eq!(
                paragraphs, raw,
                "page {page}: paragraphs did not fall back to raw"
            );
            continue;
        }
        let order = entry
            .visual_order
            .as_ref()
            .expect("a published column verdict carries its reading order");
        let inked: String = order
            .iter()
            .map(|&index| compact(&entry.layout.spans[index].text))
            .collect();
        assert_eq!(
            compact(visual),
            inked,
            "page {page}: the visual text lost, repeated, or reordered a span's ink"
        );
        assert_eq!(
            compact(paragraphs),
            inked,
            "page {page}: the paragraph text lost, repeated, or reordered a span's ink"
        );
    }
});

/// One page's text in the given ordered layout.
fn ordered_text(data: &[u8], layout: PdfTextLayout) -> Vec<String> {
    page_text_with_options(data.to_vec(), None, None, PdfTextOptions::new(layout))
        .expect("an ordered layout must read what the raw layout read")
}

/// A text with every whitespace character removed: what the join rules may add or
/// drop, and what they may never change.
fn compact(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

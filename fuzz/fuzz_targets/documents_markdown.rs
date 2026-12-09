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

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{Backend, ConvertOptions, to_markdown_with};
use tors::pdf_impl::{PAGE_SEPARATOR, extract, page_markdown, page_text};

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
        .expect("pdf_page_text must convert what the whole-document surface converted");
    assert_eq!(
        text, extracted.pages,
        "pdf_page_text drifted from pdf_extract's per-page text"
    );
    assert_eq!(
        text.len(),
        pages.len(),
        "pdf_page_text page count drifted from page_markdown"
    );
});

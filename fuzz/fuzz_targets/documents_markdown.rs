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
//! resolves to `pdf`, the per-page surface (`pdf_impl::page_markdown`) must
//! convert the same bytes and its pages, joined with `PAGE_SEPARATOR`, must
//! be the whole-document output byte-for-byte. That is the invariant
//! `pdf_page_markdown`'s contract rests on: the joined list and the
//! whole-document conversion are two spellings of one per-page conversion,
//! not two implementations that happen to agree on the committed fixtures.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{Backend, ConvertOptions, to_markdown_with};
use tors::pdf_impl::{PAGE_SEPARATOR, page_markdown};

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
});

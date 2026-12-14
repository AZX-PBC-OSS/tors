//! Document inspection surfaces (`html_title`, `html_extract`,
//! `document_structure`, `page_geometry`, `page_layout`, `page_tables`,
//! `page_images`, `page_text_chars`, `pdf_impl::classify`,
//! `pdf_impl::page_labels`, `pdf_impl::link_uris_with_max_pages`,
//! `pdf_impl::security`) never panic on arbitrary bytes. Errors are expected on
//! hostile or unrecognized payloads; only a panic or crash is a bug.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    Backend, ConvertOptions, StructureOptions, document_structure, html_extract, html_title,
    page_geometry, page_images, page_layout, page_tables, page_text_chars,
};
use tors::pdf_impl::{
    ImageDecode, classify as pdf_classify, link_uris_with_max_pages as pdf_link_uris,
    page_labels as pdf_page_labels, security as pdf_security,
};

const MAX_INPUT_BYTES: usize = 16 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    let opts = ConvertOptions::default();
    let structure_opts = StructureOptions::default();

    let _ = html_title(data, Some(256));
    let _ = html_extract(data.to_vec(), Some(256), ConvertOptions::default());
    let _ = document_structure(data.to_vec(), None, None, Backend::Auto, &structure_opts);
    let _ = page_geometry(data.to_vec(), None, None, Backend::Auto, &opts);
    let _ = page_layout(data.to_vec(), None, None, Backend::Auto, None, &opts);
    let _ = page_tables(data.to_vec(), None, None, Backend::Auto, None, &opts);
    let _ = page_images(
        data.to_vec(),
        None,
        None,
        Backend::Auto,
        None,
        &opts,
        ImageDecode::None,
        Some(1024 * 1024),
    );
    let _ = page_text_chars(data.to_vec(), None, None, Backend::Auto, None, &opts);
    let _ = pdf_classify(data.to_vec(), None);
    let _ = pdf_page_labels(data.to_vec(), None);
    let _ = pdf_link_uris(data.to_vec(), None, None);
    let _ = pdf_link_uris(data.to_vec(), None, Some(1));
    let _ = pdf_security(data.to_vec(), None);
});

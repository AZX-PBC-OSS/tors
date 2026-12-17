//! Document inspection surfaces (`html_title`, `html_extract`,
//! `document_structure`, `page_geometry`, `page_layout`, `page_tables`,
//! `page_images`, `page_text_chars`, `pdf_impl::classify`,
//! `pdf_impl::page_labels`, `pdf_impl::link_uris_with_max_pages`,
//! `pdf_impl::security`) never panic on arbitrary bytes. Errors are expected on
//! hostile or unrecognized payloads; only a panic or crash is a bug.
//!
//! `pdf_impl::page_layout_with_analysis` is checked as a contract rather than
//! only for panics: the column verdict and the reading-order permutation are
//! published together, the permutation visits every span exactly once, the
//! gutter is a render-space corridor inside the page, the two shared evidence
//! ratios are finite and inside `[0, 1]`, and the layout entry beside the
//! analysis is exactly the page probe's entry for the same bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    Backend, ConvertOptions, StructureOptions, document_structure, html_extract, html_title,
    page_geometry, page_images, page_layout, page_tables, page_text_chars,
};
use tors::pdf_impl::{
    AnalyzedPageLayout, ImageDecode, classify as pdf_classify,
    link_uris_with_max_pages as pdf_link_uris, page_labels as pdf_page_labels,
    page_layout as pdf_page_layout, page_layout_with_analysis as pdf_page_layout_with_analysis,
    security as pdf_security,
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

    if let Ok(analyzed) = pdf_page_layout_with_analysis(data.to_vec(), None, None, "pdf") {
        check_analysis_contract(&analyzed);
        let plain = pdf_page_layout(data.to_vec(), None, None, "pdf")
            .expect("the plain layout probe must read what the analyzed probe read");
        assert_eq!(
            analyzed.len(),
            plain.len(),
            "the analysis changed the page count"
        );
        for (entry, layout) in analyzed.iter().zip(plain.iter()) {
            assert_eq!(
                &entry.layout, layout,
                "the analysis disturbed the layout entry beside it"
            );
        }
    }
});

/// The invariants the analysis publishes, checked on every page a payload
/// happens to produce.
fn check_analysis_contract(pages: &[AnalyzedPageLayout]) {
    for entry in pages {
        let spans = entry.layout.spans.len();
        let declared = entry.columns.is_some();
        assert_eq!(
            declared,
            entry.visual_order.is_some(),
            "the column verdict and the reading order are published together"
        );
        let Some(columns) = entry.columns else {
            continue;
        };
        let order = entry
            .visual_order
            .as_ref()
            .expect("a declared verdict carries its order");
        let mut seen = vec![false; spans];
        for &index in order {
            assert!(index < spans, "span index {index} is out of range");
            assert!(!seen[index], "span index {index} appears twice");
            seen[index] = true;
        }
        assert!(
            seen.iter().all(|&seen| seen),
            "the reading order must visit every span exactly once"
        );

        assert!(
            matches!(columns.column_count, 1 | 2),
            "column_count {} is not a published flow count",
            columns.column_count
        );
        match (columns.column_count, columns.gutter) {
            (2, Some((x0, x1))) => {
                let width = entry
                    .layout
                    .geometry
                    .as_ref()
                    .expect("an analyzed page has render geometry")
                    .width_pt;
                assert!(
                    x0.is_finite() && x1.is_finite(),
                    "a gutter is a finite corridor"
                );
                assert!(x0 <= x1, "the gutter corridor {x0}..{x1} runs backwards");
                assert!(
                    x0 >= 0.0 && x1 <= width,
                    "the gutter {x0}..{x1} is outside the declared render width {width}"
                );
            }
            (2, None) => panic!("a two-column page reports no gutter"),
            (_, gutter) => assert!(gutter.is_none(), "a one-column page has no gutter"),
        }
        for ratio in [columns.vertical_overlap_ratio, columns.crossing_ratio] {
            match ratio {
                Some(ratio) => {
                    assert_eq!(
                        columns.column_count, 2,
                        "a one-column page reports two-column evidence"
                    );
                    assert!(
                        ratio.is_finite() && (0.0..=1.0).contains(&ratio),
                        "the evidence share {ratio} is not a finite fraction"
                    );
                }
                None => assert_eq!(
                    columns.column_count, 1,
                    "a two-column page is missing its evidence shares"
                ),
            }
        }
        assert!(
            columns.right_line_count == 0 || columns.column_count == 2,
            "a one-column page reports right-column rows"
        );
    }
}

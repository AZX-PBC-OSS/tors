//! Document inspection surfaces (`html_title`, `html_extract`,
//! `document_structure`, `page_geometry`, `page_layout`, `page_tables`,
//! `page_images`, `page_text_chars`, `pdf_impl::classify`,
//! `pdf_impl::page_count`, `pdf_impl::page_labels`,
//! `pdf_impl::link_uris_with_max_pages`,
//! `pdf_impl::outlines_with_max_pages`,
//! `pdf_impl::form_fields_with_max_pages`, `pdf_impl::security`) never panic
//! on arbitrary bytes. Errors are expected on hostile or unrecognized
//! payloads; only a panic or crash is a bug.
//!
//! `pdf_impl::page_layout_with_analysis` is checked as a contract rather than
//! only for panics: the column verdict and the reading-order permutation are
//! published together, the permutation visits every span exactly once, the
//! gutter is a render-space corridor inside the page, the two shared evidence
//! ratios are finite and inside `[0, 1]`, and the layout entry beside the
//! analysis is exactly the page probe's entry for the same bytes.
//!
//! The outline and AcroForm extraction entry points are likewise checked as
//! contracts on every `Ok` result: outline `level`/`parent` preorder
//! coherence, `page_index` inside the document page count, finite
//! non-negative widget boxes, first-widget coherence, `FormFieldValue`
//! agreement with `FormFieldType`, and the published node, depth, and decoded
//! text caps. Both `max_pages = None` and `Some(1)` are exercised, and a
//! one-page budgeted call must agree with the unbudgeted call (or refuse a
//! multi-page document).

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    Backend, ConvertOptions, StructureOptions, document_structure, html_extract, html_title,
    page_geometry, page_images, page_layout, page_tables, page_text_chars,
};
use tors::pdf_impl::{
    AnalyzedPageLayout, FormFieldType, FormFieldValue, ImageDecode, PdfFormField, PdfOutlineItem,
    classify as pdf_classify, form_fields_with_max_pages as pdf_form_fields,
    link_uris_with_max_pages as pdf_link_uris, outlines_with_max_pages as pdf_outlines,
    page_count as pdf_page_count, page_labels as pdf_page_labels, page_layout as pdf_page_layout,
    page_layout_with_analysis as pdf_page_layout_with_analysis, security as pdf_security,
};

const MAX_INPUT_BYTES: usize = 16 * 1024;
const MAX_GRAPH_DEPTH: usize = 100;
const MAX_GRAPH_NODES: usize = 200_000;
const MAX_TEXT_BYTES: usize = 16 * 1024 * 1024;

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

    let page_count = pdf_page_count(data.to_vec(), None).ok();
    check_outline_and_form_contracts(data, page_count);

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

fn check_outline_and_form_contracts(data: &[u8], page_count: Option<usize>) {
    let unbudgeted_outlines = pdf_outlines(data.to_vec(), None, None);
    let budgeted_outlines = pdf_outlines(data.to_vec(), None, Some(1));
    let unbudgeted_forms = pdf_form_fields(data.to_vec(), None, None);
    let budgeted_forms = pdf_form_fields(data.to_vec(), None, Some(1));

    if let Some(count) = page_count {
        if count > 1 {
            assert!(
                budgeted_outlines.is_err(),
                "max_pages=1 accepted a {count}-page outline extraction"
            );
            assert!(
                budgeted_forms.is_err(),
                "max_pages=1 accepted a {count}-page form extraction"
            );
        } else {
            match (&unbudgeted_outlines, &budgeted_outlines) {
                (Ok(expected), Ok(actual)) => assert_eq!(
                    actual, expected,
                    "max_pages=1 changed the outline answer on a {count}-page document"
                ),
                (Err(_), Err(_)) => {}
                _ => panic!("max_pages=1 changed outline acceptance on a {count}-page document"),
            }
            match (&unbudgeted_forms, &budgeted_forms) {
                (Ok(expected), Ok(actual)) => assert_eq!(
                    actual, expected,
                    "max_pages=1 changed the form answer on a {count}-page document"
                ),
                (Err(_), Err(_)) => {}
                _ => panic!("max_pages=1 changed form acceptance on a {count}-page document"),
            }
        }
    }

    for items in [&unbudgeted_outlines, &budgeted_outlines]
        .into_iter()
        .flatten()
    {
        check_outline_contract(items, page_count);
    }
    for fields in [&unbudgeted_forms, &budgeted_forms].into_iter().flatten() {
        check_form_contract(fields, page_count);
    }
}

fn check_outline_contract(items: &[PdfOutlineItem], page_count: Option<usize>) {
    assert!(
        items.len() <= MAX_GRAPH_NODES,
        "outline extraction returned {} items past the {MAX_GRAPH_NODES}-node cap",
        items.len()
    );
    let mut ancestors: Vec<usize> = Vec::new();
    let mut text_bytes = 0usize;
    for (index, item) in items.iter().enumerate() {
        assert!(
            item.level <= MAX_GRAPH_DEPTH,
            "outline item {index} sits at level {} past the {MAX_GRAPH_DEPTH}-level cap",
            item.level
        );
        assert!(
            item.level <= ancestors.len(),
            "outline item {index} jumps to level {} with {} open ancestors",
            item.level,
            ancestors.len()
        );
        let expected_parent = if item.level == 0 {
            None
        } else {
            Some(ancestors[item.level - 1])
        };
        assert_eq!(
            item.parent, expected_parent,
            "outline item {index} parent {:?} disagrees with its preorder level {}",
            item.parent, item.level
        );
        assert_eq!(
            item.parent.is_none(),
            item.level == 0,
            "outline item {index} at level {} has parent {:?}",
            item.level,
            item.parent
        );
        ancestors.truncate(item.level);
        ancestors.push(index);
        if let Some(page) = item.page_index {
            assert!(
                page_count.is_some_and(|count| page < count),
                "outline item {index} points at page {page} of {page_count:?}"
            );
        }
        text_bytes = text_bytes
            .saturating_add(item.title.len())
            .saturating_add(item.uri.as_ref().map_or(0, String::len));
        assert!(
            text_bytes <= MAX_TEXT_BYTES,
            "outline extraction retained {text_bytes} text bytes past the \
             {MAX_TEXT_BYTES}-byte cap"
        );
    }
}

fn check_form_contract(fields: &[PdfFormField], page_count: Option<usize>) {
    let mut work_units = fields.len();
    let mut text_bytes = 0usize;
    for field in fields {
        let typed_value_matches = matches!(
            (&field.field_type, &field.value),
            (
                FormFieldType::Text,
                FormFieldValue::None | FormFieldValue::Text(_)
            ) | (FormFieldType::Checkbox, FormFieldValue::Bool(_))
                | (
                    FormFieldType::Radio,
                    FormFieldValue::None | FormFieldValue::Text(_)
                )
                | (FormFieldType::PushButton, FormFieldValue::None)
                | (
                    FormFieldType::ComboBox | FormFieldType::ListBox,
                    FormFieldValue::None | FormFieldValue::Text(_) | FormFieldValue::List(_)
                )
                | (FormFieldType::Signature, FormFieldValue::Bool(_))
                | (FormFieldType::Unknown, _)
        );
        assert!(
            typed_value_matches,
            "form field value {:?} disagrees with field type {:?}",
            field.value, field.field_type
        );
        let first_widget = field.widgets.first();
        assert_eq!(
            field.page_index(),
            first_widget.and_then(|widget| widget.page_index),
            "form field page_index disagrees with its first widget"
        );
        assert_eq!(
            field.bbox(),
            first_widget.and_then(|widget| widget.bbox),
            "form field bbox disagrees with its first widget"
        );
        text_bytes = text_bytes
            .saturating_add(field.name.as_ref().map_or(0, String::len))
            .saturating_add(field.tooltip.as_ref().map_or(0, String::len));
        for (export, display) in &field.options {
            text_bytes = text_bytes
                .saturating_add(export.len())
                .saturating_add(display.len());
        }
        match &field.value {
            FormFieldValue::Text(text) => {
                text_bytes = text_bytes.saturating_add(text.len());
            }
            FormFieldValue::List(items) => {
                for item in items {
                    text_bytes = text_bytes.saturating_add(item.len());
                }
            }
            _ => {}
        }
        work_units = work_units.saturating_add(field.options.len());
        if let FormFieldValue::List(items) = &field.value {
            work_units = work_units.saturating_add(items.len());
        }
        for widget in &field.widgets {
            work_units = work_units.saturating_add(1);
            if let Some(page) = widget.page_index {
                assert!(
                    page_count.is_some_and(|count| page < count),
                    "form widget points at page {page} of {page_count:?}"
                );
            }
            if let Some((x, y, width, height)) = widget.bbox {
                assert!(
                    x.is_finite() && y.is_finite() && width.is_finite() && height.is_finite(),
                    "form widget box {x},{y},{width},{height} is not finite"
                );
                assert!(
                    width >= 0.0 && height >= 0.0,
                    "form widget box has a negative extent: {width}x{height}"
                );
            }
            if let Some(state) = &widget.on_state {
                assert!(
                    !state.is_empty() && state != "Off",
                    "form widget on_state {state:?} is not an active appearance key"
                );
            }
            text_bytes = text_bytes
                .saturating_add(widget.appearance_state.as_ref().map_or(0, String::len))
                .saturating_add(widget.on_state.as_ref().map_or(0, String::len));
        }
        assert!(
            text_bytes <= MAX_TEXT_BYTES,
            "form extraction retained {text_bytes} text bytes past the \
             {MAX_TEXT_BYTES}-byte cap"
        );
    }
    assert!(
        work_units <= MAX_GRAPH_NODES,
        "form extraction returned {work_units} work units past the \
         {MAX_GRAPH_NODES}-node cap"
    );
}

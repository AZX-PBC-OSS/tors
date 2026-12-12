//! The borrowing entry points: every surface answers from a caller buffer it
//! borrows, so the binding layer can hand a `data=` call's `PyBytes` straight
//! through instead of copying it first. The `both_spellings` helper holds the
//! two `Cow` arms to the same answer, and each test pins what its surface
//! promises. The binding's Python VmHWM tests own the allocation half.

use super::*;

/// One `_cow` entrypoint's answer, normalized so both spellings are
/// comparable: errors by their rendered message (the text the binding
/// layer raises, so a refusal-path divergence is visible too),
/// successes by value.
type Answer<T> = Result<T, String>;

fn rendered<T>(answer: Result<T, DocumentError>) -> Answer<T> {
    answer.map_err(|err| err.to_string())
}

/// Run `probe` with a borrowed and with an owned buffer over the same
/// bytes and return the answer: both ownership spellings must agree.
fn both_spellings<T: PartialEq + std::fmt::Debug>(
    bytes: &[u8],
    probe: impl Fn(Cow<'_, [u8]>) -> T,
) -> T {
    let borrowed = probe(Cow::Borrowed(bytes));
    let owned = probe(Cow::Owned(bytes.to_vec()));
    assert_eq!(borrowed, owned, "Cow::Borrowed and Cow::Owned diverged");
    borrowed
}

#[test]
fn conversion_cow_entrypoints_render_the_caller_buffer_in_place() {
    let html = POLLUTED_HTML.as_bytes().to_vec();
    let docx = write_docx_bytes();
    let pdf = two_page_pdf("first page", "second page");
    // The conversion pair takes its knobs by value, so a factory keeps the
    // closure captures copyable.
    let knobs = || ConvertOptions::default();

    // The conversion pair. The borrow-only HTML lane must render the real
    // body from the caller's bytes; the lanes whose readers need an owned
    // buffer (office, PDF) must convert identically; `to_text` must
    // normalize the same way.
    let (format_name, markdown) = both_spellings(&html, |cow| {
        rendered(to_markdown_with_cow(
            cow,
            None,
            Some("html"),
            Backend::Auto,
            None,
            knobs(),
        ))
        .map(|converted| (converted.format, converted.output))
    })
    .expect("the HTML lane converts borrowed bytes");
    assert_eq!(format_name, "html");
    assert!(
        markdown.contains("Real Heading"),
        "lost the body: {markdown:?}"
    );
    assert!(
        !markdown.contains("tracking junk"),
        "leaked script text: {markdown:?}"
    );

    // Auto exercises anydoc's borrow-only reader; Oxide exercises the
    // office reader that must materialize the borrowed container.
    for backend in [Backend::Auto, Backend::Oxide] {
        let (format_name, markdown) = both_spellings(&docx, |cow| {
            rendered(to_markdown_with_cow(
                cow,
                None,
                Some("docx"),
                backend,
                None,
                knobs(),
            ))
            .map(|converted| (converted.format, converted.output))
        })
        .unwrap_or_else(|err| panic!("{backend:?} DOCX lane refused borrowed bytes: {err}"));
        assert_eq!(format_name, "docx");
        assert!(markdown.contains("Torque figures"), "{markdown:?}");
    }

    let (format_name, markdown) = both_spellings(&pdf, |cow| {
        rendered(to_markdown_with_cow(
            cow,
            None,
            Some("pdf"),
            Backend::Auto,
            Some(vec![1]),
            knobs(),
        ))
        .map(|converted| (converted.format, converted.output))
    })
    .expect("the PDF lane converts borrowed bytes");
    assert_eq!(format_name, "pdf");
    assert!(markdown.contains("second page"), "{markdown:?}");
    assert!(!markdown.contains("first page"), "{markdown:?}");

    let text = both_spellings(&html, |cow| {
        rendered(to_text_with_cow(
            cow,
            None,
            Some("html"),
            Backend::Auto,
            None,
            knobs(),
        ))
        .map(|converted| converted.output)
    })
    .expect("the text lane converts borrowed bytes");
    assert!(text.contains("Real Heading"), "{text:?}");
}

/// The refusals that fire before any engine runs must fire identically
/// from a borrowed buffer, with their own typed messages.
#[test]
fn conversion_cow_refusals_fire_with_their_own_messages() {
    let html = POLLUTED_HTML.as_bytes().to_vec();
    for (label, format, pages, password, max_bytes, expected) in [
        (
            "unknown format",
            Some("nope"),
            None,
            None,
            None,
            "unknown format name",
        ),
        (
            "pages on a non-PDF",
            Some("html"),
            Some(vec![0]),
            None,
            None,
            "pages= applies to PDF documents only",
        ),
        (
            "password on a non-PDF",
            Some("html"),
            None,
            Some("pw"),
            None,
            "password= applies to PDF documents only",
        ),
        (
            "zero budget",
            Some("html"),
            None,
            None,
            Some(0),
            "max_bytes must be positive",
        ),
    ] {
        let error = both_spellings(&html, |cow| {
            rendered(to_markdown_with_cow(
                cow,
                None,
                format,
                Backend::Auto,
                pages.clone(),
                ConvertOptions {
                    password,
                    max_bytes,
                    exclude_tags: None,
                },
            ))
            .err()
        })
        .unwrap_or_else(|| panic!("{label} must be refused, not converted"));
        assert!(
            error.contains(expected),
            "{label} answered {error:?}, not {expected:?}"
        );
    }
}

/// The geometry surfaces' no-geometry row is the answer the binding's
/// `data=` no-read door relies on: an explicit no-geometry `format=` must
/// produce the single-flow unit from ZERO bytes, because that door hands
/// the core an empty slice rather than the caller's buffer.
#[test]
fn geometry_cow_entrypoints_answer_no_geometry_rows_from_zero_bytes() {
    let options = ConvertOptions::default();
    let empty: &[u8] = &[];
    let geometry = both_spellings(empty, |cow| {
        rendered(page_geometry_cow(
            cow,
            None,
            Some("html"),
            Backend::Auto,
            &options,
        ))
    })
    .expect("the no-geometry row answers without any bytes");
    assert_eq!(geometry, vec![None], "one unit, no geometry");
    let layout = both_spellings(empty, |cow| {
        rendered(page_layout_cow(
            cow,
            None,
            Some("html"),
            Backend::Auto,
            None,
            &options,
        ))
    })
    .unwrap_or_else(|err| panic!("page_layout refused the no-read door: {err}"));
    assert_eq!(layout.len(), 1, "page_layout: one single-flow unit");
    assert_eq!(layout[0].format, "html", "page_layout");
    assert!(layout[0].geometry.is_none(), "page_layout: no geometry");
    for (label, answered) in [
        (
            "page_tables",
            both_spellings(empty, |cow| {
                rendered(page_tables_cow(
                    cow,
                    None,
                    Some("html"),
                    Backend::Auto,
                    None,
                    &options,
                ))
                .map(|entries| entries.len())
            }),
        ),
        (
            "page_images",
            both_spellings(empty, |cow| {
                rendered(page_images_cow(
                    cow,
                    None,
                    Some("html"),
                    Backend::Auto,
                    None,
                    &options,
                    pdf_impl::ImageDecode::None,
                    None,
                ))
                .map(|entries| entries.len())
            }),
        ),
        (
            "page_text_chars",
            both_spellings(empty, |cow| {
                rendered(page_text_chars_cow(
                    cow,
                    None,
                    Some("html"),
                    Backend::Auto,
                    None,
                    &options,
                ))
                .map(|entries| entries.len())
            }),
        ),
    ] {
        assert_eq!(answered, Ok(1), "{label}: one single-flow unit");
    }
}

/// The PDF legs of all five geometry surfaces, from a borrowed buffer:
/// the readers require an owned `Vec<u8>`, so this is where the one copy
/// legitimately happens — and the answer must still be one entry per page.
#[test]
fn geometry_cow_entrypoints_convert_borrowed_pdf_buffers() {
    let pdf = two_page_pdf("first page", "second page");
    let html = POLLUTED_HTML.as_bytes().to_vec();
    let options = ConvertOptions::default();
    assert_eq!(
        both_spellings(&pdf, |cow| rendered(page_geometry_cow(
            cow,
            None,
            Some("pdf"),
            Backend::Auto,
            &options,
        ))
        .map(|entries| entries.len())),
        Ok(2),
        "page_geometry_cow: one entry per page"
    );
    assert_eq!(
        both_spellings(&pdf, |cow| rendered(page_layout_cow(
            cow,
            None,
            Some("pdf"),
            Backend::Auto,
            None,
            &options,
        ))
        .map(|entries| entries.len())),
        Ok(2),
        "page_layout_cow: one entry per page"
    );
    assert_eq!(
        both_spellings(&pdf, |cow| rendered(page_tables_cow(
            cow,
            None,
            Some("pdf"),
            Backend::Auto,
            None,
            &options,
        ))
        .map(|entries| entries.len())),
        Ok(2),
        "page_tables_cow: one entry per page"
    );
    assert_eq!(
        both_spellings(&pdf, |cow| rendered(page_images_cow(
            cow,
            None,
            Some("pdf"),
            Backend::Auto,
            None,
            &options,
            pdf_impl::ImageDecode::None,
            None,
        ))
        .map(|entries| entries.len())),
        Ok(2),
        "page_images_cow: one entry per page"
    );
    assert_eq!(
        both_spellings(&pdf, |cow| rendered(page_text_chars_cow(
            cow,
            None,
            Some("pdf"),
            Backend::Auto,
            None,
            &options,
        ))
        .map(|entries| entries.len())),
        Ok(2),
        "page_text_chars_cow: one entry per page"
    );
    let refusal = both_spellings(&html, |cow| {
        rendered(page_geometry_cow(
            cow,
            None,
            Some("pdf"),
            Backend::Anydoc,
            &options,
        ))
        .err()
    })
    .expect("anydoc refuses the PDF geometry row");
    assert!(
        refusal.contains("geometry"),
        "the capability refusal names the surface: {refusal:?}"
    );
}

/// The structure surface from a borrowed buffer: the office leg needs an
/// owned container, the HTML leg reads in place, and the refusals that
/// fire before either engine runs keep their own messages.
#[test]
fn structure_cow_entrypoints_parse_borrowed_containers() {
    let html = POLLUTED_HTML.as_bytes().to_vec();
    let docx = write_docx_bytes();
    let pdf = two_page_pdf("first page", "second page");
    let structure = |bytes: &[u8], format_name: &'static str, knobs: StructureOptions| {
        both_spellings(bytes, |cow| {
            rendered(document_structure_cow(
                cow,
                None,
                Some(format_name),
                Backend::Auto,
                &knobs,
            ))
        })
    };
    let report = structure(&docx, "docx", StructureOptions::default())
        .expect("the docx office leg parses a borrowed container");
    let StructurePayload::Docx(docx_payload) = report.payload else {
        panic!("docx bytes must answer the docx payload");
    };
    assert_eq!(report.format, "docx");
    assert!(
        docx_payload
            .blocks
            .iter()
            .any(|block| block.text.contains("Torque figures")),
        "the borrowed container lost its body: {docx_payload:?}"
    );

    let report = structure(&html, "html", StructureOptions::default())
        .expect("the html structure leg parses borrowed bytes");
    let StructurePayload::Html(html_payload) = report.payload else {
        panic!("html bytes must answer the html payload");
    };
    assert_eq!(report.format, "html");
    assert!(
        html_payload
            .nodes
            .iter()
            .filter_map(|node| node.text.as_deref())
            .any(|text| text.contains("Real Heading")),
        "the borrow-only lane lost its body: {html_payload:?}"
    );

    let error = structure(&pdf, "pdf", StructureOptions::default())
        .expect_err("the structure surface serves no PDF row");
    assert!(
        error.contains("pdf"),
        "the refusal names the resolved format: {error:?}"
    );
    let error = structure(
        &docx,
        "docx",
        StructureOptions {
            max_cell_chars: Some(0),
            ..StructureOptions::default()
        },
    )
    .expect_err("a zero cell cap is refused");
    assert!(
        error.contains("max_cell_chars must be positive"),
        "{error:?}"
    );
}

/// The fused HTML pass reads the caller's bytes in place: one read, both
/// answers (title and boilerplate-stripped markdown) from a borrowed
/// buffer.
#[test]
fn html_extract_cow_reads_the_caller_buffer_in_place() {
    let html = POLLUTED_HTML.as_bytes().to_vec();
    let (title, markdown) = both_spellings(&html, |cow| {
        rendered(html_extract_cow(cow, None, ConvertOptions::default()))
            .map(|extracted| (extracted.title, extracted.markdown))
    })
    .expect("the HTML lane extracts borrowed bytes");
    assert_eq!(title.as_deref(), Some("Page Title"));
    assert!(markdown.contains("Real Heading"), "{markdown:?}");
    assert!(
        !markdown.contains("tracking junk"),
        "leaked script text: {markdown:?}"
    );
}

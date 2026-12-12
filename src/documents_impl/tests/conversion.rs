//! The conversion and routing spine: the engine table, the input ceilings, the
//! password and page parameters, the format vocabulary, and the refusal order.

use super::*;

#[test]
fn the_anydoc_lane_ceiling_is_a_clean_error_and_an_override() {
    // A tiny explicit ceiling (the same guard the 32 MiB default
    // runs, at fixture scale): over -> Convert naming both sizes and
    // the override; under -> converts. The default's value is pinned
    // separately (the constant is the policy). At this tiny scale the
    // sizes print as raw bytes (the sub-0.1-MiB regime, where the old
    // MiB rounding read "0.0 MiB … 0.0 MiB": two sizes, neither
    // legible) and must be two distinct legible numbers.
    let rows = b"unit,status\nT-101,healthy\n".repeat(20);
    let over = to_markdown_with(
        rows.clone(),
        Some("rows.csv"),
        None,
        Backend::Auto,
        None,
        ConvertOptions {
            max_bytes: Some(64),
            ..Default::default()
        },
    );
    let Err(DocumentError::Convert(what)) = over else {
        panic!("the ceiling must be a Convert error");
    };
    assert!(
        what.contains("ceiling") && what.contains("max_bytes"),
        "must name the ceiling and the override: {what:?}"
    );
    assert!(
        what.contains("520 bytes") && what.contains("64 bytes"),
        "tiny-scale sizes must be raw, distinct, legible: {what:?}"
    );
    assert!(
        !what.contains("max_bytes="),
        "no dangling '=' on the override: {what:?}"
    );
    let under = to_markdown_with(
        rows,
        Some("rows.csv"),
        None,
        Backend::Auto,
        None,
        ConvertOptions {
            max_bytes: Some(1024),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(under.format, "csv");
    assert_eq!(DEFAULT_ANYDOC_INPUT_LIMIT, 32 * 1024 * 1024);
}

#[test]
fn the_oxide_lane_shares_the_input_ceiling() {
    // office_oxide had no input bound of its own (measured,
    // against 0.1.9, which had no decompression caps at all: a 333
    // KiB zip-bombed docx peaked at 1.7 GiB RSS on that lane, before
    // the ceiling was extended to it), so the opt-in lane gets the
    // same input-side guard as the default one: named for its
    // engine lane. The input guard complements office_oxide 0.1.17's
    // per-part, package-wide, inflate-ratio, and text budgets, plus the
    // seam's stricter total-across-parts audit.
    let docx = write_docx_bytes();
    let over = to_markdown_with(
        docx.clone(),
        Some("tiny.docx"),
        None,
        Backend::Oxide,
        None,
        ConvertOptions {
            max_bytes: Some(64),
            ..Default::default()
        },
    );
    let Err(DocumentError::Convert(what)) = over else {
        panic!("the oxide lane must refuse an over-limit input");
    };
    assert!(
        what.contains("office_oxide engine lane's input ceiling"),
        "the refusal must name the engine lane generically: {what:?}"
    );
    // under the same ceiling, the lane converts as before
    let under = to_markdown_with(
        docx,
        Some("tiny.docx"),
        None,
        Backend::Oxide,
        None,
        ConvertOptions {
            max_bytes: Some(1024 * 1024),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(under.format, "docx");
}

#[test]
fn a_zero_max_bytes_is_refused_as_nonsense() {
    // Some(0) is not a policy ("nothing may exceed nothing"): it would
    // either refuse every input with "0.0 vs 0.0" arithmetic or, on
    // empty input, convert nothing while pretending to be a limit. The
    // binding layer already refuses it under the GIL; the core is
    // self-sufficient about it too.
    let rows = b"unit,status\nT-101,healthy\n".to_vec();
    let err = to_markdown_with(
        rows,
        Some("rows.csv"),
        None,
        Backend::Auto,
        None,
        ConvertOptions {
            max_bytes: Some(0),
            ..Default::default()
        },
    );
    let Err(DocumentError::Convert(what)) = err else {
        panic!("a zero max_bytes must be a Convert error");
    };
    assert_eq!(what, "max_bytes must be positive");
}

#[test]
fn a_password_on_a_non_pdf_kind_is_an_error_not_a_silent_ignore() {
    // The caller believes the document is protected; silently
    // ignoring their password would leave them sure of a property
    // the lane never checked.
    let docx = write_docx_bytes();
    let err = to_markdown_with(
        docx,
        Some("locked.docx"),
        None,
        Backend::Auto,
        None,
        ConvertOptions {
            password: Some("torque"),
            ..Default::default()
        },
    );
    assert!(matches!(err, Err(DocumentError::Convert(_))));
}

#[test]
fn a_password_on_the_anydoc_pdf_lane_is_refused_up_front() {
    // The anydoc PDF lane's reader takes no password at all: a correct
    // password would fail Convert("document is encrypted") exactly
    // like a wrong one: indistinguishable from having been ignored.
    // The guard fires before any parsing semantics (an unencrypted
    // fixture is enough to pin it: the refusal, not the parse, is the
    // behavior), mirroring the pages= lane guard.
    let pdf = two_page_pdf("Alpha page text", "Beta page text");
    let err = to_markdown_with(
        pdf,
        None,
        Some("pdf"),
        Backend::Anydoc,
        None,
        ConvertOptions {
            password: Some("whatever-it-says"),
            ..Default::default()
        },
    );
    let Err(DocumentError::Convert(what)) = err else {
        panic!("the anydoc PDF lane must refuse a password up front");
    };
    assert_eq!(
        what,
        "password= requires the pdf_oxide lane (backend='auto' or 'oxide'); \
             anydoc's PDF reader takes no password"
    );
    // and the pdf_oxide lanes take it as before: same bytes, same
    // password, auto routing: an unencrypted document ignores the
    // password and converts
    let pdf = two_page_pdf("Alpha page text", "Beta page text");
    let converted = to_markdown_with(
        pdf,
        None,
        Some("pdf"),
        Backend::Auto,
        None,
        ConvertOptions {
            password: Some("whatever-it-says"),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(converted.format, "pdf");
    assert!(converted.output.contains("Alpha page text"));
}

#[test]
fn the_excel_kind_reports_its_container_honestly() {
    const OLE: &[u8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    assert_eq!(resolved_name(Kind::Excel, OLE), "xls");
    assert_eq!(resolved_name(Kind::Excel, b"PK\x03\x04anything"), "xlsx");
    // every other kind is its own name
    assert_eq!(resolved_name(Kind::Pdf, OLE), "pdf");
}

#[test]
fn explicit_names_cover_the_vocabulary() {
    for (name, kind) in [
        ("pdf", Kind::Pdf),
        ("html", Kind::Html),
        ("htm", Kind::Html),
        ("xhtml", Kind::Html),
        ("XHTML", Kind::Html),
        (".docx", Kind::Docx),
        ("DOCX", Kind::Docx),
        ("xlsx", Kind::Excel),
        ("xls", Kind::Excel),
        ("xlsm", Kind::Excel),
        ("ppt", Kind::Ppt),
        ("pptx", Kind::Pptx),
        ("rtf", Kind::Rtf),
        ("odt", Kind::Odt),
        ("epub", Kind::Epub),
        ("csv", Kind::Csv),
        ("tsv", Kind::Csv),
        ("TSV", Kind::Csv),
        ("msg", Kind::Msg),
        ("MSG", Kind::Msg),
    ] {
        assert_eq!(Kind::from_name(name), Some(kind), "name {name:?}");
    }
    assert_eq!(Kind::from_name("bogus"), None);
}

#[test]
fn the_routing_table_is_exactly_the_measured_one() {
    // `.ok()`: DocumentError carries io::Error and cannot derive
    // PartialEq; the Ok arms are what this table pins, and the Err arms
    // assert through matches! below.
    assert_eq!(
        engine_for(Kind::Pdf, Backend::Auto).ok(),
        Some(Engine::PdfOxide)
    );
    assert_eq!(
        engine_for(Kind::Pdf, Backend::Oxide).ok(),
        Some(Engine::PdfOxide)
    );
    assert_eq!(
        engine_for(Kind::Pdf, Backend::Anydoc).ok(),
        Some(Engine::Anydoc)
    );
    assert_eq!(
        engine_for(Kind::Html, Backend::Auto).ok(),
        Some(Engine::Html2Md)
    );
    assert!(matches!(
        engine_for(Kind::Html, Backend::Oxide),
        Err(DocumentError::UnsupportedBackend { format: "html", .. })
    ));
    assert!(matches!(
        engine_for(Kind::Html, Backend::Anydoc),
        Err(DocumentError::UnsupportedBackend { format: "html", .. })
    ));
    assert_eq!(engine_for(Kind::Msg, Backend::Auto).ok(), Some(Engine::Msg));
    for backend in [Backend::Oxide, Backend::Anydoc] {
        assert!(matches!(
            engine_for(Kind::Msg, backend),
            Err(DocumentError::UnsupportedBackend { format: "msg", .. })
        ));
    }
    for kind in [Kind::Docx, Kind::Excel, Kind::Ppt, Kind::Pptx, Kind::Doc] {
        assert_eq!(
            engine_for(kind, Backend::Oxide).ok(),
            Some(Engine::OfficeOxide)
        );
    }
    for kind in [
        Kind::Odt,
        Kind::Ods,
        Kind::Odp,
        Kind::Epub,
        Kind::Rtf,
        Kind::Csv,
    ] {
        assert!(matches!(
            engine_for(kind, Backend::Oxide),
            Err(DocumentError::UnsupportedBackend { .. })
        ));
    }
    for kind in [Kind::Docx, Kind::Excel, Kind::Rtf, Kind::Odt, Kind::Csv] {
        assert_eq!(engine_for(kind, Backend::Auto).ok(), Some(Engine::Anydoc));
        assert_eq!(engine_for(kind, Backend::Anydoc).ok(), Some(Engine::Anydoc));
    }
}

#[test]
fn pages_are_a_pdf_oxide_lane_parameter() {
    // non-PDF format: a Pages error, not a silent whole-document run
    assert!(matches!(
        to_markdown(
            POLLUTED_HTML.as_bytes().to_vec(),
            Some("pages.html"),
            None,
            Backend::Auto,
            Some(vec![0])
        ),
        Err(DocumentError::Pages(_))
    ));
}

#[test]
fn to_text_entity_policy_follows_the_engine_lane() {
    // The wiring pin for the per-engine entity flag (probed
    // through the wheel): anydoc escapes entity-shaped `&` in its
    // markdown (`a &amp; b` cell -> `a &amp;amp; b`), so the anydoc
    // lane's strip un-escapes once: the document's own text comes
    // back. pdf_oxide emits text literally, so its lane never
    // un-escapes: a PDF whose text layer contains `&amp;`
    // keeps it (un-escaping would corrupt text that is not an escape).
    let csv = b"unit,note\nT-101,a &amp; b\n".to_vec();
    let markdown = to_markdown(csv.clone(), None, Some("csv"), Backend::Auto, None).unwrap();
    assert!(
        markdown.output.contains("&amp;amp;"),
        "anydoc must have escaped the entity-shaped &: {:?}",
        markdown.output
    );
    let text = to_text(csv, None, Some("csv"), Backend::Auto, None).unwrap();
    assert!(
        text.output.contains("a &amp; b"),
        "the anydoc lane un-escapes exactly once: {:?}",
        text.output
    );
    // the pdf lane: same characters, emitted literally, left alone
    let pdf = two_page_pdf("a &amp; b", "second page");
    let markdown = to_markdown(pdf.clone(), None, Some("pdf"), Backend::Auto, None).unwrap();
    assert!(
        markdown.output.contains("&amp;") && !markdown.output.contains("&amp;amp;"),
        "pdf_oxide emits the text literally: {:?}",
        markdown.output
    );
    let text = to_text(pdf, None, Some("pdf"), Backend::Auto, None).unwrap();
    assert!(
        text.output.contains("a &amp; b"),
        "the pdf lane must NOT un-escape: {:?}",
        text.output
    );
}

#[test]
fn deeply_nested_empty_pptx_answers_catchably() {
    let pptx_with_presentation = |presentation: &[u8]| -> Vec<u8> {
        zip_of(&[
                (
                    "[Content_Types].xml",
                    br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#,
                ),
                (
                    "_rels/.rels",
                    br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#,
                ),
                ("ppt/presentation.xml", presentation),
            ])
    };
    let nested = |depth: usize| -> Vec<u8> {
        pptx_with_presentation(
            format!(
                "<?xml version=\"1.0\"?><p:presentation \
                     xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\">\
                     <p:sldIdLst/>{}{}</p:presentation>",
                "<p:extLst>".repeat(depth),
                "</p:extLst>".repeat(depth),
            )
            .as_bytes(),
        )
    };

    // Nesting anydoc tolerates: the fallback parses the package through
    // office_oxide's guarded reader and answers the empty deck.
    // `p:extLst` nests far deeper than either reader recurses, so this is
    // the shape the parse stack exists for.
    let nested_but_readable = nested(200);
    for backend in [Backend::Auto, Backend::Anydoc, Backend::Oxide] {
        let md = to_markdown(nested_but_readable.clone(), None, None, backend, None).unwrap();
        assert_eq!((md.format, md.output.as_str()), ("pptx", ""), "{backend:?}");
    }

    // Past anydoc's own nesting bound the deck is a catchable refusal,
    // never empty output and never an abort: the fallback does not get to
    // answer for a package no reader could have walked.
    let past_the_bound = nested(5_000);
    for backend in [Backend::Auto, Backend::Anydoc] {
        to_markdown(past_the_bound.clone(), None, None, backend, None)
            .expect_err("a deck past the readers' nesting bound is refused");
    }
}

#[test]
fn valid_zero_slide_pptx_converts_on_all_backends_while_dangling_slides_refuse() {
    let make_pptx = |pres_xml: &[u8]| -> Vec<u8> {
        zip_of(&[
                (
                    "[Content_Types].xml",
                    br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#,
                ),
                (
                    "_rels/.rels",
                    br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#,
                ),
                ("ppt/presentation.xml", pres_xml),
            ])
    };

    let absent_list = make_pptx(
            br#"<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>"#,
        );
    let empty_list = make_pptx(
            br#"<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst/></p:presentation>"#,
        );

    for deck in [&absent_list, &empty_list] {
        for backend in [Backend::Auto, Backend::Anydoc, Backend::Oxide] {
            let md = to_markdown(deck.clone(), None, None, backend, None).unwrap();
            assert_eq!((md.format, md.output.as_str()), ("pptx", ""));
            let txt = to_text(deck.clone(), None, None, backend, None).unwrap();
            assert_eq!((txt.format, txt.output.as_str()), ("pptx", ""));
        }
    }

    // A deck whose slide list references a missing relationship is
    // genuinely malformed and must still be refused on the default lane.
    let dangling = make_pptx(
            br#"<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId999"/></p:sldIdLst></p:presentation>"#,
        );
    assert!(to_markdown(dangling, None, None, Backend::Auto, None).is_err());

    // A deck with an absent/empty slide list whose
    // `ppt/_rels/presentation.xml.rels` still carries a dangling slide
    // relationship (Transitional or Strict) is corrupt and must be refused
    // instead of silently returning empty output.
    let make_pptx_with_rels = |pres_xml: &[u8], pres_rels: &[u8]| -> Vec<u8> {
        zip_of(&[
                (
                    "[Content_Types].xml",
                    br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#,
                ),
                (
                    "_rels/.rels",
                    br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#,
                ),
                ("ppt/presentation.xml", pres_xml),
                ("ppt/_rels/presentation.xml.rels", pres_rels),
            ])
    };

    let empty_pres = br#"<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>"#;

    for (label, slide_rel_type) in [
        (
            "transitional",
            "http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide",
        ),
        (
            "strict",
            "http://purl.oclc.org/ooxml/officeDocument/relationships/slide",
        ),
    ] {
        let rels = format!(
            r#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="{slide_rel_type}" Target="slides/slide1.xml"/></Relationships>"#
        );
        let corrupt = make_pptx_with_rels(empty_pres, rels.as_bytes());
        for backend in [Backend::Auto, Backend::Anydoc] {
            assert!(
                to_markdown(corrupt.clone(), None, None, backend, None).is_err(),
                "{label}: dangling slide relationship must refuse on {backend:?}"
            );
            assert!(
                to_text(corrupt.clone(), None, None, backend, None).is_err(),
                "{label}: dangling slide relationship must refuse to_text on {backend:?}"
            );
        }
    }

    // Valid empty presentation carrying only non-slide relationships
    // (such as a theme or presentation properties) still converts cleanly.
    let non_slide_rels = br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/presProps" Target="presProps.xml"/></Relationships>"#;
    let valid_with_rels = make_pptx_with_rels(empty_pres, non_slide_rels);
    for backend in [Backend::Auto, Backend::Anydoc, Backend::Oxide] {
        let md = to_markdown(valid_with_rels.clone(), None, None, backend, None).unwrap();
        assert_eq!((md.format, md.output.as_str()), ("pptx", ""));
    }
}

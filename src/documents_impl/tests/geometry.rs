//! The page surfaces: declared geometry, layout, tables, images, and text
//! character boxes across the PDF and office lanes, and the refusals that
//! precede them.

use super::*;

#[test]
fn the_geometry_capability_table_is_total() {
    // Every kind x every backend: the full geometry capability matrix,
    // asserted as the function's own totality. `Ok(None)` is the
    // no-geometry row (no engine runs, the backend-independent [None]);
    // the office and pdf rows route to their engines for auto/oxide and
    // refuse anydoc; and as a deliberate divergence from conversion
    // routing, no no-geometry pair raises UnsupportedBackend here
    // (html+oxide/anydoc and the ODF family+oxide convert-refuse, but
    // geometry runs no engine on that row, so there is nothing to
    // refuse).
    for backend in [Backend::Auto, Backend::Oxide, Backend::Anydoc] {
        match geometry_engine(Kind::Pdf, backend, b"") {
            Ok(Some(Engine::PdfOxide)) => assert!(backend != Backend::Anydoc),
            Err(DocumentError::Convert(what)) => {
                assert_eq!(backend, Backend::Anydoc, "pdf");
                assert!(
                    what.contains("cannot serve the declared page-box geometry"),
                    "{what}"
                );
            }
            other => panic!("pdf x {backend:?}: {other:?}"),
        }
        for kind in [Kind::Docx, Kind::Pptx, Kind::Excel, Kind::Doc, Kind::Ppt] {
            match geometry_engine(kind, backend, b"") {
                Ok(Some(Engine::OfficeOxide)) => assert!(backend != Backend::Anydoc),
                Err(DocumentError::Convert(what)) => {
                    assert_eq!(backend, Backend::Anydoc, "{kind:?}");
                    assert!(what.contains("no geometry surface"), "{what}");
                }
                other => panic!("{kind:?} x {backend:?}: {other:?}"),
            }
        }
        for kind in [
            Kind::Html,
            Kind::Rtf,
            Kind::Odt,
            Kind::Ods,
            Kind::Odp,
            Kind::Epub,
            Kind::Csv,
            Kind::Msg,
        ] {
            assert_eq!(
                geometry_engine(kind, backend, b"").ok(),
                Some(None),
                "the no-geometry row must be backend-independent: {kind:?} x {backend:?}"
            );
        }
    }
}

// --- the page-geometry spine and its office legs -------------------------

/// A minimal readable docx whose body XML is the fixture's to write
/// (the sectPr/pgSz shapes the DOCX leg's pins need). The container is
/// `write_docx_bytes`'s shape: content types + document part.
fn docx_with_body(body: &str) -> Vec<u8> {
    let document = format!(
        "<?xml version=\"1.0\"?>\n<w:document xmlns:w=\"http://schemas.openxmlformats.org/\
             wordprocessingml/2006/main\"><w:body>{body}</w:body></w:document>"
    );
    let content_types = b"<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/></Types>";
    let rels = b"<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/></Relationships>";
    zip_of(&[
        ("[Content_Types].xml", content_types),
        ("_rels/.rels", rels),
        ("word/document.xml", document.as_bytes()),
    ])
}

/// A minimal readable pptx: `slide_size` (the raw sldSz fragment, or
/// `None` to omit the element) and the slide parts (an empty deck for
/// `&[]`).
fn pptx_with(slide_size: Option<&str>, slides: &[&str]) -> Vec<u8> {
    let sld_id_list = slides
        .iter()
        .enumerate()
        .map(|(index, _)| {
            format!(
                "<p:sldId id=\"{}\" r:id=\"rId{}\"/>",
                256 + index,
                index + 1
            )
        })
        .collect::<String>();
    let sld_sz = slide_size.unwrap_or("");
    let presentation = format!(
        "<?xml version=\"1.0\"?>\n<p:presentation xmlns:p=\"http://schemas.openxmlformats.org/\
             presentationml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/\
             officeDocument/2006/relationships\"><p:sldIdLst>{sld_id_list}</p:sldIdLst>\
             {sld_sz}</p:presentation>"
    );
    let mut entries: Vec<(&str, Vec<u8>)> = vec![
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0"?><?xml version="1.0"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#
                    .to_vec(),
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#
                    .to_vec(),
            ),
            ("ppt/presentation.xml", presentation.into_bytes()),
        ];
    let mut slide_rels = String::from(
        "<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
    );
    for (index, body) in slides.iter().enumerate() {
        let name = format!("ppt/slides/slide{}.xml", index + 1);
        let slide = format!(
            "<?xml version=\"1.0\"?>\n<p:sld xmlns:p=\"http://schemas.openxmlformats.org/\
                 presentationml/2006/main\" xmlns:a=\"http://schemas.openxmlformats.org/\
                 drawingml/2006/main\"><p:cSld><p:spTree><p:nvGrpSpPr/><p:grpSpPr/>{body}\
                 </p:spTree></p:cSld></p:sld>"
        );
        entries.push((Box::leak(name.into_boxed_str()), slide.into_bytes()));
        slide_rels.push_str(&format!(
            "<Relationship Id=\"rId{}\" Type=\"http://schemas.openxmlformats.org/\
                 officeDocument/2006/relationships/slide\" Target=\"slides/slide{}.xml\"/>",
            index + 1,
            index + 1
        ));
    }
    slide_rels.push_str("</Relationships>");
    entries.push(("ppt/_rels/presentation.xml.rels", slide_rels.into_bytes()));
    let owned: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, data)| (*name, data.as_slice()))
        .collect();
    zip_of(&owned)
}

/// A minimal readable xlsx: `sheet_states` carries one sheet name per
/// entry (`Some("hidden")` for a hidden one); `sheet_extras` rides
/// into every sheet's XML (the pageSetup fragment the doctrine pin
/// needs).
fn xlsx_with(sheets: &[(&str, Option<&str>)], sheet_extras: &str) -> Vec<u8> {
    let main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let sheet_list = sheets
        .iter()
        .enumerate()
        .map(|(index, (name, state))| {
            let hidden = match state {
                Some("hidden") => " state=\"hidden\"",
                _ => "",
            };
            format!(
                "<sheet name=\"{name}\" sheetId=\"{}\" r:id=\"rId{}\"{hidden}/>",
                index + 1,
                index + 1
            )
        })
        .collect::<String>();
    let workbook = format!(
        "<?xml version=\"1.0\"?>\n<workbook xmlns=\"{main_ns}\" xmlns:r=\"{rel_ns}\">\
             <sheets>{sheet_list}</sheets></workbook>"
    );
    let mut rels = String::from(
        "<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">",
    );
    for index in 0..sheets.len() {
        rels.push_str(&format!(
            "<Relationship Id=\"rId{}\" Type=\"{rel_ns}/worksheet\" \
                 Target=\"worksheets/sheet{}.xml\"/>",
            index + 1,
            index + 1
        ));
    }
    rels.push_str("</Relationships>");
    let mut content_types = String::from(
        "<?xml version=\"1.0\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>",
    );
    for index in 0..sheets.len() {
        content_types.push_str(&format!(
            "<Override PartName=\"/xl/worksheets/sheet{}.xml\" ContentType=\
                 \"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>",
            index + 1
        ));
    }
    content_types.push_str("</Types>");
    let mut entries: Vec<(&str, Vec<u8>)> = vec![
            ("[Content_Types].xml", content_types.into_bytes()),
            (
                "_rels/.rels",
                format!(
                    "<?xml version=\"1.0\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"{rel_ns}/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>"
                )
                .into_bytes(),
            ),
            ("xl/workbook.xml", workbook.into_bytes()),
            ("xl/_rels/workbook.xml.rels", rels.into_bytes()),
        ];
    for index in 0..sheets.len() {
        let name = format!("xl/worksheets/sheet{}.xml", index + 1);
        let sheet = format!(
            "<?xml version=\"1.0\"?>\n<worksheet xmlns=\"{main_ns}\">\
                 <sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>cell</t></is></c>\
                 </row></sheetData>{sheet_extras}</worksheet>"
        );
        entries.push((Box::leak(name.into_boxed_str()), sheet.into_bytes()));
    }
    let owned: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, data)| (*name, data.as_slice()))
        .collect();
    zip_of(&owned)
}

/// The geometry answers for bytes named by extension: the spine's
/// entry as the binding calls it (no explicit format; the extension
/// resolves).
fn geometry_named(name: &str, bytes: &[u8]) -> Vec<Option<PageGeometry>> {
    page_geometry(
        bytes.to_vec(),
        Some(name),
        None,
        Backend::Auto,
        &ConvertOptions::default(),
    )
    .unwrap()
}

fn geometry_err(name: &str, bytes: &[u8], backend: Backend) -> DocumentError {
    page_geometry(
        bytes.to_vec(),
        Some(name),
        None,
        backend,
        &ConvertOptions::default(),
    )
    .expect_err("the call must refuse")
}

/// DOCX geometry leg: pgSz-bearing -> Some(612, 792) exact;
/// margins-only -> None (this fails under the to_ir()-only path, which
/// fabricates Letter); no sectPr -> a single None; `<w:pgSz>` without
/// attributes -> the engine's Letter default; a section index reaching
/// past the raw sections -> None, matching the converter's own
/// `sections.get(idx)` rule; office entries always report rotation 0 and
/// no crop.
#[test]
fn the_docx_geometry_is_the_raw_layers_declared_size() {
    let pgsz = geometry_named(
        "a.docx",
        &docx_with_body(
            "<w:p><w:r><w:t>body</w:t></w:r></w:p>\
                 <w:sectPr><w:headerReference w:type=\"default\" r:id=\"rId6\"/><w:pgSz w:w=\"12240\" w:h=\"15840\"/></w:sectPr>",
        ),
    );
    assert_eq!(pgsz.len(), 1);
    assert_eq!(
        pgsz[0],
        Some(PageGeometry {
            width_pt: 612.0,
            height_pt: 792.0,
            rotation: 0,
            crop: None,
        })
    );
    // margins-only: page_size is None in the RAW layer → None entry.
    // Under to_ir() this same sectPr yields a fabricated Letter — the
    // hole the raw read closes.
    let margins_only = geometry_named(
        "m.docx",
        &docx_with_body(
            "<w:p><w:r><w:t>body</w:t></w:r></w:p>\
                 <w:sectPr><w:pgMar w:top=\"1440\" w:bottom=\"1440\" \
                 w:left=\"1800\" w:right=\"1800\"/></w:sectPr>",
        ),
    );
    assert_eq!(margins_only, vec![None]);
    // no sectPr at all: one section by construction, no declared size
    let no_sectpr = geometry_named("n.docx", &write_docx_bytes());
    assert_eq!(no_sectpr, vec![None]);
    // `<w:pgSz>` without attributes: the RAW layer's Letter default —
    // the named engine limitation, pinned as the documented behavior.
    let bare = geometry_named(
        "b.docx",
        &docx_with_body("<w:p><w:r><w:t>body</w:t></w:r></w:p><w:sectPr><w:pgSz/></w:sectPr>"),
    );
    assert_eq!(
        bare[0],
        Some(PageGeometry {
            width_pt: 612.0,
            height_pt: 792.0,
            rotation: 0,
            crop: None,
        })
    );
    // a mid-document section break + a body-level sectPr: two IR
    // sections, each aligned to its raw section IN ORDER (the
    // converter's own `sections.get(idx)` rule) — different declared
    // sizes per section, both Some.
    let two_sections = geometry_named(
        "two.docx",
        &docx_with_body(
            "<w:p><w:pPr><w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/></w:sectPr>\
                 </w:pPr><w:r><w:t>first</w:t></w:r></w:p>\
                 <w:p><w:r><w:t>second</w:t></w:r></w:p>\
                 <w:sectPr><w:headerReference w:type=\"default\" r:id=\"rId6\"/><w:pgSz w:w=\"12240\" w:h=\"15840\"/></w:sectPr>",
        ),
    );
    assert_eq!(two_sections.len(), 2);
    assert_eq!(two_sections[0].unwrap().width_pt, 595.3); // 11906 twips ÷ 20
    assert_eq!(two_sections[1].unwrap().width_pt, 612.0); // 12240 twips ÷ 20
    let beyond = geometry_named(
        "beyond.docx",
        &docx_with_body(
            "<w:p><w:pPr><w:sectPr><w:pgSz w:w=\"11906\" w:h=\"16838\"/></w:sectPr>\
                 </w:pPr><w:r><w:t>first</w:t></w:r></w:p>\
                 <w:p><w:r><w:t>second</w:t></w:r></w:p>\
                 <w:p><w:r><w:t>third</w:t></w:r></w:p>",
        ),
    );
    assert_eq!(beyond.len(), 2);
    assert!(beyond[0].is_some());
    assert_eq!(
        beyond[1], None,
        "the trailing window beyond the raw sections"
    );
}

/// PPTX and XLSX geometry legs: PPTX reads the raw slide size (EMU / 12700.0
/// in float: 12192000 x 6858000 EMU is exactly 960 x 540 points), one entry
/// per slide; undeclared -> None everywhere; a 0-slide deck -> `[]` (zero
/// units); and the XLSX leg is all-None at the raw worksheet count,
/// including pageSetup-bearing sheets and hidden sheets.
#[test]
fn the_pptx_geometry_is_the_raw_emu_layer_and_xlsx_is_all_none() {
    let sized = geometry_named(
        "deck.pptx",
        &pptx_with(
            Some("<p:sldSz cx=\"12192000\" cy=\"6858000\"/>"),
            &["<p:sp/>", "<p:sp/>"],
        ),
    );
    assert_eq!(sized.len(), 2);
    for entry in &sized {
        assert_eq!(
            entry,
            &Some(PageGeometry {
                width_pt: 960.0,
                height_pt: 540.0,
                rotation: 0,
                crop: None,
            })
        );
    }
    // undeclared slide size: None everywhere, slides still counted
    let undeclared = geometry_named(
        "plain.pptx",
        &pptx_with(None, &["<p:sp/>", "<p:sp/>", "<p:sp/>"]),
    );
    assert_eq!(undeclared, vec![None, None, None]);
    // the 0-slide deck: [] is a count (zero units), reachable here
    let empty_deck = geometry_named("none.pptx", &pptx_with(None, &[]));
    assert_eq!(empty_deck, Vec::<Option<PageGeometry>>::new());
    // XLSX: a pageSetup-bearing sheet is None anyway (the doctrine
    // pin: the IR would fabricate Letter for it); the count is the
    // raw worksheet count, hidden sheets included.
    let paged = geometry_named(
        "book.xlsx",
        &xlsx_with(
            &[("Samples", None)],
            "<pageMargins left=\"0.7\" right=\"0.7\"/><pageSetup paperSize=\"1\"/>",
        ),
    );
    assert_eq!(paged, vec![None]);
    let hidden = geometry_named(
        "two.xlsx",
        &xlsx_with(&[("Samples", None), ("Secret", Some("hidden"))], ""),
    );
    assert_eq!(hidden, vec![None, None]);
}

/// Single-flow row and per-format lengths: the single-flow row is exactly
/// `[None]`, by content-marker sniff and by explicit name, on every
/// backend; entry lengths match each family (PDF pages, docx sections,
/// pptx slides, xlsx worksheets, legacy IR sections, and one entry for
/// single-flow formats).
#[test]
fn single_flow_formats_are_one_none_entry_and_lengths_follow_the_matrix() {
    for (name, bytes) in [
        ("a.html", POLLUTED_HTML.as_bytes().to_vec()),
        ("b.csv", b"unit,status\nT-101,healthy\n".to_vec()),
        ("c.rtf", b"{\\rtf1\\ansi\\pard x\\par\n}\n".to_vec()),
        ("d.msg", message_with_plain_body("body")),
    ] {
        for backend in [Backend::Auto, Backend::Oxide, Backend::Anydoc] {
            let entries = page_geometry(
                bytes.clone(),
                Some(name),
                None,
                backend,
                &ConvertOptions::default(),
            )
            .unwrap();
            assert_eq!(entries, vec![None], "{name} x {backend:?}");
        }
        // the explicit name is the same answer as the sniff
        let named = page_geometry(
            bytes.clone(),
            None,
            Some(name.split('.').next_back().unwrap()),
            Backend::Auto,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert_eq!(named, vec![None], "{name} by format=");
    }
    // the length law, every family (the mini-corpus):
    let pdf = geometry_named("a.pdf", &two_page_pdf("one", "two"));
    assert_eq!(pdf.len(), 2);
    assert!(pdf.iter().all(|entry| entry.is_some()));
    let docx = geometry_named(
        "a.docx",
        &docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>"),
    );
    assert_eq!(docx.len(), 1);
    let pptx = geometry_named("a.pptx", &pptx_with(None, &["<p:sp/>"]));
    assert_eq!(pptx.len(), 1);
    let xlsx = geometry_named("a.xlsx", &xlsx_with(&[("S", None), ("T", None)], ""));
    assert_eq!(xlsx.len(), 2);
    // the legacy trio, end to end (the committed soffice-generated
    // fixtures under tests/legacy_corpus/ — OLE bytes no in-test
    // builder can fake): all-None at the IR section count — doc: the
    // one document section; xls: one Section per worksheet (three);
    // ppt: one per slide (three), pinned on real legacy OLE bytes.
    let doc_fixture = page_geometry(
        LEGACY_DOC.to_vec(),
        Some("t.doc"),
        None,
        Backend::Auto,
        &ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(doc_fixture, vec![None]);
    let xls_fixture = page_geometry(
        LEGACY_XLS.to_vec(),
        Some("book3.xls"),
        None,
        Backend::Auto,
        &ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(xls_fixture, vec![None, None, None]);
    let ppt_fixture = page_geometry(
        LEGACY_PPT.to_vec(),
        Some("deck3.ppt"),
        None,
        Backend::Auto,
        &ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(ppt_fixture, vec![None, None, None]);
    // the container decision rides the BYTES, not the name: the same
    // workbook named .xlsx still routes the legacy parser (all-None,
    // three) — and sniff reports the container's own name.
    let by_xlsx_name = page_geometry(
        LEGACY_XLS.to_vec(),
        Some("book3.xlsx"),
        None,
        Backend::Auto,
        &ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(by_xlsx_name, vec![None, None, None]);
    assert_eq!(sniff(LEGACY_XLS), Some("xls"));
}

/// Refusal order on the geometry spine (resolve format -> capability
/// check -> argument validation -> engine dispatch): the format-aware
/// capability refusal precedes the password-kind refusal, which precedes
/// the zero-max_bytes refusal, which precedes the encrypted door; the
/// PDF lane's own refusals keep their texts.
#[test]
fn the_geometry_refusals_precede_each_other_in_the_pinned_order() {
    let docx = docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>");
    // anydoc on an office format: the office message, byte-pinned
    let err = geometry_err("a.docx", &docx, Backend::Anydoc);
    assert_eq!(
        err.to_string(),
        "backend \"anydoc\" cannot serve page geometry for docx: anydoc has no \
             geometry surface; use backend='auto' or 'oxide' here"
    );
    // the refusal names the CONTAINER the bytes are (resolved_name's
    // one container-aware case): a legacy OLE workbook under anydoc
    // says xls, never the Excel kind's default xlsx spelling.
    let err = geometry_err("a.xls", &ole_with_stream("Workbook"), Backend::Anydoc);
    assert_eq!(
        err.to_string(),
        "backend \"anydoc\" cannot serve page geometry for xls: anydoc has no \
             geometry surface; use backend='auto' or 'oxide' here"
    );
    // capability refusal BEFORE the password-kind refusal: a password
    // on a docx under anydoc surfaces the capability refusal
    let err = page_geometry(
        docx.clone(),
        Some("a.docx"),
        None,
        Backend::Anydoc,
        &ConvertOptions {
            password: Some("torque"),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("cannot serve page geometry"),
        "{err:?}"
    );
    // the password-kind refusal precedes the zero-max_bytes refusal
    let err = page_geometry(
        docx.clone(),
        Some("a.docx"),
        None,
        Backend::Auto,
        &ConvertOptions {
            password: Some("torque"),
            max_bytes: Some(0),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("password= applies to PDF documents only"),
        "{err:?}"
    );
    // zero max_bytes refused (the binding refuses it under the GIL;
    // the core is self-sufficient about it too)
    let err = page_geometry(
        docx,
        Some("a.docx"),
        None,
        Backend::Auto,
        &ConvertOptions {
            max_bytes: Some(0),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "max_bytes must be positive");
    // anydoc on a pdf: the historical PDF message shape, with this
    // probe's capability named
    let err = geometry_err("a.pdf", &two_page_pdf("one", "two"), Backend::Anydoc);
    assert!(
        err.to_string().starts_with(
            "backend \"anydoc\" cannot serve the declared page-box geometry \
                 (no per-page box surface): anydoc's PDF surface is whole-document \
                 conversion only"
        ),
        "{err:?}"
    );
}

/// Office geometry leg input ceiling: an explicit budget
/// binds (the same refusal the conversion lane raises, naming the
/// office_oxide lane), `None` keeps the 32 MiB default, and a
/// garbage container raises a typed parse error rather than None/[].
#[test]
fn the_office_geometry_leg_carries_the_input_ceiling_and_typed_parse_errors() {
    let docx = docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>");
    let err = page_geometry(
        docx.clone(),
        Some("a.docx"),
        None,
        Backend::Auto,
        &ConvertOptions {
            max_bytes: Some(64),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("office_oxide engine lane's input ceiling"),
        "{err:?}"
    );
    // under the explicit ceiling: the geometry comes through
    let entries = page_geometry(
        docx.clone(),
        Some("a.docx"),
        None,
        Backend::Auto,
        &ConvertOptions {
            max_bytes: Some(1024 * 1024),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(entries, vec![None]);
    // garbage named docx: the container parse's typed Convert error
    let err = geometry_err(
        "junk.docx",
        b"PK\x03\x04 not a package at all",
        Backend::Auto,
    );
    assert!(matches!(err, DocumentError::Convert(_)), "{err:?}");
    // encrypted OOXML container: an OLE/CFB container standing
    // where a docx belongs is refused with a typed "encrypted" error,
    // never None/[] and never a password prompt.
    let err = geometry_err(
        "locked.docx",
        &ole_with_stream("EncryptedPackage"),
        Backend::Auto,
    );
    assert!(err.to_string().contains("encrypted"), "{err:?}");
    // an OLE container standing where an XLSX is named: the container
    // decision routes it to the LEGACY parser (the same check the
    // conversion lane's engine choice makes), whose zero-worksheet
    // answer for these junk-stream bytes is the zero-unit [] — never an
    // xlsx raw-layer error for an OLE workbook. The real workbook is
    // pinned all-None at three by the committed fixture, below.
    let entries = page_geometry(
        ole_with_stream("Workbook"),
        Some("locked.xlsx"),
        None,
        Backend::Auto,
        &ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(entries, Vec::<Option<PageGeometry>>::new());
    // garbage named pdf: the pdf lane's own typed refusal
    let err = geometry_err("junk.pdf", b"garbage", Backend::Auto);
    assert!(matches!(err, DocumentError::Convert(_)), "{err:?}");
    // the no-geometry row never parses: undetectable bytes named csv
    // still answer [None] (validation = format resolution)
    let entries = geometry_named("x.csv", b"single line only");
    assert_eq!(entries, vec![None]);
}

// --- the page_layout spine ---------------------------------------------

/// The spine's routes on the layout surface: the pdf leg carries the
/// real content (spans/lines/images in render space, pages= honored);
/// the office rows serve their geometry with EMPTY layout lists (no
/// office engine exposes text/image boxes — PDF-only for layout); the
/// no-geometry row is the single geometry-None entry; and the refusal
/// order is page_geometry's (the capability refusal is format-aware
/// and names the same messages).
#[test]
fn the_layout_spine_routes_and_refuses_like_the_geometry_spine() {
    let layout = |name: &str, bytes: &[u8], pages: Option<Vec<usize>>| {
        page_layout(
            bytes.to_vec(),
            Some(name),
            None,
            Backend::Auto,
            pages,
            &ConvertOptions::default(),
        )
    };
    // pdf: one entry per page with real content; page_index carried.
    let entries = layout("a.pdf", &two_page_pdf("alpha", "beta"), None).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        entries.iter().map(|e| e.page_index).collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert!(entries[0].geometry.is_some());
    assert_eq!(entries[0].spans[0].text, "alpha");
    assert!(!entries[0].spans[0].is_bold);
    assert!(!entries[0].lines.is_empty() && entries[0].images.is_empty());
    // the format marker: every entry of one call carries the resolved
    // format's vocabulary name — on the pdf lane always "pdf"
    assert!(
        entries.iter().all(|e| e.format == "pdf"),
        "the pdf lane's entries carry format=pdf"
    );
    // pages= subset: parallel to the normalized selection
    let entries = layout("a.pdf", &two_page_pdf("alpha", "beta"), Some(vec![1])).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].page_index, 1);
    assert_eq!(entries[0].spans[0].text, "beta");
    // the byte-pinned pages= refusals (markdown_pages' strings)
    let err = layout("a.pdf", &two_page_pdf("alpha", "beta"), Some(vec![])).unwrap_err();
    assert_eq!(
        err.to_string(),
        "pages= selected no pages: pass None for the whole document"
    );
    let err = layout("a.pdf", &two_page_pdf("alpha", "beta"), Some(vec![2])).unwrap_err();
    assert_eq!(
        err.to_string(),
        "page index 2 is out of range for a 2-page document (pages= is 0-based)"
    );
    // pages= is PDF-only: a non-None selection on any non-PDF row
    // (office or no-geometry) returns the same typed refusal as
    // convert(), never a silent whole-document answer.
    let html = b"<!DOCTYPE html>\n<html><body>hi</body></html>".to_vec();
    for (name, bytes, resolved) in [
        (
            "a.docx",
            docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>"),
            "docx",
        ),
        ("a.pptx", pptx_with(Some(""), &[""]), "pptx"),
        ("a.xlsx", xlsx_with(&[("Sheet1", None)], ""), "xlsx"),
        ("x.html", html, "html"),
    ] {
        let err = layout(name, &bytes, Some(vec![0])).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("pages= applies to PDF documents only, not {resolved:?}"),
            "{name}: pages= must be refused off the PDF lane"
        );
    }
    // office: geometry + empty layout lists (PDF-only for layout), the
    // format marker naming the resolved kind
    let docx = docx_with_body(
        "<w:p><w:r><w:t>body</w:t></w:r></w:p>\
             <w:sectPr><w:headerReference w:type=\"default\" r:id=\"rId6\"/><w:pgSz w:w=\"12240\" w:h=\"15840\"/></w:sectPr>",
    );
    let entries = layout("a.docx", &docx, None).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].page_index, 0);
    assert_eq!(entries[0].format, "docx", "the office arm's format marker");
    assert_eq!(
        entries[0]
            .geometry
            .map(|g| (g.width_pt, g.height_pt, g.rotation, g.crop)),
        Some((612.0, 792.0, 0, None))
    );
    assert!(
        entries[0].spans.is_empty() && entries[0].lines.is_empty() && entries[0].images.is_empty()
    );
    // the no-geometry row: the single geometry-None entry, format named
    let entries = layout("x.csv", b"single line only", None).unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].geometry.is_none());
    assert!(entries[0].spans.is_empty());
    assert_eq!(entries[0].format, "csv");
    // the legacy trio on the committed OLE fixtures: all-None geometry,
    // IR section counts, and the format marker naming the RESOLVED
    // kind — the Excel kind's one container-aware case included (the
    // OLE workbook reports "xls", never the kind's default "xlsx"
    // spelling — the same name to_markdown reports).
    let doc_fixture = page_layout(
        LEGACY_DOC.to_vec(),
        Some("t.doc"),
        None,
        Backend::Auto,
        None,
        &ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(doc_fixture.len(), 1);
    assert_eq!(doc_fixture[0].format, "doc");
    assert!(doc_fixture[0].geometry.is_none());
    let xls_fixture = page_layout(
        LEGACY_XLS.to_vec(),
        Some("book3.xls"),
        None,
        Backend::Auto,
        None,
        &ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(xls_fixture.len(), 3);
    assert!(
        xls_fixture.iter().all(|e| e.format == "xls"),
        "{xls_fixture:?}"
    );
    let ppt_fixture = page_layout(
        LEGACY_PPT.to_vec(),
        Some("deck3.ppt"),
        None,
        Backend::Auto,
        None,
        &ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(ppt_fixture.len(), 3);
    assert!(ppt_fixture.iter().all(|e| e.format == "ppt"));
    // refusal order, page_geometry's: anydoc capability refusal on the
    // office row — THE TABLE'S ONE REFUSAL, byte-identical on both
    // surfaces (the geometry capability table applies to page_layout
    // identically, refusal text included)
    let err = page_layout(
        docx.clone(),
        Some("a.docx"),
        None,
        Backend::Anydoc,
        None,
        &ConvertOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "backend \"anydoc\" cannot serve page geometry for docx: anydoc has no \
             geometry surface; use backend='auto' or 'oxide' here"
    );
    // password-kind refusal precedes zero-max_bytes
    let err = page_layout(
        docx,
        Some("a.docx"),
        None,
        Backend::Auto,
        None,
        &ConvertOptions {
            password: Some("torque"),
            max_bytes: Some(0),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("password= applies to PDF documents only"),
        "{err:?}"
    );
    // the pdf lane's malformed document is the typed whole-call
    // refusal (the encrypted DOOR is PdfDocumentHandle::open's, shared by
    // every probe, pinned on the geometry probe in pdf_impl's tests and on
    // page_layout at the binding layer's encrypted-entries tuple)
    let err = page_layout(
        b"%PDF-1.4 garbage".to_vec(),
        Some("a.pdf"),
        None,
        Backend::Auto,
        None,
        &ConvertOptions::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("cross-reference"), "{err:?}");
}

/// The two-column fixture the analyzed-layout pins measure on: a title band
/// over six rows of two columns.
fn two_column_content() -> String {
    let body = "quarterly engineering report";
    let mut content = String::from(
        "BT /F1 10 Tf 50 720 Td (annual review of the quarterly) Tj ET\n\
             BT /F1 10 Tf 187 720 Td (engineering program across both printed columns and \
             the appendix) Tj ET\n",
    );
    for row in 0..6 {
        let y = 700 - 12 * row;
        content.push_str(&format!("BT /F1 10 Tf 50 {y} Td ({body}) Tj ET\n"));
        content.push_str(&format!("BT /F1 10 Tf 320 {y} Td ({body}) Tj ET\n"));
    }
    content
}

/// The analyzed spine on the PDF lane carries the real column analysis and
/// answers the very layout entry `page_layout` does; every non-PDF row
/// answers no analysis at all.
#[test]
fn the_analyzed_layout_spine_carries_pdf_columns_and_nothing_elsewhere() {
    let analyzed = page_layout_with_analysis(
        one_page_pdf(&two_column_content()),
        Some("a.pdf"),
        None,
        Backend::Auto,
        None,
        &ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(analyzed.len(), 1);
    let entry = &analyzed[0];
    let columns = entry.columns.expect("the fixture is a two-column page");
    assert_eq!(columns.column_count, 2);
    assert_eq!(columns.left_line_count, 6);
    assert_eq!(columns.right_line_count, 6);
    assert!(columns.gutter.is_some());
    let order = entry
        .visual_order
        .as_ref()
        .expect("a verified layout has an order");
    assert_eq!(order.len(), entry.layout.spans.len());
    let mut sorted = order.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted,
        (0..entry.layout.spans.len()).collect::<Vec<_>>(),
        "visual_order is a full permutation of the entry's spans"
    );

    // The plain surface answers the same layout entry, untouched.
    let plain = page_layout(
        one_page_pdf(&two_column_content()),
        Some("a.pdf"),
        None,
        Backend::Auto,
        None,
        &ConvertOptions::default(),
    )
    .unwrap();
    assert_eq!(
        entry.layout, plain[0],
        "the analysis rides beside the layout entry, never inside it"
    );

    // No text surface means no analysis: an office row, an HTML row, and
    // the no-geometry row all answer geometry with no columns and no order.
    for (name, bytes) in [
        (
            "a.docx",
            docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>"),
        ),
        (
            "a.html",
            b"<!DOCTYPE html>\n<html><body>hi</body></html>".to_vec(),
        ),
        ("x.csv", b"single line only".to_vec()),
    ] {
        let entries = page_layout_with_analysis(
            bytes,
            Some(name),
            None,
            Backend::Auto,
            None,
            &ConvertOptions::default(),
        )
        .unwrap();
        assert!(!entries.is_empty(), "{name}: one entry per unit");
        for entry in &entries {
            assert_eq!(entry.columns, None, "{name}: no text surface, no columns");
            assert_eq!(entry.visual_order, None, "{name}: no order without columns");
            assert!(entry.layout.spans.is_empty(), "{name}");
        }
    }
}

/// The analyzed spine is the plain one: same open, same `pages=` rule, same
/// refusals, byte for byte.
#[test]
fn the_analyzed_layout_spine_keeps_the_plain_surfaces_refusals() {
    let err = page_layout_with_analysis(
        one_page_pdf("BT /F1 12 Tf 50 700 Td (alpha) Tj ET"),
        Some("a.pdf"),
        None,
        Backend::Auto,
        Some(vec![1]),
        &ConvertOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "page index 1 is out of range for a 1-page document (pages= is 0-based)"
    );
    let err = page_layout_with_analysis(
        docx_with_body("<w:p><w:r><w:t>x</w:t></w:r></w:p>"),
        Some("a.docx"),
        None,
        Backend::Auto,
        Some(vec![0]),
        &ConvertOptions::default(),
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "pages= applies to PDF documents only, not \"docx\""
    );
}

/// Every caller-budgeted sibling routes both owned and borrowed input through
/// the same ceiling: geometry charges the total page count, while layout and
/// analyzed layout charge the normalized selection.
#[test]
fn max_pages_siblings_cover_owned_and_borrowed_geometry_and_layout() {
    fn assert_ceiling(err: DocumentError) {
        assert!(
            matches!(err, DocumentError::PageLimitExceeded { count: 2, limit: 1 }),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "PDF extraction count 2 exceeds the max_pages ceiling of 1"
        );
    }

    macro_rules! assert_geometry_budget {
        ($entry:ident, $input:expr, $options:expr) => {{
            let accepted = $entry(
                $input,
                Some("a.pdf"),
                None,
                Backend::Auto,
                $options,
                Some(2),
            )
            .unwrap();
            assert_eq!(accepted.len(), 2);
            assert_ceiling(
                $entry(
                    $input,
                    Some("a.pdf"),
                    None,
                    Backend::Auto,
                    $options,
                    Some(1),
                )
                .unwrap_err(),
            );
        }};
    }
    macro_rules! assert_layout_budget {
        ($entry:ident, $input:expr, $options:expr) => {{
            let accepted = $entry(
                $input,
                Some("a.pdf"),
                None,
                Backend::Auto,
                Some(vec![0, 0, 1]),
                $options,
                Some(2),
            )
            .unwrap();
            assert_eq!(accepted.len(), 2);
            assert_ceiling(
                $entry(
                    $input,
                    Some("a.pdf"),
                    None,
                    Backend::Auto,
                    Some(vec![0, 0, 1]),
                    $options,
                    Some(1),
                )
                .unwrap_err(),
            );
        }};
    }

    let bytes = two_page_pdf("alpha", "beta");
    let options = ConvertOptions::default();
    assert_geometry_budget!(page_geometry_with_max_pages, bytes.clone(), &options);
    assert_geometry_budget!(
        page_geometry_with_max_pages_cow,
        Cow::Borrowed(&bytes),
        &options
    );
    assert_layout_budget!(page_layout_with_max_pages, bytes.clone(), &options);
    assert_layout_budget!(
        page_layout_with_max_pages_cow,
        Cow::Borrowed(&bytes),
        &options
    );
    assert_layout_budget!(
        page_layout_with_analysis_and_max_pages,
        bytes.clone(),
        &options
    );
    assert_layout_budget!(
        page_layout_with_analysis_and_max_pages_cow,
        Cow::Borrowed(&bytes),
        &options
    );
}

/// The new analysis surface is additive: `page_layout` and
/// `page_layout_cow` keep their exact signatures.
#[test]
fn page_layout_signatures_stay_compatible() {
    type OwnedLayoutFn<T> = fn(
        Vec<u8>,
        Option<&str>,
        Option<&str>,
        Backend,
        Option<Vec<usize>>,
        &ConvertOptions,
    ) -> Result<Vec<T>, DocumentError>;
    type CowLayoutFn<T> = fn(
        Cow<'_, [u8]>,
        Option<&str>,
        Option<&str>,
        Backend,
        Option<Vec<usize>>,
        &ConvertOptions,
    ) -> Result<Vec<T>, DocumentError>;
    let _: OwnedLayoutFn<pdf_impl::PageLayoutData> = page_layout;
    let _: CowLayoutFn<pdf_impl::PageLayoutData> = page_layout_cow;
    let _: OwnedLayoutFn<pdf_impl::AnalyzedPageLayout> = page_layout_with_analysis;
    let _: CowLayoutFn<pdf_impl::AnalyzedPageLayout> = page_layout_with_analysis_cow;
}

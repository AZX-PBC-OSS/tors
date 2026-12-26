//! XLSX SpreadsheetML package extraction: workbook sheet order, drawing
//! anchor provenance, shared drawings/media, and worksheet-XML exclusion.

use super::fixtures::*;
use super::*;

const XLSX_S_NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const XLSX_XDR_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing";
const XLSX_A_NS: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
const XLSX_R_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const XLSX_IMAGE_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/image";
const XLSX_WORKSHEET_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";
const XLSX_DRAWING_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/drawing";

fn workbook_xml(sheets: &[(&str, &str)]) -> String {
    let entries: String = sheets
        .iter()
        .enumerate()
        .map(|(index, (name, rid))| {
            format!(
                "<sheet name=\"{name}\" sheetId=\"{}\" r:id=\"{rid}\"/>",
                index + 1
            )
        })
        .collect();
    format!(
        "<?xml version=\"1.0\"?><workbook xmlns=\"{XLSX_S_NS}\" xmlns:r=\"{XLSX_R_NS}\"><sheets>{entries}</sheets></workbook>"
    )
}

fn drawing_xml(anchors: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><xdr:wsDr xmlns:xdr=\"{XLSX_XDR_NS}\" xmlns:a=\"{XLSX_A_NS}\" xmlns:r=\"{XLSX_R_NS}\">{anchors}</xdr:wsDr>"
    )
}

fn picture_xml(rid: &str, descr_attr: &str) -> String {
    format!(
        "<xdr:pic><xdr:nvPicPr><xdr:cNvPr id=\"2\" name=\"Picture\"{descr_attr}/><xdr:cNvPicPr/></xdr:nvPicPr><xdr:blipFill><a:blip r:embed=\"{rid}\"/></xdr:blipFill><xdr:spPr/></xdr:pic>"
    )
}

fn from_xml((col, row): (u32, u32)) -> String {
    format!("<xdr:from><xdr:col>{col}</xdr:col><xdr:row>{row}</xdr:row></xdr:from>")
}

fn one_cell_anchor(from: (u32, u32), picture: &str) -> String {
    format!(
        "<xdr:oneCellAnchor>{}{picture}</xdr:oneCellAnchor>",
        from_xml(from)
    )
}

fn two_cell_anchor(from: (u32, u32), picture: &str) -> String {
    format!(
        "<xdr:twoCellAnchor>{}<xdr:to><xdr:col>9</xdr:col><xdr:row>9</xdr:row></xdr:to>{picture}</xdr:twoCellAnchor>",
        from_xml(from)
    )
}

fn absolute_anchor(picture: &str) -> String {
    format!("<xdr:absoluteAnchor>{picture}</xdr:absoluteAnchor>")
}

fn base_xlsx_entries(workbook: &str, workbook_rels: &str) -> Vec<(String, u16, Vec<u8>)> {
    vec![
        (
            "[Content_Types].xml".to_string(),
            0,
            XLSX_CONTENT_TYPES.to_vec(),
        ),
        ("_rels/.rels".to_string(), 0, XLSX_ROOT_RELS.to_vec()),
        (
            "xl/workbook.xml".to_string(),
            0,
            workbook.as_bytes().to_vec(),
        ),
        (
            "xl/_rels/workbook.xml.rels".to_string(),
            0,
            workbook_rels.as_bytes().to_vec(),
        ),
    ]
}

fn worksheet_placeholder() -> Vec<u8> {
    format!("<worksheet xmlns=\"{XLSX_S_NS}\"><sheetData/></worksheet>").into_bytes()
}

fn xlsx_with_shared_drawing(workbook: &str, sheets: &[(&str, &str)], img: &[u8]) -> Vec<u8> {
    let rels: Vec<(String, String, String)> = sheets
        .iter()
        .map(|(rid, stem)| {
            (
                (*rid).to_string(),
                XLSX_WORKSHEET_REL.to_string(),
                format!("worksheets/{stem}.xml"),
            )
        })
        .collect();
    let rels_refs: Vec<(&str, &str, &str)> = rels
        .iter()
        .map(|(rid, rel, target)| (rid.as_str(), rel.as_str(), target.as_str()))
        .collect();
    let mut entries = base_xlsx_entries(workbook, &rels_xml(&rels_refs));
    let drawing = drawing_xml(&one_cell_anchor(
        (0, 0),
        &picture_xml("rIdImg", " descr=\"Shared\""),
    ));
    for (_, stem) in sheets {
        entries.push((
            format!("xl/worksheets/{stem}.xml"),
            0,
            worksheet_placeholder(),
        ));
        entries.push((
            format!("xl/worksheets/_rels/{stem}.xml.rels"),
            0,
            rels_xml(&[("rIdDraw", XLSX_DRAWING_REL, "../drawings/drawing1.xml")]).into_bytes(),
        ));
    }
    entries.push(("xl/drawings/drawing1.xml".into(), 0, drawing.into_bytes()));
    entries.push((
        "xl/drawings/_rels/drawing1.xml.rels".into(),
        0,
        rels_xml(&[("rIdImg", XLSX_IMAGE_REL, "../media/pic.png")]).into_bytes(),
    ));
    entries.push(("xl/media/pic.png".into(), 0, img.to_vec()));
    package_owned(&entries)
}

#[test]
fn xlsx_follows_workbook_sheet_order_and_anchor_locations() {
    let logo = png(4, 5);
    let photo = png(6, 7);
    let workbook = workbook_xml(&[
        ("Second", "rIdSheet2"),
        ("First", "rIdSheet1"),
        ("Empty", "rIdSheet3"),
    ]);
    let workbook_rels = rels_xml(&[
        ("rIdSheet1", XLSX_WORKSHEET_REL, "worksheets/sheet1.xml"),
        ("rIdSheet2", XLSX_WORKSHEET_REL, "worksheets/sheet2.xml"),
        ("rIdSheet3", XLSX_WORKSHEET_REL, "worksheets/sheet3.xml"),
    ]);
    let drawing1 = drawing_xml(&format!(
        "{}{}{}{}",
        one_cell_anchor((1, 4), &picture_xml("rIdImgA", " descr=\"B5 alt\"")),
        two_cell_anchor((27, 0), &picture_xml("rIdImgA", " descr=\"AB1 alt\"")),
        absolute_anchor(&picture_xml("rIdImgB", " descr=\"Absolute alt\"")),
        one_cell_anchor((702, 2), &picture_xml("rIdImgB", " descr=\"AAA alt\"")),
    ));
    let drawing2 = drawing_xml(&one_cell_anchor(
        (2, 2),
        &picture_xml("rIdImgC", " descr=\"C3 sheet one\""),
    ));
    let mut entries = base_xlsx_entries(&workbook, &workbook_rels);
    entries.push((
        "xl/worksheets/_rels/sheet2.xml.rels".into(),
        0,
        rels_xml(&[("rIdDraw1", XLSX_DRAWING_REL, "../drawings/drawing1.xml")]).into_bytes(),
    ));
    entries.push((
        "xl/worksheets/_rels/sheet1.xml.rels".into(),
        0,
        rels_xml(&[
            ("rIdDraw1", XLSX_DRAWING_REL, "../drawings/drawing1.xml"),
            ("rIdDraw2", XLSX_DRAWING_REL, "../drawings/drawing2.xml"),
        ])
        .into_bytes(),
    ));
    entries.push(("xl/drawings/drawing1.xml".into(), 0, drawing1.into_bytes()));
    entries.push((
        "xl/drawings/_rels/drawing1.xml.rels".into(),
        0,
        rels_xml(&[
            ("rIdImgA", XLSX_IMAGE_REL, "../media/logo.png"),
            ("rIdImgB", XLSX_IMAGE_REL, "../media/photo.png"),
        ])
        .into_bytes(),
    ));
    entries.push(("xl/drawings/drawing2.xml".into(), 0, drawing2.into_bytes()));
    entries.push((
        "xl/drawings/_rels/drawing2.xml.rels".into(),
        0,
        rels_xml(&[("rIdImgC", XLSX_IMAGE_REL, "../media/photo.png")]).into_bytes(),
    ));
    for sheet in ["sheet1", "sheet2", "sheet3"] {
        entries.push((
            format!("xl/worksheets/{sheet}.xml"),
            0,
            worksheet_placeholder(),
        ));
    }
    entries.push(("xl/media/logo.png".into(), 8, logo));
    entries.push(("xl/media/photo.png".into(), 0, photo));
    let book = package_owned(&entries);
    let options = DocumentImagesOptions::default();
    let result = document_images(&book, Some("book.xlsx"), None, &options).unwrap();
    assert_eq!(result.format, "xlsx");
    assert_eq!(result.images.len(), 9);
    assert!(!result.entries_truncated);
    assert!(!result.bytes_truncated);
    assert!(
        result.unreadable_parts.is_empty(),
        "{:?}",
        result.unreadable_parts
    );
    let locations: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.location.as_deref())
        .collect();
    assert_eq!(
        locations,
        vec![
            Some("B5"),
            Some("AB1"),
            None,
            Some("AAA3"),
            Some("B5"),
            Some("AB1"),
            None,
            Some("AAA3"),
            Some("C3"),
        ]
    );
    let sections: Vec<usize> = result.images.iter().map(|image| image.section).collect();
    assert_eq!(sections, vec![0, 0, 0, 0, 1, 1, 1, 1, 1]);
    let labels: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.section_label.as_deref())
        .collect();
    assert_eq!(
        labels,
        vec![
            Some("Second"),
            Some("Second"),
            Some("Second"),
            Some("Second"),
            Some("First"),
            Some("First"),
            Some("First"),
            Some("First"),
            Some("First"),
        ]
    );
    let alts: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.alt_text.as_deref())
        .collect();
    assert_eq!(
        alts,
        vec![
            Some("B5 alt"),
            Some("AB1 alt"),
            Some("Absolute alt"),
            Some("AAA alt"),
            Some("B5 alt"),
            Some("AB1 alt"),
            Some("Absolute alt"),
            Some("AAA alt"),
            Some("C3 sheet one"),
        ]
    );
    let paths: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.source_path.as_deref())
        .collect();
    assert_eq!(
        paths,
        vec![
            Some("xl/media/logo.png"),
            Some("xl/media/logo.png"),
            Some("xl/media/photo.png"),
            Some("xl/media/photo.png"),
            Some("xl/media/logo.png"),
            Some("xl/media/logo.png"),
            Some("xl/media/photo.png"),
            Some("xl/media/photo.png"),
            Some("xl/media/photo.png"),
        ]
    );
    for image in &result.images {
        assert_eq!(image.heading, None);
        assert_eq!(image.caption, None);
        assert_eq!(image.media_type, "image/png");
        assert_eq!(image.format, Some("png"));
    }
    assert!(Arc::ptr_eq(
        result.images[0].data.as_ref().unwrap(),
        result.images[1].data.as_ref().unwrap()
    ));
    assert!(Arc::ptr_eq(
        result.images[0].data.as_ref().unwrap(),
        result.images[4].data.as_ref().unwrap()
    ));
    assert!(Arc::ptr_eq(
        result.images[2].data.as_ref().unwrap(),
        result.images[6].data.as_ref().unwrap()
    ));
    assert!(Arc::ptr_eq(
        result.images[2].data.as_ref().unwrap(),
        result.images[8].data.as_ref().unwrap()
    ));

    let mut reader = std::io::Cursor::new(&book);
    let reader_result = document_images_reader(
        &mut reader,
        book.len() as u64,
        Some("book.xlsx"),
        None,
        &options,
    )
    .unwrap();
    assert_eq!(reader_result, result);

    let meta = document_images(
        &book,
        Some("book.xlsx"),
        None,
        &DocumentImagesOptions::default().with_include_bytes(false),
    )
    .unwrap();
    assert_include_bytes_parity(&result, &meta);
}

#[test]
fn xlsx_never_opens_worksheet_row_xml() {
    let img = png(3, 4);
    let workbook = workbook_xml(&[("Data", "rIdSheet1")]);
    let workbook_rels = rels_xml(&[("rIdSheet1", XLSX_WORKSHEET_REL, "worksheets/sheet1.xml")]);
    let drawing = drawing_xml(&one_cell_anchor(
        (0, 0),
        &picture_xml("rIdPic", " descr=\"Never opens rows\""),
    ));
    let mut entries = base_xlsx_entries(&workbook, &workbook_rels);
    entries.push((
        "xl/worksheets/_rels/sheet1.xml.rels".into(),
        0,
        rels_xml(&[("rIdDraw1", XLSX_DRAWING_REL, "../drawings/drawing1.xml")]).into_bytes(),
    ));
    entries.push(("xl/drawings/drawing1.xml".into(), 0, drawing.into_bytes()));
    entries.push((
        "xl/drawings/_rels/drawing1.xml.rels".into(),
        0,
        rels_xml(&[("rIdPic", XLSX_IMAGE_REL, "../media/pic.png")]).into_bytes(),
    ));
    entries.push(("xl/media/pic.png".into(), 0, img));
    let body_refs: Vec<Entry<'_>> = entries
        .iter()
        .map(|(name, method, body)| Entry::honest(name, body.as_slice(), *method))
        .collect();
    let mut all_entries = body_refs;
    let sheet_body = vec![b'x'; 4096];
    all_entries.push(Entry {
        method: 99,
        declare: Some(150 * 1024 * 1024),
        local_name: Some("xl/worksheets/other.xml"),
        ..Entry::honest("xl/worksheets/sheet1.xml", &sheet_body, 0)
    });
    let book = assemble(&all_entries);
    let options = DocumentImagesOptions::default();
    for (label, result) in [
        (
            "bytes",
            document_images(&book, Some("book.xlsx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&book),
                book.len() as u64,
                Some("book.xlsx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.format, "xlsx");
        assert_eq!(result.images.len(), 1, "{label}");
        assert_eq!(result.images[0].location.as_deref(), Some("A1"));
        assert_eq!(result.images[0].section, 0);
        assert_eq!(result.images[0].section_label.as_deref(), Some("Data"));
        assert_eq!(
            result.images[0].alt_text.as_deref(),
            Some("Never opens rows")
        );
    }
}

#[test]
fn xlsx_accepts_all_spreadsheet_family_spellings_and_empty_workbooks() {
    let book = minimal_xlsx_package();
    let options = DocumentImagesOptions::default();
    for spelling in ["xlsx", "xlsm", "xltx", "xltm"] {
        let result = document_images(&book, None, Some(spelling), &options)
            .unwrap_or_else(|err| panic!("format={spelling}: {err}"));
        assert_eq!(result.format, "xlsx");
        assert!(result.images.is_empty());
        assert!(!result.entries_truncated);
        assert!(!result.bytes_truncated);
        assert_eq!(result.skipped_oversized, 0);
        assert!(result.unreadable_parts.is_empty());
        let hinted = document_images(&book, Some(&format!("book.{spelling}")), None, &options)
            .unwrap_or_else(|err| panic!("name_hint={spelling}: {err}"));
        assert_eq!(hinted.format, "xlsx");
        assert!(hinted.images.is_empty());
    }
}

#[test]
fn xlsx_reads_strict_namespaces_and_relationship_types() {
    const STRICT_S: &str = "http://purl.oclc.org/ooxml/spreadsheetml/main";
    const STRICT_XDR: &str = "http://purl.oclc.org/ooxml/drawingml/spreadsheetDrawing";
    const STRICT_A: &str = "http://purl.oclc.org/ooxml/drawingml/main";
    const STRICT_R: &str = "http://purl.oclc.org/ooxml/officeDocument/relationships";
    let strict = |xml: &str| {
        xml.replace(XLSX_S_NS, STRICT_S)
            .replace(XLSX_XDR_NS, STRICT_XDR)
            .replace(XLSX_A_NS, STRICT_A)
            .replace(XLSX_R_NS, STRICT_R)
    };
    let workbook = strict(&workbook_xml(&[("Strict sheet", "rIdSheet1")]));
    let workbook_rels = rels_xml(&[(
        "rIdSheet1",
        &format!("{STRICT_R}/worksheet"),
        "worksheets/sheet1.xml",
    )]);
    let drawing = strict(&drawing_xml(&one_cell_anchor(
        (1, 4),
        &picture_xml("rIdPic", " descr=\"Strict alt\""),
    )));
    let img = png(7, 8);
    let mut entries = base_xlsx_entries(&workbook, &workbook_rels);
    entries.retain(|(name, _, _)| name != "_rels/.rels");
    entries.push((
        "_rels/.rels".into(),
        0,
        strict(std::str::from_utf8(XLSX_ROOT_RELS).unwrap()).into_bytes(),
    ));
    entries.push((
        "xl/worksheets/_rels/sheet1.xml.rels".into(),
        0,
        rels_xml(&[(
            "rIdDraw",
            &format!("{STRICT_R}/drawing"),
            "../drawings/drawing1.xml",
        )])
        .into_bytes(),
    ));
    entries.push((
        "xl/worksheets/sheet1.xml".into(),
        0,
        worksheet_placeholder(),
    ));
    entries.push(("xl/drawings/drawing1.xml".into(), 0, drawing.into_bytes()));
    entries.push((
        "xl/drawings/_rels/drawing1.xml.rels".into(),
        0,
        rels_xml(&[(
            "rIdPic",
            &format!("{STRICT_R}/image"),
            "../media/strict.png",
        )])
        .into_bytes(),
    ));
    entries.push(("xl/media/strict.png".into(), 0, img));
    let book = package_owned(&entries);
    let result = document_images(
        &book,
        Some("strict.xlsx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert_eq!(result.images.len(), 1);
    let image = &result.images[0];
    assert_eq!(image.location.as_deref(), Some("B5"));
    assert_eq!(image.section_label.as_deref(), Some("Strict sheet"));
    assert_eq!(image.alt_text.as_deref(), Some("Strict alt"));
    assert_eq!(image.source_path.as_deref(), Some("xl/media/strict.png"));
}

#[test]
fn xlsx_placement_cap_stops_before_later_drawing_parts() {
    let workbook = workbook_xml(&[("First", "rIdSheet1"), ("Second", "rIdSheet2")]);
    let workbook_rels = rels_xml(&[
        ("rIdSheet1", XLSX_WORKSHEET_REL, "worksheets/sheet1.xml"),
        ("rIdSheet2", XLSX_WORKSHEET_REL, "worksheets/sheet2.xml"),
    ]);
    let first_drawing = drawing_xml(&format!(
        "{}{}",
        one_cell_anchor((0, 0), &picture_xml("rIdA", "")),
        one_cell_anchor((1, 1), &picture_xml("rIdB", ""))
    ));
    let img = png(2, 2);
    let mut entries = base_xlsx_entries(&workbook, &workbook_rels);
    for (sheet, drawing) in [("sheet1", "drawing1"), ("sheet2", "drawing2")] {
        entries.push((
            format!("xl/worksheets/_rels/{sheet}.xml.rels"),
            0,
            rels_xml(&[(
                "rIdDraw",
                XLSX_DRAWING_REL,
                &format!("../drawings/{drawing}.xml"),
            )])
            .into_bytes(),
        ));
        entries.push((
            format!("xl/worksheets/{sheet}.xml"),
            0,
            worksheet_placeholder(),
        ));
    }
    entries.push((
        "xl/drawings/drawing1.xml".into(),
        0,
        first_drawing.into_bytes(),
    ));
    entries.push(("xl/drawings/drawing2.xml".into(), 0, b"<notWsDr/>".to_vec()));
    entries.push((
        "xl/drawings/_rels/drawing1.xml.rels".into(),
        0,
        rels_xml(&[
            ("rIdA", XLSX_IMAGE_REL, "../media/a.png"),
            ("rIdB", XLSX_IMAGE_REL, "../media/b.png"),
        ])
        .into_bytes(),
    ));
    entries.push(("xl/media/a.png".into(), 0, img.clone()));
    entries.push(("xl/media/b.png".into(), 0, img));
    let book = package_owned(&entries);
    let options = DocumentImagesOptions::default().with_max_images(1);
    for (label, result) in [
        (
            "bytes",
            document_images(&book, Some("cap.xlsx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&book),
                book.len() as u64,
                Some("cap.xlsx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(result.images.len(), 1, "{label}");
        assert_eq!(result.images[0].location.as_deref(), Some("A1"), "{label}");
        assert_eq!(result.images[0].section_label.as_deref(), Some("First"));
        assert!(result.entries_truncated, "{label}");
        assert!(!result.bytes_truncated, "{label}");
    }
}

#[test]
fn xlsx_alternate_content_emits_one_rendering_per_picture() {
    let alternate = |choice: &str, fallback: &str| {
        format!(
            "<mc:AlternateContent \
             xmlns:mc=\"http://schemas.openxmlformats.org/markup-compatibility/2006\">\
             <mc:Choice Requires=\"xdr\">{choice}</mc:Choice>\
             <mc:Fallback>{fallback}</mc:Fallback></mc:AlternateContent>"
        )
    };
    let drawing = drawing_xml(&format!(
        "{}{}",
        one_cell_anchor(
            (0, 0),
            &alternate(
                &picture_xml("rIdModern", ""),
                &picture_xml("rIdModernFallback", "")
            )
        ),
        one_cell_anchor(
            (1, 1),
            &alternate(
                "<future:rendering xmlns:future=\"urn:future\"/>",
                &picture_xml("rIdLegacy", "")
            )
        )
    ));
    let workbook = workbook_xml(&[("Alternates", "rIdSheet1")]);
    let workbook_rels = rels_xml(&[("rIdSheet1", XLSX_WORKSHEET_REL, "worksheets/sheet1.xml")]);
    let mut entries = base_xlsx_entries(&workbook, &workbook_rels);
    entries.push((
        "xl/worksheets/_rels/sheet1.xml.rels".into(),
        0,
        rels_xml(&[("rIdDraw", XLSX_DRAWING_REL, "../drawings/drawing1.xml")]).into_bytes(),
    ));
    entries.push((
        "xl/worksheets/sheet1.xml".into(),
        0,
        worksheet_placeholder(),
    ));
    entries.push(("xl/drawings/drawing1.xml".into(), 0, drawing.into_bytes()));
    entries.push((
        "xl/drawings/_rels/drawing1.xml.rels".into(),
        0,
        rels_xml(&[
            ("rIdModern", XLSX_IMAGE_REL, "../media/shared.png"),
            ("rIdModernFallback", XLSX_IMAGE_REL, "../media/shared.png"),
            ("rIdLegacy", XLSX_IMAGE_REL, "../media/shared.png"),
        ])
        .into_bytes(),
    ));
    let image = png(2, 2);
    entries.push(("xl/media/shared.png".into(), 0, image));
    let book = package_owned(&entries);
    let options = DocumentImagesOptions::default();

    for (label, result) in [
        (
            "bytes",
            document_images(&book, Some("alternate.xlsx"), None, &options),
        ),
        (
            "reader",
            document_images_reader(
                &mut std::io::Cursor::new(&book),
                book.len() as u64,
                Some("alternate.xlsx"),
                None,
                &options,
            ),
        ),
    ] {
        let result = result.unwrap_or_else(|err| panic!("{label}: {err}"));
        assert_eq!(
            result
                .images
                .iter()
                .map(|image| image.location.as_deref())
                .collect::<Vec<_>>(),
            vec![Some("A1"), Some("B2")],
            "{label}: each AlternateContent block is one visual placement"
        );
        assert_eq!(
            result
                .images
                .iter()
                .map(|image| image.source_path.as_deref())
                .collect::<Vec<_>>(),
            vec![Some("xl/media/shared.png"), Some("xl/media/shared.png")],
            "{label}"
        );
    }
}

#[test]
fn xlsx_invalid_and_overflowing_anchor_coordinates_degrade_to_none() {
    let workbook = workbook_xml(&[("Coordinates", "rIdSheet1")]);
    let workbook_rels = rels_xml(&[("rIdSheet1", XLSX_WORKSHEET_REL, "worksheets/sheet1.xml")]);
    let invalid = format!(
        "<xdr:oneCellAnchor><xdr:from><xdr:col>-1</xdr:col><xdr:row>0</xdr:row></xdr:from>{}</xdr:oneCellAnchor>",
        picture_xml("rIdInvalid", "")
    );
    let drawing = drawing_xml(&format!(
        "{}{}{}{}",
        one_cell_anchor((u32::MAX, 0), &picture_xml("rIdColumn", "")),
        one_cell_anchor((0, u32::MAX), &picture_xml("rIdRow", "")),
        invalid,
        two_cell_anchor((1, 4), &picture_xml("rIdValid", ""))
    ));
    let img = png(2, 2);
    let mut entries = base_xlsx_entries(&workbook, &workbook_rels);
    entries.push((
        "xl/worksheets/_rels/sheet1.xml.rels".into(),
        0,
        rels_xml(&[("rIdDraw", XLSX_DRAWING_REL, "../drawings/drawing1.xml")]).into_bytes(),
    ));
    entries.push((
        "xl/worksheets/sheet1.xml".into(),
        0,
        worksheet_placeholder(),
    ));
    entries.push(("xl/drawings/drawing1.xml".into(), 0, drawing.into_bytes()));
    entries.push((
        "xl/drawings/_rels/drawing1.xml.rels".into(),
        0,
        rels_xml(&[
            ("rIdColumn", XLSX_IMAGE_REL, "../media/pic.png"),
            ("rIdRow", XLSX_IMAGE_REL, "../media/pic.png"),
            ("rIdInvalid", XLSX_IMAGE_REL, "../media/pic.png"),
            ("rIdValid", XLSX_IMAGE_REL, "../media/pic.png"),
        ])
        .into_bytes(),
    ));
    entries.push(("xl/media/pic.png".into(), 0, img));
    let book = package_owned(&entries);
    let result = document_images(
        &book,
        Some("coordinates.xlsx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    let locations: Vec<Option<&str>> = result
        .images
        .iter()
        .map(|image| image.location.as_deref())
        .collect();
    assert_eq!(locations, vec![None, None, None, Some("B5")]);
}

#[test]
fn xlsx_caps_sheet_and_picture_metadata_and_marks_text_truncated() {
    let sheet_name = "s".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let alt = "a".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let workbook = workbook_xml(&[(&sheet_name, "rIdSheet1")]);
    let workbook_rels = rels_xml(&[("rIdSheet1", XLSX_WORKSHEET_REL, "worksheets/sheet1.xml")]);
    let drawing = drawing_xml(&one_cell_anchor(
        (0, 0),
        &picture_xml("rIdPic", &format!(" descr=\"{alt}\"")),
    ));
    let img = png(2, 2);
    let mut entries = base_xlsx_entries(&workbook, &workbook_rels);
    entries.push((
        "xl/worksheets/_rels/sheet1.xml.rels".into(),
        0,
        rels_xml(&[("rIdDraw", XLSX_DRAWING_REL, "../drawings/drawing1.xml")]).into_bytes(),
    ));
    entries.push((
        "xl/worksheets/sheet1.xml".into(),
        0,
        worksheet_placeholder(),
    ));
    entries.push(("xl/drawings/drawing1.xml".into(), 0, drawing.into_bytes()));
    entries.push((
        "xl/drawings/_rels/drawing1.xml.rels".into(),
        0,
        rels_xml(&[("rIdPic", XLSX_IMAGE_REL, "../media/pic.png")]).into_bytes(),
    ));
    entries.push(("xl/media/pic.png".into(), 0, img));
    let book = package_owned(&entries);
    let result = document_images(
        &book,
        Some("metadata.xlsx"),
        None,
        &DocumentImagesOptions::default(),
    )
    .unwrap();
    assert!(result.text_truncated);
    let image = &result.images[0];
    assert_eq!(
        image.section_label.as_deref(),
        Some(sheet_name[..sheet_name.len() - 1].as_ref())
    );
    assert_eq!(
        image.alt_text.as_deref(),
        Some(alt[..alt.len() - 1].as_ref())
    );
}

#[test]
fn xlsx_requires_workbook_and_drawing_roots_and_resolvable_targets() {
    let options = DocumentImagesOptions::default();
    let bad_workbook = package_owned(&base_xlsx_entries("<notWorkbook/>", &rels_xml(&[])));
    let err = document_images(&bad_workbook, Some("bad.xlsx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("workbook root"), "{err}");

    let mc_root_workbook = format!(
        r#"<?xml version="1.0"?><mc:AlternateContent xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006" xmlns="{XLSX_S_NS}" xmlns:r="{XLSX_R_NS}"><mc:Choice Requires="x"><sheets><sheet name="Root" sheetId="1" r:id="rIdSheet1"/></sheets></mc:Choice></mc:AlternateContent>"#
    );
    let bad_mc_root = package_owned(&base_xlsx_entries(&mc_root_workbook, &rels_xml(&[])));
    let err = document_images(&bad_mc_root, Some("mcroot.xlsx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("workbook root"), "{err}");

    let workbook = workbook_xml(&[("Missing", "rIdSheet1")]);
    let workbook_rels = rels_xml(&[("rIdSheet1", XLSX_WORKSHEET_REL, "worksheets/sheet1.xml")]);
    let missing_sheet = package_owned(&base_xlsx_entries(&workbook, &workbook_rels));
    let err = document_images(&missing_sheet, Some("missing.xlsx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(
        err.to_string().contains("missing from the package"),
        "{err}"
    );

    let mut entries = base_xlsx_entries(&workbook, &workbook_rels);
    entries.push((
        "xl/worksheets/_rels/sheet1.xml.rels".into(),
        0,
        rels_xml(&[("rIdDraw1", XLSX_DRAWING_REL, "../drawings/drawing1.xml")]).into_bytes(),
    ));
    entries.push((
        "xl/worksheets/sheet1.xml".into(),
        0,
        worksheet_placeholder(),
    ));
    let missing_drawing = package_owned(&entries);
    let err = document_images(&missing_drawing, Some("missing.xlsx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(
        err.to_string().contains("drawing relationship target"),
        "{err}"
    );

    let mut entries = base_xlsx_entries(&workbook, &workbook_rels);
    entries.push((
        "xl/worksheets/_rels/sheet1.xml.rels".into(),
        0,
        rels_xml(&[("rIdDraw1", XLSX_DRAWING_REL, "../drawings/drawing1.xml")]).into_bytes(),
    ));
    entries.push((
        "xl/worksheets/sheet1.xml".into(),
        0,
        worksheet_placeholder(),
    ));
    entries.push(("xl/drawings/drawing1.xml".into(), 0, b"<notWsDr/>".to_vec()));
    let wrong_drawing = package_owned(&entries);
    let err = document_images(&wrong_drawing, Some("wrong.xlsx"), None, &options).unwrap_err();
    assert!(matches!(err, DocumentError::Convert(_)));
    assert!(err.to_string().contains("drawing root"), "{err}");
}

#[test]
fn xlsx_sheet_attributes_require_their_namespaces() {
    let img = png(2, 2);
    let workbook = |sheet_attrs: &str| {
        format!(
            r#"<?xml version="1.0"?><workbook xmlns="{XLSX_S_NS}" xmlns:r="{XLSX_R_NS}" xmlns:foo="urn:decoy"><sheets><sheet {sheet_attrs}/></sheets></workbook>"#
        )
    };
    let labels = |sheet_attrs: &str| -> Result<Vec<Option<String>>, DocumentError> {
        let book =
            xlsx_with_shared_drawing(&workbook(sheet_attrs), &[("rIdSheet1", "sheet1")], &img);
        let result = document_images(
            &book,
            Some("namespaces.xlsx"),
            None,
            &DocumentImagesOptions::default(),
        )?;
        Ok(result
            .images
            .iter()
            .map(|image| image.section_label.clone())
            .collect())
    };

    assert_eq!(
        labels(r#"name="Good" sheetId="1" r:id="rIdSheet1" foo:name="Decoy" foo:id="rIdDecoy""#)
            .expect("namespaced sheet reads"),
        vec![Some("Good".to_string())]
    );
    let err = labels(r#"foo:name="Decoy" sheetId="1" r:id="rIdSheet1""#)
        .expect_err("a non-empty-namespace sheet name must refuse");
    assert!(err.to_string().contains("missing its name"), "{err}");
    let err = labels(r#"name="Good" sheetId="1" foo:id="rIdSheet1""#)
        .expect_err("a non-relationships sheet id must refuse");
    assert!(err.to_string().contains("relationship id"), "{err}");
}

#[test]
fn xlsx_sheet_lists_honor_alternate_content_suppression() {
    let img = png(2, 2);
    let mc = "http://schemas.openxmlformats.org/markup-compatibility/2006";
    let list_wrapped = format!(
        r#"<?xml version="1.0"?><workbook xmlns="{XLSX_S_NS}" xmlns:r="{XLSX_R_NS}" xmlns:mc="{mc}"><mc:AlternateContent><mc:Choice Requires="x"><sheets><sheet name="Choice" sheetId="1" r:id="rIdSheet1"/></sheets></mc:Choice><mc:Fallback><sheets><sheet name="Fallback" sheetId="2" r:id="rIdSheet2"/></sheets></mc:Fallback></mc:AlternateContent></workbook>"#
    );
    let entry_wrapped = format!(
        r#"<?xml version="1.0"?><workbook xmlns="{XLSX_S_NS}" xmlns:r="{XLSX_R_NS}" xmlns:mc="{mc}"><sheets><sheet name="First" sheetId="1" r:id="rIdSheet1"/><mc:AlternateContent><mc:Choice Requires="x"><sheet name="Second" sheetId="2" r:id="rIdSheet2"/></mc:Choice><mc:Fallback><mc:Choice/><sheet name="Third" sheetId="3" r:id="rIdSheet3"/></mc:Fallback></mc:AlternateContent></sheets></workbook>"#
    );
    let nested_wrapped = format!(
        r#"<?xml version="1.0"?><workbook xmlns="{XLSX_S_NS}" xmlns:r="{XLSX_R_NS}" xmlns:mc="{mc}"><mc:AlternateContent><mc:Choice Requires="x"><sheets><sheet name="First" sheetId="1" r:id="rIdSheet1"/><mc:AlternateContent><mc:Choice Requires="x"><sheet name="Second" sheetId="2" r:id="rIdSheet2"/></mc:Choice><mc:Fallback><sheet name="Third" sheetId="3" r:id="rIdSheet3"/></mc:Fallback></mc:AlternateContent></sheets></mc:Choice><mc:Fallback><sheets><sheet name="Third" sheetId="3" r:id="rIdSheet3"/></sheets></mc:Fallback></mc:AlternateContent></workbook>"#
    );
    let sheets = [
        ("rIdSheet1", "sheet1"),
        ("rIdSheet2", "sheet2"),
        ("rIdSheet3", "sheet3"),
    ];
    let labels = |workbook: &str| {
        let book = xlsx_with_shared_drawing(workbook, &sheets, &img);
        document_images(
            &book,
            Some("sheets.xlsx"),
            None,
            &DocumentImagesOptions::default(),
        )
        .expect("alternate-content workbook reads")
        .images
        .iter()
        .map(|image| image.section_label.clone().unwrap_or_default())
        .collect::<Vec<_>>()
    };

    assert_eq!(
        labels(&list_wrapped),
        vec!["Choice"],
        "a suppressed Fallback sheets element must not contribute sheets"
    );
    assert_eq!(
        labels(&entry_wrapped),
        vec!["First", "Second"],
        "entry-level AlternateContent keeps the Choice and suppresses a Fallback even after a nested empty Choice"
    );
    assert_eq!(
        labels(&nested_wrapped),
        vec!["First", "Second"],
        "a nested AlternateContent wrapper keeps entries at relative depth above the list wrapper depth"
    );
}

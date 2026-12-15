//! The document-structure surface: the capability table, the refusal order, the
//! serving lanes, the payload shapes, and the entry caps.

use super::*;

// --- the document-structure surface ----------------------------------

/// The structure surface's docx fixture: a body carrying every pin the
/// payload needs — a style-outline heading, a direct `outlineLvl="7"`
/// (the clamp case), a style-carried `numPr` list paragraph, a
/// numbered heading (numPr + heading: heading wins, the numPr rides),
/// a tab/br/hidden-run walk paragraph, an external hyperlink, a
/// 3×3 table with a gridSpan cell and a vMerge Restart/Continue pair,
/// an inline picture with a declared extent, two sections, and an
/// unreadable header part.
pub(super) fn structure_docx_fixture() -> Vec<u8> {
    structure_docx_fixture_with_header(b"<w:hdr")
}

pub(super) fn structure_docx_fixture_with_header(header: &[u8]) -> Vec<u8> {
    const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const WP: &str = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing";
    const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
    const PIC: &str = "http://schemas.openxmlformats.org/drawingml/2006/picture";
    let document = format!(
        "<?xml version=\"1.0\"?>\
<w:document xmlns:w=\"{W}\" xmlns:r=\"{R}\"><w:body>\
<w:p><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr><w:r><w:t>Annual Report</w:t></w:r></w:p>\
<w:p><w:pPr><w:outlineLvl w:val=\"7\"/></w:pPr><w:r><w:t>Deep</w:t></w:r></w:p>\
<w:p><w:pPr><w:pStyle w:val=\"ListPx\"/></w:pPr><w:r><w:t>bulleted through the style</w:t></w:r></w:p>\
<w:p><w:pPr><w:pStyle w:val=\"Heading2\"/><w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"1\"/></w:numPr></w:pPr><w:r><w:t>1. Numbered heading</w:t></w:r></w:p>\
<w:p><w:r><w:t>before</w:t></w:r><w:r><w:br/></w:r><w:r><w:tab/></w:r><w:r><w:t>after</w:t></w:r><w:r><w:rPr><w:vanish/></w:rPr><w:t>hidden text</w:t></w:r></w:p>\
<w:p><w:hyperlink r:id=\"rId1\"><w:r><w:t>field handbook</w:t></w:r></w:hyperlink></w:p>\
<w:p><w:r><w:drawing><wp:inline xmlns:wp=\"{WP}\"><wp:extent cx=\"1905000\" cy=\"1270000\"/><wp:docPr descr=\"torque chart\"/><a:graphic xmlns:a=\"{A}\"><a:graphicData><pic:pic xmlns:pic=\"{PIC}\"><pic:blipFill><a:blip r:embed=\"rId5\"/></pic:blipFill></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>\
<w:tbl><w:tblPr><w:tblCaption w:val=\"Units\"/></w:tblPr><w:tblGrid><w:gridCol w:w=\"2000\"/><w:gridCol w:w=\"2000\"/><w:gridCol w:w=\"2000\"/></w:tblGrid>\
<w:tr><w:tc><w:tcPr><w:gridSpan w:val=\"2\"/></w:tcPr><w:p><w:r><w:t>wide</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>third</w:t></w:r></w:p></w:tc></w:tr>\
<w:tr><w:tc><w:tcPr><w:vMerge w:val=\"restart\"/></w:tcPr><w:p><w:r><w:t>span</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>b1</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>c1</w:t></w:r></w:p></w:tc></w:tr>\
<w:tr><w:tc><w:tcPr><w:vMerge/></w:tcPr><w:p/></w:tc><w:tc><w:p><w:r><w:t>b2</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>c2</w:t></w:r></w:p></w:tc></w:tr></w:tbl>\
<w:p><w:pPr><w:sectPr><w:headerReference w:type=\"default\" r:id=\"rId6\"/><w:pgSz w:w=\"12240\" w:h=\"15840\"/></w:sectPr></w:pPr><w:r><w:t>section one ends</w:t></w:r></w:p>\
<w:p><w:r><w:t>second section body</w:t></w:r></w:p>\
</w:body></w:document>"
    );
    let styles = format!(
        "<?xml version=\"1.0\"?>\
<w:styles xmlns:w=\"{W}\">\
<w:style w:type=\"paragraph\" w:styleId=\"Heading1\"><w:name w:val=\"heading 1\"/><w:pPr><w:outlineLvl w:val=\"0\"/></w:pPr></w:style>\
<w:style w:type=\"paragraph\" w:styleId=\"Heading2\"><w:name w:val=\"heading 2\"/><w:pPr><w:outlineLvl w:val=\"1\"/></w:pPr></w:style>\
<w:style w:type=\"paragraph\" w:styleId=\"ListPx\"><w:name w:val=\"List Paragraph\"/><w:pPr><w:numPr><w:ilvl w:val=\"0\"/><w:numId w:val=\"1\"/></w:numPr></w:pPr></w:style>\
</w:styles>"
    );
    let numbering = format!(
        "<?xml version=\"1.0\"?>\
<w:numbering xmlns:w=\"{W}\">\
<w:abstractNum w:abstractNumId=\"0\"><w:lvl w:ilvl=\"0\"><w:numFmt w:val=\"bullet\"/><w:start w:val=\"1\"/></w:lvl></w:abstractNum>\
<w:num w:numId=\"1\"><w:abstractNumId w:val=\"0\"/></w:num></w:numbering>"
    );
    let rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/hyperlink\" Target=\"https://handbook.example.com/torque\" TargetMode=\"External\"/>\
<Relationship Id=\"rId5\" Type=\"{R}/image\" Target=\"media/image5.png\"/>\
<Relationship Id=\"rId6\" Type=\"{R}/header\" Target=\"header1.xml\"/>\
<Relationship Id=\"rId3\" Type=\"{R}/styles\" Target=\"styles.xml\"/>\
<Relationship Id=\"rId4\" Type=\"{R}/numbering\" Target=\"numbering.xml\"/>\
</Relationships>"
    );
    let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
</Types>"
            .to_string();
    let root_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"word/document.xml\"/>\
</Relationships>"
    );
    zip_of(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("word/document.xml", document.as_bytes()),
        ("word/styles.xml", styles.as_bytes()),
        ("word/numbering.xml", numbering.as_bytes()),
        ("word/_rels/document.xml.rels", rels.as_bytes()),
        // the image part the rid points at (the ext rides the target
        // path's extension)
        ("word/media/image5.png", b"png-bytes"),
        ("word/header1.xml", header),
    ])
}

/// The structure surface's xlsx fixture: three worksheets (visible,
/// hidden, veryHidden) + one chartsheet, typed cells (number,
/// string/shared, boolean, error, t="d" date, styled-empty), a
/// formula with and one without a cached value, a lying declared
/// dimension, a merged range, an external + an internal hyperlink,
/// and a global + a sheet-scoped defined name.
pub(super) fn structure_xlsx_fixture() -> Vec<u8> {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let workbook = format!(
        "<?xml version=\"1.0\"?>\
<workbook xmlns=\"{M}\" xmlns:r=\"{R}\"><sheets>\
<sheet name=\"Visible\" sheetId=\"1\" r:id=\"rId1\"/>\
<sheet name=\"Hidden\" sheetId=\"2\" state=\"hidden\" r:id=\"rId2\"/>\
<sheet name=\"VeryHidden\" sheetId=\"3\" state=\"veryHidden\" r:id=\"rId3\"/>\
<sheet name=\"ChartTab\" sheetId=\"4\" r:id=\"rId4\"/>\
</sheets><definedNames>\
<definedName name=\"GLOB\">Visible!$A$1</definedName>\
<definedName name=\"SCOPED\" localSheetId=\"0\">Visible!$B$1</definedName>\
</definedNames></workbook>"
    );
    let workbook_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
<Relationship Id=\"rId2\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet2.xml\"/>\
<Relationship Id=\"rId3\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet3.xml\"/>\
<Relationship Id=\"rId4\" Type=\"{R}/chartsheet\" Target=\"chartsheets/chart1.xml\"/>\
<Relationship Id=\"rId5\" Type=\"{R}/sharedStrings\" Target=\"sharedStrings.xml\"/>\
</Relationships>"
    );
    let sheet = format!(
        "<?xml version=\"1.0\"?>\
<worksheet xmlns=\"{M}\" xmlns:r=\"{R}\"><dimension ref=\"A1:C4\"/><sheetData>\
<row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c><c r=\"B1\"><v>3.5</v></c><c r=\"C1\" t=\"b\"><v>1</v></c><c r=\"D1\" s=\"1\"/></row>\
<row r=\"2\"><c r=\"A2\"><f>SUM(B1:B1)</f><v>3.5</v></c><c r=\"B2\" t=\"e\"><v>#REF!</v></c><c r=\"C2\" t=\"d\"><v>2026-01-02</v></c></row>\
<row r=\"4\"><c r=\"D4\" t=\"s\"><v>1</v></c></row>\
<row r=\"5\"><c r=\"A5\"><f>1+1</f></c></row>\
</sheetData><mergeCells count=\"1\"><mergeCell ref=\"A3:B3\"/></mergeCells>\
<hyperlinks><hyperlink ref=\"B1\" r:id=\"rId9\" tooltip=\"the guide\"/><hyperlink ref=\"C1\" location=\"Hidden!A1\"/></hyperlinks></worksheet>"
    );
    let hidden = "<?xml version=\"1.0\"?>\
<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData/></worksheet>"
            .to_string();
    let shared = "<?xml version=\"1.0\"?>\
<sst xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><si><t>unit label</t></si><si><t>second label</t></si></sst>"
            .to_string();
    let sheet_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId9\" Type=\"{R}/hyperlink\" Target=\"https://handbook.example.com/torque\" TargetMode=\"External\"/>\
</Relationships>"
    );
    let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
</Types>"
            .to_string();
    let root_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
</Relationships>"
    );
    zip_of(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet.as_bytes()),
        ("xl/worksheets/sheet2.xml", hidden.as_bytes()),
        ("xl/worksheets/sheet3.xml", hidden.as_bytes()),
        ("xl/sharedStrings.xml", shared.as_bytes()),
        ("xl/worksheets/_rels/sheet1.xml.rels", sheet_rels.as_bytes()),
    ])
}

/// The structure surface's pptx fixture: two slides (the first named and
/// carrying a title placeholder, a body with a bulleted paragraph, a
/// hyperlinked run, a group holding a picture, and a 3x2 table with a
/// horizontal merge continuation and a rowSpan/vMerge pair; the second
/// hidden), a notes part, a comments part with its author list, and a
/// referenced slide whose part is malformed (the damage/unreadable shape).
pub(super) fn structure_pptx_fixture() -> Vec<u8> {
    const P: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
    const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    fn part(root: &str, body: &str) -> String {
        format!(
            "<?xml version=\"1.0\"?>\
<p:{root} xmlns:p=\"{P}\" xmlns:a=\"{A}\"><p:cSld><p:spTree><p:nvGrpSpPr/><p:grpSpPr/>\
{body}</p:spTree></p:cSld></p:{root}>"
        )
    }
    let title = "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Title 1\" descr=\"title alt\">\
<a:hlinkClick r:id=\"\" action=\"ppaction://hlinksldjump\"/></p:cNvPr>\
<p:cNvSpPr/><p:nvPr><p:ph type=\"title\"/></p:nvPr></p:nvSpPr><p:spPr/>\
<p:txBody><a:bodyPr/><a:p><a:r><a:t>Program Review</a:t></a:r></a:p></p:txBody></p:sp>";
    let body = "<p:sp><p:nvSpPr><p:cNvPr id=\"3\" name=\"Body 1\"/>\
<p:cNvSpPr/><p:nvPr><p:ph type=\"body\" idx=\"1\"/></p:nvPr></p:nvSpPr><p:spPr/>\
<p:txBody><a:bodyPr/>\
<a:p><a:pPr lvl=\"1\"><a:buChar char=\"\u{2022}\"/></a:pPr><a:r><a:t>first point</a:t></a:r></a:p>\
<a:p><a:pPr><a:buAutoNum type=\"arabicPeriod\" startAt=\"3\"/></a:pPr><a:r><a:t>third</a:t></a:r></a:p>\
<a:p><a:r><a:rPr><a:hlinkClick r:id=\"rId1\" tooltip=\"the guide\"/></a:rPr><a:t>handbook</a:t></a:r></a:p>\
</p:txBody></p:sp>";
    let group = "<p:grpSp><p:nvGrpSpPr><p:cNvPr id=\"4\" name=\"Group 1\"/><p:cNvGrpSpPr/><p:nvPr/>\
</p:nvGrpSpPr><p:grpSpPr/>\
<p:pic><p:nvPicPr><p:cNvPr id=\"5\" name=\"Picture 1\" descr=\"torque chart\"/>\
<p:cNvPicPr/><p:nvPr/></p:nvPicPr><p:blipFill><a:blip r:embed=\"rId2\"/></p:blipFill></p:pic>\
</p:grpSp>";
    let table = "<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id=\"6\" name=\"Table 1\"/>\
<p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>\
<a:graphic><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/table\">\
<a:tbl><a:tblPr firstRow=\"1\" lastRow=\"0\"/><a:tblGrid><a:gridCol w=\"100\"/><a:gridCol w=\"100\"/><a:gridCol w=\"100\"/></a:tblGrid>\
<a:tr><a:tc gridSpan=\"2\"><a:txBody><a:bodyPr/><a:p><a:r><a:t>wide</a:t></a:r></a:p></a:txBody></a:tc>\
<a:tc hMerge=\"1\"><a:txBody><a:bodyPr/><a:p/></a:txBody></a:tc>\
<a:tc rowSpan=\"2\"><a:txBody><a:bodyPr/><a:p><a:r><a:t>span</a:t></a:r></a:p></a:txBody></a:tc></a:tr>\
<a:tr><a:tc><a:txBody><a:bodyPr/><a:p><a:r><a:t>left</a:t></a:r></a:p></a:txBody></a:tc>\
<a:tc><a:txBody><a:bodyPr/><a:p><a:r><a:t>mid</a:t></a:r></a:p></a:txBody></a:tc>\
<a:tc vMerge=\"1\"><a:txBody><a:bodyPr/><a:p/></a:txBody></a:tc></a:tr>\
</a:tbl></a:graphicData></a:graphic></p:graphicFrame>";
    let slide1 = format!(
        "<?xml version=\"1.0\"?>\
<p:sld xmlns:p=\"{P}\" xmlns:a=\"{A}\" xmlns:r=\"{R}\"><p:cSld name=\"Intro\"><p:spTree>\
<p:nvGrpSpPr/><p:grpSpPr/>{title}{body}{group}{table}</p:spTree></p:cSld></p:sld>"
    );
    let slide2 = part(
        "sld",
        &format!(
            "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Title 1\"/>\
<p:cNvSpPr/><p:nvPr><p:ph type=\"title\"/></p:nvPr></p:nvSpPr><p:spPr/>\
<p:txBody><a:bodyPr/><a:p><a:r><a:t>{}</a:t></a:r></a:p></p:txBody></p:sp>",
            "Closing"
        ),
    )
    .replace("<p:sld ", "<p:sld show=\"0\" ");
    let notes = part(
        "notes",
        "<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Notes\"/><p:cNvSpPr/><p:nvPr>\
<p:ph type=\"body\" idx=\"1\"/></p:nvPr></p:nvSpPr><p:spPr/>\
<p:txBody><a:bodyPr/><a:p><a:r><a:t>speaker cue</a:t></a:r></a:p></p:txBody></p:sp>",
    );
    let presentation = format!(
        "<?xml version=\"1.0\"?>\
<p:presentation xmlns:p=\"{P}\" xmlns:r=\"{R}\"><p:sldIdLst>\
<p:sldId id=\"256\" r:id=\"rId1\"/><p:sldId id=\"257\" r:id=\"rId2\"/><p:sldId id=\"258\" r:id=\"rId3\"/>\
</p:sldIdLst></p:presentation>"
    );
    let presentation_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/slide\" Target=\"slides/slide1.xml\"/>\
<Relationship Id=\"rId2\" Type=\"{R}/slide\" Target=\"slides/slide2.xml\"/>\
<Relationship Id=\"rId3\" Type=\"{R}/slide\" Target=\"slides/slide3.xml\"/>\
<Relationship Id=\"rId10\" Type=\"{R}/commentAuthors\" Target=\"commentAuthors.xml\"/>\
<Relationship Id=\"rId11\" Type=\"http://schemas.microsoft.com/office/2006/relationships/vbaProject\" Target=\"vbaProject.bin\"/>\
</Relationships>"
    );
    let slide1_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/hyperlink\" Target=\"https://handbook.example.com/torque\" TargetMode=\"External\"/>\
<Relationship Id=\"rId2\" Type=\"{R}/image\" Target=\"../media/image1.png\"/>\
<Relationship Id=\"rId3\" Type=\"{R}/notesSlide\" Target=\"../notesSlides/notesSlide1.xml\"/>\
<Relationship Id=\"rId4\" Type=\"{R}/comments\" Target=\"../comments/comment1.xml\"/>\
</Relationships>"
    );
    let comments = format!(
        "<?xml version=\"1.0\"?>\
<p:cmLst xmlns:p=\"{P}\"><p:cm authorId=\"0\"><p:text>first remark</p:text></p:cm></p:cmLst>"
    );
    let authors = format!(
        "<?xml version=\"1.0\"?>\
<p:cmAuthorLst xmlns:p=\"{P}\"><p:cmAuthor id=\"0\" name=\"Alice\"/></p:cmAuthorLst>"
    );
    let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Default Extension=\"png\" ContentType=\"image/png\"/>\
<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>\
</Types>";
    let root_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"ppt/presentation.xml\"/>\
</Relationships>"
    );
    zip_of(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("ppt/presentation.xml", presentation.as_bytes()),
        (
            "ppt/_rels/presentation.xml.rels",
            presentation_rels.as_bytes(),
        ),
        ("ppt/slides/slide1.xml", slide1.as_bytes()),
        ("ppt/slides/slide2.xml", slide2.as_bytes()),
        ("ppt/slides/_rels/slide1.xml.rels", slide1_rels.as_bytes()),
        // The referenced slide part is malformed: the slide keeps its place
        // with `damage` set, and the part is reported unreadable.
        ("ppt/slides/slide3.xml", b"<p:sld"),
        ("ppt/notesSlides/notesSlide1.xml", notes.as_bytes()),
        ("ppt/comments/comment1.xml", comments.as_bytes()),
        ("ppt/commentAuthors.xml", authors.as_bytes()),
        ("ppt/vbaProject.bin", b"macro-bytes"),
        ("ppt/media/image1.png", b"png-bytes"),
    ])
}

pub(super) fn structure_of(name: &str, bytes: &[u8]) -> StructureReport {
    document_structure(
        bytes.to_vec(),
        Some(name),
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap()
}

#[test]
fn the_structure_capability_table_is_total() {
    // Every kind × every backend: the third table's totality, including
    // each served row's forced-backend refusal, asserted as the function's
    // own shape.
    for backend in [Backend::Auto, Backend::Oxide, Backend::Anydoc] {
        match structure_engine(Kind::Docx, backend, b"PK") {
            Ok(StructureLane::Docx) => assert!(backend != Backend::Anydoc),
            Err(DocumentError::Convert(what)) => {
                assert_eq!(backend, Backend::Anydoc, "docx");
                assert!(
                    what.contains("cannot serve document_structure for docx"),
                    "{what}"
                );
                assert!(what.contains("use backend='auto' or 'oxide'"), "{what}");
            }
            other => panic!("docx x {backend:?}: {other:?}"),
        }
        match structure_engine(Kind::Excel, backend, b"PK") {
            Ok(StructureLane::Xlsx) => assert!(backend != Backend::Anydoc),
            Err(DocumentError::Convert(what)) => {
                assert_eq!(backend, Backend::Anydoc, "xlsx");
                assert!(
                    what.contains("cannot serve document_structure for xlsx"),
                    "{what}"
                );
            }
            other => panic!("xlsx(ZIP) x {backend:?}: {other:?}"),
        }
        // The Excel kind's OLE container: the union refusal on EVERY
        // backend (legacy xls or encrypted xlsx — the seam cannot
        // disambiguate without a full legacy parse).
        match structure_engine(Kind::Excel, backend, &ole_with_stream("Workbook")) {
            Err(DocumentError::Convert(what)) => {
                assert!(what.contains("cannot serve xls"), "{what}");
                assert!(what.contains("legacy xls workbook"), "{what}");
                assert!(what.contains("encrypted xlsx package"), "{what}");
            }
            other => panic!("xlsx(OLE) x {backend:?}: {other:?}"),
        }
        match structure_engine(Kind::Html, backend, b"") {
            Ok(StructureLane::Html) => assert_eq!(backend, Backend::Auto),
            Err(DocumentError::UnsupportedBackend {
                format,
                backend: refused,
            }) => {
                assert_eq!((format, refused), ("html", backend_name(backend)));
            }
            other => panic!("html x {backend:?}: {other:?}"),
        }
        for kind in [Kind::Doc, Kind::Ppt] {
            match structure_engine(kind, backend, b"") {
                Err(DocumentError::Convert(what)) => {
                    assert!(
                        what.contains("converter-internal IR (no raw layer)"),
                        "{what}"
                    );
                }
                other => panic!("{kind:?} x {backend:?}: {other:?}"),
            }
        }
        match structure_engine(Kind::Pptx, backend, b"") {
            Ok(StructureLane::Pptx) => assert_ne!(backend, Backend::Anydoc),
            Err(DocumentError::Convert(what)) => {
                assert_eq!(backend, Backend::Anydoc);
                assert!(
                    what.contains("cannot serve document_structure for pptx"),
                    "{what}"
                );
            }
            other => panic!("pptx x {backend:?}: {other:?}"),
        }
        match structure_engine(Kind::Msg, backend, b"") {
            Ok(StructureLane::Msg) => assert_eq!(backend, Backend::Auto),
            Err(DocumentError::UnsupportedBackend {
                format,
                backend: refused,
            }) => {
                assert_eq!((format, refused), ("msg", backend_name(backend)));
            }
            other => panic!("msg x {backend:?}: {other:?}"),
        }
        for kind in [Kind::Rtf, Kind::Epub, Kind::Csv] {
            match structure_engine(kind, backend, b"") {
                Err(DocumentError::Convert(what)) => {
                    assert!(
                        what.contains(&format!("no structure surface exists for {}", kind.name())),
                        "{what}"
                    );
                    // never "unreadable": the format converts fine
                    assert!(what.contains("converts fine"), "{what}");
                }
                other => panic!("{kind:?} x {backend:?}: {other:?}"),
            }
        }
        // The ODF lane is this crate's own reader: auto serves it, oxide is
        // conversion's UnsupportedBackend refusal, and anydoc is a capability
        // refusal because anydoc's ODF lane is markdown conversion only.
        for (kind, lane) in [
            (Kind::Odt, StructureLane::Odt),
            (Kind::Ods, StructureLane::Ods),
            (Kind::Odp, StructureLane::Odp),
        ] {
            match structure_engine(kind, backend, b"") {
                Ok(served) => {
                    assert_eq!(backend, Backend::Auto, "{kind:?}");
                    assert_eq!(served, lane, "{kind:?}");
                }
                Err(DocumentError::UnsupportedBackend {
                    format,
                    backend: refused,
                }) => {
                    assert_eq!(backend, Backend::Oxide, "{kind:?}");
                    assert_eq!(format, kind.name(), "{kind:?}");
                    assert_eq!(refused, "oxide", "{kind:?}");
                }
                Err(DocumentError::Convert(what)) => {
                    assert_eq!(backend, Backend::Anydoc, "{kind:?}");
                    assert!(
                        what.contains(&format!(
                            "backend \"anydoc\" cannot serve document_structure for {}",
                            kind.name()
                        )),
                        "{what}"
                    );
                    assert!(what.contains("use backend='auto' here"), "{what}");
                }
                other => panic!("{kind:?} x {backend:?}: {other:?}"),
            }
        }
        match structure_engine(Kind::Pdf, backend, b"") {
            Err(DocumentError::Convert(what)) => {
                assert_eq!(
                    what,
                    "document_structure cannot serve pdf: pdf has no structure surface \
                         here — page_layout and page_tables serve PDF pages (spans, lines, \
                         images, per-cell table boxes); document_structure serves the \
                         office/html/msg families' containers"
                );
            }
            other => panic!("pdf x {backend:?}: {other:?}"),
        }
    }
    // html's forced backends are conversion's own row byte-identical
    // (the pair cannot convert; the structure lane is the same parse).
    for backend in [Backend::Oxide, Backend::Anydoc] {
        let mine = structure_engine(Kind::Html, backend, b"").unwrap_err();
        let conversions = engine_for(Kind::Html, backend).unwrap_err();
        assert_eq!(mine.to_string(), conversions.to_string());
    }
}

#[test]
fn the_structure_refusal_order_is_pinned() {
    // resolve → capability → option validation → engine doors: every
    // option refusal is sequenced after the capability refusal, so a
    // refused format answers with its own message even when the
    // options are nonsense.
    for options in [
        StructureOptions::default().with_max_bytes(0),
        StructureOptions::default().with_max_cell_chars(0),
    ] {
        let err = document_structure(b"junk".to_vec(), None, Some("pdf"), Backend::Auto, &options)
            .unwrap_err();
        assert!(err.to_string().contains("cannot serve pdf"), "{err}");
    }
    // max_bytes=0 alone: the probes' exact string
    let err = document_structure(
        POLLUTED_HTML.as_bytes().to_vec(),
        None,
        Some("html"),
        Backend::Auto,
        &StructureOptions::default().with_max_bytes(0),
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "max_bytes must be positive");
    // max_cell_chars=0 alone: the positive-value refusal
    let err = document_structure(
        POLLUTED_HTML.as_bytes().to_vec(),
        None,
        Some("html"),
        Backend::Auto,
        &StructureOptions::default().with_max_cell_chars(0),
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "max_cell_chars must be positive");
    // a positive cell cap on a served non-xlsx row: refused, never
    // silently ignored
    let err = document_structure(
        POLLUTED_HTML.as_bytes().to_vec(),
        None,
        Some("html"),
        Backend::Auto,
        &StructureOptions::default().with_max_cell_chars(64),
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("max_cell_chars serves xlsx and ods only"),
        "{err}"
    );
    assert!(err.to_string().contains("html"), "{err}");
    let err = document_structure(
        write_docx_bytes(),
        None,
        Some("docx"),
        Backend::Auto,
        &StructureOptions::default().with_max_cell_chars(64),
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("max_cell_chars serves xlsx and ods only"),
        "{err}"
    );
    // (pdf, anydoc): the format-level pdf refusal, never an
    // anydoc-template message
    let err = document_structure(
        b"junk".to_vec(),
        None,
        Some("pdf"),
        Backend::Anydoc,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("cannot serve pdf"), "{err}");
    assert!(!err.to_string().contains("backend \"anydoc\""), "{err}");
    // an OLE workbook under the Excel kind refuses naming xls — from
    // the probe's own 64 KiB prefix too (the container decision needs
    // only the 8 magic bytes)
    let ole = ole_with_stream("Workbook");
    for backend in [Backend::Auto, Backend::Anydoc] {
        let err = document_structure(
            ole.clone(),
            Some("book.xlsx"),
            None,
            backend,
            &StructureOptions::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("cannot serve xls"), "{err}");
    }
    assert!(matches!(
        probe_structure_capability(&ole[..8], Some("book.xlsx"), None, Backend::Auto),
        Err(DocumentError::Convert(_))
    ));
}

#[test]
fn the_structure_probe_refuses_from_the_name_alone() {
    // format= is trusted and never re-sniffed: the pdf refusal fires
    // under the GIL from the NAME alone, before any read (the R7
    // observable's core half; the binding half is the Python no-read
    // pin). The refused anydoc-only families answer from the name too.
    for (format, needle) in [
        ("pdf", "cannot serve pdf"),
        ("rtf", "no structure surface exists for rtf"),
        ("doc", "converter-internal IR"),
    ] {
        let err = probe_structure_capability(b"", None, Some(format), Backend::Auto)
            .unwrap_err()
            .to_string();
        assert!(err.contains(needle), "{format}: {err}");
    }
    // an unresolvable prefix defers (the core's authoritative resolve
    // is the only truth)
    assert_eq!(
        probe_structure_capability(b"", None, None, Backend::Auto).unwrap(),
        None
    );
    // a served row resolves
    assert_eq!(
        probe_structure_capability(
            POLLUTED_HTML.as_bytes(),
            Some("p.html"),
            None,
            Backend::Auto,
        )
        .unwrap(),
        Some(Kind::Html)
    );
}

#[test]
fn the_structure_lanes_serve_their_formats() {
    // html: the collector's nodes, the nine reachable kinds, no
    // script/style junk node, the link annotation's byte range.
    let report = structure_of("page.html", POLLUTED_HTML.as_bytes());
    assert_eq!(report.format, "html");
    let StructurePayload::Html(html) = report.payload else {
        panic!("html payload expected");
    };
    assert!(!html.entries_truncated);
    let kinds: std::collections::HashSet<&str> = html.nodes.iter().map(|n| n.kind).collect();
    // the reachable kinds this fixture reaches (the closed set of
    // nine is pinned by the payload's own vocabulary and the docs;
    // the junk variants cannot be emitted at all)
    for kind in [
        "heading",
        "paragraph",
        "list",
        "list_item",
        "table",
        "group",
    ] {
        assert!(kinds.contains(&kind), "missing {kind}: {kinds:?}");
    }
    // the Group tree: parents precede children, headings are Group
    // children carrying the label (the heading tree IS the Group
    // hierarchy)
    for (index, node) in html.nodes.iter().enumerate() {
        if let Some(parent) = node.parent {
            assert!((parent as usize) < index, "parent {parent} after {index}");
        }
    }
    let heading = html
        .nodes
        .iter()
        .find(|n| n.kind == "heading" && n.text.as_deref() == Some("Real Heading"))
        .expect("the h1");
    assert_eq!(heading.level, Some(1));
    let group_index = html
        .nodes
        .iter()
        .position(|n| n.kind == "group" && n.label.as_deref() == Some("Real Heading"))
        .expect("the h1's Group");
    assert_eq!(heading.parent, Some(group_index as u32));
    let paragraph = html
        .nodes
        .iter()
        .find(|n| n.kind == "paragraph" && n.annotations.iter().any(|a| a.kind == "link"))
        .expect("the link paragraph");
    assert_eq!(paragraph.kind, "paragraph");
    let link = paragraph
        .annotations
        .iter()
        .find(|a| a.kind == "link")
        .expect("the link annotation");
    assert_eq!(
        link.url.as_deref(),
        Some("https://handbook.example.com/torque")
    );
    assert_eq!(
        paragraph.text.as_deref().unwrap_or_default().as_bytes()
            [link.start as usize..link.end as usize],
        *b"field handbook"
    );
    // the table grid, verbatim cells
    let table = html
        .nodes
        .iter()
        .find(|n| n.kind == "table")
        .expect("the table node");
    let grid = table.grid.as_ref().unwrap();
    assert_eq!((grid.rows, grid.cols), (2, 2));
    assert_eq!(grid.cells[0].content, "Unit");
    assert!(grid.cells[0].is_header);
    assert_eq!(grid.cells[2].content, "T-101");
    assert!(!grid.cells[2].is_header);
    // No node text may carry script, style, or title metadata content:
    // RawBlock and MetadataBlock nodes are never emitted, and their text
    // must not leak into any other node.
    for node in &html.nodes {
        for junk in ["console.log", "tracking junk", "color: red", "Page Title"] {
            assert!(
                !node.text.as_deref().unwrap_or("").contains(junk),
                "junk leaked into node {}",
                node.id
            );
        }
    }
}

#[test]
fn the_html_lane_is_lenient_and_fragment_resolving() {
    // Malformed html parses with the conversion lane's own recovery —
    // the structure IS the conversion lane's parse (F28: one parse,
    // one collector, by construction).
    let malformed = b"<html><body><h1>unclosed heading<p>text</body>";
    let report = structure_of("mess.html", malformed);
    let StructurePayload::Html(html) = report.payload else {
        panic!("html payload expected");
    };
    assert!(html.nodes.iter().any(
        |n| n.kind == "heading" && n.text.as_deref().unwrap_or("").contains("unclosed heading")
    ));
    // A fragment without a name is NOT content-resolvable (the pinned
    // looks_like_html policy); with format="html" it is served — and
    // binary bytes named html are html5ever-recovered text (F26's
    // honest consequence).
    let fragment = b"<div><p>just a fragment</p></div>";
    let err = document_structure(
        fragment.to_vec(),
        None,
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(matches!(err, DocumentError::UnknownFormat(_)), "{err}");
    let report = document_structure(
        fragment.to_vec(),
        None,
        Some("html"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    let StructurePayload::Html(html) = report.payload else {
        panic!("html payload expected");
    };
    assert!(
        html.nodes
            .iter()
            .any(|n| n.text.as_deref() == Some("just a fragment"))
    );
    // Binary bytes named html: the lane's own binary-input refusal
    // (the structure IS the conversion lane's parse, and the
    // conversion lane detects binary data and refuses — the honest
    // consequence of trusted format=, never a fabricated structure
    // of garbage; html5ever's recovered-garbage premise did not
    // survive contact with the lane's binary gate).
    let err = document_structure(
        write_docx_bytes(),
        None,
        Some("html"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("html-to-markdown-rs: Invalid input: binary data"),
        "{err}"
    );
    // Non-markup text named html is the lane's own leniency: bare
    // text parses as text (a no-node structure for tagless text is
    // the collector's own answer — the document is refused there, the
    // one shape where `document: None` is honest)
    let report = document_structure(
        b"<p>just a paragraph, no document marker</p>".to_vec(),
        None,
        Some("html"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    assert_eq!(report.format, "html");
    assert!(matches!(report.payload, StructurePayload::Html(_)));
    // format="docx" on pdf bytes: the office leg's own typed parse
    // error (trusted format=, never a re-sniff)
    let err = document_structure(
        two_page_pdf("a", "b"),
        None,
        Some("docx"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("office_oxide"), "{err}");
}

#[test]
fn the_docx_structure_payload_is_pinned() {
    let report = structure_of("report.docx", &structure_docx_fixture());
    assert_eq!(report.format, "docx");
    let StructurePayload::Docx(docx) = report.payload else {
        panic!("docx payload expected");
    };
    assert_eq!(docx.sections, 2);
    assert_eq!(docx.section_breaks, [9]);
    assert_eq!(docx.footnotes, 0);
    assert_eq!(docx.comments, 0);
    // the unreadable header part is reported, never skipped silently
    assert_eq!(docx.unreadable_parts.len(), 1);
    assert!(docx.unreadable_parts[0].contains("header1.xml"));
    assert!(!docx.entries_truncated);
    let blocks = &docx.blocks;
    assert_eq!(blocks.len(), 10);
    assert_eq!(blocks[0].section, 0);
    assert_eq!(blocks[9].section, 1);

    // the heading ladder: style outlineLvl → level 1; direct
    // outlineLvl 7 → level clamps to 6 with the raw 7 carried
    assert_eq!(
        (blocks[0].kind, blocks[0].level, blocks[0].outline_level),
        ("heading", Some(1), Some(0))
    );
    assert_eq!(blocks[0].style_id.as_deref(), Some("Heading1"));
    assert_eq!(
        (blocks[1].kind, blocks[1].level, blocks[1].outline_level),
        ("heading", Some(6), Some(7))
    );
    assert_eq!(blocks[1].style_id, None);

    // list membership on the EFFECTIVE properties: the style carries
    // the numPr ("List Paragraph" style)
    assert_eq!(blocks[2].kind, "list_item");
    assert_eq!(blocks[2].num_id, Some(1));
    assert_eq!(blocks[2].ilvl, Some(0));
    assert_eq!(blocks[2].list_format.as_deref(), Some("bullet"));
    assert_eq!(blocks[2].start_number, Some(1));
    assert_eq!(blocks[2].text, "bulleted through the style");

    // a numbered heading: heading wins, the numPr is information
    assert_eq!(blocks[3].kind, "heading");
    assert_eq!(blocks[3].level, Some(2));
    assert_eq!(blocks[3].num_id, Some(1));
    assert_eq!(blocks[3].list_format.as_deref(), Some("bullet"));

    // the block-text walk: br → newline, tab → tab, the hidden run
    // resolved through the style chain and dropped
    assert_eq!(blocks[4].kind, "paragraph");
    assert_eq!(blocks[4].text, "before\n\tafter");
    assert!(!blocks[4].text.contains("hidden text"));

    // the external hyperlink: runs' text, rels-resolved href
    assert_eq!(blocks[5].links.len(), 1);
    assert_eq!(blocks[5].links[0].text, "field handbook");
    assert_eq!(
        blocks[5].links[0].href.as_deref(),
        Some("https://handbook.example.com/torque")
    );
    assert_eq!(blocks[5].links[0].anchor, None);
    assert_eq!(blocks[5].text, "field handbook");

    // the picture: rid, ext from the package map, declared extent
    // ÷ 12700 (1905000 EMU = 150 pt), alt text, inline
    assert_eq!(blocks[6].images.len(), 1);
    let image = &blocks[6].images[0];
    assert_eq!(image.relationship_id, "rId5");
    assert_eq!(image.file_ext.as_deref(), Some("png"));
    assert_eq!(image.description.as_deref(), Some("torque chart"));
    assert_eq!(image.width_pt, Some(150.0));
    assert_eq!(image.height_pt, Some(100.0));
    assert!(image.inline);
    assert!(!image.decorative);

    // the table: grid verbatim, caption = tblCaption, block text ""
    let table = blocks[7].table.as_ref().unwrap();
    assert_eq!(blocks[7].kind, "table");
    assert_eq!(blocks[7].text, "");
    assert_eq!((table.rows, table.cols), (3, 3));
    assert_eq!(table.col_widths_twips, [2000, 2000, 2000]);
    assert_eq!(table.caption.as_deref(), Some("Units"));
    let cells = &table.cells;
    assert_eq!(cells.len(), 8);
    // the gridSpan cell: col 0, col_span 2; the third cell sits at
    // col 2 (the accumulation, the raw layer's grid_starts walk)
    assert_eq!((cells[0].row, cells[0].col, cells[0].col_span), (0, 0, 2));
    assert_eq!(cells[0].text, "wide");
    assert_eq!((cells[1].row, cells[1].col), (0, 2));
    // the vMerge pair: the Restart carries the walked row span; the
    // Continue cell is emitted as its own cell, inside the span
    assert_eq!((cells[2].row, cells[2].col), (1, 0));
    assert_eq!(cells[2].row_span, 2);
    assert_eq!(cells[2].text, "span");
    assert_eq!((cells[5].row, cells[5].col), (2, 0));
    assert_eq!(cells[5].row_span, 1);
    assert_eq!(cells[5].text, "");
    assert_eq!((cells[6].row, cells[6].col), (2, 1));
    assert_eq!(cells[6].text, "b2");
    assert_eq!((cells[7].row, cells[7].col), (2, 2));
    assert_eq!(cells[7].text, "c2");

    // stable anchors
    for (index, block) in blocks.iter().enumerate() {
        assert_eq!(block.index, index);
    }
}

#[test]
fn the_pptx_structure_payload_is_pinned() {
    let report = structure_of("deck.pptx", &structure_pptx_fixture());
    assert_eq!(report.format, "pptx");
    let StructurePayload::Pptx(pptx) = report.payload else {
        panic!("pptx payload expected");
    };
    assert!(pptx.has_macros, "the presentation names a vbaProject");
    assert!(!pptx.entries_truncated);
    assert!(!pptx.text_truncated);
    // the malformed slide part is on record, never skipped silently
    assert_eq!(pptx.unreadable_parts.len(), 1);
    assert!(
        pptx.unreadable_parts[0].contains("slide3.xml"),
        "{:?}",
        pptx.unreadable_parts
    );

    assert_eq!(pptx.slides.len(), 3);
    let intro = &pptx.slides[0];
    assert_eq!(intro.index, 0);
    assert_eq!(intro.name.as_deref(), Some("Intro"));
    assert!(!intro.hidden);
    assert_eq!(intro.damage, None);
    assert!(
        pptx.slides[1].hidden,
        "the second slide declares show=\"0\""
    );
    let damaged = &pptx.slides[2];
    assert_eq!(damaged.index, 2);
    assert!(
        damaged.damage.is_some(),
        "the malformed slide keeps its place with damage"
    );

    // The flattened shape list: preorder, with the group's picture child
    // pointing back at it.
    let shapes = &intro.shapes;
    assert_eq!(shapes.len(), 5);
    for (index, shape) in shapes.iter().enumerate() {
        assert_eq!(shape.index, index);
    }
    assert_eq!(
        (shapes[0].kind, shapes[0].id, shapes[0].parent),
        ("shape", 2, None)
    );
    assert_eq!(shapes[0].name.as_deref(), Some("Title 1"));
    assert_eq!(shapes[0].alt_text.as_deref(), Some("title alt"));
    assert_eq!(shapes[0].placeholder.as_deref(), Some("title"));
    let action = shapes[0].link.as_ref().expect("the title's click action");
    assert_eq!(action.text, "");
    assert_eq!(action.href, None);
    assert_eq!(action.anchor.as_deref(), Some("ppaction://hlinksldjump"));
    assert_eq!(shapes[0].paragraphs.len(), 1);
    assert_eq!(shapes[0].paragraphs[0].kind, "paragraph");
    assert_eq!(shapes[0].paragraphs[0].text, "Program Review");

    // The body: bullet, auto-number (with its declared start), and a
    // hyperlinked run reported on the paragraph that carries it.
    let body = &shapes[1];
    assert_eq!(body.placeholder.as_deref(), Some("body"));
    assert_eq!(body.placeholder_index, Some(1));
    let paragraphs = &body.paragraphs;
    assert_eq!(paragraphs.len(), 3);
    assert_eq!(paragraphs[0].kind, "list_item");
    assert_eq!(paragraphs[0].level, 1);
    assert_eq!(paragraphs[0].list_format, Some("char"));
    assert_eq!(paragraphs[0].marker.as_deref(), Some("\u{2022}"));
    assert_eq!(paragraphs[0].text, "first point");
    assert_eq!(paragraphs[1].list_format, Some("auto_num"));
    assert_eq!(paragraphs[1].start_number, Some(3));
    assert_eq!(paragraphs[1].marker, None);
    assert_eq!(paragraphs[2].kind, "paragraph");
    assert_eq!(paragraphs[2].links.len(), 1);
    assert_eq!(paragraphs[2].links[0].text, "handbook");
    assert_eq!(
        paragraphs[2].links[0].href.as_deref(),
        Some("https://handbook.example.com/torque")
    );
    assert_eq!(paragraphs[2].links[0].anchor, None);
    assert_eq!(paragraphs[2].links[0].tooltip.as_deref(), Some("the guide"));

    // The group and its picture child: `parent` is the group's index, and
    // the image is metadata only.
    assert_eq!(shapes[2].kind, "group");
    assert_eq!(shapes[3].kind, "picture");
    assert_eq!(shapes[3].parent, Some(2));
    assert_eq!(shapes[3].alt_text.as_deref(), Some("torque chart"));
    let image = shapes[3]
        .image
        .as_ref()
        .expect("the picture carries metadata");
    assert_eq!(image.relationship_id.as_deref(), Some("rId2"));
    assert_eq!(image.file_ext.as_deref(), Some("png"));
    assert_eq!(image.link_target, None);

    // The table: header flags verbatim, spans clamped, merge cells kept,
    // and the horizontal continuation inside its covered slot.
    assert_eq!(shapes[4].kind, "table");
    let table = shapes[4].table.as_ref().expect("the frame carries a table");
    assert!(table.first_row_header);
    assert!(!table.last_row_header);
    assert_eq!(table.rows, 2);
    assert_pptx_table_grid(
        table,
        3,
        &[
            (0, 0, 2, 1, false, false, "wide"),
            (0, 1, 1, 1, true, false, ""),
            (0, 2, 1, 2, false, false, "span"),
            (1, 0, 1, 1, false, false, "left"),
            (1, 1, 1, 1, false, false, "mid"),
            (1, 2, 1, 1, false, true, ""),
        ],
    );

    // The notes and comments parts hang off the first slide.
    assert_eq!(intro.notes.len(), 1);
    assert_eq!(intro.notes[0].text, "speaker cue");
    assert_eq!(intro.comments.len(), 1);
    assert_eq!(intro.comments[0].author.as_deref(), Some("Alice"));
    assert_eq!(intro.comments[0].text, "first remark");
}

#[test]
fn the_docx_payload_reports_macros_and_capped_metadata() {
    // A document whose paragraph names a 32,769-scalar style id: the field
    // is capped at the shared 32,768-scalar ceiling and `text_truncated`
    // says so. The style id is a metadata field, so the block itself is
    // still emitted (unlike prose, which is never chopped).
    const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let long_style = "S".repeat(32_769);
    let document = format!(
        "<?xml version=\"1.0\"?>\
<w:document xmlns:w=\"{W}\" xmlns:r=\"{R}\"><w:body>\
<w:p><w:pPr><w:pStyle w:val=\"{long_style}\"/></w:pPr><w:r><w:t>styled</w:t></w:r></w:p>\
</w:body></w:document>"
    );
    let rels = "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.microsoft.com/office/2006/relationships/vbaProject\" Target=\"vbaProject.bin\"/>\
</Relationships>";
    let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
</Types>";
    let root_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"word/document.xml\"/>\
</Relationships>"
    );
    let package = zip_of(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("word/document.xml", document.as_bytes()),
        ("word/_rels/document.xml.rels", rels.as_bytes()),
        // the vbaProject part itself is never opened by the structure lane;
        // the relationship's presence is the signal
        ("word/vbaProject.bin", b"\0macro-bytes".as_slice()),
    ]);
    let report = structure_of("macro.docm", &package);
    let StructurePayload::Docx(docx) = report.payload else {
        panic!("docx payload expected");
    };
    assert!(docx.has_macros, "the document part names a vbaProject");
    assert!(docx.text_truncated);
    assert!(!docx.entries_truncated, "a capped field omits no entry");
    let style_id = docx.blocks[0]
        .style_id
        .as_deref()
        .expect("the block carries its style id");
    assert_eq!(style_id.chars().count(), 32_768);
    assert_eq!(docx.blocks[0].text, "styled");
}

#[test]
fn the_docx_payload_reports_upstream_omitted_unreadable_parts() {
    // 101 distinct header parts, every one malformed: the raw layer reports
    // the first 100 and its own omitted count says one was left out, which
    // the payload turns into `entries_truncated` (silently dropping it was
    // the pre-fix behaviour).
    const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let sections = 101usize;
    let mut body = String::new();
    let mut rels = String::new();
    for index in 0..sections {
        body.push_str(&format!(
            "<w:p><w:pPr><w:sectPr><w:headerReference w:type=\"default\" r:id=\"rId{index}\"/></w:sectPr></w:pPr></w:p>"
        ));
        rels.push_str(&format!(
            "<Relationship Id=\"rId{index}\" Type=\"{R}/header\" Target=\"header{index}.xml\"/>"
        ));
    }
    let document = format!(
        "<?xml version=\"1.0\"?>\
<w:document xmlns:w=\"{W}\" xmlns:r=\"{R}\"><w:body>{body}</w:body></w:document>"
    );
    let document_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">{rels}</Relationships>"
    );
    let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
</Types>";
    let root_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"word/document.xml\"/>\
</Relationships>"
    );
    let mut entries: Vec<(String, Vec<u8>)> = vec![
        ("[Content_Types].xml".to_string(), content_types.into()),
        ("_rels/.rels".to_string(), root_rels.into()),
        ("word/document.xml".to_string(), document.into()),
        (
            "word/_rels/document.xml.rels".to_string(),
            document_rels.into(),
        ),
    ];
    for index in 0..sections {
        entries.push((format!("word/header{index}.xml"), b"<w:hdr".to_vec()));
    }
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(name, body)| (name.as_str(), body.as_slice()))
        .collect();
    let report = structure_of("headers.docx", &zip_of(&refs));
    let StructurePayload::Docx(docx) = report.payload else {
        panic!("docx payload expected");
    };
    assert_eq!(docx.unreadable_parts.len(), 100);
    assert!(
        docx.entries_truncated,
        "the raw layer omitted an unreadable part; the payload must say so"
    );
}

#[test]
fn docx_note_counts_spend_the_shared_entry_budget() {
    // One footnote, endnote, and comment each spend an entry before body
    // blocks: 199,998 paragraphs plus those three notes crosses the 200,000
    // boundary, so the last paragraph is the one omitted.
    const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let document = format!(
        "<?xml version=\"1.0\"?>\
<w:document xmlns:w=\"{W}\" xmlns:r=\"{R}\"><w:body>\
<w:p><w:r><w:footnoteReference w:id=\"1\"/><w:endnoteReference w:id=\"1\"/><w:commentReference w:id=\"1\"/></w:r></w:p>\
{}</w:body></w:document>",
        "<w:p></w:p>".repeat(199_997)
    );
    let rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/footnotes\" Target=\"footnotes.xml\"/>\
<Relationship Id=\"rId2\" Type=\"{R}/endnotes\" Target=\"endnotes.xml\"/>\
<Relationship Id=\"rId3\" Type=\"{R}/comments\" Target=\"comments.xml\"/>\
</Relationships>"
    );
    let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
<Override PartName=\"/word/footnotes.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.footnotes+xml\"/>\
<Override PartName=\"/word/endnotes.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.endnotes+xml\"/>\
<Override PartName=\"/word/comments.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml\"/>\
</Types>";
    let root_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"word/document.xml\"/>\
</Relationships>"
    );
    let notes = format!(
        "<?xml version=\"1.0\"?><w:footnotes xmlns:w=\"{W}\">\
<w:footnote w:id=\"1\"><w:p><w:r><w:t>note</w:t></w:r></w:p></w:footnote></w:footnotes>"
    );
    let endnotes = notes
        .replace("footnotes", "endnotes")
        .replace("footnote", "endnote");
    let comments = notes
        .replace("footnotes", "comments")
        .replace("footnote", "comment");
    let package = zip_of(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("word/document.xml", document.as_bytes()),
        ("word/_rels/document.xml.rels", rels.as_bytes()),
        ("word/footnotes.xml", notes.as_bytes()),
        ("word/endnotes.xml", endnotes.as_bytes()),
        ("word/comments.xml", comments.as_bytes()),
    ]);
    let StructurePayload::Docx(docx) = structure_of("notes.docx", &package).payload else {
        panic!("docx payload expected");
    };
    assert_eq!((docx.footnotes, docx.endnotes, docx.comments), (1, 1, 1));
    assert_eq!(docx.blocks.len(), 199_997);
    assert!(docx.entries_truncated);
}

#[test]
fn the_payload_never_chops_prose_at_the_metadata_field_cap() {
    // A 33,000-scalar paragraph and a 33,000-scalar hyperlink run sit just
    // past the 32,768-scalar metadata field cap. Prose takes the cumulative
    // text budget instead, so neither is shortened: the same characters a
    // block reports must not arrive truncated in the link that carries them.
    const W: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let long: String = "x".repeat(33_000);

    let document = format!(
        "<?xml version=\"1.0\"?>\
<w:document xmlns:w=\"{W}\" xmlns:r=\"{R}\"><w:body>\
<w:p><w:r><w:t>{long}</w:t></w:r></w:p>\
<w:p><w:hyperlink r:id=\"rId1\"><w:r><w:t>{long}</w:t></w:r></w:hyperlink></w:p>\
</w:body></w:document>"
    );
    let rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/hyperlink\" Target=\"https://example.com/guide\" TargetMode=\"External\"/>\
</Relationships>"
    );
    let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
</Types>";
    let root_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"word/document.xml\"/>\
</Relationships>"
    );
    let package = zip_of(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("word/document.xml", document.as_bytes()),
        ("word/_rels/document.xml.rels", rels.as_bytes()),
    ]);
    let StructurePayload::Docx(docx) = structure_of("prose.docx", &package).payload else {
        panic!("docx payload expected");
    };
    assert_eq!(docx.blocks[0].text.chars().count(), 33_000);
    assert_eq!(docx.blocks[1].text.chars().count(), 33_000);
    assert_eq!(docx.blocks[1].links.len(), 1);
    assert_eq!(
        docx.blocks[1].links[0].text.chars().count(),
        33_000,
        "a link's text is prose, never chopped at the metadata field cap"
    );
    assert!(!docx.text_truncated, "prose was not shortened");
    assert!(
        !docx.entries_truncated,
        "every entry fit the cumulative budget"
    );

    // The same law on the pptx builder: a paragraph run and a hyperlinked
    // run past the field cap come through whole.
    const P: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
    const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    let slide = format!(
        "<?xml version=\"1.0\"?>\
<p:sld xmlns:p=\"{P}\" xmlns:a=\"{A}\" xmlns:r=\"{R}\"><p:cSld><p:spTree>\
<p:nvGrpSpPr/><p:grpSpPr/><p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"Body 1\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>\
<p:spPr/><p:txBody><a:bodyPr/>\
<a:p><a:r><a:t>{long}</a:t></a:r></a:p>\
<a:p><a:r><a:rPr><a:hlinkClick r:id=\"rId1\"/></a:rPr><a:t>{long}</a:t></a:r></a:p>\
</p:txBody></p:sp></p:spTree></p:cSld></p:sld>"
    );
    let presentation = format!(
        "<?xml version=\"1.0\"?>\
<p:presentation xmlns:p=\"{P}\" xmlns:r=\"{R}\"><p:sldIdLst><p:sldId id=\"256\" r:id=\"rId1\"/></p:sldIdLst></p:presentation>"
    );
    let presentation_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/slide\" Target=\"slides/slide1.xml\"/>\
</Relationships>"
    );
    let slide_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/hyperlink\" Target=\"https://example.com/guide\" TargetMode=\"External\"/>\
</Relationships>"
    );
    let deck_content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>\
</Types>";
    let deck_root_rels = format!(
        "<?xml version=\"1.0\"?>\
<Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"ppt/presentation.xml\"/>\
</Relationships>"
    );
    let deck = zip_of(&[
        ("[Content_Types].xml", deck_content_types.as_bytes()),
        ("_rels/.rels", deck_root_rels.as_bytes()),
        ("ppt/presentation.xml", presentation.as_bytes()),
        (
            "ppt/_rels/presentation.xml.rels",
            presentation_rels.as_bytes(),
        ),
        ("ppt/slides/slide1.xml", slide.as_bytes()),
        ("ppt/slides/_rels/slide1.xml.rels", slide_rels.as_bytes()),
    ]);
    let StructurePayload::Pptx(pptx) = structure_of("prose.pptx", &deck).payload else {
        panic!("pptx payload expected");
    };
    let shape = &pptx.slides[0].shapes[0];
    assert_eq!(shape.paragraphs[0].text.chars().count(), 33_000);
    assert_eq!(shape.paragraphs[1].links.len(), 1);
    assert_eq!(
        shape.paragraphs[1].links[0].text.chars().count(),
        33_000,
        "a pptx link's text is prose, never chopped at the metadata field cap"
    );
    assert!(!pptx.text_truncated);
    assert!(!pptx.entries_truncated);
}

#[test]
fn docx_structure_omits_prose_past_the_cumulative_text_budget() {
    // The first paragraph spends the 64 MiB text budget exactly. The next
    // paragraph cannot fit, so it is omitted whole and reports both losses.
    let text = "x".repeat(MAX_STRUCTURE_TEXT_BYTES);
    let document = format!(
        "<?xml version=\"1.0\"?>\
<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>\
<w:p><w:r><w:t>{text}</w:t></w:r></w:p>\
<w:p><w:r><w:t>later</w:t></w:r></w:p></w:body></w:document>"
    );
    let package = zip_of(&[
        (
            "[Content_Types].xml",
            br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
        ),
        ("word/document.xml", document.as_bytes()),
    ]);
    let options = StructureOptions::default().with_max_bytes(package.len());
    let report =
        document_structure(package, Some("budget.docx"), None, Backend::Auto, &options).unwrap();
    let StructurePayload::Docx(docx) = report.payload else {
        panic!("docx payload expected");
    };
    assert_eq!(docx.blocks.len(), 1);
    assert_eq!(docx.blocks[0].text.len(), MAX_STRUCTURE_TEXT_BYTES);
    assert!(docx.entries_truncated);
    assert!(docx.text_truncated);
}

#[test]
fn pptx_structure_omits_prose_past_the_cumulative_text_budget() {
    // The same shared budget on the PPTX builder: the first shape's paragraph
    // fits exactly, while the second shape is omitted with its prose.
    let text = "x".repeat(MAX_STRUCTURE_TEXT_BYTES);
    let slide = format!(
        "<?xml version=\"1.0\"?>\
<p:sld xmlns:p=\"http://schemas.openxmlformats.org/presentationml/2006/main\" xmlns:a=\"http://schemas.openxmlformats.org/drawingml/2006/main\"><p:cSld><p:spTree><p:nvGrpSpPr/><p:grpSpPr/>\
<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:p><a:r><a:t>{text}</a:t></a:r></a:p></p:txBody></p:sp>\
<p:sp><p:nvSpPr><p:cNvPr id=\"3\" name=\"\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/><a:p><a:r><a:t>later</a:t></a:r></a:p></p:txBody></p:sp>\
</p:spTree></p:cSld></p:sld>"
    );
    let package = zip_of(&[
        (
            "[Content_Types].xml",
            br#"<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/></Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/></Relationships>"#,
        ),
        (
            "ppt/presentation.xml",
            br#"<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst></p:presentation>"#,
        ),
        (
            "ppt/_rels/presentation.xml.rels",
            br#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/></Relationships>"#,
        ),
        ("ppt/slides/slide1.xml", slide.as_bytes()),
    ]);
    let options = StructureOptions::default().with_max_bytes(package.len());
    let report =
        document_structure(package, Some("budget.pptx"), None, Backend::Auto, &options).unwrap();
    let StructurePayload::Pptx(pptx) = report.payload else {
        panic!("pptx payload expected");
    };
    assert_eq!(pptx.slides.len(), 1);
    assert_eq!(pptx.slides[0].shapes.len(), 1);
    assert_eq!(
        pptx.slides[0].shapes[0].paragraphs[0].text.len(),
        MAX_STRUCTURE_TEXT_BYTES
    );
    assert!(pptx.entries_truncated);
    assert!(pptx.text_truncated);
}

#[test]
fn the_structure_ceiling_and_audit_bind_the_office_leg() {
    // the office leg's input ceiling: the same message shape as
    // page_geometry's office leg (the 32 MiB default under None)
    let big = vec![b'x'; 33 * 1024 * 1024];
    let err = document_structure(
        big,
        Some("big.docx"),
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("input ceiling is 32.0 MiB"),
        "{err}"
    );
    // a zip bomb dies in the audit before the engine parses anything
    // (the office leg runs the same audit every office lane runs)
    let bomb = zip_container(&[("word/document.xml", 8, b"x", Some(600 * 1024 * 1024))]);
    let err = document_structure(
        bomb,
        Some("bomb.docx"),
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("decompression limit exceeded"),
        "{err}"
    );
}

#[test]
fn structure_html_flags_entries_truncated_when_dom_depth_exceeds_limit() {
    let deep_html = format!(
        "<html><body><p>SHALLOW</p>{}<h1>DEEPMARK</h1>{}</body></html>",
        "<div>".repeat(1100),
        "</div>".repeat(1100)
    );
    let report = structure_of("deep.html", deep_html.as_bytes());
    let StructurePayload::Html(payload) = report.payload else {
        panic!("html payload expected");
    };
    assert!(
        payload.entries_truncated,
        "content dropped past depth 1024 must set entries_truncated=true"
    );

    let shallow_html = format!(
        "<html><body><p>SHALLOW</p>{}<h1>DEEPMARK</h1>{}</body></html>",
        "<div>".repeat(10),
        "</div>".repeat(10)
    );
    let shallow = structure_of("shallow.html", shallow_html.as_bytes());
    let StructurePayload::Html(shallow_payload) = shallow.payload else {
        panic!("html payload expected");
    };
    assert!(!shallow_payload.entries_truncated);
    assert!(
        shallow_payload
            .nodes
            .iter()
            .any(|n| n.text.as_deref() == Some("DEEPMARK"))
    );
}

#[test]
fn pptx_structure_normalizes_default_start_at_coalesces_adjacent_links_and_models_all_shape_kinds()
{
    // Pins default `startAt="1"` -> `start_number == None` alongside explicit
    // `startAt="3"` -> `Some(3)`, adjacent same-target/tooltip runs joining
    // into one `PptxLink` (while plain runs, line breaks, fields, and differing
    // tooltips keep links separate), and the `connector`, `ole_object`, and
    // unmodelled `graphic` shape kinds with flattened `<a:t>` paragraphs.
    const P: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
    const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";

    let slide = format!(
        "<?xml version=\"1.0\"?>\
<p:sld xmlns:p=\"{P}\" xmlns:a=\"{A}\" xmlns:r=\"{R}\"><p:cSld><p:spTree>\
<p:nvGrpSpPr/><p:grpSpPr/>\
<p:sp><p:nvSpPr><p:cNvPr id=\"2\" name=\"List and Links\"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr/><p:txBody><a:bodyPr/>\
<a:p><a:pPr><a:buAutoNum type=\"arabicPeriod\" startAt=\"1\"/></a:pPr><a:r><a:t>default start</a:t></a:r></a:p>\
<a:p><a:pPr><a:buAutoNum type=\"arabicPeriod\" startAt=\"3\"/></a:pPr><a:r><a:t>custom start</a:t></a:r></a:p>\
<a:p>\
<a:r><a:rPr><a:hlinkClick r:id=\"rId1\" tooltip=\"guide\"/></a:rPr><a:t>hand</a:t></a:r>\
<a:r><a:rPr><a:hlinkClick r:id=\"rId1\" tooltip=\"guide\"/></a:rPr><a:t>book</a:t></a:r>\
</a:p>\
<a:p>\
<a:r><a:rPr><a:hlinkClick r:id=\"rId1\" tooltip=\"guide\"/></a:rPr><a:t>first</a:t></a:r>\
<a:r><a:t> and </a:t></a:r>\
<a:r><a:rPr><a:hlinkClick r:id=\"rId1\" tooltip=\"guide\"/></a:rPr><a:t>second</a:t></a:r>\
<a:br/>\
<a:r><a:rPr><a:hlinkClick r:id=\"rId1\" tooltip=\"guide\"/></a:rPr><a:t>after break</a:t></a:r>\
<a:fld id=\"{{00000000-0000-0000-0000-000000000001}}\" type=\"slidenum\"><a:t>1</a:t></a:fld>\
<a:r><a:rPr><a:hlinkClick r:id=\"rId1\" tooltip=\"guide\"/></a:rPr><a:t>after field</a:t></a:r>\
<a:r><a:rPr><a:hlinkClick r:id=\"rId1\" tooltip=\"other\"/></a:rPr><a:t>other tip</a:t></a:r>\
</a:p>\
</p:txBody></p:sp>\
<p:cxnSp><p:nvCxnSpPr><p:cNvPr id=\"3\" name=\"Connector 1\"/><p:cNvCxnSpPr/><p:nvPr/></p:nvCxnSpPr><p:spPr/></p:cxnSp>\
<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id=\"4\" name=\"Embedded Sheet\"/><p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>\
<a:graphic><a:graphicData uri=\"http://schemas.openxmlformats.org/presentationml/2006/ole\">\
<p:oleObj name=\"Workbook\" progId=\"Excel.Sheet.12\"/>\
</a:graphicData></a:graphic></p:graphicFrame>\
<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id=\"5\" name=\"Custom Graphic\"/><p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>\
<a:graphic><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/lockedCanvas\">\
<a:p><a:r><a:t>Node Alpha</a:t></a:r></a:p>\
<a:p><a:r><a:t>Node Beta</a:t></a:r></a:p>\
</a:graphicData></a:graphic></p:graphicFrame>\
</p:spTree></p:cSld></p:sld>"
    );
    let presentation = format!(
        "<?xml version=\"1.0\"?>\
<p:presentation xmlns:p=\"{P}\" xmlns:r=\"{R}\"><p:sldIdLst><p:sldId id=\"256\" r:id=\"rId1\"/></p:sldIdLst></p:presentation>"
    );
    let pres_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/slide\" Target=\"slides/slide1.xml\"/>\
</Relationships>"
    );
    let slide_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/hyperlink\" Target=\"https://example.com/guide\" TargetMode=\"External\"/>\
</Relationships>"
    );
    let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>\
</Types>";
    let root_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"ppt/presentation.xml\"/>\
</Relationships>"
    );
    let deck = zip_of(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("ppt/presentation.xml", presentation.as_bytes()),
        ("ppt/_rels/presentation.xml.rels", pres_rels.as_bytes()),
        ("ppt/slides/slide1.xml", slide.as_bytes()),
        ("ppt/slides/_rels/slide1.xml.rels", slide_rels.as_bytes()),
    ]);
    let StructurePayload::Pptx(pptx) = structure_of("deck.pptx", &deck).payload else {
        panic!("pptx payload expected");
    };
    let shapes = &pptx.slides[0].shapes;
    assert_eq!(shapes.len(), 4);

    // startAt="1" normalizes to None; startAt="3" stays Some(3).
    let paras = &shapes[0].paragraphs;
    assert_eq!(paras[0].list_format, Some("auto_num"));
    assert_eq!(paras[0].start_number, None);
    assert_eq!(paras[1].list_format, Some("auto_num"));
    assert_eq!(paras[1].start_number, Some(3));

    // Adjacent runs with the same target and tooltip join into one PptxLink.
    assert_eq!(paras[2].links.len(), 1);
    assert_eq!(paras[2].links[0].text, "handbook");
    assert_eq!(
        paras[2].links[0].href.as_deref(),
        Some("https://example.com/guide")
    );
    assert_eq!(paras[2].links[0].tooltip.as_deref(), Some("guide"));

    // Plain run, line break, field, and differing tooltip each keep links distinct.
    let separated: Vec<(&str, Option<&str>)> = paras[3]
        .links
        .iter()
        .map(|l| (l.text.as_str(), l.tooltip.as_deref()))
        .collect();
    assert_eq!(
        separated,
        vec![
            ("first", Some("guide")),
            ("second", Some("guide")),
            ("after break", Some("guide")),
            ("after field", Some("guide")),
            ("other tip", Some("other")),
        ]
    );

    // Remaining advertised shape kinds and flattened graphic text.
    assert_eq!(shapes[1].kind, "connector");
    assert_eq!(shapes[1].name.as_deref(), Some("Connector 1"));
    assert_eq!(shapes[2].kind, "ole_object");
    assert_eq!(shapes[2].name.as_deref(), Some("Embedded Sheet"));
    assert_eq!(shapes[3].kind, "graphic");
    assert_eq!(shapes[3].name.as_deref(), Some("Custom Graphic"));
    let graphic_texts: Vec<&str> = shapes[3]
        .paragraphs
        .iter()
        .map(|p| p.text.as_str())
        .collect();
    assert_eq!(graphic_texts, vec!["Node Alpha", "Node Beta"]);
}

/// A single-slide deck whose only shape is a table carrying `rows` (the
/// `<a:tr>` XML), enough to drive the table placement rules through
/// `document_structure`.
fn pptx_table_deck(rows: &str) -> Vec<u8> {
    const P: &str = "http://schemas.openxmlformats.org/presentationml/2006/main";
    const A: &str = "http://schemas.openxmlformats.org/drawingml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    let slide = format!(
        "<?xml version=\"1.0\"?>\
<p:sld xmlns:p=\"{P}\" xmlns:a=\"{A}\" xmlns:r=\"{R}\"><p:cSld><p:spTree>\
<p:nvGrpSpPr/><p:grpSpPr/>\
<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id=\"2\" name=\"Table 1\"/>\
<p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>\
<a:graphic><a:graphicData uri=\"http://schemas.openxmlformats.org/drawingml/2006/table\">\
<a:tbl><a:tblPr/><a:tblGrid><a:gridCol w=\"100\"/><a:gridCol w=\"100\"/><a:gridCol w=\"100\"/></a:tblGrid>\
{rows}</a:tbl></a:graphicData></a:graphic></p:graphicFrame>\
</p:spTree></p:cSld></p:sld>"
    );
    let presentation = format!(
        "<?xml version=\"1.0\"?>\
<p:presentation xmlns:p=\"{P}\" xmlns:r=\"{R}\"><p:sldIdLst><p:sldId id=\"256\" r:id=\"rId1\"/></p:sldIdLst></p:presentation>"
    );
    let presentation_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/slide\" Target=\"slides/slide1.xml\"/>\
</Relationships>"
    );
    let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/ppt/presentation.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml\"/>\
</Types>";
    let root_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
<Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"ppt/presentation.xml\"/>\
</Relationships>"
    );
    zip_of(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("ppt/presentation.xml", presentation.as_bytes()),
        (
            "ppt/_rels/presentation.xml.rels",
            presentation_rels.as_bytes(),
        ),
        ("ppt/slides/slide1.xml", slide.as_bytes()),
    ])
}

/// The one table `pptx_table_deck` carries, read back through the real
/// `document_structure` entry point.
fn pptx_table_of(rows: &str) -> PptxTable {
    let StructurePayload::Pptx(pptx) = structure_of("table.pptx", &pptx_table_deck(rows)).payload
    else {
        panic!("pptx payload expected");
    };
    pptx.slides[0].shapes[0]
        .table
        .clone()
        .expect("the frame carries a table")
}

/// A paired table cell (the raw reader drops self-closing `<a:tc/>` cells):
/// one text run, or a bare paragraph when `text` is empty.
fn pptx_table_cell(attrs: &str, text: &str) -> String {
    let open = if attrs.is_empty() {
        "<a:tc>".to_string()
    } else {
        format!("<a:tc {attrs}>")
    };
    let run = if text.is_empty() {
        String::new()
    } else {
        format!("<a:r><a:t>{text}</a:t></a:r>")
    };
    format!("{open}<a:txBody><a:bodyPr/><a:p>{run}</a:p></a:txBody></a:tc>")
}

/// One table row from its cells.
fn pptx_table_row(cells: &[String]) -> String {
    format!("<a:tr>{}</a:tr>", cells.concat())
}

/// Asserts a table's `cols` and every cell as `(row, col, col_span,
/// row_span, h_merge, v_merge, text)`.
#[track_caller]
fn assert_pptx_table_grid(
    table: &PptxTable,
    cols: usize,
    expected: &[(usize, usize, usize, usize, bool, bool, &str)],
) {
    assert_eq!(table.cols, cols, "cols");
    let grid: Vec<_> = table
        .cells
        .iter()
        .map(|cell| {
            (
                cell.row,
                cell.col,
                cell.col_span,
                cell.row_span,
                cell.h_merge,
                cell.v_merge,
                cell.text.as_str(),
            )
        })
        .collect();
    assert_eq!(grid, expected);
}

#[test]
fn pptx_structure_places_a_horizontal_merge_continuation_inside_its_span() {
    // [gridSpan=2, continuation, normal]: the continuation lands on the
    // slot the span covers, so the cell after it stays at column 2.
    let table = pptx_table_of(&pptx_table_row(&[
        pptx_table_cell("gridSpan=\"2\"", "wide"),
        pptx_table_cell("hMerge=\"1\"", ""),
        pptx_table_cell("", "after"),
    ]));
    assert_pptx_table_grid(
        &table,
        3,
        &[
            (0, 0, 2, 1, false, false, "wide"),
            (0, 1, 1, 1, true, false, ""),
            (0, 2, 1, 1, false, false, "after"),
        ],
    );
}

#[test]
fn pptx_structure_places_consecutive_horizontal_merge_continuations_in_order() {
    // A span of 3 with two continuations, then a second spanning cell and
    // its continuation: every cell takes the next free slot.
    let table = pptx_table_of(&pptx_table_row(&[
        pptx_table_cell("gridSpan=\"3\"", "wide"),
        pptx_table_cell("hMerge=\"1\"", ""),
        pptx_table_cell("hMerge=\"1\"", ""),
        pptx_table_cell("gridSpan=\"2\"", "narrow"),
        pptx_table_cell("hMerge=\"1\"", ""),
    ]));
    assert_pptx_table_grid(
        &table,
        5,
        &[
            (0, 0, 3, 1, false, false, "wide"),
            (0, 1, 1, 1, true, false, ""),
            (0, 2, 1, 1, true, false, ""),
            (0, 3, 2, 1, false, false, "narrow"),
            (0, 4, 1, 1, true, false, ""),
        ],
    );
}

#[test]
fn pptx_structure_places_both_two_dimensional_merge_encodings_on_the_same_slots() {
    // A 2x2 merge in a 3-column table. The continuation row's origin cell
    // carries a redundant gridSpan in PowerPoint's encoding and none in a
    // minimal writer's; both put the row's cells on the same slots.
    for (origin, origin_span) in [("vMerge=\"1\" gridSpan=\"2\"", 2usize), ("vMerge=\"1\"", 1)] {
        let rows = format!(
            "{}{}",
            pptx_table_row(&[
                pptx_table_cell("gridSpan=\"2\" rowSpan=\"2\"", "merge"),
                pptx_table_cell("hMerge=\"1\" rowSpan=\"2\"", ""),
                pptx_table_cell("", "upper right"),
            ]),
            pptx_table_row(&[
                pptx_table_cell(origin, ""),
                pptx_table_cell("hMerge=\"1\" vMerge=\"1\"", ""),
                pptx_table_cell("", "lower right"),
            ]),
        );
        assert_pptx_table_grid(
            &pptx_table_of(&rows),
            3,
            &[
                (0, 0, 2, 2, false, false, "merge"),
                (0, 1, 1, 2, true, false, ""),
                (0, 2, 1, 1, false, false, "upper right"),
                (1, 0, origin_span, 1, false, true, ""),
                (1, 1, 1, 1, true, true, ""),
                (1, 2, 1, 1, false, false, "lower right"),
            ],
        );
    }
}

#[test]
fn pptx_structure_keeps_the_cell_after_an_omitted_continuation_disjoint() {
    // A writer that omits the continuation cell still has its span
    // reserved, so the next cell starts after the covered slots.
    let table = pptx_table_of(&pptx_table_row(&[
        pptx_table_cell("gridSpan=\"2\"", "wide"),
        pptx_table_cell("", "after"),
    ]));
    assert_pptx_table_grid(
        &table,
        3,
        &[
            (0, 0, 2, 1, false, false, "wide"),
            (0, 2, 1, 1, false, false, "after"),
        ],
    );
}

#[test]
fn pptx_structure_keeps_malformed_merge_spans_inside_the_table() {
    // A contradictory gridSpan on a continuation moves nothing, but its
    // declared extent still fits inside cols.
    let table = pptx_table_of(&pptx_table_row(&[
        pptx_table_cell("gridSpan=\"2\"", "wide"),
        pptx_table_cell("hMerge=\"1\" gridSpan=\"5\"", ""),
        pptx_table_cell("", "after"),
    ]));
    assert_pptx_table_grid(
        &table,
        6,
        &[
            (0, 0, 2, 1, false, false, "wide"),
            (0, 1, 5, 1, true, false, ""),
            (0, 2, 1, 1, false, false, "after"),
        ],
    );

    // A leading orphan continuation takes the first slot.
    let table = pptx_table_of(&pptx_table_row(&[
        pptx_table_cell("hMerge=\"1\"", ""),
        pptx_table_cell("", "after"),
    ]));
    assert_pptx_table_grid(
        &table,
        2,
        &[
            (0, 0, 1, 1, true, false, ""),
            (0, 1, 1, 1, false, false, "after"),
        ],
    );

    // A leading orphan continuation with a declared span widens cols and
    // still leaves the next cell at the following slot.
    let table = pptx_table_of(&pptx_table_row(&[
        pptx_table_cell("hMerge=\"1\" gridSpan=\"4\"", ""),
        pptx_table_cell("", "after"),
    ]));
    assert_pptx_table_grid(
        &table,
        4,
        &[
            (0, 0, 4, 1, true, false, ""),
            (0, 1, 1, 1, false, false, "after"),
        ],
    );

    // One continuation more than the span covers: the extra one still
    // takes its own slot and the next cell follows it.
    let table = pptx_table_of(&pptx_table_row(&[
        pptx_table_cell("gridSpan=\"2\"", "wide"),
        pptx_table_cell("hMerge=\"1\"", ""),
        pptx_table_cell("hMerge=\"1\"", ""),
        pptx_table_cell("", "after"),
    ]));
    assert_pptx_table_grid(
        &table,
        4,
        &[
            (0, 0, 2, 1, false, false, "wide"),
            (0, 1, 1, 1, true, false, ""),
            (0, 2, 1, 1, true, false, ""),
            (0, 3, 1, 1, false, false, "after"),
        ],
    );
}

#[test]
fn pptx_structure_reports_an_empty_table_with_zero_columns() {
    let table = pptx_table_of("");
    assert!(table.cells.is_empty());
    assert_eq!((table.rows, table.cols), (0, 0));
}

#[test]
fn pptx_structure_preserves_empty_rows_without_inventing_columns() {
    let merged_row = pptx_table_row(&[
        pptx_table_cell("gridSpan=\"2\"", "wide"),
        pptx_table_cell("hMerge=\"1\"", ""),
        pptx_table_cell("", "after"),
    ]);
    let table = pptx_table_of(&format!("<a:tr></a:tr>{merged_row}<a:tr></a:tr>"));

    assert_eq!(table.rows, 3);
    assert_pptx_table_grid(
        &table,
        3,
        &[
            (1, 0, 2, 1, false, false, "wide"),
            (1, 1, 1, 1, true, false, ""),
            (1, 2, 1, 1, false, false, "after"),
        ],
    );
}

#[test]
fn pptx_structure_clamps_hostile_table_spans_to_max_grid_span() {
    let deck = pptx_table_deck(
        "<a:tr>\
<a:tc gridSpan=\"4294967295\" rowSpan=\"4294967295\">\
<a:txBody><a:bodyPr/><a:p><a:r><a:t>hostile</a:t></a:r></a:p></a:txBody></a:tc>\
<a:tc><a:txBody><a:bodyPr/><a:p><a:r><a:t>after</a:t></a:r></a:p></a:txBody></a:tc>\
</a:tr>\
<a:tr>\
<a:tc><a:txBody><a:bodyPr/><a:p><a:r><a:t>next row</a:t></a:r></a:p></a:txBody></a:tc>\
</a:tr>",
    );
    let StructurePayload::Pptx(pptx) = structure_of("hostile-span.pptx", &deck).payload else {
        panic!("pptx payload expected");
    };
    let table = pptx.slides[0].shapes[0]
        .table
        .as_ref()
        .expect("the frame carries a table");
    let max_span = super::super::types::MAX_GRID_SPAN as usize;
    assert_eq!(max_span, 1_000);
    assert_eq!((table.rows, table.cols), (2, max_span + 1));
    assert_eq!(table.cells.len(), 3);
    assert_eq!(
        (
            table.cells[0].row,
            table.cells[0].col,
            table.cells[0].row_span,
            table.cells[0].col_span,
            table.cells[0].text.as_str()
        ),
        (0, 0, max_span, max_span, "hostile")
    );
    assert_eq!(
        (
            table.cells[1].row,
            table.cells[1].col,
            table.cells[1].row_span,
            table.cells[1].col_span,
            table.cells[1].text.as_str()
        ),
        (0, max_span, 1, 1, "after")
    );
    assert_eq!(
        (
            table.cells[2].row,
            table.cells[2].col,
            table.cells[2].row_span,
            table.cells[2].col_span,
            table.cells[2].text.as_str()
        ),
        (1, 0, 1, 1, "next row")
    );
    assert!(!pptx.entries_truncated);
    assert!(!pptx.text_truncated);
}

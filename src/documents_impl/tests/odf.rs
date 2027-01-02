//! The ODF structure reader: the three payload shapes, the format/body
//! mismatch, the XML safety bounds, the manifest laws, and the repeat and
//! space-run budget arithmetic.

use super::*;
use crate::documents_impl::odf::{
    MAX_XML_EVENTS, structure_odf_with_budget, xml_attribute_decodes,
};
use crate::documents_impl::xml::entity_resolutions;

const ODT_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
const TEXT_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";
const TABLE_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";
const DRAW_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";
const SVG_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0";
const PRESENTATION_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:presentation:1.0";

fn odf_content(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
         <office:document-content xmlns:office=\"{ODT_NS}\" xmlns:text=\"{TEXT_NS}\" \
         xmlns:table=\"{TABLE_NS}\" xmlns:draw=\"{DRAW_NS}\" xmlns:xlink=\"{XLINK_NS}\" \
         xmlns:svg=\"{SVG_NS}\" xmlns:presentation=\"{PRESENTATION_NS}\">\
         <office:body>{body}</office:body></office:document-content>"
    )
}

fn odf_package(mimetype: &str, content: &str) -> Vec<u8> {
    zip_of(&[
        ("mimetype", mimetype.as_bytes()),
        ("content.xml", content.as_bytes()),
    ])
}

pub(super) fn structure_odt_fixture() -> Vec<u8> {
    odf_package(
        "application/vnd.oasis.opendocument.text",
        &odf_content(
            "<office:text>\
             <text:h text:outline-level=\"1\" text:style-name=\"Heading_20_1\">Structure Report</text:h>\
             <text:p>Alpha<text:s text:c=\"3\"/><text:span>Beta</text:span><text:tab/>Gamma<text:line-break/>Delta</text:p>\
             <text:p>See the <text:a xlink:href=\"https://handbook.example.com/torque\" \
             xlink:title=\"the guide\">handbook</text:a> for details.</text:p>\
             <text:list><text:list-item><text:p>first</text:p></text:list-item>\
             <text:list-item><text:p>second</text:p><text:list><text:list-item>\
             <text:p>nested</text:p></text:list-item></text:list></text:list-item></text:list>\
             <text:p>Note<text:note text:note-class=\"footnote\"><text:note-citation>1</text:note-citation>\
             <text:note-body><text:p>the footnote</text:p></text:note-body></text:note> text\
             <text:note text:note-class=\"endnote\"><text:note-citation>2</text:note-citation>\
             <text:note-body><text:p>the endnote</text:p></text:note-body></text:note></text:p>\
             <text:p>Annotated<office:annotation><text:p>the comment</text:p></office:annotation></text:p>\
             <draw:frame draw:name=\"Chart 1\"><svg:title>torque chart</svg:title>\
             <draw:image xlink:href=\"Pictures/chart.png\"/></draw:frame>\
             <draw:frame draw:name=\"Chart 2\"><svg:title/><svg:desc>fallback alt</svg:desc>\
             <draw:image xlink:href=\"Pictures/chart2.png\"/></draw:frame>\
             <table:table table:name=\"units\"><table:table-header-rows><table:table-row>\
             <table:table-cell office:value-type=\"string\"><text:p>Unit</text:p></table:table-cell>\
             <table:table-cell office:value-type=\"string\"><text:p>Status</text:p></table:table-cell>\
             </table:table-row></table:table-header-rows>\
             <table:table-row>\
             <table:table-cell office:value-type=\"string\"><text:p>T-101</text:p></table:table-cell>\
             <table:table-cell office:value-type=\"string\"><text:p>healthy</text:p></table:table-cell>\
             </table:table-row></table:table>\
             </office:text>",
        ),
    )
}

pub(super) fn structure_ods_fixture() -> Vec<u8> {
    odf_package(
        "application/vnd.oasis.opendocument.spreadsheet",
        &odf_content(
            "<office:spreadsheet>\
             <table:table table:name=\"units\">\
             <table:table-header-rows><table:table-row>\
             <table:table-cell office:value-type=\"string\"><text:p>Unit</text:p></table:table-cell>\
             <table:table-cell office:value-type=\"string\"><text:p>Reading</text:p></table:table-cell>\
             </table:table-row></table:table-header-rows>\
             <table:table-row>\
             <table:table-cell office:value-type=\"string\"><text:p>T-101</text:p></table:table-cell>\
             <table:table-cell office:value-type=\"float\" office:value=\"12.5\"><text:p>12.5</text:p></table:table-cell>\
             </table:table-row>\
             <table:table-row>\
             <table:table-cell office:value-type=\"boolean\" office:boolean-value=\"true\"><text:p>TRUE</text:p></table:table-cell>\
             <table:table-cell office:value-type=\"date\" office:date-value=\"2026-01-02\"><text:p>2026-01-02</text:p></table:table-cell>\
             </table:table-row>\
             <table:table-row>\
             <table:table-cell table:formula=\"of:=SUM([.B2:.B2])\" office:value-type=\"float\" office:value=\"12.5\"><text:p>12.5</text:p></table:table-cell>\
             <table:table-cell table:number-columns-spanned=\"2\" office:value-type=\"string\"><text:p><text:span>sp</text:span>an<text:tab/>col<text:line-break/>next</text:p></table:table-cell>\
             <table:covered-table-cell/>\
             </table:table-row>\
             <table:table-row><table:table-cell/><table:table-cell table:number-columns-repeated=\"16383\"/></table:table-row>\
             <table:table-row table:number-rows-repeated=\"1048576\"/>\
             </table:table>\
             </office:spreadsheet>",
        ),
    )
}

pub(super) fn structure_odp_fixture() -> Vec<u8> {
    odf_package(
        "application/vnd.oasis.opendocument.presentation",
        &odf_content(
            "<office:presentation>\
             <draw:page draw:name=\"Intro\">\
             <draw:frame><draw:text-box><text:p>Program Review</text:p></draw:text-box></draw:frame>\
             <draw:frame><draw:text-box><text:p>first point</text:p><text:p>second point</text:p>\
             </draw:text-box></draw:frame>\
             <presentation:notes><draw:page><draw:frame><draw:text-box>\
             <text:p>speaker cue</text:p></draw:text-box></draw:frame></draw:page></presentation:notes>\
             <office:annotation><text:p>slide comment</text:p></office:annotation>\
             </draw:page>\
             <draw:page draw:name=\"Closing\"><draw:frame><draw:text-box>\
             <text:p>Closing</text:p></draw:text-box></draw:frame></draw:page>\
             </office:presentation>",
        ),
    )
}

#[test]
fn the_odt_structure_payload_is_pinned() {
    let report = structure_of("report.odt", &structure_odt_fixture());
    assert_eq!(report.format, "odt");
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert!(!odt.entries_truncated);
    assert!(!odt.text_truncated);
    assert!(odt.unreadable_parts.is_empty());

    let blocks = &odt.blocks;
    assert_eq!(blocks[0].kind, "heading");
    assert_eq!(blocks[0].text, "Structure Report");
    assert_eq!(blocks[0].level, Some(1));
    assert_eq!(blocks[0].style_name.as_deref(), Some("Heading_20_1"));

    // The space run is expanded and styled spans, tabs, and line breaks are
    // preserved; the link carries its target and title while its text stays
    // part of the paragraph's prose.
    assert_eq!(blocks[1].kind, "paragraph");
    assert_eq!(blocks[1].text, "Alpha   Beta\tGamma\nDelta");
    assert_eq!(blocks[2].text, "See the handbook for details.");
    assert_eq!(blocks[2].links.len(), 1);
    assert_eq!(blocks[2].links[0].text, "handbook");
    assert_eq!(
        blocks[2].links[0].href.as_deref(),
        Some("https://handbook.example.com/torque")
    );
    assert_eq!(blocks[2].links[0].title.as_deref(), Some("the guide"));

    // Lists: list containers and their direct items share the 0-based nesting
    // depth (0 for top-level, 1 for nested).
    let kinds: Vec<(&str, Option<u32>, &str)> = blocks
        .iter()
        .map(|block| (block.kind, block.level, block.text.as_str()))
        .collect();
    assert!(
        kinds.contains(&("list", Some(0), "")),
        "the list container: {kinds:?}"
    );
    assert!(
        kinds.contains(&("list_item", Some(0), "first")),
        "{kinds:?}"
    );
    assert!(
        kinds.contains(&("list_item", Some(0), "second")),
        "{kinds:?}"
    );
    assert!(kinds.contains(&("list", Some(1), "")), "{kinds:?}");
    assert!(
        kinds.contains(&("list_item", Some(1), "nested")),
        "{kinds:?}"
    );
    // Notes: the citation stays in the prose, the bodies land in their lists.
    let note_block = blocks
        .iter()
        .find(|block| block.kind == "paragraph" && block.text.starts_with("Note"))
        .expect("the note paragraph");
    assert!(note_block.text.contains('1'), "{}", note_block.text);
    assert_eq!(odt.footnotes.len(), 1);
    assert_eq!(odt.footnotes[0].text, "the footnote");
    assert_eq!(odt.endnotes.len(), 1);
    assert_eq!(odt.endnotes[0].text, "the endnote");
    assert_eq!(odt.comments.len(), 1);
    assert_eq!(odt.comments[0].text, "the comment");

    // The frame: text-box prose plus metadata-only image.
    let frame = blocks
        .iter()
        .find(|block| block.kind == "frame")
        .expect("the frame");
    assert_eq!(frame.images.len(), 1);
    assert_eq!(frame.images[0].href.as_deref(), Some("Pictures/chart.png"));
    assert_eq!(frame.images[0].name.as_deref(), Some("Chart 1"));
    assert_eq!(frame.images[0].alt_text.as_deref(), Some("torque chart"));
    // A declared-but-empty svg:title falls through to the description.
    let fallback_frame = blocks
        .iter()
        .filter(|block| block.kind == "frame")
        .find(|block| {
            block
                .images
                .iter()
                .any(|image| image.href.as_deref() == Some("Pictures/chart2.png"))
        })
        .expect("the second frame");
    assert_eq!(fallback_frame.images[0].name.as_deref(), Some("Chart 2"));
    assert_eq!(
        fallback_frame.images[0].alt_text.as_deref(),
        Some("fallback alt")
    );

    // The table block: grid header and cells.
    let table = blocks
        .iter()
        .find_map(|block| block.table.as_ref())
        .expect("the table block");
    assert_eq!(table.name.as_deref(), Some("units"));
    assert_eq!(table.header_rows, 1);
    assert_eq!((table.rows, table.cols), (2, 2));
    assert_eq!(table.cells.len(), 4);
    assert_eq!((table.cells[0].row, table.cells[0].col), (0, 0));
    assert_eq!(table.cells[0].value, OdfScalar::Text("Unit".to_string()));
    assert_eq!(table.cells[3].text, "healthy");
}

#[test]
fn the_ods_structure_payload_is_pinned() {
    let report = structure_of("units.ods", &structure_ods_fixture());
    assert_eq!(report.format, "ods");
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    assert!(!ods.entries_truncated);
    assert!(!ods.text_truncated);
    assert_eq!(ods.sheets.len(), 1);
    let sheet = &ods.sheets[0];
    assert_eq!(sheet.name.as_deref(), Some("units"));
    assert_eq!(sheet.header_rows, 1);
    // The trailing 1,048,576-row and 16,383-cell empty filler repeats never
    // grow the extent; the header row plus three populated rows remain.
    assert_eq!((sheet.rows, sheet.cols), (4, 3));

    let cells = &sheet.cells;
    assert_eq!(cells.len(), 9);
    assert_eq!(cells[0].text, "Unit");
    assert_eq!(cells[1].text, "Reading");
    assert_eq!(cells[2].text, "T-101");
    assert_eq!(cells[2].value, OdfScalar::Text("T-101".to_string()));
    assert_eq!(cells[3].value, OdfScalar::Number(12.5));
    assert_eq!(cells[4].value, OdfScalar::Bool(true));
    assert_eq!(cells[5].value, OdfScalar::Text("2026-01-02".to_string()));
    // The formula and the spanning cell, with its covered continuation.
    let formula = cells
        .iter()
        .find(|cell| cell.formula.is_some())
        .expect("the formula cell");
    assert_eq!(formula.formula.as_deref(), Some("of:=SUM([.B2:.B2])"));
    let spanning = cells
        .iter()
        .find(|cell| cell.col_span == 2)
        .expect("the spanning cell");
    assert_eq!((spanning.row, spanning.col), (3, 1));
    assert_eq!(spanning.text, "span\tcol\nnext");
    assert_eq!(
        spanning.value,
        OdfScalar::Text("span\tcol\nnext".to_string())
    );
    assert!(
        cells
            .iter()
            .any(|cell| cell.covered && cell.row == 3 && cell.col == 2)
    );
}

#[test]
fn the_odp_structure_payload_is_pinned() {
    let report = structure_of("deck.odp", &structure_odp_fixture());
    assert_eq!(report.format, "odp");
    let StructurePayload::Odp(odp) = report.payload else {
        panic!("odp payload expected");
    };
    assert!(!odp.entries_truncated);
    assert!(!odp.text_truncated);
    assert_eq!(odp.slides.len(), 2);
    let intro = &odp.slides[0];
    assert_eq!(intro.index, 0);
    assert_eq!(intro.name.as_deref(), Some("Intro"));
    assert_eq!(intro.blocks.len(), 2);
    assert_eq!(intro.blocks[0].kind, "frame");
    assert_eq!(intro.blocks[0].text, "Program Review");
    assert_eq!(intro.blocks[1].text, "first point\nsecond point");
    assert_eq!(intro.notes.len(), 1);
    assert_eq!(intro.notes[0].text, "speaker cue");
    assert_eq!(intro.comments.len(), 1);
    assert_eq!(intro.comments[0].text, "slide comment");
    assert_eq!(odp.slides[1].name.as_deref(), Some("Closing"));
}

#[test]
fn the_odf_capability_is_auto_only() {
    for (name, bytes) in [
        ("odt", structure_odt_fixture()),
        ("ods", structure_ods_fixture()),
        ("odp", structure_odp_fixture()),
    ] {
        let oxide_err = document_structure(
            bytes.clone(),
            Some("document"),
            Some(name),
            Backend::Oxide,
            &StructureOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(
                oxide_err,
                DocumentError::UnsupportedBackend {
                    format,
                    backend: "oxide",
                } if format == name
            ),
            "{name} x oxide: {oxide_err}"
        );
        let anydoc_err = document_structure(
            bytes.clone(),
            Some("document"),
            Some(name),
            Backend::Anydoc,
            &StructureOptions::default(),
        )
        .unwrap_err();
        let DocumentError::Convert(message) = anydoc_err else {
            panic!("{name} x anydoc: expected Convert capability refusal, got {anydoc_err:?}");
        };
        assert!(
            message.contains(&format!(
                "backend \"anydoc\" cannot serve document_structure for {name}"
            )),
            "{message}"
        );
        assert!(message.contains("use backend='auto' here"), "{message}");
        let report = document_structure(
            bytes,
            Some("document"),
            Some(name),
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap();
        assert_eq!(report.format, name);
    }
}

#[test]
fn the_odf_body_must_match_the_resolved_format() {
    let err = document_structure(
        structure_ods_fixture(),
        Some("units.ods"),
        Some("odt"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    let message = err.to_string();
    assert!(
        message.contains("carries an office:spreadsheet body"),
        "{message}"
    );
    assert!(message.contains("resolved format is odt"), "{message}");

    let err = document_structure(
        structure_odt_fixture(),
        Some("report.odt"),
        Some("odp"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("carries an office:text body"),
        "{err}"
    );
}

#[test]
fn the_odf_reader_requires_content_xml() {
    let package = zip_of(&[(
        "mimetype",
        b"application/vnd.oasis.opendocument.text".as_slice(),
    )]);
    let err = document_structure(
        package,
        Some("empty.odt"),
        Some("odt"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("carries no content.xml part"),
        "{err}"
    );
}

fn structured_content(content: &str) -> Vec<u8> {
    zip_of(&[("content.xml", content.as_bytes())])
}

fn odt_error(content: &str) -> DocumentError {
    document_structure(
        structured_content(content),
        Some("doc.odt"),
        Some("odt"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err()
}

#[test]
fn the_odf_reader_refuses_unsafe_xml() {
    let dtd = odt_error(
        "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY x \"boom\">]>\
         <office:document-content xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\">\
         <office:body><office:text/></office:body></office:document-content>",
    );
    assert!(
        dtd.to_string().contains("document type definition"),
        "{dtd}"
    );

    let entity = odt_error(
        "<?xml version=\"1.0\"?>\
         <office:document-content xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" \
         xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\">\
         <office:body><office:text><text:p>&custom;</text:p></office:text></office:body>\
         </office:document-content>",
    );
    assert!(
        entity.to_string().contains("only a DTD could resolve"),
        "{entity}"
    );

    for reference in ["&#xFFFE;", "&#xFFFF;"] {
        let illegal = odt_error(&format!(
            "<?xml version=\"1.0\"?>\
             <office:document-content xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" \
             xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\">\
             <office:body><office:text><text:p>{reference}</text:p></office:text></office:body>\
             </office:document-content>"
        ));
        assert!(
            illegal
                .to_string()
                .contains("did not parse: invalid character reference"),
            "{reference} should report a malformed reference: {illegal}"
        );
        assert!(
            !illegal.to_string().contains("only a DTD could resolve"),
            "{reference} was misreported as a DTD entity: {illegal}"
        );
    }

    // 257 nested inline containers: one past the depth cap.
    let mut content = String::from(
        "<?xml version=\"1.0\"?>\
         <office:document-content xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" \
         xmlns:text=\"urn:oasis:names:tc:opendocument:xmlns:text:1.0\">\
         <office:body><office:text><text:p>",
    );
    content.push_str(&"<text:span>".repeat(257));
    content.push_str("deep");
    content.push_str(&"</text:span>".repeat(257));
    content.push_str("</text:p></office:text></office:body></office:document-content>");
    let depth = odt_error(&content);
    assert!(
        depth.to_string().contains("deeper than 256 levels"),
        "{depth}"
    );

    // One event past the 2,000,000-event cap: the walk stops rather than
    // scanning an unbounded part.
    let mut content = String::from(
        "<?xml version=\"1.0\"?>\
         <office:document-content xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\">\
         <office:body><office:text>",
    );
    content.push_str(&"<i/>".repeat(MAX_XML_EVENTS + 1));
    content.push_str("</office:text></office:body></office:document-content>");
    let events = {
        let package = zip_container(&[("content.xml", 0, content.as_bytes(), None)]);
        document_structure(
            package,
            Some("events.odt"),
            Some("odt"),
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap_err()
    };
    assert!(
        events.to_string().contains("more than 2000000 XML events"),
        "{events}"
    );
}

#[test]
fn the_odf_space_run_is_bounded_by_the_text_budget() {
    let content = odf_content(
        "<office:text><text:p>abc<text:s text:c=\"1000000\"/>def</text:p>\
         <text:p>later</text:p></office:text>",
    );
    let package = structured_content(&content);
    let payload = structure_odf_with_budget(
        &package,
        Kind::Odt,
        None,
        StructureBudget::with_ceilings(usize::MAX, 64),
    )
    .unwrap();
    let StructurePayload::Odt(odt) = payload else {
        panic!("odt payload expected");
    };
    assert!(
        odt.blocks.is_empty(),
        "the oversized paragraph is omitted whole: {} blocks",
        odt.blocks.len()
    );
    assert!(odt.entries_truncated);
    assert!(odt.text_truncated);
}

#[test]
fn the_ods_repeated_nonempty_cells_expand_through_the_budget() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"units\"><table:table-row>\
         <table:table-cell table:number-columns-repeated=\"10\" office:value-type=\"string\">\
         <text:p>x</text:p></table:table-cell></table:table-row></table:table>\
         </office:spreadsheet>",
    );
    let package = structured_content(&content);
    let payload = structure_odf_with_budget(
        &package,
        Kind::Ods,
        None,
        StructureBudget::with_ceilings(3, 1024),
    )
    .unwrap();
    let StructurePayload::Ods(ods) = payload else {
        panic!("ods payload expected");
    };
    assert_eq!(ods.sheets.len(), 1);
    let sheet = &ods.sheets[0];
    // One entry for the sheet, then two of the ten cells.
    assert_eq!(sheet.cells.len(), 2);
    assert_eq!((sheet.rows, sheet.cols), (1, 2));
    assert!(ods.entries_truncated);
}

#[test]
fn the_ods_cell_cap_truncates_the_value_not_the_prose() {
    let report = document_structure(
        structure_ods_fixture(),
        Some("units.ods"),
        Some("ods"),
        Backend::Auto,
        &StructureOptions::default().with_max_cell_chars(2),
    )
    .unwrap();
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    let cell = ods.sheets[0]
        .cells
        .iter()
        .find(|cell| cell.text == "T-101")
        .expect("the string cell");
    assert_eq!(cell.value, OdfScalar::Text("T-".to_string()));
    assert!(cell.value_truncated);
    assert_eq!(cell.text, "T-101", "cell prose is never chopped");
    assert!(ods.text_truncated);
    assert!(!ods.entries_truncated, "a capped value omits no entry");
    let formula = ods.sheets[0]
        .cells
        .iter()
        .find(|cell| cell.formula.is_some())
        .expect("the formula cell");
    assert_eq!(formula.formula.as_deref(), Some("of"));
    assert!(formula.formula_truncated);

    for (name, bytes) in [
        ("odt", structure_odt_fixture()),
        ("odp", structure_odp_fixture()),
    ] {
        let err = document_structure(
            bytes,
            Some("document"),
            Some(name),
            Backend::Auto,
            &StructureOptions::default().with_max_cell_chars(8),
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("max_cell_chars serves xlsx and ods only"),
            "{name}: {err}"
        );
    }
}

#[test]
fn ods_scalars_preserve_empty_strings_and_do_not_invent_booleans() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"units\"><table:table-row>\
         <table:table-cell office:value-type=\"boolean\" office:boolean-value=\"maybe\">\
         <text:p>invalid</text:p></table:table-cell>\
         <table:table-cell office:value-type=\"string\" office:string-value=\"\" \
         table:formula='of:=\"\"'><text:p/></table:table-cell>\
         </table:table-row></table:table></office:spreadsheet>",
    );
    let report = structure_of(
        "values.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    let cells = &ods.sheets[0].cells;
    assert_eq!(cells.len(), 2);
    assert_eq!(cells[0].value, OdfScalar::Empty);
    assert_eq!(cells[1].value, OdfScalar::Text(String::new()));
    assert_eq!(cells[1].formula.as_deref(), Some("of:=\"\""));
}

#[test]
fn the_odf_manifest_encryption_fails_closed() {
    let content = odf_content("<office:text><text:p>secret</text:p></office:text>");
    let manifest = "<?xml version=\"1.0\"?>\
        <manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\">\
        <manifest:file-entry manifest:full-path=\"content.xml\" manifest:media-type=\"text/xml\">\
        <manifest:encryption-data/></manifest:file-entry></manifest:manifest>";
    let package = zip_of(&[
        (
            "mimetype",
            b"application/vnd.oasis.opendocument.text".as_slice(),
        ),
        ("content.xml", content.as_bytes()),
        ("META-INF/manifest.xml", manifest.as_bytes()),
    ]);
    let err = document_structure(
        package,
        Some("secret.odt"),
        Some("odt"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("manifest:encryption-data"),
        "{err}"
    );

    // Even a malformed attribute on the declaration cannot downgrade the
    // encryption signal to an unreadable-manifest diagnostic.
    let manifest = manifest.replace(
        "<manifest:encryption-data/>",
        "<manifest:encryption-data bad=\"&#1;\"/>",
    );
    let package = zip_of(&[
        ("content.xml", content.as_bytes()),
        ("META-INF/manifest.xml", manifest.as_bytes()),
    ]);
    let err = document_structure(
        package,
        Some("secret.odt"),
        Some("odt"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("manifest:encryption-data"),
        "{err}"
    );

    let raw_control_manifest = manifest.replace("bad=\"&#1;\"", "bad=\"\u{1}\"");
    let package = zip_of(&[
        ("content.xml", content.as_bytes()),
        ("META-INF/manifest.xml", raw_control_manifest.as_bytes()),
    ]);
    let err = document_structure(
        package,
        Some("secret.odt"),
        Some("odt"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("manifest:encryption-data"),
        "raw malformed attributes must not downgrade encryption to a manifest loss: {err}"
    );
}

#[test]
fn an_over_cap_manifest_is_recorded_without_inspecting_declarations() {
    let content = odf_content("<office:text><text:p>plaintext</text:p></office:text>");
    let padding = " ".repeat(2 * 1024 * 1024 + 128);
    let manifest = format!(
        "<?xml version=\"1.0\"?>\
         <manifest:manifest xmlns:manifest=\"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0\">\
         {padding}\
         <manifest:file-entry manifest:full-path=\"content.xml\" manifest:media-type=\"text/xml\">\
         <manifest:encryption-data/></manifest:file-entry></manifest:manifest>"
    );
    let package = zip_container(&[
        (
            "mimetype",
            0,
            b"application/vnd.oasis.opendocument.text".as_slice(),
            None,
        ),
        ("content.xml", 8, content.as_bytes(), None),
        ("META-INF/manifest.xml", 8, manifest.as_bytes(), None),
    ]);
    let report = structure_of("large-manifest.odt", &package);
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.blocks.len(), 1);
    assert_eq!(odt.blocks[0].text, "plaintext");
    assert_eq!(odt.unreadable_parts.len(), 1);
    assert!(
        odt.unreadable_parts[0].contains("2 MiB manifest ceiling"),
        "{:?}",
        odt.unreadable_parts
    );
}

#[test]
fn a_corrupt_manifest_is_reported_only_when_the_content_parses() {
    let content = odf_content("<office:text><text:p>plain</text:p></office:text>");
    let package = zip_of(&[
        (
            "mimetype",
            b"application/vnd.oasis.opendocument.text".as_slice(),
        ),
        ("content.xml", content.as_bytes()),
        ("META-INF/manifest.xml", b"<manifest:manifest".as_slice()),
    ]);
    let report = document_structure(
        package,
        Some("plain.odt"),
        Some("odt"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.blocks[0].text, "plain");
    assert_eq!(odt.unreadable_parts.len(), 1);
    assert!(odt.unreadable_parts[0].starts_with("META-INF/manifest.xml:"));

    // A corrupt content part refuses: the manifest loss is never reported for
    // a document the reader could not serve.
    let package = zip_of(&[
        (
            "mimetype",
            b"application/vnd.oasis.opendocument.text".as_slice(),
        ),
        ("content.xml", b"<office:document-content".as_slice()),
        ("META-INF/manifest.xml", b"<manifest:manifest".as_slice()),
    ]);
    let err = document_structure(
        package,
        Some("broken.odt"),
        Some("odt"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("did not parse"), "{err}");
}

#[test]
fn the_odf_ceiling_and_audit_bind_the_leg() {
    let package = structure_odt_fixture();
    let err = document_structure(
        package.clone(),
        Some("report.odt"),
        Some("odt"),
        Backend::Auto,
        &StructureOptions::default().with_max_bytes(package.len() - 1),
    )
    .unwrap_err();
    assert!(err.to_string().contains("input ceiling"), "{err}");
    // A zip bomb dies in the audit before the reader extracts anything.
    let bomb = zip_container(&[("content.xml", 8, b"x", Some(600 * 1024 * 1024))]);
    let err = document_structure(
        bomb,
        Some("bomb.odt"),
        Some("odt"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("odf: decompression limit exceeded"),
        "{err}"
    );
}

#[test]
fn the_odf_frame_text_overflow_omits_the_block() {
    let content = odf_content(
        "<office:text><draw:frame><draw:text-box><text:p>abcdefghijkl</text:p>\
         </draw:text-box></draw:frame></office:text>",
    );
    let package = structured_content(&content);
    let payload = structure_odf_with_budget(
        &package,
        Kind::Odt,
        None,
        StructureBudget::with_ceilings(usize::MAX, 8),
    )
    .unwrap();
    let StructurePayload::Odt(odt) = payload else {
        panic!("odt payload expected");
    };
    assert!(
        odt.blocks.is_empty(),
        "the frame's prose did not fit, so the block is omitted whole"
    );
    assert!(odt.entries_truncated);
    assert!(odt.text_truncated);
}

#[test]
fn the_ods_cell_text_ignores_formatting_indentation() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"units\">\n\
         <table:table-row>\n\
         <table:table-cell office:value-type=\"string\">\n\
         <text:p>T-101</text:p>\n\
         </table:table-cell>\n\
         </table:table-row>\n\
         </table:table></office:spreadsheet>",
    );
    let report = document_structure(
        structured_content(&content),
        Some("units.ods"),
        Some("ods"),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    assert_eq!(ods.sheets[0].cells[0].text, "T-101");
}

#[test]
fn odt_annotations_in_table_cells_are_preserved() {
    let content = odf_content(
        "<office:text><table:table table:name=\"units\"><table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>cell<office:annotation>\
         <text:p>cell comment</text:p></office:annotation></text:p></table:table-cell>\
         </table:table-row></table:table></office:text>",
    );
    let report = structure_of(
        "comments.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &content),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.comments.len(), 1);
    assert_eq!(odt.comments[0].text, "cell comment");
}

#[test]
fn ods_cell_text_preserves_leading_empty_paragraphs() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"units\"><table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p/><text:p>value</text:p>\
         </table:table-cell></table:table-row></table:table></office:spreadsheet>",
    );
    let report = structure_of(
        "paragraphs.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    assert_eq!(ods.sheets[0].cells[0].text, "\nvalue");
}

#[test]
fn odp_frames_preserve_tables() {
    let content = odf_content(
        "<office:presentation><draw:page><draw:frame>\
         <table:table table:name=\"units\"><table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>cell</text:p></table:table-cell>\
         </table:table-row></table:table></draw:frame></draw:page></office:presentation>",
    );
    let report = structure_of(
        "table.odp",
        &odf_package("application/vnd.oasis.opendocument.presentation", &content),
    );
    let StructurePayload::Odp(odp) = report.payload else {
        panic!("odp payload expected");
    };
    let kinds: Vec<&str> = odp.slides[0]
        .blocks
        .iter()
        .map(|block| block.kind)
        .collect();
    assert_eq!(
        kinds,
        ["frame", "table"],
        "nested table must follow its owning frame in document preorder"
    );
    let table = odp.slides[0].blocks[1]
        .table
        .as_ref()
        .expect("the frame's table");
    assert_eq!(table.name.as_deref(), Some("units"));
    assert_eq!(table.cells[0].text, "cell");
}

#[test]
fn empty_spanned_cells_are_structural() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"units\"><table:table-row>\
         <table:table-cell table:number-columns-spanned=\"2\"/>\
         <table:covered-table-cell/></table:table-row></table:table></office:spreadsheet>",
    );
    let report = structure_of(
        "span.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    let sheet = &ods.sheets[0];
    assert_eq!((sheet.rows, sheet.cols), (1, 2));
    assert_eq!(sheet.cells.len(), 2);
    assert_eq!(sheet.cells[0].col_span, 2);
    assert!(!sheet.cells[0].covered);
    assert!(sheet.cells[1].covered);
}

#[test]
fn odt_indexes_preserve_their_blocks() {
    let content = odf_content(
        "<office:text><text:table-of-content><text:index-body>\
         <text:p>Stored entry</text:p></text:index-body></text:table-of-content></office:text>",
    );
    let report = structure_of(
        "index.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &content),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.blocks.len(), 1);
    assert_eq!(odt.blocks[0].text, "Stored entry");
}

#[test]
fn inline_frames_preserve_image_metadata() {
    let content = odf_content(
        "<office:text><text:p>before<draw:frame draw:name=\"Chart\">\
         <svg:title>chart alt</svg:title><draw:image xlink:href=\"Pictures/chart.png\"/>\
         </draw:frame>after</text:p></office:text>",
    );
    let report = structure_of(
        "inline.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &content),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    let kinds: Vec<&str> = odt.blocks.iter().map(|block| block.kind).collect();
    assert_eq!(
        kinds,
        ["paragraph", "frame"],
        "inline frame must follow its owning paragraph in document preorder"
    );
    assert_eq!(odt.blocks[0].text, "beforeafter");
    let frame = &odt.blocks[1];
    assert_eq!(frame.images[0].name.as_deref(), Some("Chart"));
    assert_eq!(frame.images[0].alt_text.as_deref(), Some("chart alt"));
    assert_eq!(frame.images[0].href.as_deref(), Some("Pictures/chart.png"));
}

#[test]
fn odp_text_bearing_shapes_preserve_paragraphs() {
    let content = odf_content(
        "<office:presentation><draw:page>\
         <draw:custom-shape><text:p>direct shape</text:p></draw:custom-shape>\
         <draw:g><draw:rect><text:p>grouped shape</text:p></draw:rect></draw:g>\
         </draw:page></office:presentation>",
    );
    let report = structure_of(
        "shapes.odp",
        &odf_package("application/vnd.oasis.opendocument.presentation", &content),
    );
    let StructurePayload::Odp(odp) = report.payload else {
        panic!("odp payload expected");
    };
    let entries: Vec<(&str, &str)> = odp.slides[0]
        .blocks
        .iter()
        .map(|block| (block.kind, block.text.as_str()))
        .collect();
    assert_eq!(
        entries,
        [
            ("paragraph", "direct shape"),
            ("group", ""),
            ("paragraph", "grouped shape"),
        ]
    );
}

#[test]
fn empty_odf_bodies_produce_empty_payloads() {
    for (name, mimetype, body) in [
        ("odt", "application/vnd.oasis.opendocument.text", "text"),
        (
            "ods",
            "application/vnd.oasis.opendocument.spreadsheet",
            "spreadsheet",
        ),
        (
            "odp",
            "application/vnd.oasis.opendocument.presentation",
            "presentation",
        ),
    ] {
        let content = odf_content(&format!("<office:{body}/>"));
        let report = structure_of(&format!("empty.{name}"), &odf_package(mimetype, &content));
        match (name, report.payload) {
            ("odt", StructurePayload::Odt(payload)) => assert!(payload.blocks.is_empty()),
            ("ods", StructurePayload::Ods(payload)) => assert!(payload.sheets.is_empty()),
            ("odp", StructurePayload::Odp(payload)) => assert!(payload.slides.is_empty()),
            (name, payload) => panic!("{name}: unexpected payload {payload:?}"),
        }
    }
}

#[test]
fn odp_text_boxes_preserve_list_item_text() {
    let content = odf_content(
        "<office:presentation><draw:page><draw:frame><draw:text-box>\
         <text:list><text:list-item><text:p>first</text:p></text:list-item>\
         <text:list-item><text:p>second</text:p></text:list-item></text:list>\
         </draw:text-box></draw:frame></draw:page></office:presentation>",
    );
    let report = structure_of(
        "list.odp",
        &odf_package("application/vnd.oasis.opendocument.presentation", &content),
    );
    let StructurePayload::Odp(odp) = report.payload else {
        panic!("odp payload expected");
    };
    assert_eq!(
        odp.slides[0]
            .blocks
            .iter()
            .map(|block| block.text.as_str())
            .collect::<Vec<_>>(),
        ["first\nsecond"]
    );
}

#[test]
fn an_empty_manifest_is_reported_as_unreadable() {
    let content = odf_content("<office:text><text:p>plain</text:p></office:text>");
    let package = zip_of(&[
        ("content.xml", content.as_bytes()),
        ("META-INF/manifest.xml", b""),
    ]);
    let report = structure_of("plain.odt", &package);
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.blocks[0].text, "plain");
    assert_eq!(odt.unreadable_parts.len(), 1);
    assert!(odt.unreadable_parts[0].starts_with("META-INF/manifest.xml:"));
}

#[test]
fn odt_sections_preserve_their_blocks() {
    let content = odf_content(
        "<office:text><text:section text:name=\"intro\">\
         <text:h text:outline-level=\"1\">Section heading</text:h>\
         <text:p>Section body</text:p></text:section></office:text>",
    );
    let report = structure_of(
        "section.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &content),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(
        odt.blocks
            .iter()
            .map(|block| block.text.as_str())
            .collect::<Vec<_>>(),
        ["Section heading", "Section body"]
    );
}

#[test]
fn ods_table_rows_containers_preserve_their_cells() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"units\"><table:table-rows>\
         <table:table-row><table:table-cell office:value-type=\"string\">\
         <text:p>T-101</text:p></table:table-cell></table:table-row>\
         </table:table-rows></table:table></office:spreadsheet>",
    );
    let report = structure_of(
        "rows.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    assert_eq!(
        ods.sheets[0]
            .cells
            .iter()
            .map(|cell| cell.text.as_str())
            .collect::<Vec<_>>(),
        ["T-101"]
    );
    assert_eq!((ods.sheets[0].rows, ods.sheets[0].cols), (1, 1));
}

#[test]
fn trailing_empty_header_rows_do_not_grow_the_grid() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"units\">\
         <table:table-header-rows>\
         <table:table-row table:number-rows-repeated=\"1048576\"/>\
         </table:table-header-rows></table:table></office:spreadsheet>",
    );
    let report = structure_of(
        "headers.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    let sheet = &ods.sheets[0];
    assert_eq!((sheet.rows, sheet.cols), (0, 0));
    assert_eq!(sheet.header_rows, 1_048_576);
    assert!(sheet.cells.is_empty());
    assert!(!ods.entries_truncated);
}

#[test]
fn populated_cells_beyond_the_grid_clamp_are_omitted() {
    let content = odf_content(
        "<office:spreadsheet>\
         <table:table table:name=\"rows\">\
         <table:table-row><table:table-cell office:value-type=\"string\"><text:p>kept</text:p></table:table-cell></table:table-row>\
         <table:table-row table:number-rows-repeated=\"1048575\"/>\
         <table:table-row><table:table-cell office:value-type=\"string\"><text:p>outside</text:p></table:table-cell></table:table-row>\
         </table:table>\
         <table:table table:name=\"columns\"><table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>kept</text:p></table:table-cell>\
         <table:table-cell table:number-columns-repeated=\"1048575\"/>\
         <table:table-cell office:value-type=\"string\"><text:p>outside</text:p></table:table-cell>\
         </table:table-row></table:table>\
         </office:spreadsheet>",
    );
    let report = structure_of(
        "clamped.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    assert!(ods.entries_truncated);
    assert!(!ods.text_truncated);
    for sheet in &ods.sheets {
        assert_eq!(
            (sheet.rows, sheet.cols),
            (1, 1),
            "{}",
            sheet.name.as_deref().unwrap_or_default()
        );
        assert_eq!(sheet.cells.len(), 1);
        assert_eq!((sheet.cells[0].row, sheet.cells[0].col), (0, 0));
        assert_eq!(sheet.cells[0].text, "kept");
    }
}

#[test]
fn a_clamped_cell_does_not_reanchor_the_following_rows() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"units\">\
         <table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>A</text:p></table:table-cell>\
         <table:table-cell table:number-columns-repeated=\"1048575\"/>\
         <table:table-cell office:value-type=\"string\"><text:p>past the clamp</text:p></table:table-cell>\
         </table:table-row>\
         <table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>C</text:p></table:table-cell>\
         </table:table-row>\
         </table:table></office:spreadsheet>",
    );
    let report = structure_of(
        "clamped-follow.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    let sheet = &ods.sheets[0];
    let cells: Vec<(usize, usize, &str)> = sheet
        .cells
        .iter()
        .map(|cell| (cell.row, cell.col, cell.text.as_str()))
        .collect();
    assert!(ods.entries_truncated, "the clamp loss must be reported");
    assert_eq!(
        cells,
        vec![(0, 0, "A"), (1, 0, "C")],
        "row 2 must keep its row coordinate after a clamped cell in row 1"
    );
    assert_eq!((sheet.rows, sheet.cols), (2, 1));
}

#[test]
fn spanned_cell_at_grid_edge_preserves_in_grid_covered_cell_and_advances_row() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"edge\">\
         <table:table-row>\
         <table:table-cell table:number-columns-repeated=\"1048574\"/>\
         <table:table-cell table:number-columns-spanned=\"3\" table:number-columns-repeated=\"2\" \
         office:value-type=\"string\"><text:p>edge</text:p></table:table-cell>\
         <table:covered-table-cell table:number-columns-repeated=\"2\"/>\
         </table:table-row>\
         <table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>next</text:p></table:table-cell>\
         </table:table-row>\
         </table:table></office:spreadsheet>",
    );
    let report = structure_of(
        "edge.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    assert!(ods.entries_truncated);
    let sheet = &ods.sheets[0];
    assert_eq!((sheet.rows, sheet.cols), (2, 1_048_576));
    let summary: Vec<(usize, usize, usize, bool, &str)> = sheet
        .cells
        .iter()
        .map(|cell| {
            (
                cell.row,
                cell.col,
                cell.col_span,
                cell.covered,
                cell.text.as_str(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (0, 1_048_574, 2, false, "edge"),
            (0, 1_048_575, 1, true, ""),
            (1, 0, 1, false, "next"),
        ]
    );
}

#[test]
fn empty_filler_row_of_one_point_five_million_cells_stages_nothing() {
    let mut body =
        String::from("<office:spreadsheet><table:table table:name=\"filler\"><table:table-row>");
    for _ in 0..1_500_000 {
        body.push_str("<table:table-cell/>");
    }
    body.push_str(
        "</table:table-row><table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>after</text:p></table:table-cell>\
         </table:table-row></table:table></office:spreadsheet>",
    );
    let content = odf_content(&body);
    let package = zip_container(&[("content.xml", 8, content.as_bytes(), None)]);
    let payload = structure_odf_with_budget(
        &package,
        Kind::Ods,
        None,
        StructureBudget::with_ceilings(10, 1024),
    )
    .unwrap();
    let StructurePayload::Ods(ods) = payload else {
        panic!("ods payload expected");
    };
    assert!(!ods.entries_truncated);
    assert!(!ods.text_truncated);
    let sheet = &ods.sheets[0];
    assert_eq!((sheet.rows, sheet.cols), (2, 1));
    assert_eq!(sheet.cells.len(), 1);
    assert_eq!((sheet.cells[0].row, sheet.cells[0].col), (1, 0));
    assert_eq!(sheet.cells[0].text, "after");
}

#[test]
fn populated_row_staging_respects_exact_entry_boundary_and_truncates_beyond() {
    // Budget of 3 entries: 1 for the sheet + 2 cells.
    let exact = odf_content(
        "<office:spreadsheet><table:table table:name=\"exact\"><table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>one</text:p></table:table-cell>\
         <table:table-cell office:value-type=\"string\"><text:p>two</text:p></table:table-cell>\
         <table:table-cell table:number-columns-repeated=\"50\"/>\
         </table:table-row><table:table-row table:number-rows-repeated=\"10\"/>\
         </table:table></office:spreadsheet>",
    );
    let payload = structure_odf_with_budget(
        &structured_content(&exact),
        Kind::Ods,
        None,
        StructureBudget::with_ceilings(3, 1024),
    )
    .unwrap();
    let StructurePayload::Ods(ods) = payload else {
        panic!("ods payload expected");
    };
    assert!(!ods.entries_truncated, "exact boundary must not truncate");
    assert_eq!(ods.sheets[0].cells.len(), 2);

    // One more populated cell past the budget triggers truncation while
    // emitting the exact 2-cell prefix and skipping the remainder of the sheet.
    let over = odf_content(
        "<office:spreadsheet><table:table table:name=\"over\"><table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>one</text:p></table:table-cell>\
         <table:table-cell office:value-type=\"string\"><text:p>two</text:p></table:table-cell>\
         <table:table-cell office:value-type=\"string\"><text:p>three</text:p></table:table-cell>\
         <table:table-cell office:value-type=\"string\"><text:p>four</text:p></table:table-cell>\
         </table:table-row><table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>row2</text:p></table:table-cell>\
         </table:table-row></table:table></office:spreadsheet>",
    );
    let payload = structure_odf_with_budget(
        &structured_content(&over),
        Kind::Ods,
        None,
        StructureBudget::with_ceilings(3, 1024),
    )
    .unwrap();
    let StructurePayload::Ods(ods) = payload else {
        panic!("ods payload expected");
    };
    assert!(ods.entries_truncated);
    assert!(!ods.text_truncated);
    let texts: Vec<&str> = ods.sheets[0]
        .cells
        .iter()
        .map(|cell| cell.text.as_str())
        .collect();
    assert_eq!(texts, ["one", "two"]);
}

#[test]
fn over_budget_inline_leaves_stop_staging_and_omit_the_block() {
    // Budget of 3 entries: 1 for the paragraph + 2 inline links.
    let exact = odf_content(
        "<office:text><text:p>\
         <text:a xlink:href=\"https://a.example\">a</text:a>\
         <text:a xlink:href=\"https://b.example\">b</text:a>\
         </text:p></office:text>",
    );
    let payload = structure_odf_with_budget(
        &structured_content(&exact),
        Kind::Odt,
        None,
        StructureBudget::with_ceilings(3, 1024),
    )
    .unwrap();
    let StructurePayload::Odt(odt) = payload else {
        panic!("odt payload expected");
    };
    assert!(!odt.entries_truncated);
    assert_eq!(odt.blocks.len(), 1);
    assert_eq!(odt.blocks[0].links.len(), 2);

    // 10 inline images exceed the 3-entry budget: the block is omitted whole
    // and entries_truncated is set without text_truncated.
    let mut body = String::from("<office:text><text:p>");
    for index in 0..10 {
        body.push_str(&format!(
            "<draw:image xlink:href=\"Pictures/i{index}.png\"/>"
        ));
    }
    body.push_str("</text:p><text:p>later</text:p></office:text>");
    let payload = structure_odf_with_budget(
        &structured_content(&odf_content(&body)),
        Kind::Odt,
        None,
        StructureBudget::with_ceilings(3, 1024),
    )
    .unwrap();
    let StructurePayload::Odt(odt) = payload else {
        panic!("odt payload expected");
    };
    assert!(odt.blocks.is_empty());
    assert!(odt.entries_truncated);
    assert!(!odt.text_truncated);
}

#[test]
fn nested_blocks_emit_in_document_preorder() {
    let frame_in_cell = odf_content(
        "<office:text><table:table table:name=\"t\"><table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>cell\
         <draw:frame draw:name=\"inner\"><draw:text-box><text:p>framed</text:p>\
         </draw:text-box></draw:frame></text:p></table:table-cell>\
         </table:table-row></table:table></office:text>",
    );
    let report = structure_of(
        "nested.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &frame_in_cell),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    let kinds: Vec<&str> = odt.blocks.iter().map(|block| block.kind).collect();
    assert_eq!(
        kinds,
        ["table", "frame"],
        "a frame nested inside a table cell must follow its owning table"
    );
    assert_eq!(odt.blocks[1].text, "framed");
}

#[test]
fn odt_table_cells_preserve_links_and_images_on_the_owning_table_block() {
    let odt_xml = odf_content(
        "<office:text><table:table table:name=\"links\">\
         <table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>\
         <text:a xlink:href=\"https://example.com/a\" xlink:title=\"first\">alpha</text:a>\
         </text:p></table:table-cell>\
         <table:table-cell><text:p><draw:image xlink:href=\"Pictures/icon.png\"/></text:p></table:table-cell>\
         </table:table-row>\
         <table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>\
         <text:a xlink:href=\"https://example.com/b\">beta</text:a>\
         </text:p></table:table-cell>\
         </table:table-row>\
         </table:table></office:text>",
    );
    let report = structure_of(
        "table-leaves.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &odt_xml),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.blocks.len(), 1);
    let block = &odt.blocks[0];
    assert_eq!(block.kind, "table");
    let table = block.table.as_ref().expect("table grid");
    assert_eq!(table.cells.len(), 3);
    assert_eq!(table.cells[0].text, "alpha");
    assert_eq!((table.cells[1].row, table.cells[1].col), (0, 1));
    assert_eq!(table.cells[2].text, "beta");
    let links: Vec<(&str, Option<&str>, Option<&str>)> = block
        .links
        .iter()
        .map(|link| {
            (
                link.text.as_str(),
                link.href.as_deref(),
                link.title.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        links,
        vec![
            ("alpha", Some("https://example.com/a"), Some("first")),
            ("beta", Some("https://example.com/b"), None),
        ]
    );
    assert_eq!(block.images.len(), 1);
    assert_eq!(block.images[0].href.as_deref(), Some("Pictures/icon.png"));

    // ODS sheets still extract cell text and values cleanly when cells carry
    // links or inline images, without attaching leaf lists.
    let ods_xml = odf_content(
        "<office:spreadsheet><table:table table:name=\"sheet\"><table:table-row>\
         <table:table-cell office:value-type=\"string\"><text:p>\
         <text:a xlink:href=\"https://example.com/sheet\">sheet link</text:a>\
         <draw:image xlink:href=\"Pictures/icon.png\"/>\
         </text:p></table:table-cell>\
         </table:table-row></table:table></office:spreadsheet>",
    );
    let report = structure_of(
        "cell-leaves.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &ods_xml),
    );
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    assert_eq!(ods.sheets[0].cells.len(), 1);
    assert_eq!(ods.sheets[0].cells[0].text, "sheet link");
    assert_eq!(
        ods.sheets[0].cells[0].value,
        OdfScalar::Text("sheet link".to_string())
    );
}

#[test]
fn empty_top_level_list_reports_depth_zero() {
    let content = odf_content("<office:text><text:list/></office:text>");
    let report = structure_of(
        "empty-list.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &content),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.blocks.len(), 1);
    assert_eq!(odt.blocks[0].kind, "list");
    assert_eq!(odt.blocks[0].level, Some(0));
}

#[test]
fn all_xml_attributes_are_validated() {
    let content = odt_error(&odf_content(
        "<office:text><text:unknown bad=\"&#1;\"/></office:text>",
    ));
    assert!(
        content.to_string().contains("illegal XML scalar"),
        "{content}"
    );

    let package = zip_of(&[
        ("content.xml", odf_content("<office:text/>").as_bytes()),
        (
            "META-INF/manifest.xml",
            b"<manifest:manifest bad=\"&#1;\"/>",
        ),
    ]);
    let report = structure_of("plain.odt", &package);
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.unreadable_parts.len(), 1);
    assert!(
        odt.unreadable_parts[0].contains("illegal XML scalar"),
        "{:?}",
        odt.unreadable_parts
    );

    let text_ref_manifest = zip_of(&[
        ("content.xml", odf_content("<office:text/>").as_bytes()),
        (
            "META-INF/manifest.xml",
            b"<manifest:manifest>&#1;</manifest:manifest>",
        ),
    ]);
    let report = structure_of("plain.odt", &text_ref_manifest);
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.unreadable_parts.len(), 1);
    assert!(
        odt.unreadable_parts[0].contains("illegal XML scalar"),
        "{:?}",
        odt.unreadable_parts
    );

    let comment_manifest = zip_of(&[
        ("content.xml", odf_content("<office:text/>").as_bytes()),
        (
            "META-INF/manifest.xml",
            b"<manifest:manifest><!--\x01--></manifest:manifest>",
        ),
    ]);
    let report = structure_of("plain.odt", &comment_manifest);
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.unreadable_parts.len(), 1);
    assert_eq!(
        odt.unreadable_parts[0],
        "META-INF/manifest.xml: its XML carries illegal XML scalar U+0001"
    );
}

#[test]
fn the_odf_reader_refuses_illegal_xml_scalars() {
    let raw_control = odt_error(&odf_content(
        "<office:text><text:p>before\u{1}after</text:p></office:text>",
    ));
    assert!(
        raw_control.to_string().contains("illegal XML scalar"),
        "{raw_control}"
    );

    let referenced_control = odt_error(&odf_content(
        "<office:text><text:p>before&#1;after</text:p></office:text>",
    ));
    assert!(
        referenced_control
            .to_string()
            .contains("illegal XML scalar"),
        "{referenced_control}"
    );

    let attribute_control = odt_error(&odf_content(
        "<office:text><text:p text:style-name=\"bad&#1;\">text</text:p></office:text>",
    ));
    assert!(
        attribute_control.to_string().contains("illegal XML scalar"),
        "{attribute_control}"
    );
}

#[test]
fn illegal_xml_scalars_fail_closed_across_xml_constructs() {
    let declaration = odf_content("<office:text/>").replacen(
        "<?xml version=\"1.0\"?>",
        "<?xml version=\"1.0\" \u{1}?>",
        1,
    );
    let cases = [
        (
            "text",
            odf_content("<office:text><text:p>before\u{1}after</text:p></office:text>"),
        ),
        (
            "cdata",
            odf_content("<office:text><text:p><![CDATA[before\u{1}after]]></text:p></office:text>"),
        ),
        (
            "comment",
            odf_content("<office:text><!--before\u{1}after--><text:p>x</text:p></office:text>"),
        ),
        (
            "processing instruction",
            odf_content("<office:text><?target before\u{1}after?><text:p>x</text:p></office:text>"),
        ),
        (
            "declaration",
            declaration,
        ),
        (
            "element name",
            odf_content("<office:text><text:span\u{1}>x</text:span\u{1}></office:text>"),
        ),
        (
            "end element name",
            odf_content("<office:text><text:span>x</text:span\u{1}></office:text>"),
        ),
        (
            "attribute name",
            odf_content("<office:text><text:p bad\u{1}=\"x\">text</text:p></office:text>"),
        ),
        (
            "malformed attribute name",
            odf_content("<office:text><text:p bad\u{1}>text</text:p></office:text>"),
        ),
        (
            "raw attribute value",
            odf_content("<office:text><text:p text:style-name=\"before\u{1}after\">text</text:p></office:text>"),
        ),
        (
            "doctype declaration",
            "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY x \"\u{1}\">]>\
             <office:document-content xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\">\
             <office:body><office:text/></office:body></office:document-content>"
                .to_string(),
        ),
    ];
    for (label, content) in cases {
        let err = odt_error(&content);
        assert_eq!(
            err.to_string(),
            "odf: the content.xml carries illegal XML scalar U+0001",
            "{label}: {err}"
        );
    }
}

#[test]
fn duplicate_attribute_local_names_keep_the_first_match_and_validate_all() {
    let duplicate = odf_content(
        "<office:text><text:p text:style-name=\"first\" x:style-name=\"second\" \
         xmlns:x=\"urn:example:x\">text</text:p></office:text>",
    );
    let report = structure_of(
        "duplicate.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &duplicate),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.blocks[0].style_name.as_deref(), Some("first"));

    let later_duplicate_scalar = odf_content(
        "<office:text><text:p text:style-name=\"first\" x:style-name=\"bad&#1;\" \
         xmlns:x=\"urn:example:x\">text</text:p></office:text>",
    );
    let err = odt_error(&later_duplicate_scalar);
    assert_eq!(
        err.to_string(),
        "odf: the content.xml carries an invalid attribute: illegal XML scalar U+0001"
    );
}

#[test]
fn an_early_budget_stop_still_validates_the_trailing_xml() {
    let content = odf_content(
        "<office:text><text:p>first</text:p><text:p>second\u{1}</text:p></office:text>",
    );
    let err = structure_odf_with_budget(
        &structured_content(&content),
        Kind::Odt,
        None,
        StructureBudget::with_ceilings(1, 1024),
    )
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "odf: the content.xml carries illegal XML scalar U+0001"
    );
}

#[test]
fn entity_dense_ods_decodes_each_reference_once_with_exact_text() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"s\"><table:table-row>\
         <table:table-cell office:value-type=\"string\" office:string-value=\"A &amp; B &#65;\">\
         <text:p>A &amp; B &#65; &lt;tag&gt;</text:p></table:table-cell>\
         <table:table-cell table:number-columns-repeated=\"3\" office:value-type=\"string\" office:string-value=\"R&amp;D\">\
         <text:p>R&amp;D</text:p></table:table-cell>\
         </table:table-row></table:table></office:spreadsheet>",
    );
    let before = entity_resolutions();
    let report = structure_of(
        "entities.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let resolved = entity_resolutions() - before;
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    let cells = &ods.sheets[0].cells;
    assert_eq!(cells.len(), 4);
    assert_eq!(cells[0].text, "A & B A <tag>");
    assert_eq!(cells[0].value, OdfScalar::Text("A & B A".to_string()));
    for cell in &cells[1..] {
        assert_eq!(cell.text, "R&D");
        assert_eq!(cell.value, OdfScalar::Text("R&D".to_string()));
    }
    assert_eq!(
        resolved, 5,
        "each general entity reference in element text is resolved once"
    );
}

#[test]
fn cell_attribute_dense_ods_decodes_each_attribute_once_with_exact_cells() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"s\">\
         <table:table-row table:number-rows-repeated=\"1\">\
         <table:table-cell table:number-columns-repeated=\"2\" table:number-rows-spanned=\"1\" table:number-columns-spanned=\"1\" office:value-type=\"string\" office:string-value=\"Alpha\" table:formula=\"of:=A1\">\
         <text:p>Alpha</text:p></table:table-cell>\
         <table:table-cell office:value-type=\"boolean\" office:boolean-value=\"true\"/>\
         <table:table-cell office:value-type=\"float\" office:value=\"1.5\"/>\
         </table:table-row></table:table></office:spreadsheet>",
    );
    let before = xml_attribute_decodes();
    let report = structure_of(
        "dense.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let decodes = xml_attribute_decodes() - before;
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    let cells = &ods.sheets[0].cells;
    assert_eq!(cells.len(), 4);
    assert_eq!(
        (cells[0].row, cells[0].col, cells[0].text.as_str()),
        (0, 0, "Alpha")
    );
    assert_eq!(cells[0].formula.as_deref(), Some("of:=A1"));
    assert_eq!(
        (cells[1].row, cells[1].col, cells[1].text.as_str()),
        (0, 1, "Alpha")
    );
    assert_eq!((cells[2].row, cells[2].col), (0, 2));
    assert_eq!(cells[2].value, OdfScalar::Bool(true));
    assert_eq!((cells[3].row, cells[3].col), (0, 3));
    assert_eq!(cells[3].value, OdfScalar::Number(1.5));
    // 7 root namespace declarations + table name + row repeat + 6 on the
    // first cell + 2 on each of the two remaining cells.
    assert_eq!(
        decodes, 19,
        "every raw attribute is decoded exactly once across the whole walk"
    );
}

#[test]
fn ods_cell_frames_do_not_spend_budget_while_odt_carries_the_frame() {
    let ods_with_frame = odf_package(
        "application/vnd.oasis.opendocument.spreadsheet",
        &odf_content(
            "<office:spreadsheet><table:table table:name=\"s\"><table:table-row>\
             <table:table-cell><text:p><draw:frame draw:name=\"pic\"><draw:text-box>\
             <text:p><text:s text:c=\"400000000\"/></text:p></draw:text-box>\
             <draw:image xlink:href=\"Pictures/a.png\"/></draw:frame></text:p></table:table-cell>\
             <table:table-cell office:value-type=\"string\"><text:p>real</text:p></table:table-cell>\
             </table:table-row></table:table></office:spreadsheet>",
        ),
    );
    let report = structure_of("frame.ods", &ods_with_frame);
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    let cells: Vec<&str> = ods.sheets[0]
        .cells
        .iter()
        .map(|cell| cell.text.as_str())
        .collect();
    assert_eq!(cells, ["real"]);
    assert!(!ods.entries_truncated);
    assert!(!ods.text_truncated);

    // ODT carries the same frame shape normally.
    let odt_with_frame = odf_package(
        "application/vnd.oasis.opendocument.text",
        &odf_content(
            "<office:text><text:p><draw:frame draw:name=\"pic\"><draw:text-box>\
             <text:p>framed</text:p></draw:text-box>\
             <draw:image xlink:href=\"Pictures/a.png\"/></draw:frame></text:p>\
             <text:p>after</text:p></office:text>",
        ),
    );
    let report = structure_of("frame.odt", &odt_with_frame);
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    let kinds: Vec<&str> = odt.blocks.iter().map(|block| block.kind).collect();
    assert_eq!(kinds, ["paragraph", "frame", "paragraph"]);
    assert_eq!(odt.blocks[1].images.len(), 1);
}

#[test]
fn odp_skips_note_bodies_without_budget_spend_and_preserves_notes_comments() {
    let odp_bytes = odf_package(
        "application/vnd.oasis.opendocument.presentation",
        &odf_content(
            "<office:presentation><draw:page draw:name=\"Slide 1\">\
             <draw:frame><draw:text-box><text:p>body<text:note text:note-class=\"footnote\">\
             <text:note-citation>1</text:note-citation>\
             <text:note-body><text:p><text:s text:c=\"400000000\"/></text:p></text:note-body>\
             </text:note></text:p></draw:text-box></draw:frame>\
             <draw:frame><draw:text-box><text:p>kept</text:p></draw:text-box></draw:frame>\
             <presentation:notes><draw:page><draw:frame><draw:text-box>\
             <text:p>speaker cue<office:annotation><text:p>notes comment</text:p></office:annotation></text:p>\
             </draw:text-box></draw:frame></draw:page></presentation:notes>\
             </draw:page></office:presentation>",
        ),
    );
    let report = structure_of("notes.odp", &odp_bytes);
    let StructurePayload::Odp(odp) = report.payload else {
        panic!("odp payload expected");
    };
    assert!(!odp.entries_truncated);
    assert!(!odp.text_truncated);
    let slide = &odp.slides[0];
    let texts: Vec<&str> = slide
        .blocks
        .iter()
        .map(|block| block.text.as_str())
        .collect();
    assert_eq!(texts, ["body1", "kept"]);
    assert_eq!(slide.notes.len(), 1);
    assert_eq!(slide.notes[0].text, "speaker cue");
    assert_eq!(slide.comments.len(), 1);
    assert_eq!(slide.comments[0].text, "notes comment");
}

#[test]
fn direct_draw_image_preserves_image_level_alt_text() {
    let content = odf_content(
        "<office:text>\
         <draw:frame draw:name=\"DirectTitle\"><draw:image xlink:href=\"Pictures/a.png\">\
         <svg:title>image title</svg:title><svg:desc>image desc</svg:desc></draw:image></draw:frame>\
         <draw:frame draw:name=\"DirectDesc\"><draw:image xlink:href=\"Pictures/b.png\">\
         <svg:title/><svg:desc>image fallback</svg:desc></draw:image></draw:frame>\
         <draw:frame draw:name=\"FrameWins\"><svg:title>frame title</svg:title>\
         <draw:image xlink:href=\"Pictures/c.png\"><svg:title>image title</svg:title></draw:image></draw:frame>\
         </office:text>",
    );
    let report = structure_of(
        "direct-image-alt.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &content),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    let images: Vec<(Option<&str>, Option<&str>, Option<&str>)> = odt
        .blocks
        .iter()
        .flat_map(|block| block.images.iter())
        .map(|image| {
            (
                image.href.as_deref(),
                image.name.as_deref(),
                image.alt_text.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        images,
        vec![
            (
                Some("Pictures/a.png"),
                Some("DirectTitle"),
                Some("image title")
            ),
            (
                Some("Pictures/b.png"),
                Some("DirectDesc"),
                Some("image fallback")
            ),
            (
                Some("Pictures/c.png"),
                Some("FrameWins"),
                Some("frame title")
            ),
        ]
    );
}

#[test]
fn text_box_inline_images_preserve_frame_name_and_alt_text() {
    let content = odf_content(
        "<office:text><draw:frame draw:name=\"BoxFrame\"><draw:text-box>\
         <text:p>before<draw:image xlink:href=\"Pictures/inline.png\">\
         <svg:title>box image alt</svg:title></draw:image>\
         <draw:image xlink:href=\"Pictures/empty.png\"/>after</text:p>\
         </draw:text-box></draw:frame></office:text>",
    );
    let report = structure_of(
        "textbox-image.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &content),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.blocks.len(), 1);
    let images: Vec<(Option<&str>, Option<&str>, Option<&str>)> = odt.blocks[0]
        .images
        .iter()
        .map(|image| {
            (
                image.href.as_deref(),
                image.name.as_deref(),
                image.alt_text.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        images,
        vec![
            (
                Some("Pictures/inline.png"),
                Some("BoxFrame"),
                Some("box image alt")
            ),
            (Some("Pictures/empty.png"), Some("BoxFrame"), None),
        ]
    );
}

#[test]
fn table_cell_inline_images_preserve_alt_text() {
    let content = odf_content(
        "<office:text><table:table table:name=\"media\"><table:table-row>\
         <table:table-cell><text:p><draw:image xlink:href=\"Pictures/cell.png\">\
         <svg:desc>cell diagram</svg:desc></draw:image></text:p></table:table-cell>\
         </table:table-row></table:table></office:text>",
    );
    let report = structure_of(
        "cell-image-alt.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &content),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    assert_eq!(odt.blocks.len(), 1);
    let block = &odt.blocks[0];
    assert_eq!(block.kind, "table");
    assert_eq!(block.images.len(), 1);
    assert_eq!(block.images[0].href.as_deref(), Some("Pictures/cell.png"));
    assert_eq!(block.images[0].name, None);
    assert_eq!(block.images[0].alt_text.as_deref(), Some("cell diagram"));
}

#[test]
fn entity_character_reference_cdata_and_href_entities_decode() {
    let content = odf_content(
        "<office:text>\
         <text:p>R&amp;D &lt;tag&gt; &#65;&#x42;</text:p>\
         <text:p><![CDATA[x&y]]></text:p>\
         <text:p><text:a xlink:href=\"https://example.test/?a=1&amp;b=2\">link</text:a></text:p>\
         </office:text>",
    );
    let report = structure_of(
        "entities.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &content),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    let texts: Vec<&str> = odt.blocks.iter().map(|block| block.text.as_str()).collect();
    assert_eq!(texts, ["R&D <tag> AB", "x&y", "link"]);
    assert_eq!(odt.blocks[2].links.len(), 1);
    assert_eq!(
        odt.blocks[2].links[0].href.as_deref(),
        Some("https://example.test/?a=1&b=2")
    );
}

#[test]
fn public_entry_cap_holds_at_200_000_entries_and_reports_truncation() {
    let content = odf_content(
        "<office:spreadsheet><table:table table:name=\"s\"><table:table-row>\
         <table:table-cell table:number-columns-repeated=\"300000\" office:value-type=\"string\">\
         <text:p>J</text:p></table:table-cell>\
         </table:table-row></table:table></office:spreadsheet>",
    );
    let report = structure_of(
        "cap.ods",
        &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
    );
    let StructurePayload::Ods(ods) = report.payload else {
        panic!("ods payload expected");
    };
    let sheet = &ods.sheets[0];
    assert_eq!(sheet.cells.len(), MAX_STRUCTURE_ENTRIES - 1);
    assert!(ods.entries_truncated);
    assert!(!ods.text_truncated);
    assert!(
        sheet
            .cells
            .iter()
            .all(|cell| cell.col < 1_048_576 && cell.row < 1_048_576)
    );
}

#[test]
fn public_text_budget_omits_overflowing_space_run_whole() {
    let content = odf_content(
        "<office:text>\
         <text:p>kept</text:p>\
         <text:p><text:s text:c=\"70000000\"/></text:p>\
         <text:p>after</text:p>\
         </office:text>",
    );
    let report = structure_of(
        "space-run-ceiling.odt",
        &odf_package("application/vnd.oasis.opendocument.text", &content),
    );
    let StructurePayload::Odt(odt) = report.payload else {
        panic!("odt payload expected");
    };
    let texts: Vec<&str> = odt.blocks.iter().map(|block| block.text.as_str()).collect();
    assert_eq!(texts, ["kept"]);
    assert!(odt.entries_truncated);
    assert!(odt.text_truncated);
}

#[test]
fn ods_repeated_spans_covered_cells_and_row_spans_place_on_grid() {
    type CellPlacement = (usize, usize, usize, usize, bool);
    let ods_cells = |rows: &str| -> (Vec<CellPlacement>, bool, bool) {
        let content = odf_content(&format!(
            "<office:spreadsheet><table:table table:name=\"s\">{rows}</table:table></office:spreadsheet>"
        ));
        let report = structure_of(
            "grid.ods",
            &odf_package("application/vnd.oasis.opendocument.spreadsheet", &content),
        );
        let StructurePayload::Ods(ods) = report.payload else {
            panic!("ods payload expected");
        };
        let cells = ods.sheets[0]
            .cells
            .iter()
            .map(|cell| {
                (
                    cell.row,
                    cell.col,
                    cell.row_span,
                    cell.col_span,
                    cell.covered,
                )
            })
            .collect();
        (cells, ods.entries_truncated, ods.text_truncated)
    };

    // A 3-column span absorbs its declared covered cells.
    assert_eq!(
        ods_cells(
            "<table:table-row>\
             <table:table-cell table:number-columns-spanned=\"3\" office:value-type=\"string\"><text:p>A</text:p></table:table-cell>\
             <table:covered-table-cell table:number-columns-repeated=\"2\"/>\
             </table:table-row>"
        ),
        (
            vec![(0, 0, 1, 3, false), (0, 1, 1, 1, true), (0, 2, 1, 1, true),],
            false,
            false
        )
    );

    // A column span without explicit covered cells skips the spanned column positions.
    assert_eq!(
        ods_cells(
            "<table:table-row>\
             <table:table-cell table:number-columns-spanned=\"3\" office:value-type=\"string\"><text:p>A</text:p></table:table-cell>\
             <table:table-cell office:value-type=\"string\"><text:p>Z</text:p></table:table-cell>\
             </table:table-row>"
        ),
        (vec![(0, 0, 1, 3, false), (0, 3, 1, 1, false)], false, false)
    );

    // A repeated span advances the column cursor per copy, then covered cells fill and continue.
    assert_eq!(
        ods_cells(
            "<table:table-row>\
             <table:table-cell table:number-columns-spanned=\"2\" table:number-columns-repeated=\"2\" office:value-type=\"string\"><text:p>B</text:p></table:table-cell>\
             <table:covered-table-cell table:number-columns-repeated=\"3\"/>\
             </table:table-row>"
        ),
        (
            vec![
                (0, 0, 1, 2, false),
                (0, 2, 1, 2, false),
                (0, 3, 1, 1, true),
                (0, 4, 1, 1, true),
                (0, 5, 1, 1, true),
            ],
            false,
            false
        )
    );

    // Covered cells without a preceding column span continue linearly from the origin cursor.
    assert_eq!(
        ods_cells(
            "<table:table-row>\
             <table:table-cell office:value-type=\"string\"><text:p>C</text:p></table:table-cell>\
             <table:covered-table-cell table:number-columns-repeated=\"2\"/>\
             </table:table-row>"
        ),
        (
            vec![(0, 0, 1, 1, false), (0, 1, 1, 1, true), (0, 2, 1, 1, true),],
            false,
            false
        )
    );

    // Repeated populated cells and empty filler cells advance the column cursor linearly.
    assert_eq!(
        ods_cells(
            "<table:table-row>\
             <table:table-cell table:number-columns-repeated=\"3\" office:value-type=\"string\"><text:p>D</text:p></table:table-cell>\
             <table:table-cell office:value-type=\"string\"><text:p>E</text:p></table:table-cell>\
             </table:table-row>"
        ),
        (
            vec![
                (0, 0, 1, 1, false),
                (0, 1, 1, 1, false),
                (0, 2, 1, 1, false),
                (0, 3, 1, 1, false),
            ],
            false,
            false
        )
    );
    assert_eq!(
        ods_cells(
            "<table:table-row>\
             <table:table-cell table:number-columns-repeated=\"4\"/>\
             <table:table-cell office:value-type=\"string\"><text:p>F</text:p></table:table-cell>\
             </table:table-row>"
        ),
        (vec![(0, 4, 1, 1, false)], false, false)
    );

    // Row-spanning cell keeps its covered neighbour in grid and the next row starts fresh.
    assert_eq!(
        ods_cells(
            "<table:table-row>\
             <table:table-cell table:number-rows-spanned=\"2\" office:value-type=\"string\"><text:p>G</text:p></table:table-cell>\
             <table:covered-table-cell/>\
             </table:table-row>\
             <table:table-row>\
             <table:table-cell office:value-type=\"string\"><text:p>H</text:p></table:table-cell>\
             </table:table-row>"
        ),
        (
            vec![(0, 0, 2, 1, false), (0, 1, 1, 1, true), (1, 0, 1, 1, false),],
            false,
            false
        )
    );

    // A repeated row emits one row per copy.
    assert_eq!(
        ods_cells(
            "<table:table-row table:number-rows-repeated=\"3\">\
             <table:table-cell office:value-type=\"string\"><text:p>I</text:p></table:table-cell>\
             </table:table-row>"
        ),
        (
            vec![
                (0, 0, 1, 1, false),
                (1, 0, 1, 1, false),
                (2, 0, 1, 1, false),
            ],
            false,
            false
        )
    );
}

//! The XLSX structure builder: cell coordinates, the text budget and caps,
//! entry caps, temporal decoding, and the sparse-column compaction the oxide
//! conversion lane applies.

use std::sync::Arc;

use super::super::xlsx::{xlsx_profile_passes, xlsx_workbook_clones};
use super::*;

#[test]
fn the_xlsx_structure_payload_is_pinned() {
    let report = structure_of("book.xlsx", &structure_xlsx_fixture());
    assert_eq!(report.format, "xlsx");
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(!xlsx.date1904);
    // sheets from the raw layer's own list, kind-filtered: the
    // chartsheet is a name here, never a mislabeled sheet
    assert_eq!(
        xlsx.sheets
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        ["Visible", "Hidden", "VeryHidden"]
    );
    assert_eq!(xlsx.chartsheets, ["ChartTab"]);
    assert_eq!(
        xlsx.tabs
            .iter()
            .map(|tab| (tab.name.as_str(), tab.kind))
            .collect::<Vec<_>>(),
        [
            ("Visible", "worksheet"),
            ("Hidden", "worksheet"),
            ("VeryHidden", "worksheet"),
            ("ChartTab", "chart"),
        ]
    );
    assert_eq!(
        xlsx.sheets.iter().map(|s| s.state).collect::<Vec<_>>(),
        ["visible", "hidden", "veryHidden"]
    );
    // defined names: verbatim value, the scoped one's sheet resolved
    assert_eq!(xlsx.defined_names.len(), 2);
    assert_eq!(xlsx.defined_names[0].name, "GLOB");
    assert_eq!(xlsx.defined_names[0].value, "Visible!$A$1");
    assert_eq!(xlsx.defined_names[0].local_sheet_id, None);
    assert_eq!(xlsx.defined_names[0].local_sheet_name, None);
    assert_eq!(xlsx.defined_names[1].local_sheet_id, Some(0));
    assert_eq!(
        xlsx.defined_names[1].local_sheet_name.as_deref(),
        Some("Visible")
    );

    let sheet = &xlsx.sheets[0];
    // the used range is COMPUTED from the parsed cells (styled-empty
    // cells included), never the declared dimension: content sits at
    // D4/D1 past the declared A1:C4
    assert_eq!(sheet.used_range.as_deref(), Some("A1:D5"));
    assert_eq!(sheet.declared_dimension.as_deref(), Some("A1:C4"));
    assert_eq!((sheet.max_row, sheet.max_col), (Some(4), Some(3)));
    let cells = &sheet.cells;
    assert_eq!(cells.len(), 9);

    let by_ref = |reference: &str| {
        cells
            .iter()
            .find(|c| c.reference == reference)
            .unwrap_or_else(|| panic!("{reference}"))
    };
    // shared string: dereferenced (bounded at max_cell_chars)
    let a1 = by_ref("A1");
    assert_eq!(a1.kind, "string");
    assert_eq!(a1.value, Some(XlsxScalar::Text("unit label".into())));
    assert_eq!(a1.row, 0);
    assert_eq!(a1.col, 0);
    // typed cells, as the file states them — no coercion
    assert_eq!(by_ref("B1").kind, "number");
    assert_eq!(by_ref("B1").value, Some(XlsxScalar::Number(3.5)));
    assert_eq!(by_ref("C1").kind, "boolean");
    assert_eq!(by_ref("C1").value, Some(XlsxScalar::Bool(true)));
    assert_eq!(by_ref("B2").kind, "error");
    assert_eq!(by_ref("B2").value, Some(XlsxScalar::Text("#REF!".into())));
    // An ISO date cell keeps its date value.
    assert_eq!(by_ref("C2").kind, "date");
    assert_eq!(
        by_ref("C2").value,
        Some(XlsxScalar::Text("2026-01-02".into()))
    );
    // a styled-but-empty cell is present (type empty, value None)
    let d1 = by_ref("D1");
    assert_eq!(d1.kind, "empty");
    assert_eq!(d1.value, None);
    // no stylesheet part: the style index resolves to no provenance
    assert_eq!(d1.raw_serial, None);
    assert_eq!(
        (d1.number_format_id, d1.number_format.as_deref()),
        (None, None)
    );
    // formulas: text and cached value, both labeled
    let a2 = by_ref("A2");
    assert_eq!(a2.formula.as_deref(), Some("SUM(B1:B1)"));
    assert!(a2.has_cached_value);
    assert_eq!(a2.value, Some(XlsxScalar::Number(3.5)));
    // a formula with no cached value
    let a5 = by_ref("A5");
    assert_eq!(a5.formula.as_deref(), Some("1+1"));
    assert!(!a5.has_cached_value);
    assert_eq!(a5.value, None);

    assert_eq!(sheet.merged_cells, ["A3:B3"]);
    assert_eq!(sheet.hyperlinks.len(), 2);
    assert_eq!(sheet.hyperlinks[0].cell_ref, "B1");
    assert_eq!(
        sheet.hyperlinks[0].href.as_deref(),
        Some("https://handbook.example.com/torque")
    );
    assert_eq!(sheet.hyperlinks[0].anchor, None);
    assert_eq!(sheet.hyperlinks[0].tooltip.as_deref(), Some("the guide"));
    assert_eq!(sheet.hyperlinks[1].cell_ref, "C1");
    assert_eq!(sheet.hyperlinks[1].href, None);
    assert_eq!(sheet.hyperlinks[1].anchor.as_deref(), Some("Hidden!A1"));

    // the hidden sheets are present with their states
    assert_eq!(xlsx.sheets[1].used_range, None);
    assert_eq!(
        (xlsx.sheets[1].max_row, xlsx.sheets[1].max_col),
        (None, None)
    );
}

/// One worksheet part over `rows`, in the SML namespace.
fn xlsx_worksheet(rows: &str) -> String {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{rows}</sheetData></worksheet>"
    )
}

/// A one-sheet workbook over one worksheet part, and its xlsx payload.
fn xlsx_payload_of(worksheet: &str) -> XlsxStructure {
    let report = structure_of("book.xlsx", &structure_xlsx_package(&[worksheet], None));
    match report.payload {
        StructurePayload::Xlsx(xlsx) => xlsx,
        _ => panic!("xlsx payload expected"),
    }
}

/// A worksheet whose `<c>` elements all omit `r`, on rows 1, 2 and 10.
fn xlsx_implicit_row_worksheet() -> String {
    xlsx_worksheet(
        "<row r=\"1\"><c t=\"inlineStr\"><is><t>label</t></is></c><c><v>2.5</v></c></row>\
             <row r=\"2\"><c><v>3</v></c></row>\
             <row r=\"10\"><c><v>4</v></c></row>",
    )
}

/// [`xlsx_implicit_row_worksheet`] with every `c/@r` written out.
fn xlsx_explicit_row_worksheet() -> String {
    xlsx_worksheet(
        "<row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>label</t></is></c>\
             <c r=\"B1\"><v>2.5</v></c></row>\
             <row r=\"2\"><c r=\"A2\"><v>3</v></c></row>\
             <row r=\"10\"><c r=\"A10\"><v>4</v></c></row>",
    )
}

#[test]
fn xlsx_implicit_cell_rows_normalize_to_zero_based_coordinates() {
    // No `c/@r` anywhere: the parser substitutes the row element's own
    // 1-based index, which the payload must report as the 0-based row,
    // with the reference spelling the same coordinate.
    let xlsx = xlsx_payload_of(&xlsx_implicit_row_worksheet());
    let sheet = &xlsx.sheets[0];
    assert_eq!(
        sheet
            .cells
            .iter()
            .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
            .collect::<Vec<_>>(),
        [("A1", 0, 0), ("B1", 0, 1), ("A2", 1, 0), ("A10", 9, 0)]
    );
    assert_eq!(sheet.used_range.as_deref(), Some("A1:B10"));
    assert_eq!((sheet.max_row, sheet.max_col), (Some(9), Some(1)));
}

#[test]
fn xlsx_implicit_and_explicit_cell_references_produce_the_same_structure() {
    // The same sheet with every reference spelled out: the payload must
    // be identical, so the normalization adds nothing of its own and
    // survives a parser release that defaults implicit rows to the
    // 0-based coordinate.
    assert_eq!(
        xlsx_payload_of(&xlsx_implicit_row_worksheet()),
        xlsx_payload_of(&xlsx_explicit_row_worksheet())
    );
}

#[test]
fn xlsx_explicit_cell_references_keep_their_own_coordinates() {
    // Explicit `c/@r` references keep their own coordinates on sparse rows,
    // rows without `r` (implied index 1), row indices far past the cell,
    // and cells whose unparseable `r` falls back to the row default. The
    // one exception is the malformed-OOXML shape where an explicit cell
    // sits exactly one row below its enclosing `<row r>` (for example,
    // `<row r="5"><c r="A6">`), which office_oxide 0.1.17 stores
    // identically to an omitted `c/@r`.
    let sheets = [
        (
            "<row r=\"5\"><c r=\"A5\"><v>1</v></c></row>",
            "A5",
            4,
            "A5:A5",
        ),
        ("<row><c r=\"A5\"><v>1</v></c></row>", "A5", 4, "A5:A5"),
        (
            "<row r=\"0\"><c r=\"A5\"><v>1</v></c></row>",
            "A5",
            4,
            "A5:A5",
        ),
        (
            "<row r=\"9999999\"><c r=\"A1\"><v>1</v></c></row>",
            "A1",
            0,
            "A1:A1",
        ),
        (
            "<row r=\"3\"><c r=\"A0\"><v>1</v></c></row>",
            "A3",
            2,
            "A3:A3",
        ),
    ];
    for (rows, reference, row, used_range) in sheets {
        let xlsx = xlsx_payload_of(&xlsx_worksheet(rows));
        let sheet = &xlsx.sheets[0];
        let cells = sheet
            .cells
            .iter()
            .map(|cell| (cell.reference.as_str(), cell.row))
            .collect::<Vec<_>>();
        assert_eq!(cells, [(reference, row)], "{rows}");
        assert_eq!(sheet.used_range.as_deref(), Some(used_range), "{rows}");
    }

    // Known malformed-OOXML collision in office_oxide 0.1.17: `<row r="5"><c r="A6">`
    // parses to `row.index == 5` and `cell.reference.row == 5`, matching an omitted
    // `c/@r`, so it normalizes to row 4 ("A5").
    let collision = xlsx_payload_of(&xlsx_worksheet(
        "<row r=\"5\"><c r=\"A6\"><v>1</v></c></row>",
    ));
    let sheet = &collision.sheets[0];
    assert_eq!(
        sheet
            .cells
            .iter()
            .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
            .collect::<Vec<_>>(),
        [("A5", 4, 0)]
    );
    assert_eq!(sheet.used_range.as_deref(), Some("A5:A5"));
    assert_eq!((sheet.max_row, sheet.max_col), (Some(4), Some(0)));
}

#[test]
fn xlsx_row_index_zero_keeps_cells_at_the_first_row() {
    // `<row r="0">` is not a legal Excel row, but the parser accepts
    // the index as written and defaults its cells to it; the correction
    // must leave those cells at row 0 instead of underflowing below it.
    let xlsx = xlsx_payload_of(&xlsx_worksheet("<row r=\"0\"><c><v>1</v></c></row>"));
    let sheet = &xlsx.sheets[0];
    assert_eq!(
        sheet
            .cells
            .iter()
            .map(|cell| (cell.reference.as_str(), cell.row))
            .collect::<Vec<_>>(),
        [("A1", 0)]
    );
    assert_eq!(sheet.used_range.as_deref(), Some("A1:A1"));
}

#[test]
fn xlsx_mixed_explicit_and_implicit_cells_share_row_coordinates() {
    let xlsx = xlsx_payload_of(&xlsx_worksheet(
        "<row r=\"1\"><c r=\"A1\"><v>1</v></c><c><v>2</v></c></row>\
             <row r=\"2\"><c r=\"A2\"><v>3</v></c><c><v>4</v></c></row>\
             <row><c><v>5</v></c><c r=\"D3\"><v>6</v></c></row>",
    ));
    let sheet = &xlsx.sheets[0];
    assert_eq!(
        sheet
            .cells
            .iter()
            .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
            .collect::<Vec<_>>(),
        [
            ("A1", 0, 0),
            ("B1", 0, 1),
            ("A2", 1, 0),
            ("B2", 1, 1),
            ("A3", 2, 0),
            ("D3", 2, 3),
        ]
    );
    assert_eq!(sheet.used_range.as_deref(), Some("A1:D3"));
    assert_eq!((sheet.max_row, sheet.max_col), (Some(2), Some(3)));
}

#[test]
fn xlsx_fully_implicit_rows_use_sequential_zero_based_coordinates() {
    let xlsx = xlsx_payload_of(&xlsx_worksheet(
        "<row><c><v>1</v></c><c/></row>\
             <row><c><v>2</v></c><c/></row>",
    ));
    let sheet = &xlsx.sheets[0];
    assert_eq!(
        sheet
            .cells
            .iter()
            .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
            .collect::<Vec<_>>(),
        [("A1", 0, 0), ("B1", 0, 1), ("A2", 1, 0), ("B2", 1, 1)]
    );
    assert_eq!(sheet.used_range.as_deref(), Some("A1:B2"));
    assert_eq!((sheet.max_row, sheet.max_col), (Some(1), Some(1)));
}

#[test]
fn xlsx_implicit_cells_cover_sparse_and_last_excel_rows() {
    let sparse = xlsx_payload_of(&xlsx_worksheet("<row r=\"5\"><c><v>10</v></c><c/></row>"));
    let sheet = &sparse.sheets[0];
    assert_eq!(
        sheet
            .cells
            .iter()
            .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
            .collect::<Vec<_>>(),
        [("A5", 4, 0), ("B5", 4, 1)]
    );
    assert_eq!(sheet.cells[0].value, Some(XlsxScalar::Number(10.0)));
    assert_eq!(sheet.cells[1].value, None);
    assert_eq!(sheet.used_range.as_deref(), Some("A5:B5"));
    assert_eq!((sheet.max_row, sheet.max_col), (Some(4), Some(1)));

    let last = xlsx_payload_of(&xlsx_worksheet("<row r=\"1048576\"><c/></row>"));
    let sheet = &last.sheets[0];
    assert_eq!(
        sheet
            .cells
            .iter()
            .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
            .collect::<Vec<_>>(),
        [("A1048576", 1_048_575, 0)]
    );
    assert_eq!(sheet.used_range.as_deref(), Some("A1048576:A1048576"));
    assert_eq!((sheet.max_row, sheet.max_col), (Some(1_048_575), Some(0)));
}

#[test]
fn xlsx_uniform_implicit_shared_formulas_keep_their_relative_rows() {
    let xlsx = xlsx_payload_of(&xlsx_worksheet(
        "<row><c/><c><f t=\"shared\" ref=\"B1:B2\" si=\"0\">A1</f><v>10</v></c></row>\
             <row><c/><c><f t=\"shared\" si=\"0\"/><v>20</v></c></row>",
    ));
    let sheet = &xlsx.sheets[0];
    assert_eq!(
        sheet
            .cells
            .iter()
            .map(|cell| (cell.reference.as_str(), cell.row, cell.col))
            .collect::<Vec<_>>(),
        [("A1", 0, 0), ("B1", 0, 1), ("A2", 1, 0), ("B2", 1, 1)]
    );
    assert_eq!(sheet.cells[1].formula.as_deref(), Some("A1"));
    assert_eq!(sheet.cells[3].formula.as_deref(), Some("A2"));
    assert_eq!(sheet.cells[1].value, Some(XlsxScalar::Number(10.0)));
    assert_eq!(sheet.cells[3].value, Some(XlsxScalar::Number(20.0)));
    assert_eq!(sheet.formulas_dropped, 0);
    assert_eq!(sheet.used_range.as_deref(), Some("A1:B2"));
    assert_eq!((sheet.max_row, sheet.max_col), (Some(1), Some(1)));
}

#[test]
fn xlsx_already_zero_based_implicit_rows_are_not_shifted_again() {
    let worksheet = xlsx_implicit_row_worksheet();
    let zip = structure_xlsx_package(&[&worksheet], None);
    let raw = office_oxide::xlsx::XlsxDocument::from_reader(Cursor::new(&zip))
        .expect("fixture parses cleanly");
    let mut fixed = raw.clone();
    for worksheet in &mut fixed.worksheets {
        for row in &mut worksheet.rows {
            let row_index = row.index;
            for cell in &mut row.cells {
                cell.reference.row = row_index.saturating_sub(1);
            }
        }
    }
    assert_eq!(structure_xlsx(&raw, None), structure_xlsx(&fixed, None));
}

/// Escape text for a worksheet SSt/inline/error value.
fn xml_text(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A workbook over caller-built worksheet parts, with an optional
/// shared-string part (referenced as index 0). Worksheets are named
/// `Sheet0`, `Sheet1`, … in part order.
fn structure_xlsx_package(sheets: &[&str], shared: Option<&str>) -> Vec<u8> {
    structure_xlsx_package_with(sheets, shared, None, false)
}

/// [`structure_xlsx_package`] with the two parts number-format decoding
/// needs: an `xl/styles.xml` and the 1904 date-system flag.
fn structure_xlsx_package_with(
    sheets: &[&str],
    shared: Option<&str>,
    styles: Option<&str>,
    date1904: bool,
) -> Vec<u8> {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let workbook_sheets: String = (0..sheets.len())
        .map(|index| {
            format!(
                "<sheet name=\"Sheet{index}\" sheetId=\"{}\" r:id=\"rId{}\"/>",
                index + 1,
                index + 1
            )
        })
        .collect();
    let workbook_properties = if date1904 {
        "<workbookPr date1904=\"1\"/>"
    } else {
        ""
    };
    let workbook = format!(
        "<?xml version=\"1.0\"?><workbook xmlns=\"{M}\" xmlns:r=\"{R}\">\
             {workbook_properties}<sheets>\
             {workbook_sheets}</sheets><definedNames>\
             <definedName name=\"Fan\">Sheet0!$A$1</definedName></definedNames></workbook>"
    );
    let sheet_rels: String = (0..sheets.len())
        .map(|index| {
            format!(
                "<Relationship Id=\"rId{}\" Type=\"{R}/worksheet\" \
                     Target=\"worksheets/sheet{index}.xml\"/>",
                index + 1
            )
        })
        .collect();
    let mut extra_rel_index = sheets.len() + 1;
    let mut shared_rel = String::new();
    if shared.is_some() {
        shared_rel = format!(
            "<Relationship Id=\"rId{extra_rel_index}\" Type=\"{R}/sharedStrings\" \
                 Target=\"sharedStrings.xml\"/>"
        );
        extra_rel_index += 1;
    }
    let styles_rel = if styles.is_some() {
        format!(
            "<Relationship Id=\"rId{extra_rel_index}\" Type=\"{R}/styles\" \
                 Target=\"styles.xml\"/>"
        )
    } else {
        String::new()
    };
    let workbook_rels = format!(
        "<?xml version=\"1.0\"?><Relationships \
             xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
             {sheet_rels}{shared_rel}{styles_rel}</Relationships>"
    );
    let content_types = "<?xml version=\"1.0\"?>\
<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
</Types>";
    let root_rels = format!(
        "<?xml version=\"1.0\"?><Relationships \
             xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">\
             <Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
             </Relationships>"
    );
    let mut parts: Vec<(String, Vec<u8>)> = vec![
        (
            "[Content_Types].xml".to_string(),
            content_types.as_bytes().to_vec(),
        ),
        ("_rels/.rels".to_string(), root_rels.as_bytes().to_vec()),
        ("xl/workbook.xml".to_string(), workbook.as_bytes().to_vec()),
        (
            "xl/_rels/workbook.xml.rels".to_string(),
            workbook_rels.as_bytes().to_vec(),
        ),
    ];
    for (index, sheet) in sheets.iter().enumerate() {
        parts.push((
            format!("xl/worksheets/sheet{index}.xml"),
            sheet.as_bytes().to_vec(),
        ));
    }
    if let Some(shared) = shared {
        parts.push((
            "xl/sharedStrings.xml".to_string(),
            shared.as_bytes().to_vec(),
        ));
    }
    if let Some(styles) = styles {
        parts.push(("xl/styles.xml".to_string(), styles.as_bytes().to_vec()));
    }
    let refs: Vec<(&str, &[u8])> = parts
        .iter()
        .map(|(name, body)| (name.as_str(), body.as_slice()))
        .collect();
    zip_of(&refs)
}

/// The sheet part for a fan-out workbook: every cell references
/// shared string 0.
fn structure_xlsx_fanout_sheet(cells: usize) -> String {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let rows: String = (1..=cells)
        .map(|row| format!("<row r=\"{row}\"><c r=\"A{row}\" t=\"s\"><v>0</v></c></row>"))
        .collect();
    format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{rows}</sheetData>\
             <mergeCells count=\"1\"><mergeCell ref=\"A1:A2\"/></mergeCells></worksheet>"
    )
}

/// One shared string as the workbook's SST part.
fn structure_xlsx_shared_sst(shared: &str) -> String {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    format!(
        "<?xml version=\"1.0\"?><sst xmlns=\"{M}\" count=\"1\" uniqueCount=\"1\">\
             <si><t>{}</t></si></sst>",
        xml_text(shared)
    )
}

/// A one-sheet workbook whose `cells` cells all reference one shared
/// string: the SST fan-out shape.
fn structure_xlsx_shared_fanout(shared: &str, cells: usize) -> Vec<u8> {
    let sheet = structure_xlsx_fanout_sheet(cells);
    let shared = structure_xlsx_shared_sst(shared);
    structure_xlsx_package(&[&sheet], Some(&shared))
}

/// A workbook carrying all three text shapes — shared string (A1),
/// inline string (A2), error (A3) — so the per-cell cap can be held
/// across every shape in one pass.
fn structure_xlsx_text_shapes(shared: &str, inline: &str, error: &str) -> Vec<u8> {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let sheet = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\" t=\"s\"><v>0</v></c></row>\
             <row r=\"2\"><c r=\"A2\" t=\"inlineStr\"><is><t>{}</t></is></c></row>\
             <row r=\"3\"><c r=\"A3\" t=\"e\"><v>{}</v></c></row>\
             </sheetData></worksheet>",
        xml_text(inline),
        xml_text(error)
    );
    let shared = structure_xlsx_shared_sst(shared);
    structure_xlsx_package(&[&sheet], Some(&shared))
}

#[test]
fn the_xlsx_cell_text_cap_bounds_every_text_shape_at_codepoint_boundaries() {
    // A 40,000-scalar multi-byte string in all three text shapes: the
    // default 32,768-scalar cap cuts each on a codepoint boundary, and
    // both truncation markers say so.
    let long = "é".repeat(40_000);
    let report = structure_of(
        "text.xlsx",
        &structure_xlsx_text_shapes(&long, &long, &long),
    );
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(xlsx.text_truncated);
    assert!(!xlsx.entries_truncated);
    assert_eq!(xlsx.sheets[0].cells.len(), 3);
    for cell in &xlsx.sheets[0].cells {
        assert!(cell.value_truncated, "{}", cell.reference);
        let Some(XlsxScalar::Text(text)) = &cell.value else {
            panic!("{} is not text", cell.reference);
        };
        assert_eq!(text.chars().count(), DEFAULT_XLSX_CELL_CHARS);
        // 'é' is two UTF-8 bytes: a byte cut would not be a codepoint
        // boundary (and `long.starts_with` would fail).
        assert_eq!(text.len(), DEFAULT_XLSX_CELL_CHARS * 2);
        assert!(long.starts_with(text.as_ref()));
    }
    // Text inside the cap is untouched and unflagged.
    let short = "within budget";
    let report = structure_of(
        "short.xlsx",
        &structure_xlsx_text_shapes(short, short, short),
    );
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(!xlsx.text_truncated);
    for cell in &xlsx.sheets[0].cells {
        assert!(!cell.value_truncated, "{}", cell.reference);
        assert_eq!(cell.value, Some(XlsxScalar::Text(short.into())));
    }
    // The cap counts scalar values, not bytes: a multibyte string
    // whose byte length exceeds the cap but whose scalar count does
    // not is within budget, so it is neither cut nor flagged.
    let wide = "é".repeat(20_000);
    let report = structure_of(
        "wide.xlsx",
        &structure_xlsx_text_shapes(&wide, &wide, &wide),
    );
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(!xlsx.text_truncated);
    for cell in &xlsx.sheets[0].cells {
        assert!(!cell.value_truncated, "{}", cell.reference);
        assert_eq!(cell.value, Some(XlsxScalar::Text(wide.as_str().into())));
    }
}

#[test]
fn the_xlsx_cell_text_cap_honours_a_positive_override() {
    let shared = "é".repeat(100);
    let options = StructureOptions::default().with_max_cell_chars(10);
    let report = document_structure(
        structure_xlsx_shared_fanout(&shared, 1),
        Some("capped.xlsx"),
        None,
        Backend::Auto,
        &options,
    )
    .unwrap();
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    let cell = &xlsx.sheets[0].cells[0];
    assert!(cell.value_truncated);
    let Some(XlsxScalar::Text(text)) = &cell.value else {
        panic!("text expected");
    };
    assert_eq!(text.chars().count(), 10);
    assert!(shared.starts_with(text.as_ref()));
    assert!(xlsx.text_truncated);
}

/// A workbook stylesheet with the number formats the temporal decode
/// exercises: declared date/datetime/duration codes, the built-in time
/// and date ids, a plain number, General, a mixed `positive;negative`
/// format, and a bare cell format that inherits its `cellStyleXfs`
/// number format.
fn structure_xlsx_temporal_styles() -> String {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    format!(
        "<?xml version=\"1.0\"?><styleSheet xmlns=\"{M}\">\
             <numFmts count=\"4\">\
             <numFmt numFmtId=\"164\" formatCode=\"yyyy-mm-dd\"/>\
             <numFmt numFmtId=\"165\" formatCode=\"yyyy-mm-dd hh:mm:ss\"/>\
             <numFmt numFmtId=\"166\" formatCode=\"[hh]:mm:ss\"/>\
             <numFmt numFmtId=\"167\" formatCode=\"0.00;[Red]yyyy-mm-dd\"/>\
             </numFmts>\
             <cellStyleXfs count=\"1\"><xf numFmtId=\"14\"/></cellStyleXfs>\
             <cellXfs count=\"10\">\
             <xf numFmtId=\"0\"/>\
             <xf numFmtId=\"164\"/>\
             <xf numFmtId=\"165\"/>\
             <xf numFmtId=\"21\"/>\
             <xf numFmtId=\"166\"/>\
             <xf numFmtId=\"14\"/>\
             <xf numFmtId=\"2\"/>\
             <xf numFmtId=\"0\" xfId=\"0\"/>\
             <xf numFmtId=\"167\"/><xf numFmtId=\"27\"/>\
             </cellXfs></styleSheet>"
    )
}

/// One worksheet part over the temporal stylesheet, covering every
/// temporal shape plus the formula and `t="d"` cases.
fn structure_xlsx_temporal_sheet() -> String {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\" s=\"1\"><v>46037</v></c></row>\
             <row r=\"2\"><c r=\"A2\" s=\"2\"><v>46037.5</v></c></row>\
             <row r=\"3\"><c r=\"A3\" s=\"3\"><v>0.5</v></c></row>\
             <row r=\"4\"><c r=\"A4\" s=\"4\"><v>1.520833333333333</v></c></row>\
             <row r=\"5\"><c r=\"A5\" s=\"5\"><v>46037</v></c></row>\
             <row r=\"6\"><c r=\"A6\" s=\"6\"><v>46037</v></c></row>\
             <row r=\"7\"><c r=\"A7\"><v>3.5</v></c></row>\
             <row r=\"8\"><c r=\"A8\" s=\"7\"><v>46037</v></c></row>\
             <row r=\"9\"><c r=\"A9\" s=\"1\"><v>60</v></c></row>\
             <row r=\"10\"><c r=\"A10\" s=\"1\"><f>DATE(2026,1,15)</f><v>46037</v></c></row>\
             <row r=\"11\"><c r=\"A11\" s=\"1\"><f>TODAY()</f></c></row>\
             <row r=\"12\"><c r=\"A12\" t=\"d\"><v>2026-01-02T03:04:05.120</v></c></row>\
             <row r=\"13\"><c r=\"A13\" s=\"8\"><v>3.5</v></c></row>\
             <row r=\"14\"><c r=\"A14\" s=\"8\"><v>-3.5</v></c></row><row r=\"15\"><c r=\"A15\" s=\"9\"><v>46037</v></c></row><row r=\"16\"><c r=\"A16\" s=\"1\"><v>NaN</v></c></row><row r=\"17\"><c r=\"A17\" s=\"1\"><v>inf</v></c></row><row r=\"18\"><c r=\"A18\" s=\"1\"><v>1e300</v></c></row>\
             </sheetData></worksheet>"
    )
}

pub(super) fn xlsx_temporal_report(date1904: bool) -> XlsxStructure {
    let styles = structure_xlsx_temporal_styles();
    let sheet = structure_xlsx_temporal_sheet();
    let report = document_structure(
        structure_xlsx_package_with(&[&sheet], None, Some(&styles), date1904),
        Some("temporal.xlsx"),
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    xlsx
}

#[test]
fn the_xlsx_temporal_cells_decode_with_provenance() {
    let xlsx = xlsx_temporal_report(false);
    assert!(!xlsx.date1904);
    assert!(!xlsx.number_format_omitted);
    let by_ref = |reference: &str| {
        xlsx.sheets[0]
            .cells
            .iter()
            .find(|cell| cell.reference == reference)
            .unwrap_or_else(|| panic!("{reference}"))
    };

    // Date, datetime, time and elapsed duration from declared and
    // built-in formats.
    let a1 = by_ref("A1");
    assert_eq!(a1.kind, "date");
    assert_eq!(a1.value, Some(XlsxScalar::Text("2026-01-15".into())));
    assert_eq!(a1.raw_serial, Some(46037.0));
    assert_eq!(a1.number_format_id, Some(164));
    assert_eq!(a1.number_format.as_deref(), Some("yyyy-mm-dd"));
    assert!(!a1.value_truncated);

    let a2 = by_ref("A2");
    assert_eq!(a2.kind, "datetime");
    assert_eq!(
        a2.value,
        Some(XlsxScalar::Text("2026-01-15T12:00:00".into()))
    );
    assert_eq!(a2.raw_serial, Some(46037.5));
    assert_eq!(a2.number_format_id, Some(165));

    let a3 = by_ref("A3");
    assert_eq!(a3.kind, "time");
    assert_eq!(a3.value, Some(XlsxScalar::Text("12:00:00".into())));
    assert_eq!(a3.raw_serial, Some(0.5));
    // The built-in code text is reported for a built-in id.
    assert_eq!(a3.number_format_id, Some(21));
    assert_eq!(a3.number_format.as_deref(), Some("h:mm:ss"));

    let a4 = by_ref("A4");
    assert_eq!(a4.kind, "duration");
    assert_eq!(a4.value, Some(XlsxScalar::Text("PT36H30M".into())));
    assert_eq!(a4.number_format_id, Some(166));
    assert_eq!(a4.number_format.as_deref(), Some("[hh]:mm:ss"));

    // Built-in date id, and the bare cell format inheriting it.
    assert_eq!(by_ref("A5").kind, "date");
    assert_eq!(by_ref("A5").number_format_id, Some(14));
    assert_eq!(by_ref("A5").number_format.as_deref(), Some("m/d/yyyy"));
    assert_eq!(by_ref("A8").kind, "date");
    assert_eq!(by_ref("A8").number_format_id, Some(14));

    // A non-temporal styled number keeps its provenance and its value.
    let a6 = by_ref("A6");
    assert_eq!(a6.kind, "number");
    assert_eq!(a6.value, Some(XlsxScalar::Number(46037.0)));
    assert_eq!(a6.raw_serial, None);
    assert_eq!(a6.number_format_id, Some(2));
    assert_eq!(a6.number_format.as_deref(), Some("0.00"));
    // An unstyled number reports no provenance.
    let a7 = by_ref("A7");
    assert_eq!(a7.kind, "number");
    assert_eq!(a7.number_format_id, None);
    assert_eq!(a7.number_format, None);
    assert_eq!(a7.raw_serial, None);

    // The phantom 1900-02-29: declared kind, no value, the serial kept.
    let a9 = by_ref("A9");
    assert_eq!(a9.kind, "date");
    assert_eq!(a9.value, None);
    assert_eq!(a9.raw_serial, Some(60.0));

    // A cached formula result decodes through the same path, formula
    // and cache flag preserved; an uncached formula stays empty.
    let a10 = by_ref("A10");
    assert_eq!(a10.kind, "date");
    assert_eq!(a10.value, Some(XlsxScalar::Text("2026-01-15".into())));
    assert_eq!(a10.formula.as_deref(), Some("DATE(2026,1,15)"));
    assert!(a10.has_cached_value);
    assert_eq!(a10.raw_serial, Some(46037.0));
    let a11 = by_ref("A11");
    assert_eq!(a11.kind, "empty");
    assert_eq!(a11.value, None);
    assert_eq!(a11.raw_serial, None);
    assert!(!a11.has_cached_value);

    // `t="d"`: strict `T`, milliseconds kept, no serial.
    let a12 = by_ref("A12");
    assert_eq!(a12.kind, "datetime");
    assert_eq!(
        a12.value,
        Some(XlsxScalar::Text("2026-01-02T03:04:05.12".into()))
    );
    assert_eq!(a12.raw_serial, None);

    // A mixed `positive;negative` format: the sign picks the section, so
    // the positive cell stays a number and the negative one is a date
    // format over an unrepresentable serial.
    let a13 = by_ref("A13");
    assert_eq!(a13.kind, "number");
    assert_eq!(a13.raw_serial, None);
    let a14 = by_ref("A14");
    assert_eq!(a14.kind, "date");
    assert_eq!(a14.value, None);
    assert_eq!(a14.raw_serial, Some(-3.5));

    // A locale-dependent built-in id (office_oxide's table carries no
    // code text for 27–36/50–58): the id and the date classification are
    // reported, the code is not, and nothing claims it was omitted for
    // size.
    let a15 = by_ref("A15");
    assert_eq!(a15.kind, "date");
    assert_eq!(a15.value, Some(XlsxScalar::Text("2026-01-15".into())));
    assert_eq!(a15.raw_serial, Some(46037.0));
    assert_eq!(a15.number_format_id, Some(27));
    assert_eq!(a15.number_format, None);
    assert!(!xlsx.number_format_omitted);

    // Non-finite and out-of-calendar magnitudes are refused as dates but
    // kept exactly as the file states them.
    let a16 = by_ref("A16");
    assert_eq!(a16.kind, "date");
    assert_eq!(a16.value, None);
    assert!(a16.raw_serial.is_some_and(f64::is_nan));
    let a17 = by_ref("A17");
    assert_eq!(a17.kind, "date");
    assert_eq!(a17.value, None);
    assert!(a17.raw_serial.is_some_and(|serial| serial.is_infinite()));
    let a18 = by_ref("A18");
    assert_eq!(a18.kind, "date");
    assert_eq!(a18.value, None);
    assert_eq!(a18.raw_serial, Some(1.0e300));
}

#[test]
fn the_xlsx_temporal_decode_honours_the_1904_date_system() {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let sheet = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\" s=\"1\"><v>0</v></c></row>\
             <row r=\"2\"><c r=\"A2\" s=\"1\"><v>0.5</v></c></row>\
             <row r=\"3\"><c r=\"A3\" s=\"1\"><v>44575</v></c></row>\
             </sheetData></worksheet>"
    );
    let report = document_structure(
        structure_xlsx_package_with(
            &[&sheet],
            None,
            Some(&structure_xlsx_temporal_styles()),
            true,
        ),
        Some("mac.xlsx"),
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(xlsx.date1904);
    let by_ref = |reference: &str| {
        xlsx.sheets[0]
            .cells
            .iter()
            .find(|cell| cell.reference == reference)
            .unwrap()
    };
    assert_eq!(
        by_ref("A1").value,
        Some(XlsxScalar::Text("1904-01-01".into()))
    );
    assert_eq!(
        by_ref("A2").value,
        Some(XlsxScalar::Text("1904-01-01T12:00:00".into()))
    );
    assert_eq!(
        by_ref("A3").value,
        Some(XlsxScalar::Text("2026-01-15".into()))
    );
    assert_eq!(by_ref("A1").raw_serial, Some(0.0));
}

#[test]
fn an_oversized_number_format_leaves_the_cell_non_temporal() {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let huge = "y".repeat(5 * 1024 * 1024);
    let styles = format!(
        "<?xml version=\"1.0\"?><styleSheet xmlns=\"{M}\">\
             <numFmts count=\"1\"><numFmt numFmtId=\"164\" formatCode=\"{huge}\"/></numFmts>\
             <cellXfs count=\"1\"><xf numFmtId=\"164\"/></cellXfs></styleSheet>"
    );
    let sheet = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\" s=\"0\"><v>46037</v></c></row>\
             </sheetData></worksheet>"
    );
    let report = document_structure(
        structure_xlsx_package_with(&[&sheet], None, Some(&styles), false),
        Some("hostile.xlsx"),
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .unwrap();
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(xlsx.number_format_omitted);
    let cell = &xlsx.sheets[0].cells[0];
    assert_eq!(cell.kind, "number");
    assert_eq!(cell.value, Some(XlsxScalar::Number(46037.0)));
    assert_eq!(cell.number_format, None);
    assert_eq!(cell.number_format_id, Some(164));
    assert_eq!(cell.raw_serial, None);
}

#[test]
fn a_repeated_shared_string_is_interned_once_per_sst_index() {
    // One SST entry, four cells: every cell shares the one capped
    // `Arc<str>`, so the fan-out costs one allocation, never four.
    let report = structure_of(
        "fanout.xlsx",
        &structure_xlsx_shared_fanout("repeated label", 4),
    );
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    let texts: Vec<&Arc<str>> = xlsx.sheets[0]
        .cells
        .iter()
        .filter_map(|cell| match &cell.value {
            Some(XlsxScalar::Text(text)) => Some(text),
            _ => None,
        })
        .collect();
    assert_eq!(texts.len(), 4);
    for text in &texts[1..] {
        assert!(Arc::ptr_eq(texts[0], text));
    }
}

#[test]
fn the_xlsx_text_budget_stops_emission_and_keeps_metadata() {
    // 256 Ki four-byte scalars (1 MiB of UTF-8) across 64 cells plus a
    // 65th temporal cell, with a 2×2^20-scalar per-cell cap: Phase 1
    // metadata is charged before cells, leaving strictly less than 64 MiB
    // so 63 complete 1 MiB cells fit and the 64th exceeds the 64 MiB
    // cumulative byte budget — stopping emission with both markers set
    // while metadata stays complete.
    let shared = "🦀".repeat(256 * 1024);
    let options = StructureOptions::default().with_max_cell_chars(2 * 1024 * 1024);
    // The 65th cell is temporal: its ten-byte ISO date must charge the
    // same budget as shared text rather than slipping through as a new
    // value shape after earlier cells exhaust the 64 MiB budget.
    let sheet = structure_xlsx_fanout_sheet(64).replace(
        "</sheetData>",
        "<row r=\"65\"><c r=\"A65\" s=\"0\"><v>46037</v></c></row></sheetData>",
    );
    let shared = structure_xlsx_shared_sst(&shared);
    let styles = "<?xml version=\"1.0\"?><styleSheet \
             xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">\
             <cellXfs count=\"1\"><xf numFmtId=\"14\"/></cellXfs></styleSheet>";
    let report = document_structure(
        structure_xlsx_package_with(&[&sheet], Some(&shared), Some(styles), false),
        Some("fanout.xlsx"),
        None,
        Backend::Auto,
        &options,
    )
    .unwrap();
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    let sheet = &xlsx.sheets[0];
    // Phase 1 charges the `"Fan"` defined name (14 bytes), `"Sheet0"`
    // header (6 bytes), `"A1:A2"` merge ref (5 bytes), and the `"Sheet0"`
    // tab (6 bytes), 31 bytes total, before cells (and any per-cell
    // `number_format` bytes also charge the budget), leaving 64 MiB - 31
    // bytes so 63 complete 1 MiB cells fit.
    assert_eq!(sheet.cells.len(), 63);
    assert!(xlsx.entries_truncated);
    assert!(xlsx.text_truncated);
    // The per-field cap did not fire (each cell is below the scalar
    // override); the UTF-8 byte budget alone stopped the walk.
    assert!(sheet.cells.iter().all(|cell| !cell.value_truncated));
    // Metadata is intact: the full computed range, the sheet name,
    // the merged range and the defined name.
    assert_eq!(sheet.used_range.as_deref(), Some("A1:A65"));
    assert_eq!((sheet.max_row, sheet.max_col), (Some(64), Some(0)));
    assert_eq!(sheet.name, "Sheet0");
    assert_eq!(sheet.merged_cells, ["A1:A2"]);
    assert_eq!(xlsx.defined_names.len(), 1);
    assert_eq!(xlsx.defined_names[0].name, "Fan");
}

#[test]
fn the_xlsx_text_budget_is_shared_across_sheets() {
    // Two sheets, 33 cells each, 1 MiB per cell: the 64 MiB budget is
    // the whole payload's (with Phase 1 metadata: defined name, two sheet
    // names, two merge refs, and two tab names, 48 bytes total, charged
    // first), so the first sheet emits all 33 and the second stops after 30. The
    // second sheet still exists with its complete metadata — the budget
    // halts emission, not the sheet walk.
    let shared = "a".repeat(1024 * 1024);
    let first = structure_xlsx_fanout_sheet(33);
    let second = structure_xlsx_fanout_sheet(33);
    let sst = structure_xlsx_shared_sst(&shared);
    let options = StructureOptions::default().with_max_cell_chars(2 * 1024 * 1024);
    let report = document_structure(
        structure_xlsx_package(&[&first, &second], Some(&sst)),
        Some("two-sheets.xlsx"),
        None,
        Backend::Auto,
        &options,
    )
    .unwrap();
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert_eq!(xlsx.sheets.len(), 2);
    assert_eq!(xlsx.sheets[0].cells.len(), 33);
    assert_eq!(xlsx.sheets[1].cells.len(), 30);
    assert!(xlsx.entries_truncated);
    assert!(xlsx.text_truncated);
    assert_eq!(xlsx.sheets[1].name, "Sheet1");
    assert_eq!(xlsx.sheets[1].used_range.as_deref(), Some("A1:A33"));
    assert_eq!(xlsx.sheets[1].merged_cells, ["A1:A2"]);
}

fn structure_xlsx_with_extras(
    sheet_xml: &str,
    comments_xml: Option<&str>,
    sheet_rels_xml: Option<&str>,
    defined_names_xml: &str,
    sheet_name: &str,
) -> Vec<u8> {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    const CT: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
    let workbook = format!(
        "<?xml version=\"1.0\"?><workbook xmlns=\"{M}\" xmlns:r=\"{R}\">\
             <sheets><sheet name=\"{}\" sheetId=\"1\" r:id=\"rId1\"/></sheets>\
             {defined_names_xml}</workbook>",
        xml_text(sheet_name)
    );
    let workbook_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
             </Relationships>"
    );
    let content_types = format!(
        "<?xml version=\"1.0\"?><Types xmlns=\"{CT}\">\
             <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
             <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
             <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
             </Types>"
    );
    let root_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
             </Relationships>"
    );
    let mut parts: Vec<(&str, Vec<u8>)> = vec![
        ("[Content_Types].xml", content_types.into_bytes()),
        ("_rels/.rels", root_rels.into_bytes()),
        ("xl/workbook.xml", workbook.into_bytes()),
        ("xl/_rels/workbook.xml.rels", workbook_rels.into_bytes()),
        ("xl/worksheets/sheet1.xml", sheet_xml.as_bytes().to_vec()),
    ];
    if let Some(rels) = sheet_rels_xml {
        parts.push((
            "xl/worksheets/_rels/sheet1.xml.rels",
            rels.as_bytes().to_vec(),
        ));
    }
    if let Some(comments) = comments_xml {
        parts.push(("xl/comments1.xml", comments.as_bytes().to_vec()));
    }
    let borrowed: Vec<(&str, &[u8])> = parts.iter().map(|(k, v)| (*k, v.as_slice())).collect();
    zip_of(&borrowed)
}

#[test]
fn xlsx_non_value_text_fields_are_capped_and_flagged() {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    let long = "é".repeat(40_000);
    let formula = format!("\"{long}\"");
    // Keep the external relationship target under office_oxide's 64 KiB
    // `MAX_RELATIONSHIP_TARGET_BYTES` while still exceeding `DEFAULT_XLSX_CELL_CHARS`.
    let href = format!("https://example.com/{}", "a".repeat(40_000));
    let sheet_xml = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\" xmlns:r=\"{R}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><f>{}</f><v>1</v></c></row>\
             </sheetData><hyperlinks>\
             <hyperlink ref=\"A1\" r:id=\"rId2\" tooltip=\"{}\"/>\
             </hyperlinks></worksheet>",
        xml_text(&formula),
        xml_text(&long),
    );
    let sheet_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/comments\" Target=\"../comments1.xml\"/>\
             <Relationship Id=\"rId2\" Type=\"{R}/hyperlink\" Target=\"{}\" TargetMode=\"External\"/>\
             </Relationships>",
        xml_text(&href),
    );
    let comments_xml = format!(
        "<?xml version=\"1.0\"?><comments xmlns=\"{M}\">\
             <authors><author>{}</author></authors>\
             <commentList><comment ref=\"A1\" authorId=\"0\"><text><t>{}</t></text></comment></commentList>\
             </comments>",
        xml_text(&long),
        xml_text(&long),
    );
    let defined_names = format!(
        "<definedNames><definedName name=\"BigName\" localSheetId=\"0\">{}</definedName></definedNames>",
        xml_text(&long)
    );
    let zip = structure_xlsx_with_extras(
        &sheet_xml,
        Some(&comments_xml),
        Some(&sheet_rels),
        &defined_names,
        "Data",
    );
    let report = structure_of("capped-fields.xlsx", &zip);
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(xlsx.text_truncated);
    assert!(!xlsx.entries_truncated);
    let sheet = &xlsx.sheets[0];
    assert_eq!(sheet.formulas_dropped, 0);
    assert!(!sheet.comments_truncated);

    let cell = &sheet.cells[0];
    assert!(cell.formula_truncated);
    assert!(!cell.value_truncated);
    let capped_formula = cell.formula.as_deref().expect("formula present");
    assert_eq!(capped_formula.chars().count(), DEFAULT_XLSX_CELL_CHARS);
    assert!(formula.starts_with(capped_formula));

    let comment = &sheet.comments[0];
    assert!(comment.text_truncated);
    assert_eq!(comment.text.chars().count(), DEFAULT_XLSX_CELL_CHARS);
    assert!(long.starts_with(&comment.text));
    assert_eq!(
        comment.author.as_deref().unwrap().chars().count(),
        DEFAULT_XLSX_CELL_CHARS
    );

    let dn = &xlsx.defined_names[0];
    assert!(dn.text_truncated);
    assert_eq!(dn.value.chars().count(), DEFAULT_XLSX_CELL_CHARS);
    assert!(long.starts_with(&dn.value));

    let link = &sheet.hyperlinks[0];
    assert!(link.text_truncated);
    assert_eq!(
        link.href.as_deref().unwrap().chars().count(),
        DEFAULT_XLSX_CELL_CHARS
    );
    assert_eq!(
        link.tooltip.as_deref().unwrap().chars().count(),
        DEFAULT_XLSX_CELL_CHARS
    );
}

#[test]
fn xlsx_cumulative_text_budget_bounds_comments_and_formulas() {
    // 65 comments of 1 MiB each under a 2 MiB per-field cap: the sheet
    // name ("Comments", 8 bytes) and each comment's `cell_ref` ("A1".."A63")
    // also charge the 64 MiB cumulative budget, so 63 complete 1 MiB
    // comments fit and the 64th exceeds 64 MiB — tripping
    // `entries_truncated`, `text_truncated`, and `sheet.comments_truncated`.
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    let one_mib = "c".repeat(1024 * 1024);
    let mut comment_entries = String::new();
    for idx in 1..=65 {
        comment_entries.push_str(&format!(
            "<comment ref=\"A{idx}\"><text><t>{one_mib}</t></text></comment>"
        ));
    }
    let comments_xml = format!(
        "<?xml version=\"1.0\"?><comments xmlns=\"{M}\"><commentList>{comment_entries}</commentList></comments>"
    );
    let sheet_xml = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>1</v></c></row></sheetData></worksheet>"
    );
    let sheet_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/comments\" Target=\"../comments1.xml\"/>\
             </Relationships>"
    );
    let zip = structure_xlsx_with_extras(
        &sheet_xml,
        Some(&comments_xml),
        Some(&sheet_rels),
        "",
        "Comments",
    );
    let options = StructureOptions::default()
        .with_max_bytes(128 * 1024 * 1024)
        .with_max_cell_chars(2 * 1024 * 1024);
    let report = document_structure(
        zip,
        Some("many-comments.xlsx"),
        None,
        Backend::Auto,
        &options,
    )
    .unwrap();
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(xlsx.entries_truncated);
    assert!(xlsx.text_truncated);
    let sheet = &xlsx.sheets[0];
    assert!(sheet.comments_truncated);
    assert_eq!(sheet.comments.len(), 63);

    // 65 formula cells of 1 MiB each: the sheet and tab names ("Formulas",
    // 8 bytes each) are charged in Phase 1, leaving 64 MiB - 16 bytes -> 63
    // complete 1 MiB formula cells fit and the 64th trips the cumulative budget.
    let one_mib_formula = "a".repeat(1024 * 1024);
    let mut rows = String::new();
    for idx in 1..=65 {
        rows.push_str(&format!(
            "<row r=\"{idx}\"><c r=\"A{idx}\"><f>{one_mib_formula}</f><v>1</v></c></row>"
        ));
    }
    let formula_sheet = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{rows}</sheetData></worksheet>"
    );
    let formula_zip = structure_xlsx_with_extras(&formula_sheet, None, None, "", "Formulas");
    let formula_report = document_structure(
        formula_zip,
        Some("many-formulas.xlsx"),
        None,
        Backend::Auto,
        &options,
    )
    .unwrap();
    let StructurePayload::Xlsx(formula_xlsx) = formula_report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(formula_xlsx.entries_truncated);
    assert!(formula_xlsx.text_truncated);
    assert_eq!(formula_xlsx.sheets[0].cells.len(), 63);
    assert!(!formula_xlsx.sheets[0].comments_truncated);
}

#[test]
fn xlsx_upstream_dropped_shared_formulas_are_reported_on_sheet() {
    // A shared-formula master exceeding Excel's 8,192-char limit plus one
    // follower causes office_oxide to drop both formulas and record
    // `ws.formulas_dropped == 2` while preserving cached values.
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let oversized_master = format!("\"{}\"", "x".repeat(8_200));
    let sheet_xml = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><f t=\"shared\" ref=\"A1:A2\" si=\"0\">{}</f><v>10</v></c></row>\
             <row r=\"2\"><c r=\"A2\"><f t=\"shared\" si=\"0\"/><v>20</v></c></row>\
             </sheetData></worksheet>",
        xml_text(&oversized_master)
    );
    let zip = structure_xlsx_with_extras(&sheet_xml, None, None, "", "Shared");
    let report = structure_of("dropped-shared.xlsx", &zip);
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    let sheet = &xlsx.sheets[0];
    assert_eq!(sheet.formulas_dropped, 2);
    assert_eq!(sheet.cells.len(), 2);
    assert_eq!(sheet.cells[0].formula, None);
    assert!(!sheet.cells[0].has_cached_value);
    assert_eq!(sheet.cells[0].value, Some(XlsxScalar::Number(10.0)));
    assert_eq!(sheet.cells[1].formula, None);
    assert!(!sheet.cells[1].has_cached_value);
    assert_eq!(sheet.cells[1].value, Some(XlsxScalar::Number(20.0)));
}

#[test]
fn xlsx_upstream_comments_truncated_flag_propagates_to_sheet() {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let sheet_xml = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>1</v></c></row></sheetData></worksheet>"
    );
    let zip = structure_xlsx_with_extras(&sheet_xml, None, None, "", "UpstreamLoss");
    let mut raw = office_oxide::xlsx::XlsxDocument::from_reader(Cursor::new(&zip))
        .expect("fixture parses cleanly");
    raw.worksheets[0].comments_truncated = true;
    let xlsx = structure_xlsx(&raw, None);
    assert!(xlsx.sheets[0].comments_truncated);
}

#[test]
fn xlsx_headers_merges_tabs_and_refs_are_capped_at_multibyte_boundaries() {
    // Cap+1 multibyte strings on every file-controlled metadata field
    // outside cell values/formulas: sheet name, declared_dimension,
    // merged_cells, chartsheets, unreadable_sheets, hyperlink.cell_ref,
    // and comment.cell_ref.
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    const CT: &str = "http://schemas.openxmlformats.org/package/2006/content-types";

    let cap = 16usize;
    let over = "é".repeat(cap + 1);
    let expected = "é".repeat(cap);

    let workbook = format!(
        "<?xml version=\"1.0\"?><workbook xmlns=\"{M}\" xmlns:r=\"{R}\"><sheets>\
             <sheet name=\"{over}\" sheetId=\"1\" r:id=\"rId1\"/>\
             <sheet name=\"{over}\" sheetId=\"2\" r:id=\"rId2\"/>\
             <sheet name=\"{over}\" sheetId=\"3\" r:id=\"rId3\"/>\
             </sheets></workbook>"
    );
    let workbook_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet1.xml\"/>\
             <Relationship Id=\"rId2\" Type=\"{R}/chartsheet\" Target=\"chartsheets/chart1.xml\"/>\
             <Relationship Id=\"rId3\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet3.xml\"/>\
             </Relationships>"
    );
    let sheet1 = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\" xmlns:r=\"{R}\">\
             <dimension ref=\"{over}\"/>\
             <sheetData><row r=\"1\"><c r=\"A1\"><v>1</v></c></row></sheetData>\
             <mergeCells count=\"1\"><mergeCell ref=\"{over}\"/></mergeCells>\
             <hyperlinks><hyperlink ref=\"{over}\" location=\"A1\"/></hyperlinks>\
             </worksheet>"
    );
    let sheet1_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/comments\" Target=\"../comments1.xml\"/>\
             </Relationships>"
    );
    let comments = format!(
        "<?xml version=\"1.0\"?><comments xmlns=\"{M}\"><commentList>\
             <comment ref=\"{over}\"><text><t>ok</t></text></comment>\
             </commentList></comments>"
    );
    let chart1 = format!("<?xml version=\"1.0\"?><chartsheet xmlns=\"{M}\"/>");
    let content_types = format!(
        "<?xml version=\"1.0\"?><Types xmlns=\"{CT}\">\
             <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
             <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
             <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
             </Types>"
    );
    let root_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
             </Relationships>"
    );
    let zip = zip_of(&[
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
        ("xl/worksheets/sheet1.xml", sheet1.as_bytes()),
        (
            "xl/worksheets/_rels/sheet1.xml.rels",
            sheet1_rels.as_bytes(),
        ),
        ("xl/comments1.xml", comments.as_bytes()),
        ("xl/chartsheets/chart1.xml", chart1.as_bytes()),
        ("xl/worksheets/sheet3.xml", b"<worksheet"),
    ]);

    let options = StructureOptions::default().with_max_cell_chars(cap);
    let report = document_structure(zip, Some("capped-meta.xlsx"), None, Backend::Auto, &options)
        .expect("workbook parses cleanly");
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(xlsx.text_truncated);
    assert!(!xlsx.entries_truncated);
    assert_eq!(xlsx.chartsheets, vec![expected.clone()]);
    assert_eq!(xlsx.unreadable_sheets, vec![expected.clone()]);

    let sheet = &xlsx.sheets[0];
    assert_eq!(sheet.name, expected);
    assert_eq!(sheet.declared_dimension.as_deref(), Some(expected.as_str()));
    assert_eq!(sheet.merged_cells, vec![expected.clone()]);
    assert_eq!(sheet.hyperlinks.len(), 1);
    assert_eq!(sheet.hyperlinks[0].cell_ref, expected);
    assert!(sheet.hyperlinks[0].text_truncated);
    assert_eq!(sheet.comments.len(), 1);
    assert_eq!(sheet.comments[0].cell_ref, expected);
    assert!(sheet.comments[0].text_truncated);
}

#[test]
fn xlsx_multi_sheet_budget_exhaustion_omits_sheets_whole() {
    // 65 worksheets each carrying a 1 MiB name and one cell under a 2 MiB
    // per-field cap: 64 sheets fill the 64 MiB cumulative text budget
    // exactly, and the 65th sheet is omitted whole (never emitted with an
    // empty placeholder name and never marshalling its cells). Tabs are
    // charged after the worksheet metadata, so no budget is left for them.
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    const CT: &str = "http://schemas.openxmlformats.org/package/2006/content-types";

    let one_mib_name = "s".repeat(1024 * 1024);
    let mut sheet_tags = String::new();
    let mut wb_rels = String::new();
    let sheet_xml = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>42</v></c></row></sheetData></worksheet>"
    );
    let mut parts: Vec<(String, Vec<u8>)> = Vec::new();
    for idx in 1..=65 {
        sheet_tags.push_str(&format!(
            "<sheet name=\"{one_mib_name}\" sheetId=\"{idx}\" r:id=\"rId{idx}\"/>"
        ));
        wb_rels.push_str(&format!(
                "<Relationship Id=\"rId{idx}\" Type=\"{R}/worksheet\" Target=\"worksheets/sheet{idx}.xml\"/>"
            ));
        parts.push((
            format!("xl/worksheets/sheet{idx}.xml"),
            sheet_xml.as_bytes().to_vec(),
        ));
    }
    let workbook = format!(
        "<?xml version=\"1.0\"?><workbook xmlns=\"{M}\" xmlns:r=\"{R}\"><sheets>{sheet_tags}</sheets></workbook>"
    );
    let workbook_rels =
        format!("<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">{wb_rels}</Relationships>");
    let content_types = format!(
        "<?xml version=\"1.0\"?><Types xmlns=\"{CT}\">\
             <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
             <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
             <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
             </Types>"
    );
    let root_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
             </Relationships>"
    );
    let mut all_parts: Vec<(&str, &[u8])> = vec![
        ("[Content_Types].xml", content_types.as_bytes()),
        ("_rels/.rels", root_rels.as_bytes()),
        ("xl/workbook.xml", workbook.as_bytes()),
        ("xl/_rels/workbook.xml.rels", workbook_rels.as_bytes()),
    ];
    for (path, bytes) in &parts {
        all_parts.push((path.as_str(), bytes.as_slice()));
    }
    let zip = zip_of(&all_parts);

    let options = StructureOptions::default()
        .with_max_bytes(128 * 1024 * 1024)
        .with_max_cell_chars(2 * 1024 * 1024);
    let report = document_structure(zip, Some("huge-tabs.xlsx"), None, Backend::Auto, &options)
        .expect("workbook parses cleanly");
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert_eq!(xlsx.sheets.len(), 64);
    assert!(xlsx.tabs.is_empty());
    assert!(xlsx.entries_truncated);
    assert!(xlsx.text_truncated);
    assert!(xlsx.sheets.iter().all(|s| s.name.len() == 1024 * 1024));
    assert!(xlsx.sheets.iter().all(|s| s.cells.len() == 1));
}

#[test]
fn xlsx_per_cell_number_format_charges_cumulative_text_budget() {
    // A 255-scalar format code built from 4-byte emoji is 1,011 UTF-8
    // bytes (at the per-style cap, never omitted). Repeated across 66,500
    // numeric cells (well below MAX_STRUCTURE_ENTRIES = 200,000), its
    // per-cell byte charge hits the 64 MiB cumulative budget while
    // keeping one shared `Arc<str>` across emitted cells.
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let fmt_code = format!("\"{}\"0", "🦀".repeat(252));
    assert_eq!(fmt_code.chars().count(), MAX_XLSX_NUMBER_FORMAT_CHARS);
    let fmt_bytes = fmt_code.len();
    assert_eq!(fmt_bytes, 1 + 252 * 4 + 2);

    let styles = format!(
        "<?xml version=\"1.0\"?><styleSheet xmlns=\"{M}\"><numFmts count=\"1\">\
             <numFmt numFmtId=\"164\" formatCode=\"{}\"/>\
             </numFmts><cellXfs count=\"1\"><xf numFmtId=\"164\"/></cellXfs></styleSheet>",
        xml_text(&fmt_code).replace('"', "&quot;")
    );
    let total_cells = 66_500usize;
    let mut rows = String::with_capacity(total_cells * 48);
    for row in 1..=total_cells {
        rows.push_str(&format!(
            "<row r=\"{row}\"><c r=\"A{row}\" s=\"0\"><v>1</v></c></row>"
        ));
    }
    let sheet_xml = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{rows}</sheetData></worksheet>"
    );
    let zip = structure_xlsx_package_with(&[&sheet_xml], None, Some(&styles), false);

    let report = document_structure(
        zip,
        Some("fmt-budget.xlsx"),
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .expect("workbook parses cleanly");
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert!(!xlsx.number_format_omitted);
    assert!(xlsx.entries_truncated);
    assert!(xlsx.text_truncated);
    let sheet = &xlsx.sheets[0];
    // Phase 1 charged defined_name "Fan" (3) + "Sheet0!$A$1" (11) +
    // sheet.name "Sheet0" (6) + tab.name "Sheet0" (6) = 26 bytes (no
    // mergeCells in this sheet).
    let expected_cells = (MAX_XLSX_STRUCTURE_TEXT_BYTES - 26) / fmt_bytes;
    assert_eq!(sheet.cells.len(), expected_cells);
    let first_fmt = sheet.cells[0]
        .number_format
        .as_ref()
        .expect("number format present");
    assert!(
        sheet
            .cells
            .iter()
            .all(|c| Arc::ptr_eq(c.number_format.as_ref().unwrap(), first_fmt))
    );
}

#[test]
fn xlsx_cell_text_budget_latch_stops_zero_text_cells_on_later_sheets() {
    // Sheet0 trips MAX_XLSX_STRUCTURE_TEXT_BYTES while remaining_text_bytes
    // is still positive. Sheet1 holds plain numeric (zero-text-byte) cells:
    // the cell-only text-exhaustion latch must stop Phase 2 emission across
    // later sheets rather than letting zero-byte cells repopulate Sheet1.
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let chunk = DEFAULT_XLSX_CELL_CHARS; // 32,768 ASCII bytes (no per-cell truncation)
    // Each sheet name is charged once for its header and once for its tab.
    let phase1_bytes = "Fan".len() + "Sheet0!$A$1".len() + 2 * ("Sheet0".len() + "Sheet1".len());
    let remaining_after_phase1 = MAX_XLSX_STRUCTURE_TEXT_BYTES - phase1_bytes;
    let admitted_on_sheet0 = remaining_after_phase1 / chunk;
    let leftover_bytes = remaining_after_phase1 % chunk;
    assert!(
        leftover_bytes > 0,
        "fixture must leave positive remaining_text_bytes after tripping the budget"
    );

    let mut sheet0_rows = String::with_capacity((admitted_on_sheet0 + 1) * 48);
    for row in 1..=(admitted_on_sheet0 + 1) {
        use std::fmt::Write;
        let _ = write!(
            sheet0_rows,
            "<row r=\"{row}\"><c r=\"A{row}\" t=\"s\"><v>0</v></c></row>"
        );
    }
    let sheet0_xml = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{sheet0_rows}</sheetData></worksheet>"
    );
    let sheet1_xml = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>1</v></c></row>\
             <row r=\"2\"><c r=\"A2\"><v>2</v></c></row>\
             </sheetData></worksheet>"
    );
    let sst = structure_xlsx_shared_sst(&"a".repeat(chunk));
    let zip = structure_xlsx_package(&[&sheet0_xml, &sheet1_xml], Some(&sst));

    let report = structure_of("latch-two-sheets.xlsx", &zip);
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert_eq!(xlsx.sheets.len(), 2);
    assert_eq!(xlsx.sheets[0].cells.len(), admitted_on_sheet0);
    assert!(
        xlsx.sheets[1].cells.is_empty(),
        "zero-text numeric cells on Sheet1 must remain stopped after Sheet0 tripped the budget"
    );
    assert_eq!(xlsx.sheets[1].used_range.as_deref(), Some("A1:A2"));
    assert!(xlsx.entries_truncated);
    assert!(xlsx.text_truncated);
}

#[test]
fn xlsx_cell_text_budget_exact_fit_and_one_byte_over_boundary() {
    // Cell-side cumulative text budget boundary:
    // - bytes == remaining_text_bytes -> admitted cleanly, neither truncation flag set
    // - bytes == remaining_text_bytes + 1 -> refused, both truncation flags set
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let chunk = DEFAULT_XLSX_CELL_CHARS; // 32,768 ASCII bytes
    // The defined name, its value, the sheet header, and the tab name.
    let phase1_bytes = "Fan".len() + "Sheet0!$A$1".len() + "Sheet0".len() + "Sheet0".len();
    let remaining_after_phase1 = MAX_XLSX_STRUCTURE_TEXT_BYTES - phase1_bytes;
    let full_cells = remaining_after_phase1 / chunk;
    let exact_tail = remaining_after_phase1 % chunk;
    assert!(
        exact_tail > 0 && exact_tail < DEFAULT_XLSX_CELL_CHARS,
        "tail cell must stay within per-cell cap so only the cumulative budget is exercised"
    );

    let mut base_rows = String::with_capacity(full_cells * 48);
    for row in 1..=full_cells {
        use std::fmt::Write;
        let _ = write!(
            base_rows,
            "<row r=\"{row}\"><c r=\"A{row}\" t=\"s\"><v>0</v></c></row>"
        );
    }
    let tail_row = full_cells + 1;
    let build_case = |tail_bytes: usize| -> XlsxStructure {
        let sheet_xml = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>{base_rows}\
                 <row r=\"{tail_row}\"><c r=\"A{tail_row}\" t=\"s\"><v>1</v></c></row>\
                 </sheetData></worksheet>"
        );
        let sst = format!(
            "<?xml version=\"1.0\"?><sst xmlns=\"{M}\" count=\"2\" uniqueCount=\"2\">\
                 <si><t>{}</t></si><si><t>{}</t></si></sst>",
            "a".repeat(chunk),
            "b".repeat(tail_bytes),
        );
        let zip = structure_xlsx_package(&[&sheet_xml], Some(&sst));
        let report = structure_of("cell-text-boundary.xlsx", &zip);
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        xlsx
    };

    let exact = build_case(exact_tail);
    assert_eq!(exact.sheets[0].cells.len(), full_cells + 1);
    assert!(!exact.entries_truncated);
    assert!(!exact.text_truncated);
    let tail_cell = &exact.sheets[0].cells[full_cells];
    assert!(!tail_cell.value_truncated);
    assert!(matches!(
        &tail_cell.value,
        Some(XlsxScalar::Text(text)) if text.len() == exact_tail
    ));

    let over = build_case(exact_tail + 1);
    assert_eq!(over.sheets[0].cells.len(), full_cells);
    assert!(over.entries_truncated);
    assert!(over.text_truncated);
}

#[test]
fn the_entry_cap_truncates_with_a_marker() {
    // The unified 200,000-entry boundary across metadata and cells,
    // measured through the real reader: 1 sheet + 1 tab + 199,998 cells
    // (= 200,000) fits; 199,999 or 200,000 cells truncate to 199,998 cells
    // with `entries_truncated == true` and `text_truncated == false`, while
    // Phase 1 sheet metadata stays intact.
    let cells = |count: usize| {
        let mut rows = String::with_capacity(count * 44);
        for row in 1..=count {
            use std::fmt::Write;
            let _ = write!(
                rows,
                "<row r=\"{row}\"><c r=\"A{row}\"><v>{row}</v></c></row>"
            );
        }
        let sheet = format!(
            "<?xml version=\"1.0\"?><worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>{rows}</sheetData></worksheet>"
        );
        structure_xlsx_with_extras(&sheet, None, None, "", "Big")
    };
    for (count, expected, truncated) in [
        (199_998, 199_998, false),
        (199_999, 199_998, true),
        (200_000, 199_998, true),
    ] {
        let report = structure_of("big.xlsx", &cells(count));
        let StructurePayload::Xlsx(xlsx) = report.payload else {
            panic!("xlsx payload expected");
        };
        assert_eq!(xlsx.sheets.len(), 1, "{count}");
        assert_eq!(
            xlsx.tabs
                .iter()
                .map(|tab| (tab.name.as_str(), tab.kind))
                .collect::<Vec<_>>(),
            [("Big", "worksheet")],
            "{count}"
        );
        assert_eq!(xlsx.sheets[0].cells.len(), expected, "{count}");
        assert_eq!(xlsx.entries_truncated, truncated, "{count}");
        // the entry cap is not a text bound: numeric cells carry no text
        assert!(!xlsx.text_truncated, "{count}");
        // Phase 1 sheet metadata stays complete past the cap: the FULL
        // computed range even when cells were dropped in Phase 2
        let sheet = &xlsx.sheets[0];
        assert_eq!(
            sheet.used_range.as_deref(),
            Some(format!("A1:A{count}").as_str()),
            "{count}"
        );
        assert_eq!(
            (sheet.max_row, sheet.max_col),
            (Some(count - 1), Some(0)),
            "{count}"
        );
        assert_eq!(sheet.name, "Big");
    }
}

#[test]
fn xlsx_metadata_entry_cap_bounds_comments_and_phase2_cells() {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    let comment_count = MAX_STRUCTURE_ENTRIES + 50;
    let single_comment = "<comment ref=\"A1\"><text><t>c</t></text></comment>";
    let mut comments = String::with_capacity(128 + comment_count * single_comment.len());
    comments.push_str("<?xml version=\"1.0\"?><comments xmlns=\"");
    comments.push_str(M);
    comments.push_str("\"><commentList>");
    for _ in 0..comment_count {
        comments.push_str(single_comment);
    }
    comments.push_str("</commentList></comments>");
    let sheet = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>1</v></c></row></sheetData></worksheet>"
    );
    let sheet_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
             <Relationship Id=\"rId1\" Type=\"{R}/comments\" Target=\"../comments1.xml\"/>\
             </Relationships>"
    );
    let zip = structure_xlsx_with_extras(&sheet, Some(&comments), Some(&sheet_rels), "", "Big");
    let report = structure_of("many-comments.xlsx", &zip);
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert_eq!(xlsx.sheets.len(), 1);
    let sheet = &xlsx.sheets[0];
    assert_eq!(sheet.comments.len(), MAX_STRUCTURE_ENTRIES - 1);
    assert!(sheet.cells.is_empty());
    assert!(xlsx.tabs.is_empty());
    let total_entries = xlsx.sheets.len()
        + xlsx.chartsheets.len()
        + xlsx.tabs.len()
        + xlsx.unreadable_sheets.len()
        + xlsx.unreadable_parts.len()
        + xlsx.defined_names.len()
        + sheet.merged_cells.len()
        + sheet.hyperlinks.len()
        + sheet.comments.len()
        + sheet.cells.len();
    assert_eq!(total_entries, MAX_STRUCTURE_ENTRIES);
    assert!(xlsx.entries_truncated);
    assert!(!xlsx.text_truncated);
    assert!(sheet.comments_truncated);
}

#[test]
fn xlsx_malformed_styles_degrades_safely_and_surfaces_unreadable_parts() {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let sheet = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\" s=\"1\"><v>46037</v></c></row>\
             </sheetData></worksheet>"
    );
    let zip = structure_xlsx_package_with(&[&sheet], None, Some("<styleSheet><broken"), false);

    let report = structure_of("bad-styles.xlsx", &zip);
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    let cell = &xlsx.sheets[0].cells[0];
    assert_eq!(cell.kind, "number");
    assert_eq!(cell.value, Some(XlsxScalar::Number(46_037.0)));
    assert_eq!(cell.raw_serial, None);
    assert_eq!(cell.number_format_id, None);
    assert_eq!(cell.number_format, None);
    assert_eq!(xlsx.unreadable_parts, ["xl/styles.xml"]);
    assert!(!xlsx.entries_truncated);
    assert!(!xlsx.text_truncated);

    // Per-field max_cell_chars also caps unreadable_parts and sets text_truncated.
    let capped_report = document_structure(
        zip,
        Some("bad-styles.xlsx"),
        None,
        Backend::Auto,
        &StructureOptions::default().with_max_cell_chars(8),
    )
    .expect("bad-styles with max_cell_chars=8");
    let StructurePayload::Xlsx(capped) = capped_report.payload else {
        panic!("xlsx payload expected");
    };
    assert_eq!(capped.unreadable_parts, ["xl/style"]);
    assert!(capped.text_truncated);
    assert!(!capped.entries_truncated);
}

#[test]
fn xlsx_truncated_worksheet_salvaged_rows_surface_damage_and_respect_cap() {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let truncated_sheet = format!(
        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
             <row r=\"1\"><c r=\"A1\"><v>10</v></c></row>\
             <row r=\"2\"><c r=\"A2\"><v>20</v></c></row>\
             <row r=\"3\"><c r=\"A3\"><v>30</v></c></row>\
             <row r=\"4\"><c r=\"A4\"><v>99"
    );
    let zip = structure_xlsx_package_with(&[&truncated_sheet], None, None, false);

    let report = structure_of("salvaged.xlsx", &zip);
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    assert_eq!(xlsx.sheets.len(), 1);
    let sheet = &xlsx.sheets[0];
    assert_eq!(sheet.used_range.as_deref(), Some("A1:A3"));
    assert_eq!(sheet.cells.len(), 3);
    let values: Vec<_> = sheet.cells.iter().map(|c| c.value.clone()).collect();
    assert_eq!(
        values,
        vec![
            Some(XlsxScalar::Number(10.0)),
            Some(XlsxScalar::Number(20.0)),
            Some(XlsxScalar::Number(30.0)),
        ]
    );
    let damage = sheet
        .damage
        .as_deref()
        .expect("truncated worksheet must surface damage notice");
    assert!(!damage.is_empty());
    assert!(!xlsx.entries_truncated);
    assert!(!xlsx.text_truncated);

    // Per-field max_cell_chars also caps sheet.damage and sets text_truncated.
    let capped_report = document_structure(
        zip,
        Some("salvaged.xlsx"),
        None,
        Backend::Auto,
        &StructureOptions::default().with_max_cell_chars(8),
    )
    .expect("salvaged worksheet with max_cell_chars=8");
    let StructurePayload::Xlsx(capped) = capped_report.payload else {
        panic!("xlsx payload expected");
    };
    let capped_damage = capped.sheets[0]
        .damage
        .as_deref()
        .expect("capped damage notice must remain Some");
    assert_eq!(capped_damage.chars().count(), 8);
    assert!(damage.starts_with(capped_damage));
    assert!(capped.text_truncated);
    assert!(!capped.entries_truncated);
}

/// A minimal oxide-lane workbook: one worksheet part per `sheets` entry, its
/// `<sheetData>` rows the given XML verbatim.
fn oxide_xlsx_workbook(sheets: &[(&str, &str)]) -> Vec<u8> {
    let main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let overrides: String = sheets
        .iter()
        .enumerate()
        .map(|(i, _)| format!(
            "<Override PartName=\"/xl/worksheets/sheet{}.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>",
            i + 1
        ))
        .collect();
    let ct = format!(
        "<?xml version=\"1.0\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>{overrides}</Types>"
    );
    let root_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"{rel_ns}/officeDocument\" Target=\"xl/workbook.xml\"/></Relationships>"
    );
    let declared: String = sheets
        .iter()
        .enumerate()
        .map(|(i, (name, _))| {
            format!(
                "<sheet name=\"{name}\" sheetId=\"{}\" r:id=\"rId{}\"/>",
                i + 1,
                i + 1
            )
        })
        .collect();
    let wb = format!(
        "<?xml version=\"1.0\"?><workbook xmlns=\"{main_ns}\" xmlns:r=\"{rel_ns}\"><sheets>{declared}</sheets></workbook>"
    );
    let sheet_rels: String = sheets
        .iter()
        .enumerate()
        .map(|(i, _)| format!(
            "<Relationship Id=\"rId{}\" Type=\"{rel_ns}/worksheet\" Target=\"worksheets/sheet{}.xml\"/>",
            i + 1,
            i + 1
        ))
        .collect();
    let mut parts: Vec<(String, Vec<u8>)> = vec![
        ("[Content_Types].xml".into(), ct.into_bytes()),
        ("_rels/.rels".into(), root_rels.into_bytes()),
        ("xl/workbook.xml".into(), wb.into_bytes()),
        (
            "xl/_rels/workbook.xml.rels".into(),
            format!(
                "<?xml version=\"1.0\"?><Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">{sheet_rels}</Relationships>"
            )
            .into_bytes(),
        ),
    ];
    for (i, (_, rows)) in sheets.iter().enumerate() {
        parts.push((
            format!("xl/worksheets/sheet{}.xml", i + 1),
            format!(
                "<?xml version=\"1.0\"?><worksheet xmlns=\"{main_ns}\"><sheetData>{rows}</sheetData></worksheet>"
            )
            .into_bytes(),
        ));
    }
    let refs: Vec<(&str, &[u8])> = parts
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    zip_of(&refs)
}

/// One inline-string cell at `column`/`row`.
fn inline_str_cell(column: &str, row: u32, text: &str) -> String {
    format!("<c r=\"{column}{row}\" t=\"inlineStr\"><is><t>{text}</t></is></c>")
}

#[test]
fn oxide_xlsx_compacts_sparse_empty_columns_without_altering_dense_sheets() {
    // 800 rows whose only populated cell sits in column XFD (column 16,384).
    let mut xfd_only_rows = String::new();
    for r in 1..=800 {
        xfd_only_rows.push_str(&format!(
            "<row r=\"{r}\">{}</row>",
            inline_str_cell("XFD", r, &format!("v{r}"))
        ));
    }
    let xfd_only = oxide_xlsx_workbook(&[("Sparse", &xfd_only_rows)]);
    let md = to_markdown(xfd_only, None, Some("xlsx"), Backend::Oxide, None)
        .unwrap()
        .output;
    assert!(
        md.len() < 32_768,
        "sparse XFD sheet expanded unexpectedly to {} bytes",
        md.len()
    );
    assert!(md.contains("| v1 |"));
    assert!(md.contains("| v800 |"));

    // Sparse interior gap: column A and column XFD populated across 800 rows.
    let mut gap_rows = String::new();
    for r in 1..=800 {
        let cells = format!(
            "{}{}",
            inline_str_cell("A", r, &format!("left{r}")),
            inline_str_cell("XFD", r, &format!("right{r}"))
        );
        gap_rows.push_str(&format!("<row r=\"{r}\">{cells}</row>"));
    }
    let gap_xlsx = oxide_xlsx_workbook(&[("Sparse", &gap_rows)]);
    let gap_md = to_markdown(gap_xlsx, None, Some("xlsx"), Backend::Oxide, None)
        .unwrap()
        .output;
    assert!(
        gap_md.len() < 65_536,
        "sparse A+XFD sheet expanded unexpectedly to {} bytes",
        gap_md.len()
    );
    assert!(gap_md.contains("| left1 | right1 |"));
    assert!(gap_md.contains("| left800 | right800 |"));

    // Normal dense sheet with a single empty spacer column B stays intact.
    let dense_xlsx = oxide_xlsx_workbook(&[(
        "Sparse",
        "<row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>H1</t></is></c><c r=\"C1\" t=\"inlineStr\"><is><t>H3</t></is></c></row>\
             <row r=\"2\"><c r=\"A2\" t=\"inlineStr\"><is><t>a</t></is></c><c r=\"C2\" t=\"inlineStr\"><is><t>c</t></is></c></row>",
    )]);
    let dense_md = to_markdown(dense_xlsx, None, Some("xlsx"), Backend::Oxide, None)
        .unwrap()
        .output;
    assert!(dense_md.contains("| H1 |  | H3 |"), "{dense_md:?}");
    assert!(dense_md.contains("| a |  | c |"), "{dense_md:?}");
}

#[test]
fn sparse_xlsx_compacts_to_exact_dense_markdown_with_one_profile_and_one_clone() {
    // Two rows whose only populated cells sit in column XFD: the span is
    // 16,384 columns wide with one populated column, so compaction pays.
    let rows = format!(
        "<row r=\"1\">{}</row><row r=\"2\">{}</row>",
        inline_str_cell("XFD", 1, "v1"),
        inline_str_cell("XFD", 2, "v2")
    );
    let xlsx = oxide_xlsx_workbook(&[("Sparse", &rows)]);

    let (passes, clones) = (xlsx_profile_passes(), xlsx_workbook_clones());
    let md = to_markdown(xlsx, None, Some("xlsx"), Backend::Oxide, None)
        .unwrap()
        .output;
    assert_eq!(
        md, "## Sparse\n\n| v1 |\n| --- |\n| v2 |",
        "the compacted table must be dense: {md:?}"
    );
    assert_eq!(
        xlsx_profile_passes() - passes,
        1,
        "one worksheet must be profiled exactly once"
    );
    assert_eq!(
        xlsx_workbook_clones() - clones,
        1,
        "the sparse workbook pays exactly one compaction clone"
    );
}

#[test]
fn dense_xlsx_renders_exactly_with_one_profile_and_no_clone() {
    // Columns A and C populated around one empty spacer column B: within
    // the compaction threshold, so the layout is rendered untouched.
    let rows = "<row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>H1</t></is></c><c r=\"C1\" t=\"inlineStr\"><is><t>H3</t></is></c></row>\
        <row r=\"2\"><c r=\"A2\" t=\"inlineStr\"><is><t>a</t></is></c><c r=\"C2\" t=\"inlineStr\"><is><t>c</t></is></c></row>";
    let xlsx = oxide_xlsx_workbook(&[("Dense", rows)]);

    let (passes, clones) = (xlsx_profile_passes(), xlsx_workbook_clones());
    let md = to_markdown(xlsx, None, Some("xlsx"), Backend::Oxide, None)
        .unwrap()
        .output;
    assert_eq!(
        md, "## Dense\n\n| H1 |  | H3 |\n| --- | --- | --- |\n| a |  | c |",
        "the dense layout must keep its spacer column: {md:?}"
    );
    assert_eq!(
        xlsx_profile_passes() - passes,
        1,
        "one worksheet must be profiled exactly once"
    );
    assert_eq!(
        xlsx_workbook_clones() - clones,
        0,
        "a dense workbook must not pay the compaction clone"
    );
}

#[test]
fn all_empty_sparse_xlsx_drops_the_sheet() {
    // The only cell is styled-empty at column XFD: nothing is populated, so
    // compaction clears the rows and the sheet renders as nothing at all.
    let xlsx = oxide_xlsx_workbook(&[("Blank", "<row r=\"1\"><c r=\"XFD1\"/></row>")]);

    let (passes, clones) = (xlsx_profile_passes(), xlsx_workbook_clones());
    let md = to_markdown(xlsx, None, Some("xlsx"), Backend::Oxide, None)
        .unwrap()
        .output;
    assert_eq!(md, "", "an all-empty sheet must render nothing: {md:?}");
    assert_eq!(
        xlsx_profile_passes() - passes,
        1,
        "one worksheet must be profiled exactly once"
    );
    assert_eq!(
        xlsx_workbook_clones() - clones,
        1,
        "the all-empty sparse workbook pays exactly one compaction clone"
    );
}

#[test]
fn mixed_sparse_and_dense_sheets_compact_only_the_sparse_ones() {
    // Three sheets in one workbook: a dense sheet with a spacer column, a
    // sparse XFD-only sheet, and a sheet whose only cell is styled-empty at
    // XFD. The sparse sheet compacts, the dense sheet keeps its layout, and
    // the all-empty sheet renders nothing; the workbook pays one clone and
    // profiles each sheet once.
    let dense = "<row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>H1</t></is></c><c r=\"C1\" t=\"inlineStr\"><is><t>H3</t></is></c></row>";
    let sparse = format!(
        "<row r=\"1\">{}</row><row r=\"2\">{}</row>",
        inline_str_cell("XFD", 1, "v1"),
        inline_str_cell("XFD", 2, "v2")
    );
    let blank = "<row r=\"1\"><c r=\"XFD1\"/></row>";
    let xlsx = oxide_xlsx_workbook(&[("Dense", dense), ("Sparse", &sparse), ("Blank", blank)]);

    let (passes, clones) = (xlsx_profile_passes(), xlsx_workbook_clones());
    let md = to_markdown(xlsx, None, Some("xlsx"), Backend::Oxide, None)
        .unwrap()
        .output;
    assert_eq!(
        md,
        "## Dense\n\n| H1 |  | H3 |\n| --- | --- | --- |\n\n## Sparse\n\n| v1 |\n| --- |\n| v2 |",
        "each sheet must keep its own layout: {md:?}"
    );
    assert_eq!(
        xlsx_profile_passes() - passes,
        3,
        "three worksheets must be profiled exactly once each"
    );
    assert_eq!(
        xlsx_workbook_clones() - clones,
        1,
        "the workbook pays exactly one compaction clone for its sparse sheet"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TabFixtureKind {
    Worksheet,
    Macro,
    Chart,
    Dialog,
    Unreadable,
    MissingPart,
    Partless,
    NonSheetRel,
}

struct TabFixtureDecl<'a> {
    name: &'a str,
    kind: TabFixtureKind,
    state: &'a str,
}

fn tab_decl<'a>(name: &'a str, kind: TabFixtureKind) -> TabFixtureDecl<'a> {
    TabFixtureDecl {
        name,
        kind,
        state: "visible",
    }
}

/// A workbook whose `<sheets>` declarations take the fixture kinds in the
/// caller's order: parsed worksheet/macro/chart/dialog parts, malformed,
/// missing and non-sheet relationship outcomes, and partless declarations.
fn xlsx_tab_package(decls: &[TabFixtureDecl<'_>]) -> Vec<u8> {
    const M: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    const R: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    const REL: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
    const CT: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
    const XNE: &str = "http://schemas.microsoft.com/office/excel/2006/main";
    const MACROSHEET_REL: &str =
        "http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet";

    let mut sheet_tags = String::new();
    let mut rel_entries = String::new();
    let mut sheet_parts: Vec<(String, Vec<u8>)> = Vec::new();
    for (index, decl) in decls.iter().enumerate() {
        let sheet_id = index + 1;
        let state = if decl.state == "visible" {
            String::new()
        } else {
            format!(" state=\"{}\"", decl.state)
        };
        if decl.kind == TabFixtureKind::Partless {
            sheet_tags.push_str(&format!(
                "<sheet name=\"{}\" sheetId=\"{sheet_id}\"{state}/>",
                decl.name
            ));
            continue;
        }
        let rid = format!("rId{sheet_id}");
        sheet_tags.push_str(&format!(
            "<sheet name=\"{}\" sheetId=\"{sheet_id}\"{state} r:id=\"{rid}\"/>",
            decl.name
        ));
        let (rel_type, target, bytes): (String, String, Option<Vec<u8>>) = match decl.kind {
            TabFixtureKind::Worksheet => (
                format!("{R}/worksheet"),
                format!("worksheets/sheet{sheet_id}.xml"),
                Some(
                    format!(
                        "<?xml version=\"1.0\"?><worksheet xmlns=\"{M}\"><sheetData>\
                         <row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>cell {sheet_id}</t></is></c></row>\
                         </sheetData></worksheet>"
                    )
                    .into_bytes(),
                ),
            ),
            TabFixtureKind::Macro => (
                MACROSHEET_REL.to_string(),
                format!("macrosheets/sheet{sheet_id}.xml"),
                Some(
                    format!(
                        "<?xml version=\"1.0\"?><xne:macrosheet xmlns=\"{M}\" xmlns:xne=\"{XNE}\">\
                         <sheetData><row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>macro cell</t></is></c></row>\
                         </sheetData></xne:macrosheet>"
                    )
                    .into_bytes(),
                ),
            ),
            TabFixtureKind::Chart => (
                format!("{R}/chartsheet"),
                format!("chartsheets/chart{sheet_id}.xml"),
                Some(format!("<?xml version=\"1.0\"?><chartsheet xmlns=\"{M}\"/>\n").into_bytes()),
            ),
            TabFixtureKind::Dialog => (
                format!("{R}/dialogsheet"),
                format!("dialogsheets/dialog{sheet_id}.xml"),
                Some(format!("<?xml version=\"1.0\"?><dialogsheet xmlns=\"{M}\"/>\n").into_bytes()),
            ),
            TabFixtureKind::Unreadable => (
                format!("{R}/worksheet"),
                format!("worksheets/sheet{sheet_id}.xml"),
                Some(b"<worksheet".to_vec()),
            ),
            TabFixtureKind::MissingPart => (
                format!("{R}/worksheet"),
                format!("worksheets/sheet{sheet_id}.xml"),
                None,
            ),
            TabFixtureKind::NonSheetRel => (
                format!("{R}/customXml"),
                format!("customXml/item{sheet_id}.xml"),
                None,
            ),
            TabFixtureKind::Partless => unreachable!(),
        };
        rel_entries.push_str(&format!(
            "<Relationship Id=\"{rid}\" Type=\"{rel_type}\" Target=\"{target}\"/>"
        ));
        if let Some(bytes) = bytes {
            sheet_parts.push((format!("xl/{target}"), bytes));
        }
    }

    let workbook = format!(
        "<?xml version=\"1.0\"?><workbook xmlns=\"{M}\" xmlns:r=\"{R}\"><sheets>{sheet_tags}</sheets></workbook>"
    );
    let workbook_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">{rel_entries}</Relationships>"
    );
    let content_types = format!(
        "<?xml version=\"1.0\"?><Types xmlns=\"{CT}\">\
         <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
         <Default Extension=\"xml\" ContentType=\"application/xml\"/>\
         <Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
         </Types>"
    );
    let root_rels = format!(
        "<?xml version=\"1.0\"?><Relationships xmlns=\"{REL}\">\
         <Relationship Id=\"rId1\" Type=\"{R}/officeDocument\" Target=\"xl/workbook.xml\"/>\
         </Relationships>"
    );
    let mut parts: Vec<(String, Vec<u8>)> = vec![
        (
            "[Content_Types].xml".to_string(),
            content_types.into_bytes(),
        ),
        ("_rels/.rels".to_string(), root_rels.into_bytes()),
        ("xl/workbook.xml".to_string(), workbook.into_bytes()),
        (
            "xl/_rels/workbook.xml.rels".to_string(),
            workbook_rels.into_bytes(),
        ),
    ];
    parts.extend(sheet_parts);
    let refs: Vec<(&str, &[u8])> = parts
        .iter()
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    zip_of(&refs)
}

fn xlsx_structure_with(package: Vec<u8>, options: &StructureOptions) -> XlsxStructure {
    let report = document_structure(package, Some("tabs.xlsx"), None, Backend::Auto, options)
        .expect("the tab fixture workbook parses");
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("xlsx payload expected");
    };
    xlsx
}

fn xlsx_structure(package: &[u8]) -> XlsxStructure {
    xlsx_structure_with(package.to_vec(), &StructureOptions::default())
}

fn tab_names_and_kinds(xlsx: &XlsxStructure) -> Vec<(&str, &str)> {
    xlsx.tabs
        .iter()
        .map(|tab| (tab.name.as_str(), tab.kind))
        .collect()
}

#[test]
fn xlsx_interleaved_tab_kinds_follow_declared_order() {
    let package = xlsx_tab_package(&[
        tab_decl("ChartTab", TabFixtureKind::Chart),
        tab_decl("Broken", TabFixtureKind::Unreadable),
        TabFixtureDecl {
            name: "Data",
            kind: TabFixtureKind::Worksheet,
            state: "hidden",
        },
        TabFixtureDecl {
            name: "Macro1",
            kind: TabFixtureKind::Macro,
            state: "veryHidden",
        },
        tab_decl("DialogTab", TabFixtureKind::Dialog),
    ]);
    let xlsx = xlsx_structure(&package);
    assert_eq!(
        tab_names_and_kinds(&xlsx),
        [
            ("ChartTab", "chart"),
            ("Broken", "unreadable"),
            ("Data", "worksheet"),
            ("Macro1", "macro"),
            ("DialogTab", "dialog"),
        ]
    );
    assert_eq!(
        xlsx.sheets
            .iter()
            .map(|sheet| sheet.name.as_str())
            .collect::<Vec<_>>(),
        ["Data", "Macro1"]
    );
    assert_eq!(
        xlsx.sheets
            .iter()
            .map(|sheet| sheet.state)
            .collect::<Vec<_>>(),
        ["hidden", "veryHidden"]
    );
    assert_eq!(xlsx.chartsheets, ["ChartTab", "DialogTab"]);
    assert_eq!(xlsx.unreadable_sheets, ["Broken"]);
    assert_eq!(xlsx.tabs[0].name, xlsx.chartsheets[0]);
    assert_eq!(xlsx.tabs[1].name, xlsx.unreadable_sheets[0]);
    assert_eq!(xlsx.tabs[2].name, xlsx.sheets[0].name);
    assert_eq!(xlsx.tabs[3].name, xlsx.sheets[1].name);
    assert_eq!(xlsx.tabs[4].name, xlsx.chartsheets[1]);
    assert_eq!(
        xlsx.sheets
            .iter()
            .map(|s| s.cells.len())
            .collect::<Vec<_>>(),
        [1, 1]
    );
}

#[test]
fn xlsx_macro_workbook_tabs_are_worksheet_then_macro() {
    let package = xlsx_tab_package(&[
        tab_decl("Data", TabFixtureKind::Worksheet),
        TabFixtureDecl {
            name: "Macro1",
            kind: TabFixtureKind::Macro,
            state: "veryHidden",
        },
    ]);
    let xlsx = xlsx_structure(&package);
    assert_eq!(
        tab_names_and_kinds(&xlsx),
        [("Data", "worksheet"), ("Macro1", "macro")]
    );
    assert_eq!(
        xlsx.sheets
            .iter()
            .map(|sheet| sheet.name.as_str())
            .collect::<Vec<_>>(),
        ["Data", "Macro1"]
    );
}

#[test]
fn xlsx_tabs_keep_declared_order_when_unreadable_records_are_reordered() {
    let package = xlsx_tab_package(&[
        tab_decl("A", TabFixtureKind::Unreadable),
        tab_decl("B", TabFixtureKind::MissingPart),
        tab_decl("Z", TabFixtureKind::Worksheet),
    ]);
    let xlsx = xlsx_structure(&package);
    assert_eq!(
        xlsx.unreadable_sheets,
        ["B", "A"],
        "the raw report order differs from declared order"
    );
    assert_eq!(
        tab_names_and_kinds(&xlsx),
        [("A", "unreadable"), ("B", "unreadable"), ("Z", "worksheet"),]
    );
    assert_eq!(
        xlsx.sheets
            .iter()
            .map(|sheet| sheet.name.as_str())
            .collect::<Vec<_>>(),
        ["Z"]
    );
}

#[test]
fn xlsx_tabs_align_around_an_unreadable_declaration() {
    let package = xlsx_tab_package(&[
        tab_decl("A", TabFixtureKind::Worksheet),
        tab_decl("B", TabFixtureKind::Unreadable),
        tab_decl("C", TabFixtureKind::Worksheet),
    ]);
    let xlsx = xlsx_structure(&package);
    assert_eq!(
        tab_names_and_kinds(&xlsx),
        [("A", "worksheet"), ("B", "unreadable"), ("C", "worksheet"),]
    );
    assert_eq!(
        xlsx.sheets
            .iter()
            .map(|sheet| sheet.name.as_str())
            .collect::<Vec<_>>(),
        ["A", "C"]
    );
    assert_eq!(xlsx.tabs[0].name, xlsx.sheets[0].name);
    assert_eq!(xlsx.tabs[2].name, xlsx.sheets[1].name);
}

#[test]
fn xlsx_tabs_mark_partless_and_non_sheet_relationships_unknown() {
    let package = xlsx_tab_package(&[
        tab_decl("Data", TabFixtureKind::Worksheet),
        tab_decl("NoRel", TabFixtureKind::Partless),
        tab_decl("Foreign", TabFixtureKind::NonSheetRel),
        tab_decl("After", TabFixtureKind::Worksheet),
    ]);
    let xlsx = xlsx_structure(&package);
    assert_eq!(
        tab_names_and_kinds(&xlsx),
        [
            ("Data", "worksheet"),
            ("NoRel", "unknown"),
            ("Foreign", "unknown"),
            ("After", "worksheet"),
        ]
    );
    assert_eq!(
        xlsx.sheets
            .iter()
            .map(|sheet| sheet.name.as_str())
            .collect::<Vec<_>>(),
        ["Data", "After"]
    );
    assert_eq!(xlsx.tabs[0].name, xlsx.sheets[0].name);
    assert_eq!(xlsx.tabs[3].name, xlsx.sheets[1].name);
}

#[test]
fn xlsx_tabs_resolve_all_parsed_duplicate_names_in_worksheets_order() {
    let package = xlsx_tab_package(&[
        tab_decl("Dup", TabFixtureKind::Worksheet),
        tab_decl("Unique", TabFixtureKind::Worksheet),
        tab_decl("Dup", TabFixtureKind::Chart),
        tab_decl("Dup", TabFixtureKind::Macro),
    ]);
    let xlsx = xlsx_structure(&package);
    assert_eq!(
        tab_names_and_kinds(&xlsx),
        [
            ("Dup", "worksheet"),
            ("Unique", "worksheet"),
            ("Dup", "chart"),
            ("Dup", "macro"),
        ]
    );
    assert_eq!(
        xlsx.sheets
            .iter()
            .map(|sheet| sheet.name.as_str())
            .collect::<Vec<_>>(),
        ["Dup", "Unique", "Dup"]
    );
}

#[test]
fn xlsx_tabs_mark_mixed_outcome_duplicate_names_unknown() {
    let with_unreadable = xlsx_structure(&xlsx_tab_package(&[
        tab_decl("Dup", TabFixtureKind::Worksheet),
        tab_decl("Dup", TabFixtureKind::Unreadable),
    ]));
    assert_eq!(
        tab_names_and_kinds(&with_unreadable),
        [("Dup", "unknown"), ("Dup", "unknown")]
    );
    assert_eq!(with_unreadable.sheets.len(), 1);
    assert_eq!(with_unreadable.unreadable_sheets, ["Dup"]);

    let with_unknown = xlsx_structure(&xlsx_tab_package(&[
        tab_decl("Dup", TabFixtureKind::Worksheet),
        tab_decl("Dup", TabFixtureKind::Partless),
    ]));
    assert_eq!(
        tab_names_and_kinds(&with_unknown),
        [("Dup", "unknown"), ("Dup", "unknown")]
    );
    assert_eq!(with_unknown.sheets.len(), 1);

    let all_unreadable = xlsx_structure(&xlsx_tab_package(&[
        tab_decl("Dup", TabFixtureKind::Unreadable),
        tab_decl("Dup", TabFixtureKind::Unreadable),
        tab_decl("Keep", TabFixtureKind::Worksheet),
    ]));
    assert_eq!(
        tab_names_and_kinds(&all_unreadable),
        [
            ("Dup", "unreadable"),
            ("Dup", "unreadable"),
            ("Keep", "worksheet"),
        ]
    );

    let unreadable_and_partless = xlsx_structure(&xlsx_tab_package(&[
        tab_decl("Dup", TabFixtureKind::Unreadable),
        tab_decl("Dup", TabFixtureKind::Partless),
        tab_decl("Keep", TabFixtureKind::Worksheet),
    ]));
    assert_eq!(
        tab_names_and_kinds(&unreadable_and_partless),
        [
            ("Dup", "unknown"),
            ("Dup", "unknown"),
            ("Keep", "worksheet"),
        ]
    );
    assert_eq!(
        unreadable_and_partless
            .sheets
            .iter()
            .map(|sheet| sheet.name.as_str())
            .collect::<Vec<_>>(),
        ["Keep"]
    );
    assert_eq!(unreadable_and_partless.unreadable_sheets, ["Dup"]);
}

#[test]
fn xlsx_tabs_match_unreadable_names_cut_at_the_upstream_report_limit() {
    let long_name = "N".repeat(300);
    let package = xlsx_tab_package(&[
        tab_decl(&long_name, TabFixtureKind::Unreadable),
        tab_decl("Keep", TabFixtureKind::Worksheet),
    ]);
    let xlsx = xlsx_structure(&package);
    assert_eq!(xlsx.tabs[0].name, long_name);
    assert_eq!(xlsx.tabs[0].kind, "unreadable");
    assert_eq!(xlsx.unreadable_sheets[0].chars().count(), 256);
}

#[test]
fn xlsx_tabs_sharing_an_unreadable_report_prefix_stay_unknown() {
    let prefix = "P".repeat(256);
    let unreadable_name = format!("{prefix}Unreadable");
    let partless_name = format!("{prefix}Partless");
    let xlsx = xlsx_structure(&xlsx_tab_package(&[
        tab_decl(&unreadable_name, TabFixtureKind::Unreadable),
        tab_decl(&partless_name, TabFixtureKind::Partless),
        tab_decl("Keep", TabFixtureKind::Worksheet),
    ]));
    assert_eq!(
        tab_names_and_kinds(&xlsx),
        [
            (unreadable_name.as_str(), "unknown"),
            (partless_name.as_str(), "unknown"),
            ("Keep", "worksheet"),
        ]
    );
    assert_eq!(
        xlsx.sheets
            .iter()
            .map(|sheet| sheet.name.as_str())
            .collect::<Vec<_>>(),
        ["Keep"]
    );
    assert_eq!(xlsx.unreadable_sheets, [prefix.as_str()]);
}

#[test]
fn xlsx_tabs_keep_parsed_worksheet_sharing_an_unreadable_report_prefix() {
    let prefix = "Q".repeat(256);
    let parsed_name = format!("{prefix}Parsed");
    let partless_name = format!("{prefix}Partless");
    let xlsx = xlsx_structure(&xlsx_tab_package(&[
        tab_decl(&parsed_name, TabFixtureKind::Worksheet),
        tab_decl(&partless_name, TabFixtureKind::Partless),
    ]));
    assert_eq!(
        tab_names_and_kinds(&xlsx),
        [
            (parsed_name.as_str(), "worksheet"),
            (partless_name.as_str(), "unknown"),
        ]
    );
    assert_eq!(xlsx.sheets.len(), 1);
    assert_eq!(xlsx.sheets[0].name, parsed_name);
}

#[test]
fn xlsx_tabs_mark_declarations_past_the_unreadable_report_cap_unknown() {
    let names: Vec<String> = (0..102).map(|index| format!("Broken{index}")).collect();
    let mut decls = vec![tab_decl("Intact", TabFixtureKind::Worksheet)];
    decls.extend(
        names
            .iter()
            .map(|name| tab_decl(name, TabFixtureKind::Unreadable)),
    );
    let xlsx = xlsx_structure(&xlsx_tab_package(&decls));
    assert_eq!(xlsx.unreadable_sheets.len(), 100);
    assert_eq!(xlsx.tabs.len(), 103);
    assert_eq!(xlsx.tabs[0].kind, "worksheet");
    assert!(
        xlsx.tabs[1..=100]
            .iter()
            .all(|tab| tab.kind == "unreadable")
    );
    assert!(xlsx.tabs[101..].iter().all(|tab| tab.kind == "unknown"));
    assert!(xlsx.entries_truncated);
    assert!(!xlsx.text_truncated);
}

#[test]
fn xlsx_tab_names_cap_at_max_cell_chars_and_mark_text_truncation() {
    let name = "é".repeat(20);
    let options = StructureOptions::default().with_max_cell_chars(8);
    let xlsx = xlsx_structure_with(
        xlsx_tab_package(&[tab_decl(&name, TabFixtureKind::Partless)]),
        &options,
    );
    assert_eq!(xlsx.tabs[0].name, "é".repeat(8));
    assert_eq!(xlsx.tabs[0].kind, "unknown");
    assert!(xlsx.text_truncated);
    assert!(!xlsx.entries_truncated);
    assert!(xlsx.sheets.is_empty());
}

#[test]
fn xlsx_tab_entry_cap_emits_a_prefix_and_sets_entries_truncated() {
    let names: Vec<String> = (0..MAX_STRUCTURE_ENTRIES + 10)
        .map(|index| format!("S{index}"))
        .collect();
    let decls: Vec<TabFixtureDecl<'_>> = names
        .iter()
        .map(|name| tab_decl(name, TabFixtureKind::Partless))
        .collect();
    let xlsx = xlsx_structure(&xlsx_tab_package(&decls));
    assert!(xlsx.sheets.is_empty());
    assert_eq!(xlsx.tabs.len(), MAX_STRUCTURE_ENTRIES);
    assert_eq!(xlsx.tabs[0].name, "S0");
    assert_eq!(
        xlsx.tabs[MAX_STRUCTURE_ENTRIES - 1].name,
        format!("S{}", MAX_STRUCTURE_ENTRIES - 1)
    );
    assert!(xlsx.tabs.iter().all(|tab| tab.kind == "unknown"));
    assert!(xlsx.entries_truncated);
    assert!(!xlsx.text_truncated);
}

#[test]
fn xlsx_tab_text_budget_stops_tabs_with_both_flags() {
    let name = "s".repeat(1024 * 1024);
    let decls: Vec<TabFixtureDecl<'_>> = (0..65)
        .map(|_| tab_decl(&name, TabFixtureKind::Partless))
        .collect();
    let options = StructureOptions::default()
        .with_max_bytes(128 * 1024 * 1024)
        .with_max_cell_chars(2 * 1024 * 1024);
    let xlsx = xlsx_structure_with(xlsx_tab_package(&decls), &options);
    assert_eq!(xlsx.tabs.len(), 64);
    assert!(
        xlsx.tabs
            .iter()
            .all(|tab| tab.name.len() == 1024 * 1024 && tab.kind == "unknown")
    );
    assert!(xlsx.entries_truncated);
    assert!(xlsx.text_truncated);
}

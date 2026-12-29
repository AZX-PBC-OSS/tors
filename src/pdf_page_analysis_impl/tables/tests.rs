//! Behavioural tests for banded reading order and table record reconstruction,
//! plus the bounded column-union contract.

use super::super::MAX_CROSSING_RATIO;
use super::super::frames::emitted_box;
use super::super::{
    PdfPageFrame, PlacedSpan, Row, Segment, SpanInput, analyze_page_spans, candidate_analysis,
    render_paragraph_page_text, render_visual_page_text,
};
use super::{MAX_TABLE_COLUMNS, merge_columns};

/// A Letter page frame: 612 x 792 pt, upright.
const LETTER: PdfPageFrame = PdfPageFrame {
    visible: (612.0, 792.0),
    rotation: 0,
};

const BODY_FONT_PT: f32 = 10.0;

/// The table's three columns: a description, a quantity, and a price, each
/// separated by a gutter well over the 8 pt table floor.
const DESCRIPTION_X: f32 = 50.0;
const DESCRIPTION_WIDTH: f32 = 250.0;
const QUANTITY_X: f32 = 340.0;
const PRICE_X: f32 = 420.0;

/// Six descriptions: long enough that the description column is a column of
/// prose, and distinct enough that a misordered record is visible.
const DESC_A: &str = "HVAC Rooftop Unit Replacement and";
const DESC_B: &str = "Controls Upgrade (Phase 2)";
const DESC_C: &str = "Window resealing and glazing works";
const DESC_D: &str = "Lobby millwork refinishing works";
const DESC_E: &str = "Roof drainage improvement works";
const DESC_F: &str = "Gutter and downpipe renewal works";

/// One upright run at `x`, baseline `y`, `width` wide.
fn run(text: &'static str, x: f32, y: f32, width: f32) -> SpanInput<'static> {
    SpanInput {
        text,
        font_name: "Helvetica",
        bbox: (x, y, width, BODY_FONT_PT),
        font_size: BODY_FONT_PT,
        is_bold: false,
        is_italic: false,
        rotation_degrees: 0.0,
        is_mirrored: false,
        is_furniture: false,
        wmode: 0,
    }
}

/// One table row: each cell is a run at its own column.
fn table_row(y: f32, cells: &[(&'static str, f32, f32)]) -> Vec<SpanInput<'static>> {
    cells
        .iter()
        .map(|&(text, x, width)| run(text, x, y, width))
        .collect()
}

/// A description-only row: a wrapped cell's continuation, or a subheader.
fn description(text: &'static str, y: f32) -> Vec<SpanInput<'static>> {
    table_row(y, &[(text, DESCRIPTION_X, DESCRIPTION_WIDTH)])
}

/// One complete record on its own row.
fn record(
    text: &'static str,
    quantity: &'static str,
    price: &'static str,
    y: f32,
) -> Vec<SpanInput<'static>> {
    table_row(
        y,
        &[
            (text, DESCRIPTION_X, DESCRIPTION_WIDTH),
            (quantity, QUANTITY_X, 45.0),
            (price, PRICE_X, 70.0),
        ],
    )
}

/// Assert `order` visits every span index exactly once.
fn assert_full_permutation(order: &[usize], span_count: usize) {
    assert_eq!(order.len(), span_count, "every span appears exactly once");
    let mut seen = vec![false; span_count];
    for &index in order {
        assert!(index < span_count, "index {index} out of range");
        assert!(!seen[index], "index {index} appears twice");
        seen[index] = true;
    }
}

/// `rows` rows of two-column prose at 12 pt pitch from `top`.
fn two_column_prose(rows: usize, top: f32) -> Vec<SpanInput<'static>> {
    let mut spans = Vec::new();
    for row in 0..rows {
        let y = top - 12.0 * row as f32;
        spans.push(run("quarterly engineering report", 50.0, y, 200.0));
        spans.push(run("quarterly engineering report", 320.0, y, 200.0));
    }
    spans
}

/// A three-column table whose first record wraps onto a second line, with the
/// values on the record's first line (a top-aligned wrapped description).
fn wrapped_table_top_aligned() -> Vec<SpanInput<'static>> {
    let mut spans = record(DESC_A, "12,500", "$450,000", 700.0);
    spans.extend(description(DESC_B, 688.0));
    spans.extend(record(DESC_C, "3,200", "$180,000", 676.0));
    spans.extend(record(DESC_D, "1,800", "$96,000", 664.0));
    spans.extend(record(DESC_E, "900", "$9,000", 652.0));
    spans.extend(record(DESC_F, "2,400", "$12,000", 640.0));
    spans
}

/// The same table drawn at 90 degrees on an upright page. A sideways reading
/// frame is 792 pt wide and 612 pt tall, so the records sit 200 pt lower than
/// they do upright and stay inside that height.
fn sideways_table() -> Vec<SpanInput<'static>> {
    wrapped_table_top_aligned()
        .iter()
        .map(|span| {
            let (x, y, width, height) = span.bbox;
            SpanInput {
                bbox: emitted_box((x, y - 200.0, width, height), (612.0, 792.0), 0, 90),
                rotation_degrees: 90.0,
                ..*span
            }
        })
        .collect()
}

/// `count` complete records at 12 pt pitch from `top`, one per description.
fn stacked_records(top: f32, count: usize) -> Vec<SpanInput<'static>> {
    [
        (DESC_A, "12,500", "$450,000"),
        (DESC_B, "3,200", "$180,000"),
        (DESC_C, "1,800", "$96,000"),
        (DESC_D, "900", "$9,000"),
        (DESC_E, "2,400", "$12,000"),
    ]
    .into_iter()
    .take(count)
    .enumerate()
    .flat_map(|(row, (text, quantity, price))| {
        record(text, quantity, price, top - 12.0 * row as f32)
    })
    .collect()
}

#[test]
fn a_top_aligned_wrapped_description_reads_as_one_record_with_its_values() {
    let spans = wrapped_table_top_aligned();
    let analysis = analyze_page_spans(&LETTER, &spans).expect("a wrapped table page");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.gutter, None);
    assert_eq!(
        analysis.columns.left_line_count, 6,
        "five records, one of them two lines tall"
    );
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        analysis.visual_order,
        vec![0, 3, 1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        "the wrapped cell's second line stays inside the record, before its values"
    );
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and\n\
             Controls Upgrade (Phase 2) 12,500 $450,000\n\n\
             Window resealing and glazing works 3,200 $180,000\n\n\
             Lobby millwork refinishing works 1,800 $96,000\n\n\
             Roof drainage improvement works 900 $9,000\n\n\
             Gutter and downpipe renewal works 2,400 $12,000"
        ),
        "the description wraps, and its values close the record"
    );
}

#[test]
fn a_bottom_aligned_wrapped_description_reads_the_same_way() {
    let mut spans = description(DESC_A, 700.0);
    spans.extend(record(DESC_B, "12,500", "$450,000", 688.0));
    spans.extend(record(DESC_C, "3,200", "$180,000", 676.0));
    spans.extend(record(DESC_D, "1,800", "$96,000", 664.0));
    spans.extend(record(DESC_E, "900", "$9,000", 652.0));
    spans.extend(record(DESC_F, "2,400", "$12,000", 640.0));

    let analysis = analyze_page_spans(&LETTER, &spans).expect("a wrapped table page");
    assert_eq!(analysis.columns.column_count, 1);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and\n\
             Controls Upgrade (Phase 2) 12,500 $450,000\n\n\
             Window resealing and glazing works 3,200 $180,000\n\n\
             Lobby millwork refinishing works 1,800 $96,000\n\n\
             Roof drainage improvement works 900 $9,000\n\n\
             Gutter and downpipe renewal works 2,400 $12,000"
        ),
        "a bottom-aligned record renders like a top-aligned one"
    );
}

#[test]
fn a_middle_aligned_wrapped_description_reads_the_same_way() {
    // Two three-line records with a gap wider than their own leading between
    // them: the gap is what tells the records apart when the values sit on the
    // middle line.
    let mut spans = description(DESC_A, 700.0);
    spans.extend(record(DESC_B, "18,400", "$230,000", 688.0));
    spans.extend(description(DESC_C, 676.0));
    spans.extend(description(DESC_D, 648.0));
    spans.extend(record(DESC_E, "3,200", "$41,000", 636.0));
    spans.extend(description(DESC_F, 624.0));

    let analysis = analyze_page_spans(&LETTER, &spans).expect("a wrapped table page");
    assert_eq!(analysis.columns.column_count, 1);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and\n\
             Controls Upgrade (Phase 2)\n\
             Window resealing and glazing works 18,400 $230,000\n\n\
             Lobby millwork refinishing works\n\
             Roof drainage improvement works\n\
             Gutter and downpipe renewal works 3,200 $41,000"
        ),
        "the record's own lines stay soft wraps whatever line its values sit on"
    );
}

#[test]
fn several_wrapped_columns_read_column_by_column() {
    // The description wraps onto two lines and so does the note column beside
    // it, with the quantity column carrying one value per record. A vertical
    // record gap isolates the wrapped multi-column record from the flat rows
    // below so the second line of the non-numeric note column is geometrically
    // identifiable as part of record 1 rather than a blank-quantity record.
    let mut spans = Vec::new();
    spans.extend(table_row(
        700.0,
        &[
            (DESC_A, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Phase one", 330.0, 70.0),
            ("12,500", 440.0, 45.0),
        ],
    ));
    spans.extend(table_row(
        688.0,
        &[
            (DESC_B, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("of the works", 330.0, 70.0),
        ],
    ));
    spans.extend(table_row(
        664.0,
        &[
            (DESC_C, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Phase two", 330.0, 70.0),
            ("3,200", 440.0, 35.0),
        ],
    ));
    spans.extend(table_row(
        652.0,
        &[
            (DESC_D, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Phase three", 330.0, 70.0),
            ("1,800", 440.0, 35.0),
        ],
    ));
    spans.extend(table_row(
        640.0,
        &[
            (DESC_E, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Phase four", 330.0, 70.0),
            ("900", 440.0, 35.0),
        ],
    ));
    spans.extend(table_row(
        628.0,
        &[
            (DESC_F, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Phase five", 330.0, 70.0),
            ("2,400", 440.0, 40.0),
        ],
    ));

    let analysis = analyze_page_spans(&LETTER, &spans).expect("a wrapped table page");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(
        analysis.columns.left_line_count, 8,
        "four emitted lines for the two wrapped columns plus four single-line records"
    );
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and\n\
             Controls Upgrade (Phase 2)\n\
             Phase one\n\
             of the works 12,500\n\n\
             Window resealing and glazing works Phase two 3,200\n\n\
             Lobby millwork refinishing works Phase three 1,800\n\n\
             Roof drainage improvement works Phase four 900\n\n\
             Gutter and downpipe renewal works Phase five 2,400"
        ),
        "each wrapped column keeps its own lines, and the trailing value joins the last"
    );
}

#[test]
fn a_blank_middle_cell_is_its_own_record_not_a_continuation() {
    // Rows that leave the quantity empty still carry a price of their own, so
    // each is a record rather than another line of the record above it.
    let mut spans = record(DESC_A, "12,500", "$450,000", 700.0);
    spans.extend(table_row(
        688.0,
        &[
            (DESC_C, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("$180,000", PRICE_X, 70.0),
        ],
    ));
    spans.extend(record(DESC_D, "1,800", "$96,000", 676.0));
    spans.extend(record(DESC_E, "900", "$9,000", 664.0));
    spans.extend(record(DESC_F, "2,400", "$12,000", 652.0));
    spans.extend(record(DESC_B, "700", "$5,000", 640.0));

    let analysis = analyze_page_spans(&LETTER, &spans).expect("a table page");
    assert_eq!(analysis.columns.column_count, 1);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        analysis.visual_order,
        (0..spans.len()).collect::<Vec<usize>>(),
        "every row is its own record, read left to right"
    );
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and 12,500 $450,000\n\n\
             Window resealing and glazing works $180,000\n\n\
             Lobby millwork refinishing works 1,800 $96,000\n\n\
             Roof drainage improvement works 900 $9,000\n\n\
             Gutter and downpipe renewal works 2,400 $12,000\n\n\
             Controls Upgrade (Phase 2) 700 $5,000"
        ),
        "a row with a value of its own opens a record"
    );
}

#[test]
fn a_bold_section_subheader_opens_its_own_record() {
    let mut spans = record(DESC_A, "1,200", "$10,000", 700.0);
    spans.push(SpanInput {
        is_bold: true,
        ..run("Fascia repairs", DESCRIPTION_X, 688.0, 120.0)
    });
    spans.extend(record(DESC_C, "800", "$6,000", 676.0));
    spans.extend(record(DESC_D, "2,400", "$12,000", 664.0));
    spans.extend(record(DESC_E, "900", "$9,000", 652.0));
    spans.extend(record(DESC_F, "2,000", "$11,000", 640.0));

    let analysis = analyze_page_spans(&LETTER, &spans).expect("a table page");
    assert_eq!(analysis.columns.column_count, 1);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and 1,200 $10,000\n\n\
             Fascia repairs\n\n\
             Window resealing and glazing works 800 $6,000\n\n\
             Lobby millwork refinishing works 2,400 $12,000\n\n\
             Roof drainage improvement works 900 $9,000\n\n\
             Gutter and downpipe renewal works 2,000 $11,000"
        ),
        "the subheader keeps its own record instead of joining the description above it"
    );
}

#[test]
fn every_continuation_style_dimension_can_open_a_subheader_record() {
    for (label, font_name, font_size, is_italic) in [
        ("font name", "Times", BODY_FONT_PT, false),
        ("font size bucket", "Helvetica", BODY_FONT_PT + 0.5, false),
        ("italic", "Helvetica", BODY_FONT_PT, true),
    ] {
        let mut spans = record(DESC_A, "1,200", "$10,000", 700.0);
        spans.push(SpanInput {
            font_name,
            font_size,
            is_italic,
            ..run("Fascia repairs", DESCRIPTION_X, 688.0, 120.0)
        });
        spans.extend(record(DESC_C, "800", "$6,000", 676.0));
        spans.extend(record(DESC_D, "2,400", "$12,000", 664.0));
        spans.extend(record(DESC_E, "900", "$9,000", 652.0));
        spans.extend(record(DESC_F, "2,000", "$11,000", 640.0));

        let analysis = analyze_page_spans(&LETTER, &spans)
            .unwrap_or_else(|| panic!("{label}: the table reads"));
        assert_full_permutation(&analysis.visual_order, spans.len());
        assert_eq!(
            render_visual_page_text(&LETTER, &spans).as_deref(),
            Some(
                "HVAC Rooftop Unit Replacement and 1,200 $10,000\n\n\
                 Fascia repairs\n\n\
                 Window resealing and glazing works 800 $6,000\n\n\
                 Lobby millwork refinishing works 2,400 $12,000\n\n\
                 Roof drainage improvement works 900 $9,000\n\n\
                 Gutter and downpipe renewal works 2,000 $11,000"
            ),
            "{label}: the subheader stays outside the preceding record"
        );
    }
}

#[test]
fn one_interior_value_row_without_region_evidence_declines() {
    // A single value-bearing row in an otherwise uniform run does not prove
    // that every description above and below it belongs to one record. There
    // are no region gaps or boundary alignments to rule out blank-value
    // records and sub-items, so the ownership guess must fail closed.
    let mut spans = description(DESC_A, 700.0);
    spans.extend(record(DESC_B, "12,500", "$450,000", 688.0));
    spans.extend(description(DESC_C, 676.0));
    spans.extend(description(DESC_D, 664.0));
    spans.extend(description(DESC_E, 652.0));
    spans.extend(description(DESC_F, 640.0));

    assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn a_uniform_pitch_table_with_no_alignment_evidence_declines() {
    // Continuations on both ends of a uniformly leaded region: nothing says
    // which record owns them, so the page declines rather than guessing.
    let mut spans = description(DESC_A, 700.0);
    spans.extend(record(DESC_B, "12,500", "$450,000", 688.0));
    spans.extend(description(DESC_C, 676.0));
    spans.extend(record(DESC_D, "3,200", "$180,000", 664.0));
    spans.extend(description(DESC_E, 652.0));
    spans.extend(description(DESC_F, 640.0));

    assert_eq!(
        analyze_page_spans(&LETTER, &spans),
        None,
        "the continuation rows have no alignment evidence"
    );
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn a_row_wider_than_the_column_cap_declines_the_whole_page() {
    // Seventeen coarse columns: a grid, not a table, so the page declines
    // rather than publishing a schema it cannot hold.
    let grid = |columns: usize| {
        let mut spans = Vec::new();
        for row in 0..6 {
            let y = 700.0 - 12.0 * row as f32;
            for column in 0..columns {
                let text = if column == 0 { "area" } else { "1" };
                spans.push(run(text, 20.0 + 34.0 * column as f32, y, 20.0));
            }
        }
        spans
    };
    let over_cap = grid(17);
    assert_eq!(analyze_page_spans(&LETTER, &over_cap), None);
    assert_eq!(render_visual_page_text(&LETTER, &over_cap), None);

    // Sixteen columns is still inside the cap: the same grid is a schedule of
    // short cells rather than a refusal.
    let inside_cap = grid(16);
    let analysis = analyze_page_spans(&LETTER, &inside_cap).expect("a sixteen-column schedule");
    assert_eq!(analysis.columns.column_count, 1);
    assert_full_permutation(&analysis.visual_order, inside_cap.len());
}

#[test]
fn stacked_tables_of_different_column_counts_read_top_to_bottom() {
    let mut spans = Vec::new();
    // Three full-width prose rows above the first table.
    for row in 0..3 {
        spans.push(run(
            "quarterly engineering report covering the whole program",
            50.0,
            740.0 - 12.0 * row as f32,
            468.0,
        ));
    }
    spans.extend(record(DESC_A, "12,500", "$450,000", 690.0));
    spans.extend(record(DESC_C, "3,200", "$180,000", 678.0));
    spans.extend(record(DESC_D, "1,800", "$96,000", 666.0));
    // A heading of its own between the two tables.
    spans.push(SpanInput {
        font_size: 14.0,
        ..run("Schedule two", 50.0, 620.0, 120.0)
    });
    // Four columns this time: a different schema, a different band.
    for (row, (text, quantity, price, month)) in [
        (DESC_A, "12,500", "$450,000", "March"),
        (DESC_C, "3,200", "$180,000", "April"),
        (DESC_D, "1,800", "$96,000", "May"),
    ]
    .into_iter()
    .enumerate()
    {
        spans.extend(table_row(
            570.0 - 12.0 * row as f32,
            &[
                (text, DESCRIPTION_X, 200.0),
                (quantity, 300.0, 45.0),
                (price, 380.0, 70.0),
                (month, 480.0, 40.0),
            ],
        ));
    }

    let analysis = analyze_page_spans(&LETTER, &spans).expect("a stacked table page");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.gutter, None);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "quarterly engineering report covering the whole program\n\
             quarterly engineering report covering the whole program\n\
             quarterly engineering report covering the whole program\n\n\
             HVAC Rooftop Unit Replacement and 12,500 $450,000\n\n\
             Window resealing and glazing works 3,200 $180,000\n\n\
             Lobby millwork refinishing works 1,800 $96,000\n\n\
             Schedule two\n\n\
             HVAC Rooftop Unit Replacement and 12,500 $450,000 March\n\n\
             Window resealing and glazing works 3,200 $180,000 April\n\n\
             Lobby millwork refinishing works 1,800 $96,000 May"
        ),
        "the second table keeps its own columns and its own place below the first"
    );
    assert_eq!(
        analysis.columns.left_line_count, 10,
        "three prose rows, three records, the heading, and three more records"
    );
}

#[test]
fn a_wrapped_description_after_a_serial_column_keeps_the_serial_on_the_first_line() {
    // A numbered table: the serial column precedes the description, so the
    // wrapped record opens with the serial and closes with its values.
    let mut spans = Vec::new();
    for (row, (serial, text, quantity, price)) in [
        ("1", DESC_A, "12,500", "$450,000"),
        ("", DESC_B, "", ""),
        ("2", DESC_C, "3,200", "$180,000"),
        ("3", DESC_D, "1,800", "$96,000"),
        ("4", DESC_E, "900", "$9,000"),
        ("5", DESC_F, "2,400", "$12,000"),
    ]
    .into_iter()
    .enumerate()
    {
        let y = 700.0 - 12.0 * row as f32;
        let mut cells: Vec<(&'static str, f32, f32)> = Vec::new();
        if !serial.is_empty() {
            cells.push((serial, 50.0, 12.0));
        }
        cells.push((text, 100.0, DESCRIPTION_WIDTH));
        if !quantity.is_empty() {
            cells.push((quantity, 390.0, 40.0));
        }
        if !price.is_empty() {
            cells.push((price, 460.0, 70.0));
        }
        spans.extend(table_row(y, &cells));
    }

    let analysis = analyze_page_spans(&LETTER, &spans).expect("a numbered table page");
    assert_eq!(analysis.columns.column_count, 1);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "1 HVAC Rooftop Unit Replacement and\n\
             Controls Upgrade (Phase 2) 12,500 $450,000\n\n\
             2 Window resealing and glazing works 3,200 $180,000\n\n\
             3 Lobby millwork refinishing works 1,800 $96,000\n\n\
             4 Roof drainage improvement works 900 $9,000\n\n\
             5 Gutter and downpipe renewal works 2,400 $12,000"
        ),
        "the serial opens the record and the values close it"
    );
}

#[test]
fn a_blank_serial_cell_in_the_first_row_keeps_the_table_readable() {
    // The first row leaves the serial blank. Later rows open that leftmost
    // column without moving the description or either value corridor.
    let mut spans = Vec::new();
    for (row, (serial, text, quantity, price)) in [
        ("", DESC_A, "12,500", "$450,000"),
        ("2", DESC_C, "3,200", "$180,000"),
        ("3", DESC_D, "1,800", "$96,000"),
        ("4", DESC_E, "900", "$9,000"),
        ("5", DESC_F, "2,400", "$12,000"),
        ("6", DESC_B, "700", "$5,000"),
    ]
    .into_iter()
    .enumerate()
    {
        let y = 700.0 - 12.0 * row as f32;
        let mut cells: Vec<(&'static str, f32, f32)> = Vec::new();
        if !serial.is_empty() {
            cells.push((serial, 50.0, 12.0));
        }
        cells.push((text, 100.0, DESCRIPTION_WIDTH));
        cells.push((quantity, 390.0, 40.0));
        cells.push((price, 460.0, 70.0));
        spans.extend(table_row(y, &cells));
    }

    let analysis = analyze_page_spans(&LETTER, &spans).expect("the numbered table reads");
    assert_eq!(analysis.columns.column_count, 1);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and 12,500 $450,000\n\n\
             2 Window resealing and glazing works 3,200 $180,000\n\n\
             3 Lobby millwork refinishing works 1,800 $96,000\n\n\
             4 Roof drainage improvement works 900 $9,000\n\n\
             5 Gutter and downpipe renewal works 2,400 $12,000\n\n\
             6 Controls Upgrade (Phase 2) 700 $5,000"
        ),
        "the blank serial stays blank and every later serial keeps its own row"
    );
}

#[test]
fn crossing_headers_above_single_column_prose_read_as_one_whole_page_flow() {
    let prose = "quarterly engineering report";
    let mut spans = vec![run(
        "section one across the full text measure",
        50.0,
        740.0,
        400.0,
    )];
    for row in 0..5 {
        spans.push(run(prose, 50.0, 720.0 - 12.0 * row as f32, 300.0));
    }
    spans.push(run(
        "section two across the full text measure",
        50.0,
        648.0,
        400.0,
    ));
    for row in 0..5 {
        spans.push(run(prose, 50.0, 628.0 - 12.0 * row as f32, 300.0));
    }

    let analysis = analyze_page_spans(&LETTER, &spans).expect("the headed prose page reads");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.gutter, None);
    assert_eq!(analysis.columns.left_line_count, 12);
    assert_eq!(
        analysis.visual_order,
        (0..spans.len()).collect::<Vec<usize>>(),
        "whole-page single-column order reads both headed prose blocks top to bottom"
    );
    let body = [prose; 5].join("\n");
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            format!(
                "section one across the full text measure\n\n{body}\n\n\
                 section two across the full text measure\n\n{body}"
            )
            .as_str()
        ),
        "crossing headers and prose keep their whole-page block order"
    );
}

#[test]
fn conflicting_two_column_band_gutters_decline_without_a_table() {
    let mut first_band = Vec::new();
    let mut second_band = Vec::new();
    for row in 0..6 {
        let y = 760.0 - 12.0 * row as f32;
        first_band.push(run("quarterly engineering report", 50.0, y, 200.0));
        first_band.push(run("quarterly engineering report", 320.0, y, 200.0));
        second_band.push(run("quarterly engineering report", 130.0, y - 100.0, 200.0));
        second_band.push(run("quarterly engineering report", 420.0, y - 100.0, 150.0));
    }
    let control = analyze_page_spans(&LETTER, &first_band).expect("first gutter family reads");
    assert_eq!(control.columns.column_count, 2);
    assert_eq!(control.columns.gutter, Some((250.0, 320.0)));

    let mut spans = first_band;
    spans.extend(second_band);
    assert_eq!(
        analyze_page_spans(&LETTER, &spans),
        None,
        "two verified band gutters with no overlap cannot share one layout"
    );
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn a_two_row_banner_inside_a_two_column_article_keeps_the_article() {
    // A short two-column block above a two-row section banner: the block is a
    // fragment of the article, not a block of its own, so the page is read by
    // the whole-page rules its columns were always read by.
    let mut spans = two_column_prose(2, 700.0);
    for (baseline, text) in [
        (674.0, "a section banner wrapped onto the"),
        (662.0, "second of its two rows"),
    ] {
        spans.push(run(text, 50.0, baseline, 420.0));
    }
    spans.extend(two_column_prose(4, 640.0));

    let analysis = analyze_page_spans(&LETTER, &spans).expect("a two-column article");
    assert_eq!(analysis.columns.column_count, 2);
    assert_eq!(analysis.columns.gutter, Some((250.0, 320.0)));
    assert_full_permutation(&analysis.visual_order, spans.len());
    let text = render_visual_page_text(&LETTER, &spans).expect("the article reads");
    assert_eq!(
        text,
        {
            let column = "quarterly engineering report";
            format!(
                "{column}\n{column}\n\n{column}\n{column}\n\n\
                 a section banner wrapped onto the\nsecond of its two rows\n\n\
                 {}\n\n{}",
                [column; 4].join("\n"),
                [column; 4].join("\n")
            )
        },
        "the short block, the banner, then the columns below it"
    );
}

#[test]
fn a_table_below_two_column_prose_keeps_the_two_column_verdict() {
    let mut spans = two_column_prose(8, 700.0);
    spans.extend(stacked_records(590.0, 4));

    let analysis = analyze_page_spans(&LETTER, &spans).expect("two columns and a table");
    assert_eq!(analysis.columns.column_count, 2);
    assert_eq!(analysis.columns.gutter, Some((250.0, 320.0)));
    assert_eq!(analysis.columns.left_line_count, 8);
    assert_eq!(analysis.columns.right_line_count, 8);
    assert!(
        analysis
            .columns
            .crossing_ratio
            .is_some_and(|ratio| ratio > 0.0 && ratio <= MAX_CROSSING_RATIO),
        "the table is crossing text inside the cap: {:?}",
        analysis.columns.crossing_ratio
    );
    assert_full_permutation(&analysis.visual_order, spans.len());
    let text = render_visual_page_text(&LETTER, &spans).expect("the page reads");
    assert!(
        text.ends_with(
            "\n\nHVAC Rooftop Unit Replacement and 12,500 $450,000\n\n\
             Controls Upgrade (Phase 2) 3,200 $180,000\n\n\
             Window resealing and glazing works 1,800 $96,000\n\n\
             Lobby millwork refinishing works 900 $9,000"
        ),
        "the table reads after both columns: {text:?}"
    );
}

#[test]
fn a_table_below_two_column_prose_declines_on_a_sideways_page() {
    // A quarter turn has no render-X gutter to publish, so a page whose prose is
    // two columns cannot report its layout at all, table or no table.
    let mut spans = two_column_prose(8, 700.0);
    spans.extend(stacked_records(590.0, 4));
    for rotation in [90, 270] {
        let sideways = PdfPageFrame {
            visible: LETTER.visible,
            rotation,
        };
        assert_eq!(
            analyze_page_spans(&sideways, &spans),
            None,
            "{rotation} degrees"
        );
        assert_eq!(render_visual_page_text(&sideways, &spans), None);
    }
}

#[test]
fn a_table_that_dominates_a_two_column_page_declines() {
    // Six rows of two-column prose against five table records: over a quarter of
    // the page's text sits outside the columns, so the page is not a two-column
    // page and the layout declines.
    let mut spans = two_column_prose(6, 700.0);
    spans.extend(stacked_records(590.0, 5));
    assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn a_mixed_crossing_row_still_declines_beside_a_table() {
    // The banner has body-sized runs on both sides of the article's gutter.
    // A verified table below the article must not launder that ambiguous row
    // into a plain title band.
    let mut spans = vec![
        run("quarterly engineering report", 10.0, 760.0, 100.0),
        run("quarterly engineering report", 120.0, 760.0, 370.0),
        run("quarterly engineering report", 500.0, 760.0, 100.0),
    ];
    spans.extend(two_column_prose(12, 700.0));
    for row in 0..4 {
        spans.extend(record(
            "quarterly engineering report",
            "1,200",
            "$10,000",
            500.0 - 12.0 * row as f32,
        ));
    }

    assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn a_mixed_crossing_row_declines_against_each_two_column_band_gutter() {
    // The two article bands have overlapping but shifted gutters: 250..320
    // and 300..370. The banner's narrow runs straddle the first band's centre
    // (285), but both end left of the union centre (310). Checking only the
    // union would miss the ambiguous row and publish the page.
    let wide = PdfPageFrame {
        visible: (1000.0, 792.0),
        rotation: 0,
    };
    let mut spans = two_column_prose(8, 700.0);
    spans.push(run("quarterly engineering report", 50.0, 590.0, 100.0));
    spans.push(run("quarterly engineering report", 200.0, 590.0, 100.0));
    spans.push(run(
        "annual quarterly engineering program review",
        320.0,
        590.0,
        620.0,
    ));
    spans.extend(two_column_prose(8, 560.0).into_iter().map(|span| {
        let (x, y, width, height) = span.bbox;
        SpanInput {
            bbox: (x + 50.0, y, width, height),
            ..span
        }
    }));
    spans.extend(stacked_records(400.0, 4));

    assert_eq!(analyze_page_spans(&wide, &spans), None);
    assert_eq!(render_visual_page_text(&wide, &spans), None);
}

#[test]
fn a_table_at_the_exact_crossing_cap_keeps_the_two_column_verdict() {
    // Six prose rows carry 312 alphabetic scalars and four table descriptions
    // carry 104, so the table is exactly one quarter of the page's text.
    let mut spans = two_column_prose(6, 700.0);
    for row in 0..4 {
        spans.extend(record(
            "quarterly engineering report",
            "1,200",
            "$10,000",
            590.0 - 12.0 * row as f32,
        ));
    }

    let analysis = analyze_page_spans(&LETTER, &spans).expect("the cap is inclusive");
    assert_eq!(analysis.columns.column_count, 2);
    assert_eq!(analysis.columns.crossing_ratio, Some(MAX_CROSSING_RATIO));
    assert_full_permutation(&analysis.visual_order, spans.len());
}

#[test]
fn an_off_centre_wrapped_table_still_rebuilds_its_records() {
    // The legacy corridor sweep only examines the middle of the page. A table
    // outside that band still has its own coarse columns and must not bypass
    // record verification just because no page-wide prose gutter exists.
    let upright = wrapped_table_top_aligned();
    let expected = render_visual_page_text(&LETTER, &upright).expect("the upright table reads");
    let spans: Vec<SpanInput<'static>> = upright
        .into_iter()
        .map(|span| {
            let (x, y, width, height) = span.bbox;
            SpanInput {
                bbox: (x + 1450.0, y, width, height),
                ..span
            }
        })
        .collect();
    let wide = PdfPageFrame {
        visible: (2000.0, 792.0),
        rotation: 0,
    };

    let analysis = analyze_page_spans(&wide, &spans).expect("the off-centre table reads");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.left_line_count, 6);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&wide, &spans).as_deref(),
        Some(expected.as_str()),
        "a table outside the prose corridor band keeps its wrapped records"
    );
}

#[test]
fn an_off_centre_dense_prose_grid_declines() {
    // The whole-page corridor sweep cannot see this grid outside the central
    // band. Its own band still has three prose-floor columns, so it must not
    // delegate back to that sweep and publish a row-wise single flow.
    let wide = PdfPageFrame {
        visible: (2000.0, 792.0),
        rotation: 0,
    };
    let mut spans = Vec::new();
    for row in 0..6 {
        let y = 700.0 - 12.0 * row as f32;
        for x in [50.0f32, 230.0, 410.0] {
            spans.push(run("quarterly engineering report", x + 1450.0, y, 150.0));
        }
    }

    assert_eq!(analyze_page_spans(&wide, &spans), None);
    assert_eq!(render_visual_page_text(&wide, &spans), None);
}

#[test]
fn a_sideways_table_page_reads_in_its_own_frame() {
    let upright = wrapped_table_top_aligned();
    let sideways = sideways_table();

    let analysis = analyze_page_spans(&LETTER, &sideways).expect("a sideways table page");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.gutter, None);
    assert_full_permutation(&analysis.visual_order, sideways.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &sideways),
        render_visual_page_text(&LETTER, &upright),
        "a quarter turn does not change the records a reader takes in"
    );
}

#[test]
fn an_upright_title_beside_a_sideways_table_reads_first() {
    // The same table turned a quarter on an upright page, with an upright title
    // in the top margin clear of it on both axes: the title is a frame of its
    // own and reads before the table, which is still reconstructed record by
    // record in its own frame.
    let upright = wrapped_table_top_aligned();
    let mut spans = sideways_table();
    spans.push(run("Quarterly schedule", 300.0, 700.0, 160.0));

    let analysis = analyze_page_spans(&LETTER, &spans).expect("a sideways table and a title");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.gutter, None);
    assert_eq!(
        analysis.visual_order.first(),
        Some(&upright.len()),
        "the title above the table reads first"
    );
    assert_full_permutation(&analysis.visual_order, spans.len());
    let text = render_visual_page_text(&LETTER, &spans).expect("the page reads");
    assert!(
        text.starts_with("Quarterly schedule\n\nHVAC Rooftop Unit Replacement and\n"),
        "the title opens the page and the table keeps its records: {text:?}"
    );
    assert!(
        text.ends_with("Gutter and downpipe renewal works 2,400 $12,000"),
        "the last record closes the page: {text:?}"
    );
}

#[test]
fn a_half_turned_table_page_reports_no_gutter_and_reads_the_same_text() {
    let upright = wrapped_table_top_aligned();
    let upside_down = PdfPageFrame {
        visible: LETTER.visible,
        rotation: 180,
    };
    let analysis = analyze_page_spans(&upside_down, &upright).expect("a half-turned table page");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.gutter, None);
    assert_full_permutation(&analysis.visual_order, upright.len());
    assert_eq!(
        render_visual_page_text(&upside_down, &upright),
        render_visual_page_text(&LETTER, &upright)
    );
}

#[test]
fn a_table_page_renders_the_same_records_in_paragraph_mode() {
    let spans = wrapped_table_top_aligned();
    let visual = render_visual_page_text(&LETTER, &spans).expect("the page reads");
    assert_eq!(
        render_paragraph_page_text(&LETTER, &spans).as_deref(),
        Some(visual.as_str()),
        "table records take no prose heading, indent, or list heuristics"
    );
}

#[test]
fn a_full_width_title_above_a_table_stays_outside_the_first_record() {
    let mut spans = vec![run("Quarterly capital works schedule", 50.0, 712.0, 400.0)];
    spans.extend(wrapped_table_top_aligned());

    let analysis = analyze_page_spans(&LETTER, &spans).expect("the titled table reads");
    assert_eq!(analysis.columns.column_count, 1);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "Quarterly capital works schedule\n\n\
             HVAC Rooftop Unit Replacement and\n\
             Controls Upgrade (Phase 2) 12,500 $450,000\n\n\
             Window resealing and glazing works 3,200 $180,000\n\n\
             Lobby millwork refinishing works 1,800 $96,000\n\n\
             Roof drainage improvement works 900 $9,000\n\n\
             Gutter and downpipe renewal works 2,400 $12,000"
        ),
        "the title is a separate block, not alignment evidence inside the table"
    );
}

#[test]
fn a_multi_row_fused_title_above_prose_keeps_the_whole_page_reading() {
    // Each title row is two long runs fused into one crossing segment. The
    // whole-page guard ignores those rows when ordinary prose exists below;
    // reading the title as an isolated body must not invent a fused-grid veto.
    let mut spans = Vec::new();
    for row in 0..4 {
        let y = 740.0 - 12.0 * row as f32;
        spans.push(run("quarterly engineering report", 50.0, y, 190.0));
        spans.push(run("quarterly engineering report", 245.0, y, 190.0));
    }
    for row in 0..6 {
        spans.push(run(
            "quarterly engineering report",
            50.0,
            680.0 - 12.0 * row as f32,
            300.0,
        ));
    }

    let analysis = analyze_page_spans(&LETTER, &spans).expect("the titled prose page reads");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.left_line_count, 10);
    assert_full_permutation(&analysis.visual_order, spans.len());
    let title = "quarterly engineering report quarterly engineering report";
    let body = "quarterly engineering report";
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(format!("{}\n\n{}", [title; 4].join("\n"), [body; 6].join("\n")).as_str()),
        "the title and prose keep their whole-page order and block boundary"
    );
}

#[test]
fn a_fused_multi_row_block_above_a_table_does_not_read_as_a_title() {
    // The same fused rows cannot be delegated to the whole-page rules when a
    // table follows: they may be two prose columns rather than a title, so the
    // page declines.
    let mut spans = Vec::new();
    for row in 0..4 {
        let y = 740.0 - 12.0 * row as f32;
        spans.push(run("quarterly engineering report", 50.0, y, 190.0));
        spans.push(run("quarterly engineering report", 245.0, y, 190.0));
    }
    spans.extend(stacked_records(650.0, 4));

    assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn conflicting_top_and_bottom_alignment_evidence_declines() {
    let mut spans = record(DESC_A, "12,500", "$450,000", 700.0);
    spans.extend(description(DESC_B, 688.0));
    spans.extend(record(DESC_C, "3,200", "$180,000", 676.0));
    spans.extend(record(DESC_D, "1,800", "$96,000", 664.0));
    spans.extend(description(DESC_E, 652.0));
    spans.extend(record(DESC_F, "2,400", "$12,000", 640.0));

    assert_eq!(
        analyze_page_spans(&LETTER, &spans),
        None,
        "the first record reads top-aligned and the last reads bottom-aligned"
    );
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn a_singleton_between_tables_with_unknown_styles_declines() {
    let mixed_style_record = |text, quantity, price, y| {
        let mut spans = record(text, quantity, price, y);
        spans[0].is_bold = true;
        spans
    };
    let mut spans = Vec::new();
    for (row, (text, quantity, price)) in [
        (DESC_A, "12,500", "$450,000"),
        (DESC_C, "3,200", "$180,000"),
        (DESC_D, "1,800", "$96,000"),
    ]
    .into_iter()
    .enumerate()
    {
        spans.extend(mixed_style_record(
            text,
            quantity,
            price,
            740.0 - 12.0 * row as f32,
        ));
    }
    spans.extend(description("An ordinary intervening line", 660.0));
    for (row, (text, quantity, price)) in [
        (DESC_E, "900", "$9,000"),
        (DESC_F, "2,400", "$12,000"),
        (DESC_A, "700", "$5,000"),
    ]
    .into_iter()
    .enumerate()
    {
        spans.extend(mixed_style_record(
            text,
            quantity,
            price,
            600.0 - 12.0 * row as f32,
        ));
    }

    assert_eq!(
        analyze_page_spans(&LETTER, &spans),
        None,
        "mixed-style neighbours provide no distinct heading style to verify the singleton"
    );
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn column_union_merge_stops_as_soon_as_it_exceeds_the_cap() {
    let columns = |start: f32| {
        (0..MAX_TABLE_COLUMNS)
            .map(|index| {
                let x0 = start + 20.0 * index as f32;
                (x0, x0 + 5.0)
            })
            .collect::<Vec<_>>()
    };

    assert_eq!(
        merge_columns(&columns(0.0), &columns(400.0)).len(),
        MAX_TABLE_COLUMNS + 1
    );
}

#[test]
fn a_wide_wrapped_cell_on_a_narrow_page_is_not_a_heading_band() {
    let frame = PdfPageFrame {
        visible: (300.0, 792.0),
        rotation: 0,
    };
    let narrow_record = |text, quantity, price, y| {
        table_row(
            y,
            &[
                (text, 10.0, 190.0),
                (quantity, 210.0, 20.0),
                (price, 240.0, 50.0),
            ],
        )
    };
    let mut spans = narrow_record(DESC_A, "12,500", "$450,000", 700.0);
    spans.extend(table_row(688.0, &[(DESC_B, 10.0, 190.0)]));
    spans.extend(table_row(676.0, &[(DESC_C, 10.0, 190.0)]));
    for (row, (text, quantity, price)) in [
        (DESC_D, "1,800", "$96,000"),
        (DESC_E, "900", "$9,000"),
        (DESC_F, "2,400", "$12,000"),
        (DESC_B, "700", "$5,000"),
    ]
    .into_iter()
    .enumerate()
    {
        spans.extend(narrow_record(
            text,
            quantity,
            price,
            664.0 - 12.0 * row as f32,
        ));
    }

    let analysis = analyze_page_spans(&frame, &spans).expect("the narrow wrapped table reads");
    assert_eq!(analysis.columns.column_count, 1);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&frame, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and\n\
             Controls Upgrade (Phase 2)\n\
             Window resealing and glazing works 12,500 $450,000\n\n\
             Lobby millwork refinishing works 1,800 $96,000\n\n\
             Roof drainage improvement works 900 $9,000\n\n\
             Gutter and downpipe renewal works 2,400 $12,000\n\n\
             Controls Upgrade (Phase 2) 700 $5,000"
        ),
        "two wide continuation rows stay in their record instead of becoming a heading"
    );
}

#[test]
fn adjacent_tables_with_different_schemas_read_as_separate_records() {
    let mut spans = Vec::new();
    spans.extend(record(DESC_A, "12,500", "$450,000", 700.0));
    spans.extend(record(DESC_C, "3,200", "$180,000", 688.0));
    spans.extend(record(DESC_D, "1,800", "$96,000", 676.0));
    for (row, (text, quantity, price, month)) in [
        (DESC_A, "900", "$9,000", "March"),
        (DESC_C, "2,400", "$12,000", "April"),
        (DESC_D, "700", "$5,000", "May"),
    ]
    .into_iter()
    .enumerate()
    {
        spans.extend(table_row(
            664.0 - 12.0 * row as f32,
            &[
                (text, DESCRIPTION_X, 200.0),
                (quantity, 300.0, 45.0),
                (price, 380.0, 70.0),
                (month, 480.0, 40.0),
            ],
        ));
    }

    let analysis = analyze_page_spans(&LETTER, &spans).expect("adjacent tables read");
    assert_eq!(analysis.columns.column_count, 1);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and 12,500 $450,000\n\n\
             Window resealing and glazing works 3,200 $180,000\n\n\
             Lobby millwork refinishing works 1,800 $96,000\n\n\
             HVAC Rooftop Unit Replacement and 900 $9,000 March\n\n\
             Window resealing and glazing works 2,400 $12,000 April\n\n\
             Lobby millwork refinishing works 700 $5,000 May"
        ),
        "a schema change does not need a heading or an oversized gap to separate tables"
    );
}

#[test]
fn wrapped_tables_read_identically_in_every_cardinal_frame() {
    let upright: Vec<SpanInput<'static>> = wrapped_table_top_aligned()
        .into_iter()
        .map(|span| {
            let (x, y, width, height) = span.bbox;
            SpanInput {
                bbox: (x, y - 200.0, width, height),
                ..span
            }
        })
        .collect();
    let expected = render_visual_page_text(&LETTER, &upright).expect("the upright table reads");

    for page_rotation in [0, 90, 180, 270] {
        for content_rotation in [0, 90, 180, 270] {
            let frame = PdfPageFrame {
                visible: LETTER.visible,
                rotation: page_rotation,
            };
            let spans: Vec<SpanInput<'static>> = upright
                .iter()
                .map(|span| SpanInput {
                    bbox: emitted_box(span.bbox, (612.0, 792.0), page_rotation, content_rotation),
                    rotation_degrees: content_rotation as f32,
                    ..*span
                })
                .collect();
            let label = format!("page {page_rotation}, content {content_rotation}");
            let analysis = analyze_page_spans(&frame, &spans)
                .unwrap_or_else(|| panic!("{label}: the wrapped table reads"));
            assert_eq!(analysis.columns.column_count, 1, "{label}");
            assert_eq!(analysis.columns.gutter, None, "{label}");
            assert_full_permutation(&analysis.visual_order, spans.len());
            assert_eq!(
                render_visual_page_text(&frame, &spans).as_deref(),
                Some(expected.as_str()),
                "{label}"
            );
        }
    }
}

#[test]
fn an_unverified_two_row_table_does_not_fall_back_to_whole_page_rules() {
    // The short table has positive description/value geometry but is below the
    // three-row verification floor. The article above it must not launder that
    // unverified band back through the whole-page column rules.
    let mut spans = two_column_prose(6, 700.0);
    for (row, (text, price)) in [(DESC_A, "$450,000"), (DESC_C, "$180,000")]
        .into_iter()
        .enumerate()
    {
        spans.extend(table_row(
            628.0 - 12.0 * row as f32,
            &[(text, DESCRIPTION_X, 250.0), (price, PRICE_X, 70.0)],
        ));
    }

    assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn an_unverified_two_row_scalar_table_does_not_fall_back_to_whole_page_rules() {
    // A status column is scalar without being numeric. It is still a T1 value
    // column, so the two-row verification floor applies just as it does beside
    // a price: the article above must not read the statuses as a prose rail.
    let mut spans = two_column_prose(6, 700.0);
    for (row, (text, status)) in [(DESC_A, "Open"), (DESC_C, "Closed")]
        .into_iter()
        .enumerate()
    {
        spans.extend(table_row(
            628.0 - 12.0 * row as f32,
            &[(text, DESCRIPTION_X, 250.0), (status, PRICE_X, 70.0)],
        ));
    }

    assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn an_ambiguous_table_below_two_column_prose_declines_rather_than_reading_row_wise() {
    // The table is shaped like a table and cannot be cut into records. The
    // whole-page rules would read the page as two columns and put every price
    // after every description, so the page declines instead.
    let mut spans = two_column_prose(6, 700.0);
    spans.extend(description(DESC_A, 616.0));
    spans.extend(record(DESC_B, "12,500", "$450,000", 604.0));
    spans.extend(description(DESC_C, 592.0));
    spans.extend(record(DESC_D, "3,200", "$180,000", 580.0));
    spans.extend(description(DESC_E, 568.0));

    assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn a_continuation_between_flat_records_without_alignment_evidence_declines() {
    let mut spans = record(DESC_A, "12,500", "$450,000", 700.0);
    spans.extend(record(DESC_C, "3,200", "$180,000", 688.0));
    spans.extend(description(DESC_D, 676.0));
    spans.extend(record(DESC_E, "900", "$9,000", 664.0));
    spans.extend(record(DESC_F, "2,400", "$12,000", 652.0));
    spans.extend(record(DESC_B, "700", "$5,000", 640.0));

    assert_eq!(
        analyze_page_spans(&LETTER, &spans),
        None,
        "flat records on both boundaries give the middle continuation no owner"
    );
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn a_value_free_region_does_not_guess_blank_record_ownership() {
    // The gaps isolate these two description rows from the value-bearing
    // records around them, but nothing says whether they are one wrapped
    // blank-value record, two blank records, or sub-items of a neighbour.
    let mut spans = record(DESC_A, "12,500", "$450,000", 700.0);
    spans.extend(record(DESC_C, "3,200", "$180,000", 688.0));
    spans.extend(description(DESC_D, 664.0));
    spans.extend(description(DESC_E, 652.0));
    spans.extend(record(DESC_F, "2,400", "$12,000", 628.0));
    spans.extend(record(DESC_B, "700", "$5,000", 616.0));

    assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn bottom_alignment_evidence_owns_the_continuation_before_the_final_values() {
    // The first two rows both carry values, so there is no top-aligned boundary
    // signal. The continuation before the last value row is positive
    // bottom-aligned evidence and belongs to that last record.
    let mut spans = record(DESC_A, "12,500", "$450,000", 700.0);
    spans.extend(record(DESC_C, "3,200", "$180,000", 688.0));
    spans.extend(description(DESC_D, 676.0));
    spans.extend(record(DESC_E, "900", "$9,000", 664.0));
    spans.extend(description(DESC_F, 652.0));
    spans.extend(record(DESC_B, "2,400", "$12,000", 640.0));

    let analysis = analyze_page_spans(&LETTER, &spans).expect("the aligned table reads");
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and 12,500 $450,000\n\n\
             Window resealing and glazing works 3,200 $180,000\n\n\
             Lobby millwork refinishing works\n\
             Roof drainage improvement works 900 $9,000\n\n\
             Gutter and downpipe renewal works\n\
             Controls Upgrade (Phase 2) 2,400 $12,000"
        ),
        "the final continuation reads with the final record, not the record above it"
    );
}

#[test]
fn table_records_read_the_same_page_whatever_the_engine_span_order() {
    let fixture = wrapped_table_top_aligned();
    let forward = analyze_page_spans(&LETTER, &fixture).expect("the page reads");
    let mut reversed = fixture.clone();
    reversed.reverse();
    let reversed_analysis = analyze_page_spans(&LETTER, &reversed).expect("the page reads");
    assert_eq!(reversed_analysis.columns, forward.columns);
    assert_eq!(
        render_visual_page_text(&LETTER, &reversed),
        render_visual_page_text(&LETTER, &fixture),
        "the records are a function of the geometry, not of the engine's order"
    );
}

#[test]
fn a_one_line_paragraph_between_gaps_keeps_the_two_column_reading() {
    // A two-column article with a paragraph on a line of its own. The line is a
    // band of one row, so no column rule can read it alone; claiming it as a
    // table record would read each block column by column instead of reading
    // the page's columns to the end.
    let mut spans = two_column_prose(6, 700.0);
    spans.extend(two_column_prose(1, 600.0));
    spans.extend(two_column_prose(4, 560.0));

    let analysis = analyze_page_spans(&LETTER, &spans).expect("a two-column article");
    assert_eq!(analysis.columns.column_count, 2);
    assert_eq!(analysis.columns.gutter, Some((250.0, 320.0)));
    assert_full_permutation(&analysis.visual_order, spans.len());
    let text = render_visual_page_text(&LETTER, &spans).expect("the article reads");
    let column = "quarterly engineering report";
    let body = [column; 6].join("\n") + "\n\n" + column + "\n\n" + &[column; 4].join("\n");
    assert_eq!(
        text,
        format!("{body}\n\n{body}"),
        "the page reads its left column to the end, then its right column"
    );
}

#[test]
fn an_unrelated_band_cannot_dilute_a_two_column_bands_crossing_ratio() {
    // Build a two-column band of 4 rows (8 body segments * 20 alpha = 160 alpha)
    // plus one crossing banner row carrying 80 alpha (80 / 240 = 0.333 > 0.25).
    // Append an unrelated band carrying 2,000 alpha into `placed` (outside
    // `band_rows`): `candidate_analysis` must compute `total_alpha` over
    // `band_rows`, never over all of `placed`, so the crossing gate rejects.
    let mut placed: Vec<PlacedSpan> = Vec::new();
    let mut band_rows: Vec<Row> = Vec::new();

    let mut push_segment =
        |x0: f32, width: f32, y: f32, alpha: usize, is_banner: bool| -> Segment {
            let pos = placed.len();
            placed.push(PlacedSpan {
                index: pos,
                x0,
                x1: x0 + width,
                baseline: y,
                top: y + BODY_FONT_PT,
                font_size: BODY_FONT_PT,
                alpha_chars: alpha,
                chars: alpha,
                words: 3,
                is_marker: false,
            });
            Segment {
                members: vec![pos],
                x0,
                x1: x0 + width,
                alpha_chars: alpha,
                chars: alpha,
                words: 3,
                marker_only: false,
                is_banner,
            }
        };

    // Banner row inside the band: 80 alpha (> 25% of 240 band alpha).
    band_rows.push(Row {
        baseline: 720.0,
        segments: vec![push_segment(50.0, 450.0, 720.0, 80, true)],
    });
    // Four balanced two-column rows inside the band: 160 alpha total.
    for row in 0..4 {
        let y = 700.0 - 12.0 * row as f32;
        let left = push_segment(50.0, 200.0, y, 20, false);
        let right = push_segment(320.0, 200.0, y, 20, false);
        band_rows.push(Row {
            baseline: y,
            segments: vec![left, right],
        });
    }
    // Unrelated band text in `placed` (not in `band_rows`): if `total_alpha`
    // summed over `placed`, crossing_ratio would drop to 80 / 2240 = 0.036.
    for row in 0..20 {
        let pos = placed.len();
        let y = 500.0 - 12.0 * row as f32;
        placed.push(PlacedSpan {
            index: pos,
            x0: 50.0,
            x1: 450.0,
            baseline: y,
            top: y + BODY_FONT_PT,
            font_size: BODY_FONT_PT,
            alpha_chars: 100,
            chars: 100,
            words: 15,
            is_marker: false,
        });
    }

    let verdict = candidate_analysis(&band_rows, &placed, (250.0, 320.0), 3.0, BODY_FONT_PT, 0);
    assert!(
        verdict.is_none(),
        "unrelated spans in `placed` must not dilute a band's crossing_ratio gate"
    );
}

#[test]
fn a_blank_rightmost_numeric_cell_keeps_its_own_record_at_every_position() {
    // A 3-column (Description, Qty, Price) table where the rightmost Price cell
    // is blank at row 0, row 1, an interior row, or the tail row: because Qty
    // is a numeric column, every row still anchors its own record cleanly.
    let base = [
        (DESC_A, "12,500", "$450,000"),
        (DESC_C, "3,200", "$180,000"),
        (DESC_D, "1,800", "$96,000"),
        (DESC_E, "900", "$9,000"),
        (DESC_F, "2,400", "$12,000"),
        (DESC_B, "700", "$5,000"),
    ];
    for (label, blank_row) in [
        ("boundary first row", 0usize),
        ("boundary second row", 1usize),
        ("interior row", 3usize),
        ("tail last row", 5usize),
    ] {
        let mut spans = Vec::new();
        let mut expected_blocks = Vec::new();
        for (row, &(desc, qty, price)) in base.iter().enumerate() {
            let y = 700.0 - 12.0 * row as f32;
            if row == blank_row {
                spans.extend(table_row(
                    y,
                    &[
                        (desc, DESCRIPTION_X, DESCRIPTION_WIDTH),
                        (qty, QUANTITY_X, 45.0),
                    ],
                ));
                expected_blocks.push(format!("{desc} {qty}"));
            } else {
                spans.extend(record(desc, qty, price, y));
                expected_blocks.push(format!("{desc} {qty} {price}"));
            }
        }

        let analysis = analyze_page_spans(&LETTER, &spans)
            .unwrap_or_else(|| panic!("{label}: blank rightmost numeric cell must publish"));
        assert_eq!(analysis.columns.column_count, 1, "{label}");
        assert_eq!(analysis.columns.left_line_count, 6, "{label}");
        assert_full_permutation(&analysis.visual_order, spans.len());
        assert_eq!(
            analysis.visual_order,
            (0..spans.len()).collect::<Vec<usize>>(),
            "{label}: every row remains its own record in reading order"
        );
        assert_eq!(
            render_visual_page_text(&LETTER, &spans).as_deref(),
            Some(expected_blocks.join("\n\n").as_str()),
            "{label}"
        );
    }
}

#[test]
fn a_blank_rightmost_scalar_cell_in_an_all_scalar_table_keeps_its_own_record() {
    // An all-scalar (Description, Owner, Status) table has no numeric columns:
    // a row whose rightmost Status cell is blank still carries Owner and
    // anchors its own record cleanly.
    let rows = [
        (DESC_A, "Alice", Some("Open")),
        (DESC_C, "Bob", None),
        (DESC_D, "Carol", Some("Closed")),
        (DESC_E, "Dave", Some("Open")),
        (DESC_F, "Erin", Some("Closed")),
        (DESC_B, "Frank", None),
    ];
    let mut spans = Vec::new();
    for (row, &(desc, owner, status)) in rows.iter().enumerate() {
        let y = 700.0 - 12.0 * row as f32;
        let mut cells = vec![
            (desc, DESCRIPTION_X, DESCRIPTION_WIDTH),
            (owner, QUANTITY_X, 50.0),
        ];
        if let Some(status) = status {
            cells.push((status, PRICE_X, 60.0));
        }
        spans.extend(table_row(y, &cells));
    }

    let analysis = analyze_page_spans(&LETTER, &spans).expect("all-scalar table reads");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.left_line_count, 6);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(
            "HVAC Rooftop Unit Replacement and Alice Open\n\n\
             Window resealing and glazing works Bob\n\n\
             Lobby millwork refinishing works Carol Closed\n\n\
             Roof drainage improvement works Dave Open\n\n\
             Gutter and downpipe renewal works Erin Closed\n\n\
             Controls Upgrade (Phase 2) Frank"
        )
    );
}

#[test]
fn a_uniform_pitch_non_numeric_cell_beside_blank_numeric_column_declines() {
    // Uniform-pitch (Description, non-numeric Status, numeric Price) where one
    // row leaves Price blank: geometrically indistinguishable from a second
    // wrapped column under uniform pitch, so it must fail closed instead of
    // silently merging the row into its neighbour.
    let mut spans = Vec::new();
    spans.extend(table_row(
        700.0,
        &[
            (DESC_A, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Open", QUANTITY_X, 50.0),
            ("$450,000", PRICE_X, 70.0),
        ],
    ));
    spans.extend(table_row(
        688.0,
        &[
            (DESC_C, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Pending", QUANTITY_X, 50.0),
        ],
    ));
    spans.extend(table_row(
        676.0,
        &[
            (DESC_D, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Closed", QUANTITY_X, 50.0),
            ("$96,000", PRICE_X, 70.0),
        ],
    ));
    spans.extend(table_row(
        664.0,
        &[
            (DESC_E, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Open", QUANTITY_X, 50.0),
            ("$9,000", PRICE_X, 70.0),
        ],
    ));
    spans.extend(table_row(
        652.0,
        &[
            (DESC_F, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Closed", QUANTITY_X, 50.0),
            ("$12,000", PRICE_X, 70.0),
        ],
    ));
    spans.extend(table_row(
        640.0,
        &[
            (DESC_B, DESCRIPTION_X, DESCRIPTION_WIDTH),
            ("Open", QUANTITY_X, 50.0),
            ("$5,000", PRICE_X, 70.0),
        ],
    ));

    assert_eq!(analyze_page_spans(&LETTER, &spans), None);
    assert_eq!(render_visual_page_text(&LETTER, &spans), None);
}

#[test]
fn one_line_captions_and_notes_preserve_their_order_across_the_band_gap_limit() {
    // A wrapped table with a one-line leading caption above it and a one-line
    // trailing note below it must publish intact both inside (24 pt) and beyond
    // (40 pt) `band_gap_limit` (36 pt), whether same-style or mixed-style.
    let table_expected = render_visual_page_text(&LETTER, &wrapped_table_top_aligned())
        .expect("base wrapped table reads");

    for (gap_label, gap) in [
        ("inside band_gap_limit", 24.0f32),
        ("beyond band_gap_limit", 40.0),
    ] {
        for (style_label, mixed_style) in [("same style", false), ("mixed style", true)] {
            let mut spans = Vec::new();
            let caption_y = 700.0 + gap;
            if mixed_style {
                spans.push(SpanInput {
                    is_bold: true,
                    ..run("Table 1:", DESCRIPTION_X, caption_y, 45.0)
                });
                spans.push(run(
                    "Quarterly capital works",
                    DESCRIPTION_X + 49.0,
                    caption_y,
                    140.0,
                ));
            } else {
                spans.push(run(
                    "Table 1: Quarterly capital works",
                    DESCRIPTION_X,
                    caption_y,
                    190.0,
                ));
            }

            spans.extend(wrapped_table_top_aligned());

            let note_y = 640.0 - gap;
            if mixed_style {
                spans.push(SpanInput {
                    is_italic: true,
                    ..run("Note:", DESCRIPTION_X, note_y, 30.0)
                });
                spans.push(run(
                    "all amounts exclude tax",
                    DESCRIPTION_X + 34.0,
                    note_y,
                    140.0,
                ));
            } else {
                spans.push(run(
                    "Note: all amounts exclude tax",
                    DESCRIPTION_X,
                    note_y,
                    175.0,
                ));
            }

            let label = format!("{gap_label}, {style_label}");
            let analysis = analyze_page_spans(&LETTER, &spans)
                .unwrap_or_else(|| panic!("{label}: captioned wrapped table must read"));
            assert_eq!(analysis.columns.column_count, 1, "{label}");
            assert_eq!(analysis.columns.left_line_count, 8, "{label}");
            assert_full_permutation(&analysis.visual_order, spans.len());
            assert_eq!(
                render_visual_page_text(&LETTER, &spans).as_deref(),
                Some(
                    format!(
                        "Table 1: Quarterly capital works\n\n\
                         {table_expected}\n\n\
                         Note: all amounts exclude tax"
                    )
                    .as_str()
                ),
                "{label}"
            );
        }
    }

    // Multi-row value-free leading regions inside the band still fail closed.
    let mut multi_row_leading = Vec::new();
    multi_row_leading.extend(description("Leading note line one", 736.0));
    multi_row_leading.extend(description("Leading note line two", 724.0));
    multi_row_leading.extend(wrapped_table_top_aligned());
    assert_eq!(
        analyze_page_spans(&LETTER, &multi_row_leading),
        None,
        "a multi-row value-free region inside the band must still fail closed"
    );

    // An interior single-row value-free region separated by gaps still fails closed.
    let mut interior_gap_row = Vec::new();
    interior_gap_row.extend(record(DESC_A, "12,500", "$450,000", 700.0));
    interior_gap_row.extend(record(DESC_C, "3,200", "$180,000", 688.0));
    interior_gap_row.extend(description("Ambiguous middle line", 664.0));
    interior_gap_row.extend(record(DESC_D, "1,800", "$96,000", 640.0));
    interior_gap_row.extend(record(DESC_E, "900", "$9,000", 628.0));
    assert_eq!(
        analyze_page_spans(&LETTER, &interior_gap_row),
        None,
        "an interior value-free region must still fail closed"
    );
}

#[test]
fn short_scalar_headers_above_two_column_prose_keep_the_two_column_layout() {
    // Two, three, and four rows of short non-numeric header pairs above a
    // two-column article form a separate band across the gap. Because neither
    // column is numeric or a prose description beside values, the header band
    // delegates to the whole-page two-column rules instead of declining.
    let header_pairs = [
        ("Section 4", "March 2026"),
        ("Operations", "Revision B"),
        ("Site North", "Draft Copy"),
        ("Appendix A", "Field Notes"),
    ];
    for header_rows in [2usize, 3, 4] {
        let mut spans = Vec::new();
        for (row, &(left, right)) in header_pairs.iter().take(header_rows).enumerate() {
            let y = 760.0 - 12.0 * row as f32;
            spans.push(run(left, 50.0, y, 70.0));
            spans.push(run(right, 320.0, y, 75.0));
        }
        spans.extend(two_column_prose(6, 660.0));

        let analysis = analyze_page_spans(&LETTER, &spans)
            .unwrap_or_else(|| panic!("{header_rows} header rows must not decline the article"));
        assert_eq!(
            analysis.columns.column_count, 2,
            "{header_rows} header rows"
        );
        assert_eq!(
            analysis.columns.gutter,
            Some((250.0, 320.0)),
            "{header_rows} header rows"
        );
        assert_full_permutation(&analysis.visual_order, spans.len());
        assert_ne!(
            analysis.visual_order,
            (0..spans.len()).collect::<Vec<usize>>(),
            "{header_rows} header rows: output follows columns, not raw row order"
        );
        let text = render_visual_page_text(&LETTER, &spans).expect("the article renders");
        let left_headers = header_pairs
            .iter()
            .take(header_rows)
            .map(|&(left, _)| left)
            .collect::<Vec<_>>()
            .join("\n");
        let right_headers = header_pairs
            .iter()
            .take(header_rows)
            .map(|&(_, right)| right)
            .collect::<Vec<_>>()
            .join("\n");
        let body = ["quarterly engineering report"; 6].join("\n");
        assert_eq!(
            text,
            format!("{left_headers}\n\n{body}\n\n{right_headers}\n\n{body}"),
            "{header_rows} header rows: left column reads before right column"
        );
    }
}

#[test]
fn a_six_row_non_numeric_metadata_block_delegates_to_whole_page_two_column_rules() {
    // Six rows of short non-numeric label/value metadata sit in a separate band
    // above two-column prose. Without numeric or description/value evidence,
    // the band stays a prose fragment and whole-page two-column analysis wins
    // rather than declining the page.
    let metadata = [
        ("Department", "Engineering"),
        ("Lead Author", "Jane Smith"),
        ("Review Team", "Structures"),
        ("Region Code", "Pacific West"),
        ("Document Kind", "Field Report"),
        ("Status Note", "Final Release"),
    ];
    let mut spans = Vec::new();
    for (row, &(label, value)) in metadata.iter().enumerate() {
        let y = 760.0 - 12.0 * row as f32;
        spans.push(run(label, 50.0, y, 80.0));
        spans.push(run(value, 320.0, y, 90.0));
    }
    spans.extend(two_column_prose(8, 640.0));

    let analysis =
        analyze_page_spans(&LETTER, &spans).expect("metadata block above two-column prose reads");
    assert_eq!(analysis.columns.column_count, 2);
    assert_eq!(analysis.columns.gutter, Some((250.0, 320.0)));
    assert_eq!(analysis.columns.left_line_count, 14);
    assert_eq!(analysis.columns.right_line_count, 14);
    assert_full_permutation(&analysis.visual_order, spans.len());
    assert_ne!(
        analysis.visual_order,
        (0..spans.len()).collect::<Vec<usize>>(),
        "whole-page two-column order emits left column before right column"
    );
    let text = render_visual_page_text(&LETTER, &spans).expect("the page renders");
    let left_meta = metadata
        .iter()
        .map(|&(label, _)| label)
        .collect::<Vec<_>>()
        .join("\n");
    let right_meta = metadata
        .iter()
        .map(|&(_, value)| value)
        .collect::<Vec<_>>()
        .join("\n");
    let body = ["quarterly engineering report"; 8].join("\n");
    assert_eq!(
        text,
        format!("{left_meta}\n\n{body}\n\n{right_meta}\n\n{body}"),
        "whole-page two-column fallback preserves both columns in reading order"
    );
}

/// Build a deterministic single-page Letter `%PDF-1.4` document using 10 pt
/// Helvetica from positioned `(x, y, text)` entries.
fn single_page_pdf(entries: &[(f32, f32, &str)]) -> Vec<u8> {
    let mut stream = String::new();
    for &(x, y, text) in entries {
        let escaped = text
            .replace('\\', "\\\\")
            .replace('(', "\\(")
            .replace(')', "\\)");
        stream.push_str(&format!("BT /F1 10 Tf {x} {y} Td ({escaped}) Tj ET\n"));
    }
    let content_obj = format!(
        "<< /Length {} >>\nstream\n{}endstream",
        stream.len(),
        stream
    );
    let objects: [&[u8]; 5] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> \
          /MediaBox [0 0 612 792] /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        content_obj.as_bytes(),
    ];
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = vec![0usize];
    for (number, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", number + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_at = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for offset in &offsets[1..] {
        out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

#[test]
fn outer_margin_numeric_rail_on_full_measure_prose_is_not_a_table() {
    use crate::pdf_impl::{
        PdfTextLayout, PdfTextOptions, page_layout_with_analysis, page_text_with_options,
    };

    let prose =
        "The quarterly engineering review covers every reported item today without exception";
    let mut entries = Vec::new();
    for row in 0..8 {
        let y = 720.0 - 14.0 * row as f32;
        entries.push((50.0, y, prose));
        entries.push((570.0, y, "1,250"));
    }
    let pdf = single_page_pdf(&entries);

    let analyzed = page_layout_with_analysis(pdf.clone(), None, None, "pdf")
        .expect("page layout analyzes")
        .remove(0);
    let columns = analyzed
        .columns
        .expect("full-measure prose with an outer-margin rail has a verified layout");
    assert_eq!(columns.column_count, 1);
    assert_eq!(columns.left_line_count, 8);

    let visual =
        page_text_with_options(pdf, None, None, PdfTextOptions::new(PdfTextLayout::Visual))
            .expect("visual text extracts")
            .remove(0);
    let expected_line = format!("{prose} 1,250");
    assert_eq!(
        visual,
        [expected_line.as_str(); 8].join("\n"),
        "full-measure prose beside a numeric rail stays one block with no record breaks"
    );
}

#[test]
fn left_margin_date_column_keeps_the_verified_single_column_layout() {
    use crate::pdf_impl::{
        PdfTextLayout, PdfTextOptions, page_layout_with_analysis, page_text_with_options,
    };

    let dates = [
        "2024-01-01",
        "2024-01-02",
        "2024-01-03",
        "2024-01-04",
        "2024-01-05",
        "2024-01-06",
        "2024-01-07",
        "2024-01-08",
    ];
    let prose = "The quarterly engineering review covers every reported item now";
    let mut entries = Vec::new();
    for (row, &date) in dates.iter().enumerate() {
        let y = 720.0 - 14.0 * row as f32;
        entries.push((50.0, y, date));
        entries.push((130.0, y, prose));
    }
    let pdf = single_page_pdf(&entries);

    let analyzed = page_layout_with_analysis(pdf.clone(), None, None, "pdf")
        .expect("page layout analyzes")
        .remove(0);
    let columns = analyzed
        .columns
        .expect("left-margin date rail beside prose keeps a verified single-column layout");
    assert_eq!(columns.column_count, 1);
    assert_eq!(columns.left_line_count, 8);

    let visual =
        page_text_with_options(pdf, None, None, PdfTextOptions::new(PdfTextLayout::Visual))
            .expect("visual text extracts")
            .remove(0);
    let expected = dates
        .iter()
        .map(|date| format!("{date} {prose}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(visual, expected);
}

#[test]
fn wide_wrapped_continuation_stays_with_its_own_record() {
    use crate::pdf_impl::{
        PdfTextLayout, PdfTextOptions, page_layout_with_analysis, page_text_with_options,
    };

    let continuation = "A very long continuation line that runs far across the page";

    // Three-column wrapped table: row 0 carries a short key whose wrapped
    // continuation widens column 0 by more than half the corridor without
    // colliding with column 1. The band must stay unified so record 0 keeps
    // its own continuation instead of handing it to record 1.
    let descriptions = [
        "Key number 0 quarterly engineering item",
        "Key number 1 quarterly engineering item",
        "Key number 2 quarterly engineering item",
        "Key number 3 quarterly engineering item",
        "Key number 4 quarterly engineering item",
        "Key number 5 quarterly engineering item",
    ];
    let mut three_col_entries: Vec<(f32, f32, &str)> = vec![
        (50.0, 720.0, "Short key"),
        (360.0, 720.0, "100"),
        (500.0, 720.0, "$1,000"),
        (50.0, 706.0, continuation),
    ];
    for (i, &desc) in descriptions.iter().enumerate() {
        let y = 692.0 - 14.0 * i as f32;
        three_col_entries.push((50.0, y, desc));
        three_col_entries.push((360.0, y, "300"));
        three_col_entries.push((500.0, y, "$3,000"));
    }
    let three_col_pdf = single_page_pdf(&three_col_entries);
    let analyzed = page_layout_with_analysis(three_col_pdf.clone(), None, None, "pdf")
        .expect("three-column PDF analyzes")
        .remove(0);
    let columns = analyzed
        .columns
        .expect("three-column wrapped table verifies cleanly");
    assert_eq!(columns.column_count, 1);
    assert_eq!(columns.left_line_count, 8);
    let visual = page_text_with_options(
        three_col_pdf,
        None,
        None,
        PdfTextOptions::new(PdfTextLayout::Visual),
    )
    .expect("three-column visual text extracts")
    .remove(0);
    assert!(
        visual.starts_with(&format!(
            "Short key\n{continuation} 100 $1,000\n\n{} 300 $3,000",
            descriptions[0]
        )),
        "wide continuation must stay attached to Short key's record: {visual:?}"
    );

    // Two-column wrapped table: Short key | $1,000 followed by the wide
    // continuation and six Key number i | $3,000 rows must stay one unified
    // band with no bogus blank line after Short key $1,000.
    let short_keys = [
        "Key number 0",
        "Key number 1",
        "Key number 2",
        "Key number 3",
        "Key number 4",
        "Key number 5",
    ];
    let mut two_col_entries: Vec<(f32, f32, &str)> = vec![
        (50.0, 720.0, "Short key"),
        (500.0, 720.0, "$1,000"),
        (50.0, 706.0, continuation),
    ];
    for (i, &key) in short_keys.iter().enumerate() {
        let y = 692.0 - 14.0 * i as f32;
        two_col_entries.push((50.0, y, key));
        two_col_entries.push((500.0, y, "$3,000"));
    }
    let two_col_pdf = single_page_pdf(&two_col_entries);
    let two_col_analyzed = page_layout_with_analysis(two_col_pdf.clone(), None, None, "pdf")
        .expect("two-column PDF analyzes")
        .remove(0);
    let two_col_columns = two_col_analyzed
        .columns
        .expect("two-column wrapped table verifies cleanly");
    assert_eq!(two_col_columns.column_count, 1);
    assert_eq!(two_col_columns.left_line_count, 8);
    let two_col_visual = page_text_with_options(
        two_col_pdf,
        None,
        None,
        PdfTextOptions::new(PdfTextLayout::Visual),
    )
    .expect("two-column visual text extracts")
    .remove(0);
    assert!(
        !two_col_visual.contains("Short key $1,000\n\n"),
        "wide continuation must not split row 0 into a separate block: {two_col_visual:?}"
    );
    assert!(
        two_col_visual.starts_with(&format!(
            "Short key $1,000\n{continuation}\nKey number 0 $3,000"
        )),
        "two-column wrapped table keeps row 0 and its continuation together: {two_col_visual:?}"
    );
}

#[test]
fn single_row_shaped_band_reads_inline_without_flagging_a_table() {
    use crate::pdf_impl::{
        PdfTextLayout, PdfTextOptions, page_layout_with_analysis, page_text_with_options,
    };

    // Case 1: A single-row shaped summary line above a multi-row wrapped table
    // reads inline rather than declining as an unplaced fragment.
    let table_entries: Vec<(f32, f32, &str)> = vec![
        (50.0, 750.0, "Quarterly capital works summary"),
        (450.0, 750.0, "$747,000"),
        (50.0, 700.0, DESC_A),
        (360.0, 700.0, "12,500"),
        (450.0, 700.0, "$450,000"),
        (50.0, 686.0, DESC_B),
        (50.0, 672.0, DESC_C),
        (360.0, 672.0, "3,200"),
        (450.0, 672.0, "$180,000"),
        (50.0, 658.0, DESC_D),
        (360.0, 658.0, "1,800"),
        (450.0, 658.0, "$96,000"),
        (50.0, 644.0, DESC_E),
        (360.0, 644.0, "900"),
        (450.0, 644.0, "$9,000"),
        (50.0, 630.0, DESC_F),
        (360.0, 630.0, "2,400"),
        (450.0, 630.0, "$12,000"),
    ];
    let table_pdf = single_page_pdf(&table_entries);
    let table_analyzed = page_layout_with_analysis(table_pdf.clone(), None, None, "pdf")
        .expect("table PDF analyzes")
        .remove(0);
    let table_columns = table_analyzed
        .columns
        .expect("a one-row shaped line above a table must not cause a spurious decline");
    assert_eq!(table_columns.column_count, 1);
    let table_visual = page_text_with_options(
        table_pdf,
        None,
        None,
        PdfTextOptions::new(PdfTextLayout::Visual),
    )
    .expect("table visual text extracts")
    .remove(0);
    assert!(
        table_visual.starts_with(
            "Quarterly capital works summary $747,000\n\n\
             HVAC Rooftop Unit Replacement and\n\
             Controls Upgrade (Phase 2) 12,500 $450,000"
        ),
        "inline summary row precedes the reconstructed wrapped table: {table_visual:?}"
    );

    // Case 2: A single-row shaped line above a two-column article containing a
    // one-line paragraph fragment must not set the page-level table flag (which
    // would trigger `table && fragment -> Decline`).
    let mut article_spans = vec![
        run("Quarterly summary for division alpha", 50.0, 756.0, 190.0),
        run("$747,000", 450.0, 756.0, 60.0),
    ];
    article_spans.extend(two_column_prose(6, 700.0));
    article_spans.extend(two_column_prose(1, 600.0));
    article_spans.extend(two_column_prose(4, 560.0));

    let article_analysis = analyze_page_spans(&LETTER, &article_spans)
        .expect("a one-row shaped line must not flag a two-column prose page as a table");
    assert_eq!(article_analysis.columns.column_count, 2);
    assert_eq!(article_analysis.columns.gutter, Some((250.0, 320.0)));
    assert_full_permutation(&article_analysis.visual_order, article_spans.len());
}

#[test]
fn split_runs_inside_an_established_table_column_stay_in_one_band() {
    use crate::pdf_impl::{
        PdfTextLayout, PdfTextOptions, page_layout_with_analysis, page_text_with_options,
    };

    // Row 0 establishes the description column at x = 50 and the value column
    // at x = 360 with "$1,250,000.00". Middle row 2 splits its value into "$"
    // and "500.00" more than 8 pt apart inside that established value column.
    // Emit spans in column-major order (all descriptions before all values);
    // the columns and left_line_count assertions prove the page stays verified
    // as a single table band rather than declining to raw fallback.
    let rows: [(&str, f32); 6] = [
        (DESC_A, 720.0),
        (DESC_C, 706.0),
        (DESC_D, 692.0),
        (DESC_E, 678.0),
        (DESC_F, 664.0),
        (DESC_B, 650.0),
    ];
    let mut entries: Vec<(f32, f32, &str)> = Vec::new();
    for &(desc, y) in &rows {
        entries.push((50.0, y, desc));
    }
    entries.push((360.0, 720.0, "$1,250,000.00"));
    entries.push((360.0, 706.0, "$180,000.00"));
    entries.push((360.0, 692.0, "$"));
    entries.push((390.0, 692.0, "500.00"));
    entries.push((360.0, 678.0, "$9,000.00"));
    entries.push((360.0, 664.0, "$12,000.00"));
    entries.push((360.0, 650.0, "$5,000.00"));

    let pdf = single_page_pdf(&entries);
    let analyzed = page_layout_with_analysis(pdf.clone(), None, None, "pdf")
        .expect("split-value table PDF analyzes")
        .remove(0);
    let columns = analyzed
        .columns
        .expect("split runs inside an established value column keep one verified table band");
    assert_eq!(columns.column_count, 1);
    assert_eq!(columns.left_line_count, 6);

    let visual =
        page_text_with_options(pdf, None, None, PdfTextOptions::new(PdfTextLayout::Visual))
            .expect("split-value table visual text extracts")
            .remove(0);
    assert_eq!(
        visual,
        format!(
            "{DESC_A} $1,250,000.00\n\
             {DESC_C} $180,000.00\n\
             {DESC_D} $ 500.00\n\
             {DESC_E} $9,000.00\n\
             {DESC_F} $12,000.00\n\
             {DESC_B} $5,000.00"
        ),
        "every description stays paired with its own value in row order"
    );

    // Conversely, a narrow single-column band must not absorb a multi-column
    // table whose columns all fit inside its horizontal extent.
    let mut narrow_intro_spans = vec![run(
        "Introductory note spanning above the table columns",
        50.0,
        712.0,
        360.0,
    )];
    narrow_intro_spans.extend(table_row(
        700.0,
        &[
            (DESC_A, 50.0, 150.0),
            ("12,500", 250.0, 45.0),
            ("$450,000", 330.0, 70.0),
        ],
    ));
    narrow_intro_spans.extend(table_row(688.0, &[(DESC_B, 50.0, 150.0)]));
    narrow_intro_spans.extend(table_row(
        676.0,
        &[
            (DESC_C, 50.0, 150.0),
            ("3,200", 250.0, 45.0),
            ("$180,000", 330.0, 70.0),
        ],
    ));
    narrow_intro_spans.extend(table_row(
        664.0,
        &[
            (DESC_D, 50.0, 150.0),
            ("1,800", 250.0, 45.0),
            ("$96,000", 330.0, 70.0),
        ],
    ));
    narrow_intro_spans.extend(table_row(
        652.0,
        &[
            (DESC_E, 50.0, 150.0),
            ("900", 250.0, 45.0),
            ("$9,000", 330.0, 70.0),
        ],
    ));

    let narrow_analysis = analyze_page_spans(&LETTER, &narrow_intro_spans)
        .expect("narrow single-column intro above wrapped table must split cleanly");
    assert_eq!(narrow_analysis.columns.column_count, 1);
    assert_eq!(narrow_analysis.columns.left_line_count, 6);
    assert_full_permutation(&narrow_analysis.visual_order, narrow_intro_spans.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &narrow_intro_spans).as_deref(),
        Some(
            format!(
                "Introductory note spanning above the table columns\n\n\
                 {DESC_A}\n\
                 {DESC_B} 12,500 $450,000\n\n\
                 {DESC_C} 3,200 $180,000\n\n\
                 {DESC_D} 1,800 $96,000\n\n\
                 {DESC_E} 900 $9,000"
            )
            .as_str()
        ),
        "the wrapped table opens its own band instead of merging into the intro column"
    );
}

#[test]
fn interleaved_columns_and_corridor_intrusions_split_table_bands_cleanly() {
    // Case 1: A 4-row 2-column description/price table ((50, 300), (420, 490),
    // corridor = 120 pt) followed immediately at 12 pt pitch by a 4-row
    // 2-column compact numeric schedule opening interleaved column (330, 400).
    // Combined retained whitespace (30 pt + 20 pt = 50 pt) drops below half of
    // 120 pt, so the schedule opens a new band and both bands verify cleanly.
    let mut interleaved = Vec::new();
    for (row, (desc, price)) in [
        (DESC_A, "$450,000"),
        (DESC_C, "$180,000"),
        (DESC_D, "$96,000"),
        (DESC_E, "$9,000"),
    ]
    .into_iter()
    .enumerate()
    {
        interleaved.extend(table_row(
            700.0 - 12.0 * row as f32,
            &[(desc, 50.0, 250.0), (price, 420.0, 70.0)],
        ));
    }
    for (row, (code, amount)) in [
        ("101", "$100"),
        ("102", "$200"),
        ("103", "$300"),
        ("104", "$400"),
    ]
    .into_iter()
    .enumerate()
    {
        interleaved.extend(table_row(
            652.0 - 12.0 * row as f32,
            &[(code, 330.0, 70.0), (amount, 420.0, 70.0)],
        ));
    }

    let analysis = analyze_page_spans(&LETTER, &interleaved)
        .expect("interleaved compact schedule opens a separate verified band");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.left_line_count, 8);
    assert_full_permutation(&analysis.visual_order, interleaved.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &interleaved).as_deref(),
        Some(
            format!(
                "{DESC_A} $450,000\n\
                 {DESC_C} $180,000\n\
                 {DESC_D} $96,000\n\
                 {DESC_E} $9,000\n\n\
                 101 $100\n\n\
                 102 $200\n\n\
                 103 $300\n\n\
                 104 $400"
            )
            .as_str()
        ),
        "both bands render cleanly in reading order"
    );

    let wrapped_three_col = || {
        let mut spans = Vec::new();
        spans.extend(table_row(
            700.0,
            &[
                (DESC_A, 50.0, 150.0),
                ("12,500", 340.0, 45.0),
                ("$450,000", 420.0, 70.0),
            ],
        ));
        spans.extend(table_row(688.0, &[(DESC_B, 50.0, 150.0)]));
        spans.extend(table_row(
            676.0,
            &[
                (DESC_C, 50.0, 150.0),
                ("3,200", 340.0, 45.0),
                ("$180,000", 420.0, 70.0),
            ],
        ));
        spans.extend(table_row(
            664.0,
            &[
                (DESC_D, 50.0, 150.0),
                ("1,800", 340.0, 45.0),
                ("$96,000", 420.0, 70.0),
            ],
        ));
        spans.extend(table_row(
            652.0,
            &[
                (DESC_E, 50.0, 150.0),
                ("900", 340.0, 45.0),
                ("$9,000", 420.0, 70.0),
            ],
        ));
        spans
    };

    // Case 2: A soft-leading single run reaching within < 8 pt of column 1
    // (x1 = 335.0 against column 1 at 340.0, width 285.0 below banner width)
    // collides with column 1 and must split cleanly instead of fusing the
    // table's columns into one.
    let mut colliding = wrapped_three_col();
    colliding.push(run(
        "Summary note extending across the corridor",
        50.0,
        640.0,
        285.0,
    ));
    let colliding_analysis = analyze_page_spans(&LETTER, &colliding)
        .expect("colliding soft-leading row splits cleanly from the table");
    assert_eq!(colliding_analysis.columns.column_count, 1);
    assert_eq!(colliding_analysis.columns.left_line_count, 6);
    assert_full_permutation(&colliding_analysis.visual_order, colliding.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &colliding).as_deref(),
        Some(
            format!(
                "{DESC_A}\n\
                 {DESC_B} 12,500 $450,000\n\n\
                 {DESC_C} 3,200 $180,000\n\n\
                 {DESC_D} 1,800 $96,000\n\n\
                 {DESC_E} 900 $9,000\n\n\
                 Summary note extending across the corridor"
            )
            .as_str()
        ),
        "column collision splits into a trailing block instead of fusing columns"
    );

    // Case 3: A soft-leading single run placed strictly inside a wide
    // established corridor ((240, 300) inside (200, 340)) opens a new band
    // instead of joining the table.
    let mut corridor_singleton = wrapped_three_col();
    corridor_singleton.push(run("Centered footnote", 240.0, 640.0, 60.0));
    let singleton_analysis = analyze_page_spans(&LETTER, &corridor_singleton)
        .expect("single run inside established corridor splits cleanly");
    assert_eq!(singleton_analysis.columns.column_count, 1);
    assert_eq!(singleton_analysis.columns.left_line_count, 6);
    assert_full_permutation(&singleton_analysis.visual_order, corridor_singleton.len());
    assert_eq!(
        render_visual_page_text(&LETTER, &corridor_singleton).as_deref(),
        Some(
            format!(
                "{DESC_A}\n\
                 {DESC_B} 12,500 $450,000\n\n\
                 {DESC_C} 3,200 $180,000\n\n\
                 {DESC_D} 1,800 $96,000\n\n\
                 {DESC_E} 900 $9,000\n\n\
                 Centered footnote"
            )
            .as_str()
        ),
        "a single run inside a wide corridor splits cleanly from the table"
    );
}

#[test]
fn two_row_left_margin_date_rail_keeps_the_single_column_layout() {
    use crate::pdf_impl::{
        PdfTextLayout, PdfTextOptions, page_layout_with_analysis, page_text_with_options,
    };

    // A 2-row [numeric, prose] band stays below MIN_PROSE_ROWS (3), so
    // band_rail_verdict returns false and verification enters verify_table ->
    // table_shaped directly. With the gutter centre below 122.4 pt
    // (CorridorScan::None), table_shaped's directional guard keeps the band
    // from declining as a table. Five gap-separated single-column prose rows
    // below lift the page over the whole-page MIN_VISUAL_ROWS (6) and
    // MIN_ELIGIBLE_SPANS (8) floors while leaving the date rail its own 2-row
    // band.
    let prose = "The quarterly engineering review covers every reported item now";
    let mut entries = vec![
        (50.0, 720.0, "2024-01-01"),
        (130.0, 720.0, prose),
        (50.0, 706.0, "2024-01-02"),
        (130.0, 706.0, prose),
    ];
    for row in 0..5 {
        entries.push((50.0, 640.0 - 14.0 * row as f32, prose));
    }
    let pdf = single_page_pdf(&entries);

    let analyzed = page_layout_with_analysis(pdf.clone(), None, None, "pdf")
        .expect("two-row date rail PDF analyzes")
        .remove(0);
    let columns = analyzed
        .columns
        .expect("two-row left-margin date rail keeps a verified single-column layout");
    assert_eq!(columns.column_count, 1);
    assert_eq!(columns.left_line_count, 7);

    let visual =
        page_text_with_options(pdf, None, None, PdfTextOptions::new(PdfTextLayout::Visual))
            .expect("two-row date rail visual text extracts")
            .remove(0);
    let body = [prose; 5].join("\n");
    assert_eq!(
        visual,
        format!("2024-01-01 {prose}\n2024-01-02 {prose}\n\n{body}"),
        "both date-rail lines and the following prose block render in order"
    );
}

#[test]
fn newly_populated_middle_column_keeps_one_verified_table_band() {
    use crate::pdf_impl::{
        PdfTextLayout, PdfTextOptions, page_layout_with_analysis, page_text_with_options,
    };

    // A 6-row 3-column (Description, Qty, Price) table whose middle Qty column
    // is blank on rows 0 and 1 and populated from row 2 onward. Rows 0-1 open
    // a 202.71 pt corridor ((50, 197.29) to (400, 470)); row 2 subdivides it
    // with Qty at (320, 347.8) into sub-corridors of 122.71 pt and 52.2 pt.
    // Total retained whitespace (174.91 pt) exceeds half of 202.71 pt, so all
    // six rows stay in one verified table band.
    let mut spans = Vec::new();
    let row_data: [(&str, Option<&str>, &str, f32); 6] = [
        (DESC_A, None, "$450,000", 720.0),
        (DESC_B, None, "$180,000", 706.0),
        (DESC_C, Some("12,500"), "$96,000", 692.0),
        (DESC_D, Some("3,200"), "$9,000", 678.0),
        (DESC_E, Some("1,800"), "$12,000", 664.0),
        (DESC_F, Some("900"), "$5,000", 650.0),
    ];
    for &(desc, qty, price, y) in &row_data {
        let mut cells: Vec<(&str, f32, f32)> = vec![(desc, 50.0, 147.29)];
        if let Some(q) = qty {
            cells.push((q, 320.0, 27.8));
        }
        cells.push((price, 400.0, 70.0));
        spans.extend(table_row(y, &cells));
    }

    let analysis = analyze_page_spans(&LETTER, &spans)
        .expect("newly populated middle column keeps one verified table band");
    assert_eq!(analysis.columns.column_count, 1);
    assert_eq!(analysis.columns.left_line_count, 6);
    assert_full_permutation(&analysis.visual_order, spans.len());
    let want = format!(
        "{DESC_A} $450,000\n\n\
         {DESC_B} $180,000\n\n\
         {DESC_C} 12,500 $96,000\n\n\
         {DESC_D} 3,200 $9,000\n\n\
         {DESC_E} 1,800 $12,000\n\n\
         {DESC_F} 900 $5,000"
    );
    assert_eq!(
        render_visual_page_text(&LETTER, &spans).as_deref(),
        Some(want.as_str()),
        "all six rows stay paired in one table band without mid-table breaks"
    );

    // Verify the full PDF pipeline as well (page_layout_with_analysis and
    // Visual text extraction).
    let mut entries: Vec<(f32, f32, &str)> = Vec::new();
    for &(desc, qty, price, y) in &row_data {
        entries.push((50.0, y, desc));
        if let Some(q) = qty {
            entries.push((320.0, y, q));
        }
        entries.push((400.0, y, price));
    }
    let pdf = single_page_pdf(&entries);
    let analyzed = page_layout_with_analysis(pdf.clone(), None, None, "pdf")
        .expect("blank-middle-cell table PDF analyzes")
        .remove(0);
    let columns = analyzed
        .columns
        .expect("blank-middle-cell table PDF verifies as one table band");
    assert_eq!(columns.column_count, 1);
    assert_eq!(columns.left_line_count, 6);

    let visual =
        page_text_with_options(pdf, None, None, PdfTextOptions::new(PdfTextLayout::Visual))
            .expect("blank-middle-cell table visual text extracts")
            .remove(0);
    assert_eq!(
        visual, want,
        "visual extraction preserves row-wise Description/Qty/Price pairing"
    );
}

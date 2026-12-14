//! The DOCX structure builder's table grid: the lazy column-start index held
//! against the eager scan, the budgeted walk, and the section partition.

use super::*;

// --- the docx table grid: the lazy column-start index, differential
// --- pins against the eager scan -------------------------------------

type GridCell = office_oxide::docx::table::TableCell;

/// One grid cell: the given untrusted `gridSpan` / `vMerge` and no
/// content (the grid walk's output never depends on cell text for
/// position or span, so empty cells isolate the geometry).
fn grid_cell(span: Option<u32>, merge: Option<office_oxide::docx::table::MergeType>) -> GridCell {
    let properties = (span.is_some() || merge.is_some()).then(|| {
        office_oxide::docx::table::TableCellProperties {
            grid_span: span,
            vertical_merge: merge,
            ..Default::default()
        }
    });
    GridCell {
        properties,
        content: Vec::new(),
    }
}

/// A grid declaring `cols` columns whose rows are (gridSpan, vMerge)
/// pairs (ragged rows — fewer cells than the grid declares — are the
/// "missing columns" shape).
fn grid_table(
    cols: usize,
    rows: &[Vec<(Option<u32>, Option<office_oxide::docx::table::MergeType>)>],
) -> office_oxide::docx::table::Table {
    office_oxide::docx::table::Table {
        grid: vec![office_oxide::core::units::Twip(2000); cols],
        rows: rows
            .iter()
            .map(|cells| office_oxide::docx::table::TableRow {
                properties: None,
                cells: cells
                    .iter()
                    .map(|(span, merge)| grid_cell(*span, *merge))
                    .collect(),
            })
            .collect(),
        properties: None,
    }
}

/// The oracle's own gridSpan clamp — re-derived here, not called from
/// the code under test, so the two sides cannot drift together.
fn oracle_grid_span(cell: &GridCell) -> u32 {
    cell.properties
        .as_ref()
        .and_then(|props| props.grid_span)
        .unwrap_or(1)
        .clamp(1, 1_000)
}

/// The pre-change `table_structure_budgeted`, verbatim: eager per-row
/// start columns for every row (visited or not) and a linear
/// first-match scan for the continuation lookup. The differential
/// oracle the lazy index + binary-search version must answer for.
fn table_structure_eager(
    table: &office_oxide::docx::table::Table,
    budget: &mut usize,
    truncated: &mut bool,
) -> DocxTable {
    let starts: Vec<Vec<usize>> = table
        .rows
        .iter()
        .map(|row| {
            let mut col = 0usize;
            row.cells
                .iter()
                .map(|cell| {
                    let start = col;
                    col = col.saturating_add(oracle_grid_span(cell) as usize);
                    start
                })
                .collect()
        })
        .collect();
    let mut cells = Vec::new();
    'outer: for (row_index, row) in table.rows.iter().enumerate() {
        for (cell_index, cell) in row.cells.iter().enumerate() {
            if *budget == 0 {
                *truncated = true;
                break 'outer;
            }
            *budget -= 1;
            let col = starts[row_index][cell_index];
            let row_span = match cell
                .properties
                .as_ref()
                .and_then(|props| props.vertical_merge)
            {
                Some(office_oxide::docx::table::MergeType::Restart) => {
                    let mut span = 1usize;
                    let mut below = row_index + 1;
                    while below < table.rows.len() {
                        let Some(index) = starts[below].iter().position(|&start| start == col)
                        else {
                            break;
                        };
                        let merged = &table.rows[below].cells[index];
                        match merged
                            .properties
                            .as_ref()
                            .and_then(|props| props.vertical_merge)
                        {
                            Some(office_oxide::docx::table::MergeType::Continue) => {
                                span += 1;
                                below += 1;
                            }
                            _ => break,
                        }
                    }
                    span
                }
                _ => 1,
            };
            cells.push(DocxCell {
                row: row_index,
                col,
                text: docx_prose::block_text(&cell.content, None),
                row_span,
                col_span: oracle_grid_span(cell) as usize,
            });
        }
    }
    DocxTable {
        rows: table.rows.len(),
        cols: table.grid.len(),
        col_widths_twips: table.grid.iter().map(|width| width.0).collect(),
        cells,
        caption: table
            .properties
            .as_ref()
            .and_then(|properties| properties.caption.clone()),
    }
}

#[test]
fn the_lazy_column_start_index_matches_the_eager_scan() {
    use office_oxide::docx::table::MergeType;
    let no_merge: Vec<(Option<u32>, Option<MergeType>)> =
        vec![(None, None), (None, None), (None, None)];
    let tables = vec![
        // the empty degenerates: no rows, and rows with no cells
        grid_table(0, &[]),
        grid_table(1, &[vec![], vec![]]),
        // a plain row, no merges
        grid_table(3, std::slice::from_ref(&no_merge)),
        // gridSpan accumulation: the cell after a wide one lands at
        // the accumulated column
        grid_table(
            5,
            &[vec![
                (Some(2), None),
                (None, None),
                (Some(2), None),
                (None, None),
            ]],
        ),
        // the clamp ceiling: a hostile gridSpan rides at 1000, and
        // the bisect must land mid-row on the wide columns
        grid_table(
            3001,
            &[
                vec![(Some(1000), None), (None, Some(MergeType::Restart))],
                vec![
                    (Some(1000), None),
                    (None, Some(MergeType::Continue)),
                    (None, None),
                ],
            ],
        ),
        grid_table(
            3000,
            &[
                vec![(Some(u32::MAX), None), (None, Some(MergeType::Restart))],
                vec![(Some(u32::MAX), None), (None, Some(MergeType::Continue))],
            ],
        ),
        // ragged rows (missing columns) under a merge: the restart
        // at col 0 finds its continuation; a restart past the below
        // row's columns finds nothing
        grid_table(
            3,
            &[
                vec![
                    (None, Some(MergeType::Restart)),
                    (None, None),
                    (None, Some(MergeType::Restart)),
                ],
                vec![(None, Some(MergeType::Continue)), (None, None)],
            ],
        ),
        // A missing continuation column whose bisect lands BETWEEN
        // two present starts must not accept the next cell as a match.
        grid_table(
            4,
            &[
                vec![(None, None), (None, Some(MergeType::Restart)), (None, None)],
                vec![
                    (Some(2), None),
                    (None, Some(MergeType::Continue)),
                    (None, None),
                ],
            ],
        ),
        // adjacent restarts: a Restart directly below a Restart stops
        // the walk (span 1), and two restarts in ONE row stay
        // independent
        grid_table(
            2,
            &[
                vec![(None, Some(MergeType::Restart)), (None, None)],
                vec![(None, Some(MergeType::Restart)), (None, None)],
                vec![(None, Some(MergeType::Continue)), (None, None)],
            ],
        ),
        // a Continue with no Restart above is its own span-1 cell; a
        // restart whose continuation chain breaks on a non-merge cell
        // stops there
        grid_table(
            2,
            &[
                vec![(None, Some(MergeType::Restart)), (None, None)],
                vec![(None, Some(MergeType::Continue)), (None, None)],
                vec![(None, None), (None, Some(MergeType::Continue))],
                vec![(None, Some(MergeType::Continue)), (None, None)],
            ],
        ),
    ];
    for table in &tables {
        let cell_count: usize = table.rows.iter().map(|row| row.cells.len()).sum();
        // 0 and 1 are the exhaustion boundaries; exact and exact-1
        // bracket the exact fit; the rest pin the unbounded walk.
        let mut budgets = vec![0usize, 1, cell_count, cell_count + 1, usize::MAX];
        if cell_count > 1 {
            budgets.push(cell_count - 1);
        }
        for budget in budgets {
            let (mut eager_budget, mut eager_truncated) = (budget, false);
            let eager = table_structure_eager(table, &mut eager_budget, &mut eager_truncated);
            let mut lazy_budget = StructureBudget::with_ceilings(budget, usize::MAX);
            let lazy = docx_prose::table_structure_budgeted(table, None, None, &mut lazy_budget);
            // Cells first: on the wide-grid cases a whole-`DocxTable`
            // mismatch buries the differing cell under thousands of
            // identical `col_widths_twips`. The whole-struct assert
            // still follows, so the grid metadata stays compared.
            assert_eq!(eager.cells, lazy.cells, "budget {budget} cells");
            assert_eq!(eager, lazy, "budget {budget} grid metadata");
            assert_eq!(
                budget - lazy.cells.len(),
                eager_budget,
                "budget {budget} remainder: each admitted cell spends one entry"
            );
            assert_eq!(
                lazy_budget.entries_truncated(),
                eager_truncated,
                "budget {budget} truncated"
            );
        }
    }
}

#[test]
fn the_budgeted_grid_walk_stops_at_zero_and_spends_one_per_cell() {
    use office_oxide::docx::table::MergeType;
    // a 2×2 with a vertical merge: 4 cells, the restart spanning 2
    let table = grid_table(
        2,
        &[
            vec![(None, Some(MergeType::Restart)), (None, None)],
            vec![(None, Some(MergeType::Continue)), (None, None)],
        ],
    );
    let mut budget = StructureBudget::with_ceilings(0, usize::MAX);
    let grid = docx_prose::table_structure_budgeted(&table, None, None, &mut budget);
    assert_eq!(grid.cells, []);
    assert!(
        budget.entries_truncated(),
        "a non-empty table stopped at budget 0 is truncated"
    );

    let mut budget = StructureBudget::with_ceilings(1, usize::MAX);
    let grid = docx_prose::table_structure_budgeted(&table, None, None, &mut budget);
    assert_eq!(grid.cells.len(), 1);
    assert_eq!(
        grid.cells[0],
        DocxCell {
            row: 0,
            col: 0,
            text: String::new(),
            row_span: 2,
            col_span: 1
        }
    );
    assert!(budget.entries_truncated());

    let mut budget = StructureBudget::with_ceilings(4, usize::MAX);
    let grid = docx_prose::table_structure_budgeted(&table, None, None, &mut budget);
    assert_eq!(grid.cells.len(), 4);
    assert_eq!(grid.cells[0].row_span, 2);
    assert_eq!(
        grid.cells[2].row_span, 1,
        "the Continue cell is its own span-1 entry"
    );
    assert!(
        !budget.entries_truncated(),
        "the exact fit is not truncated"
    );
}

#[test]
fn structure_docx_assigns_section_indices_monotonically_across_many_breaks() {
    let count = 2_000usize;
    let mut body = String::from(
        r#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>"#,
    );
    for _ in 0..count {
        body.push_str(
                r#"<w:p><w:pPr><w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr></w:pPr><w:r><w:t>p</w:t></w:r></w:p>"#,
            );
    }
    body.push_str("</w:body></w:document>");
    let docx = zip_of(&[
            (
                "[Content_Types].xml",
                br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
            ),
            (
                "_rels/.rels",
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
            ),
            ("word/document.xml", body.as_bytes()),
        ]);
    let report = structure_of("sections.docx", &docx);
    let StructurePayload::Docx(payload) = report.payload else {
        panic!("docx payload expected");
    };
    assert_eq!(payload.sections, count + 1);
    assert_eq!(payload.section_breaks.len(), count);
    assert_eq!(payload.blocks.len(), count);
    for (idx, block) in payload.blocks.iter().enumerate() {
        assert_eq!(block.index, idx);
        assert_eq!(block.section, idx);
    }
}

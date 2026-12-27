"""Contract suite for ``tors.documents.document_structure`` and its typed
per-format payloads (``DocxStructure``, ``XlsxStructure``, ``PptxStructure``,
``OdtStructure``, ``OdsStructure``, ``OdpStructure``, ``HtmlStructure``,
``MsgStructure``).

Exercises the structure extraction contract across DOCX, XLSX, PPTX, ODF
(odt/ods/odp), HTML, and MSG: headings, lists, links, images, tables,
sections, slides and shapes, XLSX temporal decoding
and number-format provenance, per-field ``max_cell_chars`` and cumulative text
budgets, entry-cap boundaries, salvage/damage reporting, refusal ordering,
async parity, and GIL-release responsiveness.
"""

from __future__ import annotations

import asyncio
import gc
import io
import os
import struct
from datetime import datetime, time
from pathlib import Path

import pytest

from documents import (
    _ODT_OFFICE,
    _ODT_TEXT,
    ENGINES_CORPUS,
    HTML_FRAGMENT_DOCUMENT,
    RICH_LINK_LABEL,
    SLIDE1_BODY,
    SLIDE1_TITLE,
    STRUCTURE_H1,
    STRUCTURE_H2,
    STRUCTURE_LINK_URL,
    MsgBuilder,
    _odf_bytes,
    _xlsx_package,
    _xlsx_tabbed_package,
    _xlsx_temporal_package,
    generate_docx_blocks,
    generate_docx_cells,
    generate_docx_merge_grid,
    generate_docx_shared_leaves,
    generate_docx_structure,
    generate_html_fragment,
    generate_html_grid_cells,
    generate_html_nodes,
    generate_html_shared_leaves,
    generate_html_structure,
    generate_msg_structure,
    generate_odp_structure,
    generate_ods_structure,
    generate_odt_structure,
    generate_pptx_structure,
    generate_pptx_table,
    generate_xlsx_cells,
    generate_xlsx_chart,
    generate_xlsx_damaged,
    generate_xlsx_macro,
    generate_xlsx_oversized_format,
    generate_xlsx_shared_text,
    generate_xlsx_structure,
    generate_xlsx_tab_order,
    generate_xlsx_temporal,
    generate_xlsx_temporal_1904,
    generate_xlsx_temporal_formats,
    generate_xlsx_text_shapes,
)

try:  # the payload wheel (tors[documents])
    import tors_documents  # noqa: F401
except ModuleNotFoundError as exc:
    if exc.name == "tors_documents":
        pytest.skip(
            "documents surface not built: install the payload wheel "
            "(uv sync --reinstall-package tors-documents, or maturin develop "
            "in tors-documents/) — the suite has nothing to validate",
            allow_module_level=True,
        )
    raise
else:
    from tors_documents import (
        DocumentStructure,
        DocxCell,
        DocxStructure,
        Format,
        HtmlStructure,
        OdpStructure,
        OdsStructure,
        OdtStructure,
        PptxStructure,
        VttStructure,
        XlsxStructure,
        document_structure,
        to_markdown,
    )

    from tors.documents import document_structure as shim_document_structure
    from tors.documents import sniff as shim_sniff


def _xlsx_worksheet(rows: str) -> str:
    main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        f'<worksheet xmlns="{main}"><sheetData>{rows}</sheetData></worksheet>'
    )


def _pptx_tc(attrs: str = "", text: str = "") -> str:
    """A paired ``<a:tc>`` (the raw reader drops self-closing cells): one
    text run, or a bare paragraph when ``text`` is empty."""
    open_tag = f"<a:tc {attrs}>" if attrs else "<a:tc>"
    run = f"<a:r><a:t>{text}</a:t></a:r>" if text else ""
    return f"{open_tag}<a:txBody><a:bodyPr/><a:p>{run}</a:p></a:txBody></a:tc>"


type PptxGrid = tuple[int, list[tuple[int, int, int, int, bool, bool, str]]]


def _pptx_merge_grid(*rows: str) -> PptxGrid:
    """A one-table deck from ``rows`` (each the row's ``<a:tc>`` cells),
    read back through ``tors.documents.document_structure`` as ``(cols, cells)``
    with each cell ``(row, col, col_span, row_span, h_merge, v_merge, text)``."""
    deck = generate_pptx_table("".join(f"<a:tr>{row}</a:tr>" for row in rows))
    report = shim_document_structure(data=deck)
    table = next(shape.table for shape in report.payload.slides[0].shapes if shape.table)
    return table.cols, [
        (
            cell.row,
            cell.col,
            cell.col_span,
            cell.row_span,
            cell.h_merge,
            cell.v_merge,
            cell.text,
        )
        for cell in table.cells
    ]


class TestDocumentStructure:
    """The structure surface's contract: one report, one format-typed
    payload, and ordered refusal families.
    The fixtures are tests/documents.py's structure generators (never the
    pinned engines corpus: the raw readers need parts the conversion lane
    never looks at)."""

    # --- the docx payload -------------------------------------------------

    def test_docx_payload_pins(self) -> None:
        """The docx payload over the structure fixture: the heading ladder
        (style outlineLvl, the NAME convention rung, the direct
        outlineLvl 7 clamp), list membership on the EFFECTIVE properties
        (style-carried numPr included), the numbered heading rule, the
        block-text walk (br/tab/hidden run), links, images, the table
        grid, the section partition, the note counts, and the
        unreadable part reported."""
        report = document_structure(data=generate_docx_structure())
        assert report.format == "docx"
        assert isinstance(report.payload, DocxStructure)
        docx = report.payload
        blocks = docx.blocks

        # the heading ladder: pStyle -> stylesheet outlineLvl -> level 1
        assert (blocks[0].kind, blocks[0].level, blocks[0].outline_level) == (
            "heading",
            1,
            0,
        )
        # the NAME-convention rung: a style whose NAME is "heading 3" —
        # the structure's convention rung reports the heading (a
        # documented markdown SUPERSET: backend="oxide" renders plain
        # text there — the divergent parity pin below)
        assert (blocks[1].kind, blocks[1].level, blocks[1].outline_level) == (
            "heading",
            3,
            2,
        )
        assert blocks[1].style_id == "FancyH3"
        # the clamp case: direct outlineLvl 7 -> level clamps to 6, the
        # raw 7 carried
        assert (blocks[2].level, blocks[2].outline_level) == (6, 7)
        assert blocks[2].style_id is None

        # list membership on the EFFECTIVE properties: the style carries
        # the numPr
        assert blocks[3].kind == "list_item"
        assert (blocks[3].num_id, blocks[3].ilvl) == (1, 0)
        assert blocks[3].list_format == "bullet"
        assert blocks[3].start_number == 1
        # a direct numPr: the decimal format, start 4 (the abstract
        # level's own start)
        assert blocks[4].kind == "list_item"
        assert (blocks[4].num_id, blocks[4].ilvl) == (2, 0)
        assert blocks[4].list_format == "decimal"
        assert blocks[4].start_number == 4
        # the numbered heading: heading wins, the numPr is information
        assert blocks[5].kind == "heading"
        assert blocks[5].level == 2
        assert blocks[5].num_id == 2

        # the block-text walk: br -> newline, tab -> tab, the hidden run
        # resolved through the style chain and dropped
        assert blocks[6].text == "line one\n\tafter tab"
        assert "secretly hidden" not in blocks[6].text

        # links: external (rels-resolved) and internal (the anchor)
        assert blocks[7].links[0].href == STRUCTURE_LINK_URL
        assert blocks[7].links[0].anchor is None
        assert blocks[8].links[0].anchor == "imaging-anchor"
        assert blocks[8].links[0].href is None

        # images: the declared extent in points (EMU / 12700), the ext
        # from the package map, alt text; the 0-extent drawing reports
        # None; the shape-only drawing is filtered; the decorative flag
        # carried
        assert [
            (
                image.relationship_id,
                image.file_ext,
                image.width_pt,
                image.height_pt,
                image.decorative,
            )
            for image in blocks[9].images
        ] == [("rId9", "png", 150.0, 100.0, False)]
        assert blocks[10].images[0].width_pt is None
        assert blocks[10].images[0].height_pt is None
        assert blocks[11].images == []  # the shape: not a picture
        assert [image.decorative for image in blocks[12].images] == [True]

        # the table: grid verbatim, caption = tblCaption, block text ""
        table = blocks[13]
        assert table.kind == "table" and table.text == ""
        grid = table.table
        assert (grid.rows, grid.cols, grid.caption) == (3, 3, "Units table")
        assert grid.col_widths_twips == [1800, 1800, 1800]
        cells = grid.cells
        assert (cells[0].row, cells[0].col, cells[0].col_span) == (0, 0, 2)
        assert (cells[1].row, cells[1].col) == (0, 2)
        # the vMerge pair: the Restart carries the walked span; the
        # Continue cell emitted as its own cell inside the span
        assert (cells[2].row, cells[2].col, cells[2].row_span) == (1, 0, 2)
        assert cells[2].text == "merged col"
        assert (cells[5].row, cells[5].col, cells[5].row_span) == (2, 0, 1)
        assert cells[5].text == ""
        for index, block in enumerate(blocks):
            assert block.index == index

        # the partition: two in-paragraph sectPr -> three sections
        assert docx.sections == 3
        assert blocks[14].section == 0 and blocks[15].section == 1
        assert blocks[16].section == 2
        # the note counts + the unreadable part (the report-the-loss law)
        assert (docx.footnotes, docx.endnotes, docx.comments) == (1, 0, 0)
        assert len(docx.unreadable_parts) == 1
        assert "header1.xml" in docx.unreadable_parts[0]
        assert docx.entries_truncated is False

    def test_docx_merge_grid_geometry_is_pinned(self) -> None:
        """The merge-geometry walk over one adversarial table, through the
        real ``document_structure`` entry point: the gridSpan accumulation
        puts the second cell at col 2, a hostile ``w:gridSpan="2000"``
        rides clamped at 1000 (the raw layer's own ceiling), ADJACENT
        restarts span independently (only the one with a same-column
        Continue below walks a span), the continuation-only row leaves the
        second restart at span 1 (its column is missing below), and an
        orphan continue plus an unmerged cell each stay span 1. The grid
        metadata stays complete (4×4) with ``entries_truncated`` false."""
        docx = document_structure(data=generate_docx_merge_grid()).payload
        grid = docx.blocks[0].table
        assert (grid.rows, grid.cols) == (4, 4)
        assert [
            (cell.row, cell.col, cell.row_span, cell.col_span) for cell in grid.cells
        ] == [
            (0, 0, 1, 2),
            (0, 2, 1, 1000),
            (1, 0, 2, 1),
            (1, 1, 1, 1),
            (2, 0, 1, 1),
            (3, 0, 1, 1),
            (3, 1, 1, 1),
        ]
        assert docx.entries_truncated is False

    def test_docx_markdown_parity_is_the_outline_subset(self, tmp_path: Path) -> None:
        """Parity with backend="oxide" markdown holds where heading-ness comes
        from w:outlineLvl and the depth is <= 6; the name-convention rung is a
        documented superset. Verifies one agreeing case (every outlineLvl
        heading's # count == the structure's level) and one divergent case
        (the name-convention heading renders as plain text)."""
        _, markdown = to_markdown(data=generate_docx_structure(), backend="oxide")
        rendered = {line.lstrip("#").strip(): len(line) - len(line.lstrip("#"))
                    for line in markdown.splitlines() if line.lstrip().startswith("#")}
        report = document_structure(data=generate_docx_structure())
        blocks = report.payload.blocks
        # agreeing: outlineLvl headings render at the structure's level
        for block in (blocks[0], blocks[2], blocks[5]):
            assert rendered[block.text] == block.level, block.text
        # divergent: the name-convention heading is a structure heading
        # the oxide markdown renders as plain text (the supersetteness
        # the disclosure pins)
        assert blocks[1].text not in rendered
        assert blocks[1].kind == "heading" and blocks[1].level == 3
        # the clamp: the outline-7 heading renders ###### (six)
        assert rendered[blocks[2].text] == 6

    # --- the xlsx payload -------------------------------------------------

    def test_xlsx_payload_pins(self) -> None:
        """The xlsx payload over the structure fixture: sheets
        kind-filtered from the raw layer's own list (the chartsheet a
        name here, never a mislabeled sheet), the states spelled out,
        the used range COMPUTED (styled-empty cells included; the lying
        declared dimension rides beside it), the values as the file
        states them, formulas both labeled, merges, hyperlinks, defined
        names."""
        report = document_structure(data=generate_xlsx_structure())
        assert report.format == "xlsx"
        assert isinstance(report.payload, XlsxStructure)
        xlsx = report.payload
        assert [sheet.name for sheet in xlsx.sheets] == [
            "Visible",
            "Hidden",
            "VeryHidden",
        ]
        assert [sheet.state for sheet in xlsx.sheets] == [
            "visible",
            "hidden",
            "veryHidden",
        ]
        assert xlsx.chartsheets == ["ChartTab"]
        assert [(tab.name, tab.kind) for tab in xlsx.tabs] == [
            ("Visible", "worksheet"),
            ("Hidden", "worksheet"),
            ("VeryHidden", "worksheet"),
            ("ChartTab", "chart"),
        ]
        assert xlsx.date1904 is False
        assert xlsx.unreadable_sheets == []

        names = xlsx.defined_names
        assert (names[0].name, names[0].value, names[0].local_sheet_id) == (
            "GLOB",
            "Visible!$A$1",
            None,
        )
        assert names[1].local_sheet_id == 0
        assert names[1].local_sheet_name == "Visible"

        sheet = xlsx.sheets[0]
        # the used range is computed from the parsed cells — styled-empty
        # cells included — never the declared dimension (which lies:
        # content sits at D4/D1 past its A1:C4)
        assert sheet.used_range == "A1:D5"
        assert sheet.declared_dimension == "A1:C4"
        assert (sheet.max_row, sheet.max_col) == (4, 3)
        by_ref = {cell.ref: cell for cell in sheet.cells}
        assert len(sheet.cells) == 9
        assert (by_ref["A1"].type, by_ref["A1"].value) == ("string", "unit label")
        assert (by_ref["B1"].type, by_ref["B1"].value) == ("number", 3.5)
        assert (by_ref["C1"].type, by_ref["C1"].value) == ("boolean", True)
        assert (by_ref["B2"].type, by_ref["B2"].value) == ("error", "#REF!")
        # An ISO date cell keeps its date value.
        assert (by_ref["C2"].type, by_ref["C2"].value) == ("date", "2026-01-02")
        # a styled-but-empty cell is present
        assert (by_ref["D1"].type, by_ref["D1"].value) == ("empty", None)
        # formulas: text and cached value, both labeled
        assert by_ref["A2"].formula == "SUM(B1:B1)"
        assert by_ref["A2"].has_cached_value is True
        assert by_ref["A2"].value == 3.5
        # a formula with no cached value
        assert by_ref["A5"].formula == "1+1"
        assert by_ref["A5"].has_cached_value is False
        assert by_ref["A5"].value is None

        assert sheet.merged_cells == ["A3:B3"]
        assert [
            (link.cell_ref, link.href, link.anchor, link.tooltip)
            for link in sheet.hyperlinks
        ] == [
            ("B1", STRUCTURE_LINK_URL, None, "the guide"),
            ("C1", None, "Hidden!A1", None),
        ]
        # the empty sheets: no cells, optional int bounds are None
        assert xlsx.sheets[1].cells == []
        assert xlsx.sheets[1].used_range is None
        assert (xlsx.sheets[1].max_row, xlsx.sheets[1].max_col) == (None, None)
        # no text bound fired on this fixture
        assert all(cell.value_truncated is False for cell in sheet.cells)
        assert xlsx.text_truncated is False

    def test_xlsx_implicit_cell_rows_are_zero_based(self) -> None:
        """A worksheet whose ``<c>`` elements omit ``r`` (ECMA-376 lets the
        enclosing row imply the position) reports the same coordinates and
        computed used range as the identical sheet with every reference
        written out. The parser substitutes the row element's own 1-based
        index for an omitted ``r``, so the payload must normalize it to the
        0-based row and render the reference at that coordinate."""
        implicit_rows = (
            '<row r="1"><c t="inlineStr"><is><t>label</t></is></c><c><v>2.5</v></c></row>'
            '<row r="2"><c><v>3</v></c></row>'
            '<row r="10"><c><v>4</v></c></row>'
        )
        explicit_rows = (
            '<row r="1"><c r="A1" t="inlineStr"><is><t>label</t></is></c>'
            '<c r="B1"><v>2.5</v></c></row>'
            '<row r="2"><c r="A2"><v>3</v></c></row>'
            '<row r="10"><c r="A10"><v>4</v></c></row>'
        )
        implicit = document_structure(data=_xlsx_package(_xlsx_worksheet(implicit_rows))).payload
        sheet = implicit.sheets[0]
        assert [(cell.ref, cell.row, cell.col) for cell in sheet.cells] == [
            ("A1", 0, 0),
            ("B1", 0, 1),
            ("A2", 1, 0),
            ("A10", 9, 0),
        ]
        assert sheet.used_range == "A1:B10"
        assert (sheet.max_row, sheet.max_col) == (9, 1)
        # the same sheet with its references spelled out is the same payload
        explicit = document_structure(data=_xlsx_package(_xlsx_worksheet(explicit_rows))).payload
        assert implicit == explicit

    def test_xlsx_mixed_explicit_and_implicit_cells_share_coordinates(self) -> None:
        rows = (
            '<row r="1"><c r="A1"><v>1</v></c><c><v>2</v></c></row>'
            '<row r="2"><c r="A2"><v>3</v></c><c><v>4</v></c></row>'
            '<row><c><v>5</v></c><c r="D3"><v>6</v></c></row>'
        )

        sheet = document_structure(data=_xlsx_package(_xlsx_worksheet(rows))).payload.sheets[0]

        assert [(cell.ref, cell.row, cell.col, cell.value) for cell in sheet.cells] == [
            ("A1", 0, 0, 1.0),
            ("B1", 0, 1, 2.0),
            ("A2", 1, 0, 3.0),
            ("B2", 1, 1, 4.0),
            ("A3", 2, 0, 5.0),
            ("D3", 2, 3, 6.0),
        ]
        assert sheet.used_range == "A1:D3"
        assert (sheet.max_row, sheet.max_col) == (2, 3)

    def test_xlsx_fully_implicit_rows_use_sequential_coordinates(self) -> None:
        rows = (
            '<row><c><v>1</v></c><c/></row>'
            '<row><c><v>2</v></c><c/></row>'
        )

        sheet = document_structure(data=_xlsx_package(_xlsx_worksheet(rows))).payload.sheets[0]

        assert [(cell.ref, cell.row, cell.col, cell.value) for cell in sheet.cells] == [
            ("A1", 0, 0, 1.0),
            ("B1", 0, 1, None),
            ("A2", 1, 0, 2.0),
            ("B2", 1, 1, None),
        ]
        assert sheet.used_range == "A1:B2"
        assert (sheet.max_row, sheet.max_col) == (1, 1)

    def test_xlsx_implicit_cells_cover_sparse_and_last_excel_rows(self) -> None:
        sparse = document_structure(
            data=_xlsx_package(
                _xlsx_worksheet('<row r="5"><c><v>10</v></c><c/></row>')
            )
        ).payload.sheets[0]
        assert [(cell.ref, cell.row, cell.col, cell.value) for cell in sparse.cells] == [
            ("A5", 4, 0, 10.0),
            ("B5", 4, 1, None),
        ]
        assert sparse.used_range == "A5:B5"
        assert (sparse.max_row, sparse.max_col) == (4, 1)

        last = document_structure(
            data=_xlsx_package(_xlsx_worksheet('<row r="1048576"><c/></row>'))
        ).payload.sheets[0]
        assert [(cell.ref, cell.row, cell.col, cell.value) for cell in last.cells] == [
            ("A1048576", 1_048_575, 0, None)
        ]
        assert last.used_range == "A1048576:A1048576"
        assert (last.max_row, last.max_col) == (1_048_575, 0)

    @pytest.mark.parametrize(
        ("rows", "expected_cells", "expected_range", "expected_bounds"),
        [
            (
                '<row r="5"><c r="A5"><v>10</v></c><c/></row>',
                [("A5", 4, 0, 10.0), ("B5", 4, 1, None)],
                "A5:B5",
                (4, 1),
            ),
            (
                '<row><c r="A5"><v>10</v></c></row>',
                [("A5", 4, 0, 10.0)],
                "A5:A5",
                (4, 0),
            ),
            (
                '<row r="0"><c r="A5"><v>10</v></c></row>',
                [("A5", 4, 0, 10.0)],
                "A5:A5",
                (4, 0),
            ),
            (
                '<row r="9999999"><c r="A1"><v>10</v></c></row>',
                [("A1", 0, 0, 10.0)],
                "A1:A1",
                (0, 0),
            ),
        ],
        ids=["sparse-row", "unindexed-row", "zero-row", "out-of-grid-row"],
    )
    def test_xlsx_explicit_references_keep_their_coordinates(
        self,
        rows: str,
        expected_cells: list[tuple[str, int, int, float | None]],
        expected_range: str,
        expected_bounds: tuple[int, int],
    ) -> None:
        """Explicit ``c/@r`` references keep their own coordinates except for
        the single malformed-OOXML shape where an explicit cell sits exactly
        one row below its enclosing ``<row r>`` (which office_oxide 0.1.17
        cannot distinguish from an omitted ``c/@r``)."""
        sheet = document_structure(data=_xlsx_package(_xlsx_worksheet(rows))).payload.sheets[0]

        assert [(cell.ref, cell.row, cell.col, cell.value) for cell in sheet.cells] == (
            expected_cells
        )
        assert sheet.used_range == expected_range
        assert (sheet.max_row, sheet.max_col) == expected_bounds

    def test_xlsx_malformed_next_row_explicit_ref_normalizes_to_enclosing_row(self) -> None:
        """Known malformed-OOXML collision in office_oxide 0.1.17:
        ``<row r="5"><c r="A6">`` parses to ``row.index == 5`` and
        ``cell.reference.row == 5``, matching an omitted ``c/@r``, so it
        normalizes to row 4 (``A5``)."""
        sheet = document_structure(
            data=_xlsx_package(_xlsx_worksheet('<row r="5"><c r="A6"><v>1</v></c></row>'))
        ).payload.sheets[0]

        assert [(cell.ref, cell.row, cell.col, cell.value) for cell in sheet.cells] == [
            ("A5", 4, 0, 1.0)
        ]
        assert sheet.used_range == "A5:A5"
        assert (sheet.max_row, sheet.max_col) == (4, 0)

    def test_xlsx_cell_text_is_capped_at_codepoint_boundaries(self) -> None:
        """The default 32,768-scalar cap across all three text shapes
        (shared string, inline string, error): a 40,000-scalar multi-byte
        value is cut on a codepoint boundary with no ellipsis and both
        truncation markers set; a value inside the cap is untouched and
        unflagged."""
        long = "é" * 40_000
        xlsx = document_structure(data=generate_xlsx_text_shapes(long, long, long)).payload
        assert xlsx.text_truncated is True
        assert xlsx.entries_truncated is False
        by_ref = {cell.ref: cell for cell in xlsx.sheets[0].cells}
        for ref in ("A1", "A2", "A3"):
            cell = by_ref[ref]
            assert cell.value_truncated is True, ref
            assert cell.value == long[:32_768], ref
            assert len(cell.value) == 32_768, ref
        short = "within budget"
        xlsx = document_structure(data=generate_xlsx_text_shapes(short, short, short)).payload
        assert xlsx.text_truncated is False
        for cell in xlsx.sheets[0].cells:
            assert (cell.value, cell.value_truncated) == (short, False)
        # the cap counts scalar values, not bytes: 20,000 two-byte scalars
        # exceed the cap in bytes but not in scalar count, so no cut
        wide = "é" * 20_000
        xlsx = document_structure(data=generate_xlsx_text_shapes(wide, wide, wide)).payload
        assert xlsx.text_truncated is False
        for cell in xlsx.sheets[0].cells:
            assert (cell.value, cell.value_truncated) == (wide, False)

    def test_xlsx_max_cell_chars_override_and_validation(self) -> None:
        """``max_cell_chars=``: a positive override is honored, a value
        above the text leaves it untouched, ``bool``/non-``int`` is a
        ``TypeError``, non-positive is a ``ValueError``, a non-XLSX row
        refuses it rather than ignoring it, and the async spellings carry
        the same contract."""
        data = generate_xlsx_shared_text("é" * 100, 1)
        xlsx = document_structure(data=data, max_cell_chars=10).payload
        cell = xlsx.sheets[0].cells[0]
        assert (cell.value, cell.value_truncated) == ("é" * 10, True)
        assert xlsx.text_truncated is True
        cell = document_structure(data=data, max_cell_chars=100).payload.sheets[0].cells[0]
        assert (cell.value, cell.value_truncated) == ("é" * 100, False)
        for bad in (True, False, 1.5, "10"):
            with pytest.raises(TypeError, match="max_cell_chars"):
                document_structure(data=data, max_cell_chars=bad)
        for bad in (0, -1):
            with pytest.raises(ValueError, match="max_cell_chars"):
                document_structure(data=data, max_cell_chars=bad)
        for non_xlsx in (
            generate_docx_structure(),
            generate_pptx_structure(),
            generate_odt_structure(),
            generate_odp_structure(),
            generate_html_structure(),
        ):
            with pytest.raises(ValueError, match="max_cell_chars serves xlsx and ods only"):
                document_structure(data=non_xlsx, max_cell_chars=10)
        # the option refusals are sequenced after the capability refusal
        with pytest.raises(ValueError, match="cannot serve pdf"):
            document_structure(data=b"junk", format="pdf", max_cell_chars=0)
        # None is the default cap on every row (never a refusal)
        defaulted = document_structure(data=generate_docx_structure(), max_cell_chars=None)
        assert defaulted.format == "docx"
        # the async spellings pass the knob through
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        for aio_module in (payload_aio, shim_aio):
            report = asyncio.run(aio_module.document_structure(data=data, max_cell_chars=10))
            cell = report.payload.sheets[0].cells[0]
            assert (cell.value, cell.value_truncated) == ("é" * 10, True)

    def test_non_xlsx_cell_cap_refusal_precedes_path_input_ceiling(
        self, tmp_path: Path
    ) -> None:
        """An inapplicable cell cap is an option error, not a read error:
        option validation precedes the engine's input ceiling on the path
        lane just as it does for in-memory input."""
        path = tmp_path / "oversized.docx"
        with path.open("wb") as handle:
            handle.truncate(33 * 1024 * 1024)

        for format_name in ("docx", None):
            with pytest.raises(ValueError, match="max_cell_chars serves xlsx and ods only"):
                document_structure(path=str(path), format=format_name, max_cell_chars=10)

    def test_xlsx_shared_string_fanout_is_bounded_by_the_text_budget(self) -> None:
        """A 40 KiB shared string repeated across many cells: each cell is
        capped at 32,768 scalars, the payload's cumulative emitted text
        stays inside the 64 MiB budget (2,048 cells), and both markers
        report the bound while the sheet metadata stays complete. A
        fan-out that fits emits every cell."""
        shared = "x" * (40 * 1024)
        xlsx = document_structure(data=generate_xlsx_shared_text(shared, 2_500)).payload
        assert xlsx.entries_truncated is True
        assert xlsx.text_truncated is True
        cells = xlsx.sheets[0].cells
        # Phase 1 charges the small metadata entries first, leaving
        # 64 MiB minus those bytes -> 2,047 complete 32 KiB cells fit.
        assert len(cells) == (64 * 1024 * 1024 // 32_768) - 1
        capped = shared[:32_768]
        assert all(cell.value == capped for cell in cells)
        assert all(cell.value_truncated for cell in cells)
        # metadata intact past the bound: the full computed range, sheet
        # name, merge, defined name, hyperlink and comment
        assert xlsx.sheets[0].used_range == "A1:A2500"
        assert (xlsx.sheets[0].max_row, xlsx.sheets[0].max_col) == (2_499, 0)
        assert xlsx.sheets[0].name == "Fanout"
        assert xlsx.sheets[0].merged_cells == ["A1:A2"]
        assert [name.name for name in xlsx.defined_names] == ["Fan"]
        assert [
            (link.cell_ref, link.href, link.tooltip)
            for link in xlsx.sheets[0].hyperlinks
        ] == [("A1", "https://example.com/fanout-guide", "fanout guide")]
        assert [
            (comment.cell_ref, comment.author, comment.text)
            for comment in xlsx.sheets[0].comments
        ] == [("A1", "QA", "fanout note")]
        small = document_structure(data=generate_xlsx_shared_text(shared, 5)).payload
        assert len(small.sheets[0].cells) == 5
        assert small.entries_truncated is False

    def test_xlsx_repr_bounds_cell_text_and_reports_truncation(self) -> None:
        """A 32 KiB cell's repr stays a preview (never the whole value)
        and reports ``value_truncated``; the payload repr reports
        ``text_truncated``."""
        long = "é" * 40_000
        report = document_structure(data=generate_xlsx_text_shapes(long, long, long))
        cell_repr = repr(report.payload.sheets[0].cells[0])
        assert len(cell_repr) < 1_000
        assert "value_truncated=true" in cell_repr
        assert "text_truncated=true" in repr(report.payload)

    def test_xlsx_non_value_text_fields_are_capped_and_bounded_in_repr(self) -> None:
        """Hostile long formulas, comments, defined-name values, and hyperlinks
        are capped at ``max_cell_chars``, set their per-item flags and
        ``XlsxStructure.text_truncated`` without setting ``entries_truncated``,
        and stay compact in ``repr()``."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        doc_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        rel_ns = "http://schemas.openxmlformats.org/package/2006/relationships"

        long_text = "é" * 40_000
        formula = f'"{long_text}"'
        href = "https://example.com/" + ("a" * 40_000)

        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{main}" xmlns:r="{doc_ns}"><sheetData>'
            f'<row r="1"><c r="A1"><f>{formula}</f><v>1</v></c></row>'
            "</sheetData><hyperlinks>"
            f'<hyperlink ref="A1" r:id="rId2" tooltip="{long_text}"/>'
            "</hyperlinks></worksheet>"
        )
        sheet_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{rel_ns}">'
            f'<Relationship Id="rId1" Type="{doc_ns}/comments" Target="../comments1.xml"/>'
            f'<Relationship Id="rId2" Type="{doc_ns}/hyperlink" '
            f'Target="{href}" TargetMode="External"/>'
            "</Relationships>"
        )
        comments_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<comments xmlns="{main}">'
            f"<authors><author>{long_text}</author></authors>"
            '<commentList><comment ref="A1" authorId="0">'
            f"<text><t>{long_text}</t></text></comment></commentList>"
            "</comments>"
        )
        defined_names_xml = (
            "<definedNames>"
            f'<definedName name="BigName" localSheetId="0">{long_text}</definedName>'
            "</definedNames>"
        )
        data = _xlsx_package(
            sheet_xml,
            defined_names_xml=defined_names_xml,
            sheet_rels_xml=sheet_rels,
            comments_xml=comments_xml,
        )

        xlsx = document_structure(data=data).payload
        assert xlsx.text_truncated is True
        assert xlsx.entries_truncated is False
        sheet = xlsx.sheets[0]
        assert sheet.formulas_dropped == 0
        assert sheet.comments_truncated is False

        cell = sheet.cells[0]
        assert cell.formula_truncated is True
        assert cell.value_truncated is False
        assert cell.formula == formula[:32_768]
        assert len(repr(cell)) < 1_000
        assert "formula_truncated=true" in repr(cell)

        comment = sheet.comments[0]
        assert comment.text_truncated is True
        assert comment.text == long_text[:32_768]
        assert comment.author == long_text[:32_768]
        assert len(repr(comment)) < 1_000

        dn = xlsx.defined_names[0]
        assert dn.text_truncated is True
        assert dn.value == long_text[:32_768]
        assert len(repr(dn)) < 1_000

        link = sheet.hyperlinks[0]
        assert link.text_truncated is True
        assert link.href == href[:32_768]
        assert link.tooltip == long_text[:32_768]
        assert len(repr(link)) < 1_000

    def test_xlsx_cumulative_text_budget_bounds_huge_comments(self) -> None:
        """65 comments of 1 MiB each under a 2 MiB per-field cap stop at 63
        comments (because the ``"Comments"`` sheet name and each comment's
        ``cell_ref`` also charge the 64 MiB cumulative budget) and report
        ``entries_truncated``, ``text_truncated``, and
        ``sheet.comments_truncated``."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        doc_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        rel_ns = "http://schemas.openxmlformats.org/package/2006/relationships"

        one_mib = "c" * (1024 * 1024)
        entries = "".join(
            f'<comment ref="A{i}"><text><t>{one_mib}</t></text></comment>'
            for i in range(1, 66)
        )
        comments_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<comments xmlns="{main}"><commentList>{entries}</commentList></comments>'
        )
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{main}"><sheetData>'
            '<row r="1"><c r="A1"><v>1</v></c></row>'
            "</sheetData></worksheet>"
        )
        sheet_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{rel_ns}">'
            f'<Relationship Id="rId1" Type="{doc_ns}/comments" Target="../comments1.xml"/>'
            "</Relationships>"
        )
        data = _xlsx_package(
            sheet_xml,
            sheet_name="Comments",
            sheet_rels_xml=sheet_rels,
            comments_xml=comments_xml,
        )

        xlsx = document_structure(
            data=data, max_cell_chars=2 * 1024 * 1024
        ).payload
        assert xlsx.entries_truncated is True
        assert xlsx.text_truncated is True
        assert xlsx.sheets[0].comments_truncated is True
        # Phase 1 charges the sheet name ("Comments", 8 bytes) plus each
        # comment's `cell_ref` ("A1".."A63") alongside the 1 MiB bodies, so 63
        # complete comments fit inside 64 MiB and the 64th exceeds the ceiling.
        assert len(xlsx.sheets[0].comments) == 63

    def test_xlsx_metadata_headers_tabs_merges_and_refs_are_capped_and_bounded_in_repr(
        self,
    ) -> None:
        """All file-controlled worksheet/workbook metadata fields cap at
        ``max_cell_chars`` on UTF-8 codepoint boundaries and keep ``repr()``
        compact for both long strings and long lists."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        doc_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        rel_ns = "http://schemas.openxmlformats.org/package/2006/relationships"

        cap = 200
        over = "é" * (cap + 1)
        expected = "é" * cap
        merge_tags = "".join(f'<mergeCell ref="{over}"/>' for _ in range(5))
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{main}" xmlns:r="{doc_ns}">'
            f'<dimension ref="{over}"/>'
            '<sheetData><row r="1"><c r="A1"><v>1</v></c></row></sheetData>'
            f'<mergeCells count="5">{merge_tags}</mergeCells>'
            f'<hyperlinks><hyperlink ref="{over}" location="A1"/></hyperlinks>'
            "</worksheet>"
        )
        sheet_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{rel_ns}">'
            f'<Relationship Id="rId1" Type="{doc_ns}/comments" Target="../comments1.xml"/>'
            "</Relationships>"
        )
        comments_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<comments xmlns="{main}"><commentList>'
            f'<comment ref="{over}"><text><t>note</t></text></comment>'
            "</commentList></comments>"
        )
        data = _xlsx_package(
            sheet_xml,
            sheet_name=over,
            sheet_rels_xml=sheet_rels,
            comments_xml=comments_xml,
            chartsheets=[f"{over}c{i}" for i in range(5)],
            unreadable_sheets=[f"{over}u{i}" for i in range(5)],
        )

        xlsx = document_structure(data=data, max_cell_chars=cap).payload
        assert xlsx.text_truncated is True
        assert xlsx.entries_truncated is False
        assert xlsx.chartsheets == [expected] * 5
        assert xlsx.unreadable_sheets == [expected] * 5
        assert [tab.name for tab in xlsx.tabs] == [expected] * 11
        assert [tab.kind for tab in xlsx.tabs] == (
            ["worksheet"] + ["chart"] * 5 + ["unreadable"] * 5
        )

        sheet = xlsx.sheets[0]
        assert sheet.name == expected
        assert sheet.declared_dimension == expected
        assert sheet.merged_cells == [expected] * 5
        assert sheet.hyperlinks[0].cell_ref == expected
        assert sheet.hyperlinks[0].text_truncated is True
        assert sheet.comments[0].cell_ref == expected
        assert sheet.comments[0].text_truncated is True

        # Reprs stay compact when lists exceed 3 items and items exceed 120 chars.
        xlsx_repr = repr(xlsx)
        sheet_repr = repr(sheet)
        assert "… 2 more" in xlsx_repr
        assert "… 2 more" in sheet_repr
        assert len(sheet_repr) < 2_500
        assert len(xlsx_repr) < 4_000
        assert len(repr(sheet.hyperlinks[0])) < 1_000
        assert len(repr(sheet.comments[0])) < 1_000

    def test_docx_and_html_reprs_cap_list_fields(self) -> None:
        """Every list a payload can grow prints a capped preview (three
        entries + the exact ``… N more`` remainder): a docx's blocks, its
        table cells, a block's links and images, the html tree's nodes, a
        table's grid cells, and a node's inline annotations."""
        blocks = document_structure(data=generate_docx_blocks(5)).payload
        assert len(blocks.blocks) == 5
        assert repr(blocks).count("DocxBlock(") == 3, repr(blocks)
        assert ", … 2 more]" in repr(blocks)

        cells = document_structure(data=generate_docx_cells(5)).payload.blocks[0].table
        assert len(cells.cells) == 5
        assert repr(cells).count("DocxCell(") == 3, repr(cells)
        assert ", … 2 more]" in repr(cells)

        shared_docx = document_structure(data=generate_docx_shared_leaves(5, "leaf")).payload
        linked = next(block for block in shared_docx.blocks if block.links)
        assert len(linked.links) == 5
        assert repr(linked).count("DocxLink(") == 3, repr(linked)
        assert ", … 2 more]" in repr(linked)
        imaged = next(block for block in shared_docx.blocks if block.images)
        assert repr(imaged).count("DocxImage(") == 3, repr(imaged)

        nodes = document_structure(data=generate_html_nodes(5)).payload
        assert len(nodes.nodes) == 5
        assert repr(nodes).count("HtmlNode(") == 3, repr(nodes)
        assert ", … 2 more]" in repr(nodes)

        gridded = document_structure(data=generate_html_grid_cells(5)).payload
        table_node = next(node for node in gridded.nodes if node.grid is not None)
        assert len(table_node.grid.cells) == 5
        assert repr(table_node.grid).count("HtmlGridCell(") == 3, repr(table_node.grid)
        assert ", … 2 more]" in repr(table_node.grid)

        shared_html = document_structure(data=generate_html_shared_leaves(5, "leaf")).payload
        annotated = next(node for node in shared_html.nodes if node.annotations)
        assert len(annotated.annotations) == 5
        assert repr(annotated).count("HtmlAnnotation(") == 3, repr(annotated)
        assert ", … 2 more]" in repr(annotated)

    def test_docx_and_html_text_previews_stop_on_codepoints_and_count_utf8_bytes(
        self,
    ) -> None:
        """File-controlled payload text is previewed at 120 CODEPOINTS — never
        split mid-character — with the exact count of the UTF-8 bytes left
        out, at every level (a docx cell and block, an html node, a grid
        cell)."""
        text = "é" * 100 + "漢" * 40  # 140 codepoints, 320 UTF-8 bytes
        marker = '"' + text[:120] + '" + 60 more bytes'  # 120 codepoints, 260 bytes

        docx = document_structure(data=generate_docx_shared_leaves(1, text)).payload
        cell = docx.blocks[0].table.cells[0]
        assert cell.text == text
        assert repr(cell).startswith(f"DocxCell(row=0, col=0, text={marker},"), repr(cell)
        paragraph_block = next(block for block in docx.blocks if block.text)
        assert paragraph_block.text == text
        assert f"text={marker}" in repr(paragraph_block), repr(paragraph_block)

        html = document_structure(data=generate_html_shared_leaves(1, text)).payload
        paragraph = next(node for node in html.nodes if node.text is not None)
        assert paragraph.text == text
        assert f"text={marker}" in repr(paragraph), repr(paragraph)
        grid_cell = next(node for node in html.nodes if node.grid is not None).grid.cells[0]
        assert grid_cell.content == text
        assert f"content={marker}" in repr(grid_cell), repr(grid_cell)
        assert "\ufffd" not in repr(docx) and "\ufffd" not in repr(html)

    def test_small_docx_and_html_reprs_are_byte_identical_to_the_leaf_shapes(self) -> None:
        """Under the caps nothing changes: each DOCX/HTML leaf keeps its exact
        Python shape (the table/image containers' composition is pinned in the
        page-extract suite that owns those classes)."""
        docx = document_structure(data=generate_docx_structure()).payload
        table_block = next(block for block in docx.blocks if block.table is not None)
        assert repr(table_block.table.cells[0]) == (
            'DocxCell(row=0, col=0, text="Unit", row_span=1, col_span=2)'
        )
        linked = next(block for block in docx.blocks if block.links)
        assert repr(linked.links[0]) == (
            'DocxLink(text="the external link", href="https://handbook.example.com/structure", '
            "anchor=None)"
        )
        imaged = next(block for block in docx.blocks if block.images)
        assert repr(imaged.images[0]) == (
            'DocxImage(relationship_id="rId9", file_ext="png", description="units chart", '
            "width_pt=150.0, height_pt=100.0, inline=true, decorative=false)"
        )
        assert repr(docx.blocks[0]) == (
            'DocxBlock(index=0, section=0, kind="heading", text="Annual Engineering Report", '
            "level=1, outline_level=0, table=None, links=[], images=[])"
        )

        html = document_structure(data=generate_html_structure()).payload
        heading = next(node for node in html.nodes if node.kind == "heading")
        assert repr(heading) == (
            f'HtmlNode(id="{heading.id}", kind="heading", text="Structure Report", level=1, '
            f"parent={heading.parent}, attributes={{\"id\": \"top\"}}, annotations=[])"
        )

    def test_small_docx_container_reprs_are_byte_identical(self) -> None:
        """A small DOCX table and its owning structure compose the unchanged
        leaf reprs without engaging the list cap."""
        docx = document_structure(data=generate_docx_cells(2)).payload
        table = docx.blocks[0].table
        assert len(docx.blocks) == 1 and len(table.cells) == 2

        assert repr(table) == f"DocxTable(rows=2, cols=1, cells={table.cells!r}, caption=None)"
        assert repr(docx) == (
            f"DocxStructure(blocks={docx.blocks!r}, sections=1, footnotes=0, "
            "endnotes=0, comments=0, unreadable_parts=[], entries_truncated=false, "
            "text_truncated=false, has_macros=false)"
        )

    def test_small_html_container_and_annotation_reprs_are_byte_identical(self) -> None:
        """A small HTML grid, its owning structure, and an inline annotation
        keep their exact pre-cap shapes."""
        html = document_structure(data=generate_html_grid_cells(2)).payload
        grid = next(node for node in html.nodes if node.grid is not None).grid
        assert len(html.nodes) <= 3 and len(grid.cells) == 2
        assert repr(grid.cells[0]) == (
            'HtmlGridCell(row=0, col=0, row_span=1, col_span=1, is_header=true, content="x")'
        )
        assert repr(grid) == f"HtmlGrid(rows=2, cols=1, cells={grid.cells!r})"
        assert repr(html) == f"HtmlStructure(nodes={html.nodes!r}, entries_truncated=false)"

        annotated = document_structure(data=generate_html_shared_leaves(1, "leaf")).payload
        annotation = next(node for node in annotated.nodes if node.annotations).annotations[0]
        assert repr(annotation) == (
            f'HtmlAnnotation(kind="link", start={annotation.start}, end={annotation.end}, '
            'url="https://example.com/0", title=None)'
        )

    def test_msg_repr_bounds_long_fields_and_preserves_small_shapes(self) -> None:
        """Long MSG string fields (subject, person name/address/address_type,
        attachment filename/mime_type/content_id) preview at 120 codepoints
        with exact remainder byte counts, while short fields stay unchanged."""
        long_subject = "S" * 160
        long_name = "N" * 150
        long_address = "a" * 145 + "@example.com"
        long_addr_type = "T" * 140
        long_filename = "F" * 155 + ".txt"
        long_mime = "text/" + "m" * 140
        long_cid = "C" * 135

        to = MsgBuilder.object()
        to.integer(0x0C15, 1)
        to.string(0x3001, long_name)
        to.string(0x3003, long_address)
        to.string(0x3002, long_addr_type)

        attached = MsgBuilder.object()
        attached.integer(0x3705, 1)
        attached.string(0x3707, long_filename)
        attached.string(0x370E, long_mime)
        attached.string(0x3712, long_cid)
        attached.binary(0x3701, b"payload")

        raw = (
            MsgBuilder()
            .declared_counts(1, 1)
            .string(0x0037, long_subject)
            .string(0x0042, long_name)
            .string(0x0C1F, long_address)
            .string(0x0C1E, long_addr_type)
            .recipient(0, to)
            .attachment(0, attached)
            .build()
        )
        msg = document_structure(data=raw).payload
        assert msg.subject == long_subject
        assert msg.to[0].name == long_name
        assert msg.to[0].address == long_address
        assert msg.to[0].address_type == long_addr_type
        assert msg.attachments[0].filename == long_filename
        assert msg.attachments[0].mime_type == long_mime
        assert msg.attachments[0].content_id == long_cid

        msg_repr = repr(msg)
        person_repr = repr(msg.to[0])
        attachment_repr = repr(msg.attachments[0])
        assert len(msg_repr) < 2_500, len(msg_repr)
        assert len(person_repr) < 600, len(person_repr)
        assert len(attachment_repr) < 600, len(attachment_repr)
        assert "+ 40 more bytes" in msg_repr, msg_repr
        assert "+ 30 more bytes" in person_repr, person_repr
        assert "+ 37 more bytes" in person_repr, person_repr
        assert "+ 20 more bytes" in person_repr, person_repr
        assert "+ 39 more bytes" in attachment_repr, attachment_repr
        assert "+ 25 more bytes" in attachment_repr, attachment_repr
        assert "+ 15 more bytes" in attachment_repr, attachment_repr

        # Normal small MSG stays byte-identical (no truncation markers).
        small = document_structure(data=generate_msg_structure()).payload
        assert "more bytes" not in repr(small)
        assert repr(small.to[0]) == (
            'MsgPerson(name="Bob", address="bob@example.com", address_type="SMTP")'
        )
        assert repr(small.attachments[0]) == (
            'MsgAttachment(index=0, filename="quarterly.txt", mime_type="text/plain", '
            'content_id="part-1", size_bytes=16, method="by_value", is_inline=true)'
        )

        # Non-empty unreadable_parts renders cleanly via the bounded list preview.
        stripped = MsgBuilder.object()
        stripped.integer(0x3705, 1)
        stripped.string(0x3707, "stripped.txt")
        with_loss = (
            MsgBuilder()
            .declared_counts(0, 1)
            .string(0x0037, "Loss")
            .attachment(0, stripped)
            .build()
        )
        loss_msg = document_structure(data=with_loss).payload
        assert loss_msg.unreadable_parts == ["attachment 0 payload stream is missing"]
        assert (
            'unreadable_parts=["attachment 0 payload stream is missing"]' in repr(loss_msg)
        ), repr(loss_msg)

        many_losses_builder = MsgBuilder().declared_counts(0, 5).string(0x0037, "Many")
        for idx in range(5):
            entry = MsgBuilder.object()
            entry.integer(0x3705, 1)
            entry.string(0x3707, f"stripped-{idx}.txt")
            many_losses_builder.attachment(idx, entry)
        many_losses = document_structure(data=many_losses_builder.build()).payload
        assert len(many_losses.unreadable_parts) == 5
        assert (
            'unreadable_parts=["attachment 0 payload stream is missing", '
            '"attachment 1 payload stream is missing", '
            '"attachment 2 payload stream is missing", … 2 more]'
            in repr(many_losses)
        ), repr(many_losses)

    def test_xlsx_multi_sheet_budget_exhaustion_omits_sheets_whole(self) -> None:
        """When worksheet headers exhaust the 64 MiB cumulative text budget,
        subsequent sheets are omitted completely (never emitted with empty
        placeholder names or partial cells)."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        one_mib_name = "s" * (1024 * 1024)
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{main}"><sheetData>'
            '<row r="1"><c r="A1"><v>7</v></c></row>'
            "</sheetData></worksheet>"
        )
        data = _xlsx_package(
            sheet_xml,
            sheet_name=one_mib_name,
            extra_sheets=[(one_mib_name, sheet_xml) for _ in range(64)],
        )
        xlsx = document_structure(
            data=data, max_bytes=128 * 1024 * 1024, max_cell_chars=2 * 1024 * 1024
        ).payload
        assert len(xlsx.sheets) == 64
        assert xlsx.tabs == []
        assert xlsx.entries_truncated is True
        assert xlsx.text_truncated is True
        assert all(len(s.name) == 1024 * 1024 and len(s.cells) == 1 for s in xlsx.sheets)

    def test_xlsx_dropped_shared_formulas_report_sheet_loss(self) -> None:
        """An >8,192-char shared-formula master plus follower causes upstream
        formula dropping that surfaces on ``XlsxSheet.formulas_dropped`` while
        cached values stay intact."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        oversized_master = '"' + ("x" * 8_200) + '"'
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{main}"><sheetData>'
            '<row r="1"><c r="A1">'
            f'<f t="shared" ref="A1:A2" si="0">{oversized_master}</f>'
            "<v>10</v></c></row>"
            '<row r="2"><c r="A2"><f t="shared" si="0"/><v>20</v></c></row>'
            "</sheetData></worksheet>"
        )
        styles_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<styleSheet xmlns="{main}">'
            '<cellXfs count="1"><xf numFmtId="0"/></cellXfs>'
            "</styleSheet>"
        )
        xlsx = document_structure(
            data=_xlsx_temporal_package(sheet_xml, styles_xml)
        ).payload
        sheet = xlsx.sheets[0]
        assert sheet.formulas_dropped == 2
        assert [(c.ref, c.value, c.formula, c.has_cached_value) for c in sheet.cells] == [
            ("A1", 10.0, None, False),
            ("A2", 20.0, None, False),
        ]

    def test_xlsx_temporal_number_formats_decode_real_workbook_serials(self) -> None:
        """An openpyxl-authored workbook carries the serials and formats a
        real writer produces: date, datetime with milliseconds, time,
        elapsed duration, a date formatted `m/d/yyyy`, a formatted number, an
        unstyled number, and a date-formatted text cell. Each decodes to
        strict ISO-8601 with ``raw_serial`` and format provenance, or stays
        as the file states it when no temporal format applies."""
        report = document_structure(data=generate_xlsx_temporal())
        assert report.format == "xlsx"
        xlsx = report.payload
        assert xlsx.number_format_omitted is False
        by_ref = {cell.ref: cell for cell in xlsx.sheets[0].cells}

        a1 = by_ref["A1"]
        assert (a1.type, a1.value) == ("date", "2026-01-02")
        assert a1.raw_serial == 46024.0
        assert a1.number_format == "yyyy-mm-dd"
        assert a1.number_format_id is not None
        # the repr carries the provenance without dumping the whole code
        assert "raw_serial=46024.0" in repr(a1)
        assert 'number_format="yyyy-mm-dd"' in repr(a1)

        a2 = by_ref["A2"]
        assert (a2.type, a2.value) == ("datetime", "2026-01-02T03:04:05.12")
        assert a2.raw_serial == pytest.approx(46024.12783703703)

        a3 = by_ref["A3"]
        assert (a3.type, a3.value) == ("time", "12:30:15")
        assert a3.raw_serial == pytest.approx(0.5210069444444444)
        assert (a3.number_format_id, a3.number_format) == (21, "h:mm:ss")

        a4 = by_ref["A4"]
        assert (a4.type, a4.value) == ("duration", "PT36H30M")
        assert a4.number_format == "[hh]:mm:ss"
        assert a4.number_format_id is not None

        a5 = by_ref["A5"]
        assert (a5.type, a5.value) == ("date", "2026-01-15")
        assert a5.number_format == "m/d/yyyy"
        assert a5.number_format_id is not None

        a6 = by_ref["A6"]
        assert (a6.type, a6.value, a6.raw_serial) == ("number", 46037.5, None)
        assert a6.number_format == "0.00"
        assert a6.number_format_id is not None

        a7 = by_ref["A7"]
        assert (a7.type, a7.value) == ("number", 3.5)
        assert (a7.raw_serial, a7.number_format_id, a7.number_format) == (None, None, None)

        a8 = by_ref["A8"]
        assert (a8.type, a8.value) == ("string", "2026-01-02")
        assert a8.number_format == "yyyy-mm-dd"
        assert a8.raw_serial is None

        # the async spelling carries the same decoded payload
        from tors_documents import aio as payload_aio

        awaited = asyncio.run(payload_aio.document_structure(data=generate_xlsx_temporal()))
        awaited_a1 = {cell.ref: cell for cell in awaited.payload.sheets[0].cells}["A1"]
        assert (awaited_a1.type, awaited_a1.value, awaited_a1.raw_serial) == (
            "date",
            "2026-01-02",
            46024.0,
        )

    def test_xlsx_temporal_values_survive_the_cell_text_cap(self) -> None:
        """ISO values are bounded by construction, not cut into invalid
        strings by ``max_cell_chars``; ordinary text still honors the cap."""
        xlsx = document_structure(data=generate_xlsx_temporal(), max_cell_chars=1).payload
        by_ref = {cell.ref: cell for cell in xlsx.sheets[0].cells}
        assert by_ref["A2"].value == "2026-01-02T03:04:05.12"
        assert by_ref["A2"].value_truncated is False
        assert (by_ref["A8"].value, by_ref["A8"].value_truncated) == ("2", True)

        iso = document_structure(data=generate_xlsx_temporal_formats(), max_cell_chars=1).payload
        iso_cell = {cell.ref: cell for cell in iso.sheets[0].cells}["A5"]
        assert iso_cell.value == "2026-01-02T03:04:05.12"
        assert iso_cell.value_truncated is False

    def test_xlsx_temporal_decode_honours_the_1904_date_system(self) -> None:
        """The Mac calendar's epoch workbook: serial 44562 is 2026-01-02 and
        serial 0 is 1904-01-01, with no leap-bug adjustment."""
        xlsx = document_structure(data=generate_xlsx_temporal_1904()).payload
        assert xlsx.date1904 is True
        by_ref = {cell.ref: cell for cell in xlsx.sheets[0].cells}
        assert (by_ref["A1"].type, by_ref["A1"].value) == ("date", "2026-01-02")
        assert by_ref["A1"].raw_serial == 44562.0
        assert (by_ref["A2"].type, by_ref["A2"].value) == ("date", "1904-01-01")
        assert by_ref["A2"].raw_serial == 0.0

    def test_xlsx_temporal_style_paths_and_formula_cache_decode(self) -> None:
        """The style and formula paths a writer cannot express directly:
        one-level ``cellStyleXfs`` inheritance, a built-in id override, a
        cached formula date, an uncached formula, ``t="d"`` with
        milliseconds, and a mixed positive/negative format picked by
        sign."""
        xlsx = document_structure(data=generate_xlsx_temporal_formats()).payload
        assert xlsx.number_format_omitted is False
        by_ref = {cell.ref: cell for cell in xlsx.sheets[0].cells}

        a1 = by_ref["A1"]
        assert (a1.type, a1.value) == ("date", "2026-01-15")
        assert (a1.number_format_id, a1.number_format) == (14, "m/d/yyyy")

        # The workbook redefines built-in 22 as 0.00, so the override wins
        # over the built-in datetime meaning.
        a2 = by_ref["A2"]
        assert (a2.type, a2.value) == ("number", 46037.0)
        assert a2.raw_serial is None
        assert (a2.number_format_id, a2.number_format) == (22, "0.00")

        a3 = by_ref["A3"]
        assert (a3.type, a3.value) == ("date", "2026-01-15")
        assert a3.formula == "DATE(2026,1,15)"
        assert a3.has_cached_value is True
        assert a3.raw_serial == 46037.0

        a4 = by_ref["A4"]
        assert (a4.type, a4.value, a4.raw_serial) == ("empty", None, None)
        assert a4.formula == "TODAY()"
        assert a4.has_cached_value is False

        a5 = by_ref["A5"]
        assert (a5.type, a5.value) == ("datetime", "2026-01-02T03:04:05.12")
        assert a5.raw_serial is None
        assert (by_ref["A6"].type, by_ref["A6"].value) == ("date", "2026-01-02")

        assert (by_ref["A7"].type, by_ref["A7"].raw_serial) == ("number", None)
        a8 = by_ref["A8"]
        assert (a8.type, a8.value) == ("date", None)
        assert a8.raw_serial == -3.5

        a9 = by_ref["A9"]
        assert (a9.type, a9.value) == ("number", 46037.0)
        assert a9.raw_serial is None
        assert a9.number_format_id is None
        assert a9.number_format is None

    def test_xlsx_row_and_column_carried_formats_are_not_inherited(self) -> None:
        """Disclosed scope: only cell-level ``<c s="...">`` styles participate
        in temporal classification; formats carried only on ``<col style="...">``
        or ``<row s="...">`` leave cells without ``s=`` as ordinary numbers
        with ``number_format_id=None``."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{main}">'
            '<cols><col min="1" max="1" width="12" style="1" customFormat="1"/></cols>'
            "<sheetData>"
            '<row r="1"><c r="A1"><v>46037</v></c></row>'
            '<row r="2" s="1" customFormat="1"><c r="B2"><v>46037</v></c></row>'
            '<row r="3"><c r="A3" s="1"><v>46037</v></c></row>'
            "</sheetData></worksheet>"
        )
        styles_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<styleSheet xmlns="{main}">'
            '<cellXfs count="2">'
            '<xf numFmtId="0"/>'
            '<xf numFmtId="14"/>'
            "</cellXfs></styleSheet>"
        )
        by_ref = {
            cell.ref: cell
            for cell in document_structure(
                data=_xlsx_package(sheet_xml, styles_xml=styles_xml)
            ).payload.sheets[0].cells
        }
        for ref in ("A1", "B2"):
            cell = by_ref[ref]
            assert (cell.type, cell.value) == ("number", 46037.0)
            assert cell.raw_serial is None
            assert cell.number_format_id is None
            assert cell.number_format is None
        a3 = by_ref["A3"]
        assert (a3.type, a3.value) == ("date", "2026-01-15")
        assert a3.number_format_id == 14

    def test_xlsx_iso_date_cells_strip_timezone_offsets_without_conversion(self) -> None:
        """Real-package ``t="d"`` cells carrying ``Z`` or numeric timezone
        offsets normalize to civil ISO-8601 strings by stripping the offset
        without shifting the wall-clock time."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{main}"><sheetData>'
            '<row r="1"><c r="A1" t="d"><v>2026-01-02T03:04:05Z</v></c></row>'
            '<row r="2"><c r="A2" t="d"><v>2026-01-02T03:04:05+02:00</v></c></row>'
            "</sheetData></worksheet>"
        )
        by_ref = {
            cell.ref: cell
            for cell in document_structure(
                data=_xlsx_package(sheet_xml)
            ).payload.sheets[0].cells
        }
        assert (by_ref["A1"].type, by_ref["A1"].value, by_ref["A1"].raw_serial) == (
            "datetime",
            "2026-01-02T03:04:05",
            None,
        )
        assert (by_ref["A2"].type, by_ref["A2"].value, by_ref["A2"].raw_serial) == (
            "datetime",
            "2026-01-02T03:04:05",
            None,
        )

    def test_xlsx_time_format_on_datetime_serial_decodes_time_of_day(self) -> None:
        """A time-only format applied to a datetime serial (days + fraction)
        decodes the fractional time of day and keeps the full ``raw_serial``."""
        from openpyxl import Workbook

        workbook = Workbook()
        sheet = workbook.active
        sheet["A1"] = datetime(2026, 1, 2, 12, 30, 15)
        sheet["A1"].number_format = "h:mm:ss"
        sheet["A2"] = time(12, 30, 15)
        buffer = io.BytesIO()
        workbook.save(buffer)

        by_ref = {
            cell.ref: cell
            for cell in document_structure(data=buffer.getvalue()).payload.sheets[0].cells
        }
        assert (by_ref["A2"].type, by_ref["A2"].value) == ("time", "12:30:15")
        assert (by_ref["A1"].type, by_ref["A1"].value) == ("time", "12:30:15")
        assert by_ref["A1"].raw_serial == pytest.approx(46024.521006944444)

    def test_xlsx_locale_builtin_ids_classify_unambiguous_and_leave_ambiguous_numeric(
        self,
    ) -> None:
        """Reserved CJK locale ids (27-36, 50-58) classify only where the
        four-locale tables agree: 32/33 as time, representative 27/36/57 as
        date, locale-ambiguous 34/35/52/53/55/56 as ordinary numbers unless
        overridden by an explicit ``<numFmt>``."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"

        def single_cell_xlsx(
            num_format_id: int, serial: str, override: str | None = None
        ) -> bytes:
            sheet = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<worksheet xmlns="{main}"><sheetData>'
                f'<row r="1"><c r="A1" s="0"><v>{serial}</v></c></row>'
                "</sheetData></worksheet>"
            )
            num_fmts = (
                f'<numFmts count="1">'
                f'<numFmt numFmtId="{num_format_id}" formatCode="{override}"/>'
                f"</numFmts>"
                if override is not None
                else ""
            )
            styles = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                f'<styleSheet xmlns="{main}">{num_fmts}'
                f'<cellXfs count="1"><xf numFmtId="{num_format_id}"/></cellXfs>'
                "</styleSheet>"
            )
            return _xlsx_temporal_package(sheet, styles)

        for num_id in (32, 33):
            cell = document_structure(
                data=single_cell_xlsx(num_id, "0.5")
            ).payload.sheets[0].cells[0]
            assert (cell.type, cell.value) == ("time", "12:00:00")
            assert (cell.number_format_id, cell.number_format) == (num_id, None)
            assert cell.raw_serial == 0.5

        for num_id in (27, 36, 57):
            cell = document_structure(
                data=single_cell_xlsx(num_id, "46037")
            ).payload.sheets[0].cells[0]
            assert (cell.type, cell.value) == ("date", "2026-01-15")
            assert (cell.number_format_id, cell.number_format) == (num_id, None)
            assert cell.raw_serial == 46037.0

        for num_id in (34, 35, 52, 53, 55, 56):
            cell = document_structure(
                data=single_cell_xlsx(num_id, "0.5")
            ).payload.sheets[0].cells[0]
            assert (cell.type, cell.value, cell.raw_serial) == ("number", 0.5, None)
            assert (cell.number_format_id, cell.number_format) == (num_id, None)

        overridden = document_structure(
            data=single_cell_xlsx(34, "0.5", override="h:mm:ss")
        ).payload.sheets[0].cells[0]
        assert (overridden.type, overridden.value) == ("time", "12:00:00")
        assert (overridden.number_format_id, overridden.number_format) == (34, "h:mm:ss")
        assert overridden.raw_serial == 0.5

    def test_xlsx_oversized_number_format_is_omitted_not_copied(self) -> None:
        """A hostile 5 MiB ``formatCode`` is omitted after the O(255) cap
        check: the cell stays a non-temporal number, no code text reaches
        the payload or the repr, and the loss is reported."""
        report = document_structure(data=generate_xlsx_oversized_format())
        xlsx = report.payload
        assert xlsx.number_format_omitted is True
        cell = xlsx.sheets[0].cells[0]
        assert (cell.type, cell.value, cell.raw_serial) == ("number", 46037.0, None)
        assert cell.number_format is None
        assert cell.number_format_id == 164
        assert "yyyy" not in repr(cell)
        assert "number_format_omitted=true" in repr(xlsx)

    def test_xlsx_macro_sheet_is_served_and_the_chart_fixture_pins_the_kind_filter(
        self,
    ) -> None:
        """The kind filter's two faces: a real macro sheet (generate_xlsx_macro:
        a sheets.xml entry whose relationship type is the Microsoft
        xlMacrosheet one, its part a root-xne:macrosheet CT_Worksheet)
        is served with its cells (the worksheet cell model), and the
        chart fixture's workbook (generate_xlsx_chart) answers its chart
        text in the raw layer's own slot — with the chartsheet
        classification still exact when a chartsheet REL is present (the
        main fixture's ChartTab)."""
        xlsx = document_structure(data=generate_xlsx_macro()).payload
        assert [sheet.name for sheet in xlsx.sheets] == ["Data", "Macro1"]
        assert [(tab.name, tab.kind) for tab in xlsx.tabs] == [
            ("Data", "worksheet"),
            ("Macro1", "macro"),
        ]
        assert xlsx.chartsheets == []
        macro = xlsx.sheets[1]
        assert macro.state == "veryHidden"
        by_ref = {cell.ref: cell for cell in macro.cells}
        assert (by_ref["A1"].type, by_ref["A1"].value) == ("string", "Auto_Open")
        assert (by_ref["A2"].type, by_ref["A2"].value) == ("boolean", True)
        assert by_ref["A2"].formula == "ISNUMBER(1)"
        charted = document_structure(data=generate_xlsx_chart()).payload
        assert charted.chartsheets == []
        assert [sheet.name for sheet in charted.sheets] == ["Samples"]
        # the chartsheet-REL face: the main fixture's ChartTab is named,
        # never mislabeled a sheet
        assert (
            document_structure(data=generate_xlsx_structure()).payload.chartsheets
            == ["ChartTab"]
        )

    def test_xlsx_chart_fixture_serves_the_worksheet(self) -> None:
        """generate_xlsx_chart (the corpus's worksheet-vs-IR fixture): the
        structure still answers from the raw worksheet layer — one
        served sheet, no chartsheet names (its chart part is a plain
        chart REL, not a chartsheet tab), and the sheet's cells
        intact."""
        xlsx = document_structure(data=generate_xlsx_chart()).payload
        assert [sheet.name for sheet in xlsx.sheets] == ["Samples"]
        assert xlsx.chartsheets == []
        assert len(xlsx.sheets[0].cells) == 5  # the corpus's 3x2 shared-string grid

    def test_xlsx_declared_tab_order_and_kinds(self) -> None:
        """The interleaved fixture: tabs follow the workbook's declared
        ``<sheets>`` order with every kind (chart, unreadable, worksheet,
        macro, dialog), states ride the served sheets, and each served list
        aligns to its tab's declared ordinal."""
        xlsx = document_structure(data=generate_xlsx_tab_order()).payload
        assert [(tab.name, tab.kind) for tab in xlsx.tabs] == [
            ("ChartTab", "chart"),
            ("Broken", "unreadable"),
            ("Data", "worksheet"),
            ("Macro1", "macro"),
            ("DialogTab", "dialog"),
        ]
        assert [(sheet.name, sheet.state) for sheet in xlsx.sheets] == [
            ("Data", "hidden"),
            ("Macro1", "veryHidden"),
        ]
        assert xlsx.chartsheets == ["ChartTab", "DialogTab"]
        assert xlsx.unreadable_sheets == ["Broken"]
        assert xlsx.tabs[0].name == xlsx.chartsheets[0]
        assert xlsx.tabs[1].name == xlsx.unreadable_sheets[0]
        assert xlsx.tabs[2].name == xlsx.sheets[0].name
        assert xlsx.tabs[3].name == xlsx.sheets[1].name
        assert xlsx.tabs[4].name == xlsx.chartsheets[1]

    def test_xlsx_tab_views_compare_structurally_and_repr_compactly(self) -> None:
        """Two reads of the same workbook produce equal payloads and equal
        ``XlsxTab`` views, and the tab repr carries both fields."""
        first = document_structure(data=generate_xlsx_tab_order()).payload
        second = document_structure(data=generate_xlsx_tab_order()).payload
        assert first == second
        assert first.tabs == second.tabs
        assert repr(first.tabs[0]) == 'XlsxTab(name="ChartTab", kind="chart")'
        assert 'XlsxTab(name="ChartTab", kind="chart")' in repr(first)

    def test_xlsx_tab_edge_kinds_and_reordered_unreadable_reports(self) -> None:
        """Declarations with no relationship or a non-sheet relationship type
        become ``unknown``; duplicate declared names keep their exact kinds
        when all occurrences parse and become ``unknown`` when outcomes mix;
        unreadable reports recorded out of declared order still resolve by
        name at the declared ordinal."""
        unknown = document_structure(
            data=_xlsx_tabbed_package(
                [
                    ("Data", "worksheet", "visible"),
                    ("NoRel", "partless", "visible"),
                    ("Foreign", "non_sheet", "visible"),
                    ("After", "worksheet", "visible"),
                ]
            )
        ).payload
        assert [(tab.name, tab.kind) for tab in unknown.tabs] == [
            ("Data", "worksheet"),
            ("NoRel", "unknown"),
            ("Foreign", "unknown"),
            ("After", "worksheet"),
        ]
        assert [sheet.name for sheet in unknown.sheets] == ["Data", "After"]

        all_parsed = document_structure(
            data=_xlsx_tabbed_package(
                [
                    ("Dup", "worksheet", "visible"),
                    ("Unique", "worksheet", "visible"),
                    ("Dup", "chart", "visible"),
                    ("Dup", "macro", "visible"),
                ]
            )
        ).payload
        assert [(tab.name, tab.kind) for tab in all_parsed.tabs] == [
            ("Dup", "worksheet"),
            ("Unique", "worksheet"),
            ("Dup", "chart"),
            ("Dup", "macro"),
        ]

        mixed = document_structure(
            data=_xlsx_tabbed_package(
                [
                    ("Dup", "worksheet", "visible"),
                    ("Dup", "unreadable", "visible"),
                ]
            )
        ).payload
        assert [(tab.name, tab.kind) for tab in mixed.tabs] == [
            ("Dup", "unknown"),
            ("Dup", "unknown"),
        ]
        assert [sheet.name for sheet in mixed.sheets] == ["Dup"]
        assert mixed.unreadable_sheets == ["Dup"]

        reordered = document_structure(
            data=_xlsx_tabbed_package(
                [
                    ("A", "unreadable", "visible"),
                    ("B", "missing", "visible"),
                    ("Z", "worksheet", "visible"),
                ]
            )
        ).payload
        assert reordered.unreadable_sheets == ["B", "A"]
        assert [(tab.name, tab.kind) for tab in reordered.tabs] == [
            ("A", "unreadable"),
            ("B", "unreadable"),
            ("Z", "worksheet"),
        ]

    def test_xlsx_tab_entry_cap_emits_a_prefix(self) -> None:
        """More than 200,000 declared tabs: the emitted list stops at the
        200,000-entry cap as a prefix with ``entries_truncated=True`` and no
        text truncation."""
        declarations = [(f"S{i}", "partless", "visible") for i in range(200_010)]
        xlsx = document_structure(data=_xlsx_tabbed_package(declarations)).payload
        assert xlsx.sheets == []
        assert len(xlsx.tabs) == 200_000
        assert (xlsx.tabs[0].name, xlsx.tabs[-1].name) == ("S0", "S199999")
        assert all(tab.kind == "unknown" for tab in xlsx.tabs)
        assert xlsx.entries_truncated is True
        assert xlsx.text_truncated is False

    def test_the_entry_cap_truncates_with_a_marker(self) -> None:
        """The unified 200,000-entry boundary across metadata and cells,
        measured through the real reader: 1 sheet + 1 tab + 199_998 cells
        (= 200_000) fits; 199_999 or 200_000 cells truncate to 199_998 with
        ``entries_truncated=True`` and ``text_truncated=False`` while Phase 1
        sheet metadata stays complete, a marshalling bound, never a refusal.
        The docx blocks' cell pins the same cap on that payload (one w:p is one
        block)."""
        for count, expected, truncated in (
            (199_998, 199_998, False),
            (199_999, 199_998, True),
            (200_000, 199_998, True),
        ):
            report = document_structure(data=generate_xlsx_cells(count))
            xlsx = report.payload
            assert len(xlsx.sheets) == 1, count
            assert [(tab.name, tab.kind) for tab in xlsx.tabs] == [
                ("Big", "worksheet")
            ], count
            assert len(xlsx.sheets[0].cells) == expected, count
            assert xlsx.entries_truncated is truncated, count
            # the entry cap is not a text bound: numeric cells carry no text
            assert xlsx.text_truncated is False, count
            # Phase 1 sheet metadata stays complete past the cap: the FULL
            # computed range, the sheet name, the bounds
            assert xlsx.sheets[0].used_range == f"A1:A{count}", count
            assert xlsx.sheets[0].name == "Big"
        # the docx blocks' cell: 200_001 w:p blocks truncate to the kept
        # prefix, indexes still dense, the partition complete (no sectPr:
        # one section over the WHOLE body)
        report = document_structure(data=generate_docx_blocks(200_001))
        docx = report.payload
        assert len(docx.blocks) == 200_000
        assert docx.entries_truncated is True
        assert docx.blocks[-1].index == 199_999
        assert docx.sections == 1

    def test_xlsx_metadata_entry_cap_bounds_comments_and_cells(self) -> None:
        """XLSX metadata entries spend from the same 200,000-entry cap as
        cells: a workbook with 200,050 tiny comments stops at 199,999 comments
        (1 sheet + 199,999 comments = 200,000), sets ``entries_truncated=True``
        and ``sheet.comments_truncated=True`` without setting
        ``text_truncated``, and leaves 0 remaining entries for the declared
        tabs and Phase 2 cells."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        doc_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        rel_ns = "http://schemas.openxmlformats.org/package/2006/relationships"

        comment_count = 200_050
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{main}"><sheetData>'
            '<row r="1"><c r="A1"><v>1</v></c></row>'
            "</sheetData></worksheet>"
        )
        sheet_rels = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="{rel_ns}">'
            f'<Relationship Id="rId1" Type="{doc_ns}/comments" Target="../comments1.xml"/>'
            "</Relationships>"
        )
        comments_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<comments xmlns="{main}"><commentList>'
            + '<comment ref="A1"><text><t>c</t></text></comment>' * comment_count
            + "</commentList></comments>"
        )
        data = _xlsx_package(
            sheet_xml,
            sheet_name="Big",
            sheet_rels_xml=sheet_rels,
            comments_xml=comments_xml,
        )
        xlsx = document_structure(data=data).payload
        assert len(xlsx.sheets) == 1
        sheet = xlsx.sheets[0]
        assert len(sheet.comments) == 199_999
        assert sheet.cells == []
        assert xlsx.tabs == []
        total_entries = (
            len(xlsx.sheets)
            + len(xlsx.chartsheets)
            + len(xlsx.tabs)
            + len(xlsx.unreadable_sheets)
            + len(xlsx.unreadable_parts)
            + len(xlsx.defined_names)
            + len(sheet.merged_cells)
            + len(sheet.hyperlinks)
            + len(sheet.comments)
            + len(sheet.cells)
        )
        assert total_entries == 200_000
        assert xlsx.entries_truncated is True
        assert xlsx.text_truncated is False
        assert sheet.comments_truncated is True

    def test_the_entry_cap_counts_the_nested_cells(self) -> None:
        """The cap counts every materialized entry object, not just
        top-level list elements (e.g., a 1M-cell docx table inside one block
        or 300k html grid cells inside one node). The running budget stops
        the build: the docx table keeps its grid metadata and kept cells
        row-major with ``entries_truncated=True``; the html walk's kept
        prefix stays index-sound (parents before children — cells inside a
        stopped table drop with the table)."""
        from documents import generate_docx_cells, generate_html_grid_cells

        report = document_structure(data=generate_docx_cells(1_000_000))
        docx = report.payload
        assert docx.entries_truncated is True
        assert len(docx.blocks) == 1
        # the block and the table object it carries spend 1 each of the
        # 200,000; its cells the rest — a BOUNDED payload, the pre-fix
        # 1,000,000
        kept_cells = 200_000 - 2
        total_cells = sum(len(block.table.cells) for block in docx.blocks if block.table)
        assert total_cells == kept_cells
        # the kept cells stay row-major (a stopped prefix of the row walk)
        table = docx.blocks[0].table
        assert table.rows == 1_000_000  # the grid metadata stays complete
        assert [cell.row for cell in table.cells] == list(range(kept_cells))

        report = document_structure(data=generate_html_grid_cells(300_000))
        html = report.payload
        assert html.entries_truncated is True
        assert len(html.nodes) == 1
        grid = html.nodes[0].grid
        assert grid.rows == 300_000 and grid.cols == 1  # metadata complete
        assert len(grid.cells) == 200_000 - 1
        # the kept prefix is index-sound: the one node has no parent
        assert html.nodes[0].parent is None
        assert html.nodes[0].children == []

    # --- the pptx payload ------------------------------------------------

    def test_pptx_payload_pins(self) -> None:
        """The pptx payload over the structure fixture: the slides in
        presentation order (name, hidden flag, damage), the flattened
        preorder shapes with their parent links, the title placeholder and
        alt text, the bulleted/auto-numbered/hyperlinked paragraphs, the
        group's picture child (rid + format, never bytes), the table's
        header flags, spans and merge cells, the speaker notes, the
        comment with its resolved author, and the malformed slide reported
        as damage plus an unreadable part."""
        report = shim_document_structure(data=generate_pptx_structure())
        assert report.format == "pptx"
        assert isinstance(report.payload, PptxStructure)
        pptx = report.payload
        assert pptx.has_macros is False
        assert pptx.entries_truncated is False
        assert pptx.text_truncated is False
        assert len(pptx.unreadable_parts) == 1
        assert "slide3.xml" in pptx.unreadable_parts[0]

        assert [slide.index for slide in pptx.slides] == [0, 1, 2]
        intro = pptx.slides[0]
        assert (intro.name, intro.hidden, intro.damage) == ("Intro", False, None)
        assert pptx.slides[1].hidden is True
        assert pptx.slides[2].damage is not None

        shapes = intro.shapes
        assert [shape.index for shape in shapes] == list(range(len(shapes)))
        for index, shape in enumerate(shapes):
            if shape.parent is not None:
                assert shape.parent < index
        title = shapes[0]
        assert (title.kind, title.id, title.parent) == ("shape", 2, None)
        assert (title.name, title.alt_text, title.placeholder) == (
            "Title 1",
            "title alt",
            "title",
        )
        assert [(p.kind, p.text) for p in title.paragraphs] == [("paragraph", "Program Review")]

        body = shapes[1]
        assert (body.placeholder, body.placeholder_index) == ("body", 1)
        paragraphs = body.paragraphs
        assert [p.kind for p in paragraphs] == ["list_item", "list_item", "paragraph", "list_item"]
        assert (paragraphs[0].level, paragraphs[0].list_format, paragraphs[0].marker) == (
            1,
            "char",
            "\u2022",
        )
        assert paragraphs[0].text == "first point"
        assert (paragraphs[1].list_format, paragraphs[1].start_number) == ("auto_num", 3)
        assert paragraphs[1].marker is None
        links = paragraphs[2].links
        assert [(link.text, link.href, link.anchor, link.tooltip) for link in links] == [
            ("handbook", "https://handbook.example.com/torque", None, "the guide")
        ]
        assert (paragraphs[3].list_format, paragraphs[3].start_number) == ("auto_num", None)
        assert paragraphs[3].text == "first default"

        group = shapes[2]
        assert group.kind == "group"
        picture = shapes[3]
        assert (picture.kind, picture.parent) == ("picture", 2)
        assert picture.alt_text == "torque chart"
        assert picture.paragraphs == []
        image = picture.image
        assert (image.relationship_id, image.file_ext, image.link_target) == (
            "rId2",
            "png",
            None,
        )

        table_shape = shapes[4]
        assert table_shape.kind == "table"
        table = table_shape.table
        assert (table.rows, table.cols) == (2, 3)
        assert (table.first_row_header, table.last_row_header) == (True, False)
        cells = table.cells
        assert [(c.row, c.col, c.col_span, c.row_span, c.h_merge, c.v_merge) for c in cells] == [
            (0, 0, 2, 1, False, False),
            (0, 1, 1, 1, True, False),
            (0, 2, 1, 2, False, False),
            (1, 0, 1, 1, False, False),
            (1, 1, 1, 1, False, False),
            (1, 2, 1, 1, False, True),
        ]
        assert [c.text for c in cells] == ["wide", "", "span", "left", "mid", ""]

        connector_shape = shapes[5]
        assert (connector_shape.kind, connector_shape.id, connector_shape.name) == (
            "connector",
            7,
            "Connector 1",
        )
        ole_shape = shapes[6]
        assert (ole_shape.kind, ole_shape.id, ole_shape.name) == (
            "ole_object",
            8,
            "Embedded Sheet",
        )
        graphic_shape = shapes[7]
        assert (graphic_shape.kind, graphic_shape.id, graphic_shape.name) == (
            "graphic",
            9,
            "Diagram 1",
        )
        assert [(p.kind, p.text) for p in graphic_shape.paragraphs] == [
            ("paragraph", "Node Alpha"),
            ("paragraph", "Node Beta"),
        ]

        assert [note.text for note in intro.notes] == ["speaker cue"]
        assert [(c.author, c.text) for c in intro.comments] == [("Alice", "first remark")]

    def test_pptx_table_places_a_horizontal_merge_continuation_inside_its_span(
        self,
    ) -> None:
        cells = (
            _pptx_tc('gridSpan="2"', "wide")
            + _pptx_tc('hMerge="1"')
            + _pptx_tc("", "after")
        )

        assert _pptx_merge_grid(cells) == (
            3,
            [
                (0, 0, 2, 1, False, False, "wide"),
                (0, 1, 1, 1, True, False, ""),
                (0, 2, 1, 1, False, False, "after"),
            ],
        )

    def test_pptx_table_places_consecutive_horizontal_merge_continuations_in_order(
        self,
    ) -> None:
        cells = (
            _pptx_tc('gridSpan="3"', "wide")
            + _pptx_tc('hMerge="1"')
            + _pptx_tc('hMerge="1"')
            + _pptx_tc('gridSpan="2"', "narrow")
            + _pptx_tc('hMerge="1"')
        )

        assert _pptx_merge_grid(cells) == (
            5,
            [
                (0, 0, 3, 1, False, False, "wide"),
                (0, 1, 1, 1, True, False, ""),
                (0, 2, 1, 1, True, False, ""),
                (0, 3, 2, 1, False, False, "narrow"),
                (0, 4, 1, 1, True, False, ""),
            ],
        )

    @pytest.mark.parametrize(
        ("origin", "origin_span"),
        [('vMerge="1" gridSpan="2"', 2), ('vMerge="1"', 1)],
        ids=["powerpoint", "minimal-writer"],
    )
    def test_pptx_table_places_both_two_dimensional_merge_encodings_on_the_same_slots(
        self, origin: str, origin_span: int
    ) -> None:
        top = (
            _pptx_tc('gridSpan="2" rowSpan="2"', "merge")
            + _pptx_tc('hMerge="1" rowSpan="2"')
            + _pptx_tc("", "upper right")
        )
        below = (
            _pptx_tc(origin)
            + _pptx_tc('hMerge="1" vMerge="1"')
            + _pptx_tc("", "lower right")
        )

        assert _pptx_merge_grid(top, below) == (
            3,
            [
                (0, 0, 2, 2, False, False, "merge"),
                (0, 1, 1, 2, True, False, ""),
                (0, 2, 1, 1, False, False, "upper right"),
                (1, 0, origin_span, 1, False, True, ""),
                (1, 1, 1, 1, True, True, ""),
                (1, 2, 1, 1, False, False, "lower right"),
            ],
        )

    def test_pptx_table_keeps_the_cell_after_an_omitted_continuation_disjoint(self) -> None:
        cells = _pptx_tc('gridSpan="2"', "wide") + _pptx_tc("", "after")

        assert _pptx_merge_grid(cells) == (
            3,
            [
                (0, 0, 2, 1, False, False, "wide"),
                (0, 2, 1, 1, False, False, "after"),
            ],
        )

    @pytest.mark.parametrize(
        ("cells", "expected"),
        [
            (
                _pptx_tc('gridSpan="2"', "wide")
                + _pptx_tc('hMerge="1" gridSpan="5"')
                + _pptx_tc("", "after"),
                (
                    6,
                    [
                        (0, 0, 2, 1, False, False, "wide"),
                        (0, 1, 5, 1, True, False, ""),
                        (0, 2, 1, 1, False, False, "after"),
                    ],
                ),
            ),
            (
                _pptx_tc('hMerge="1"') + _pptx_tc("", "after"),
                (
                    2,
                    [
                        (0, 0, 1, 1, True, False, ""),
                        (0, 1, 1, 1, False, False, "after"),
                    ],
                ),
            ),
            (
                _pptx_tc('hMerge="1" gridSpan="4"') + _pptx_tc("", "after"),
                (
                    4,
                    [
                        (0, 0, 4, 1, True, False, ""),
                        (0, 1, 1, 1, False, False, "after"),
                    ],
                ),
            ),
            (
                _pptx_tc('gridSpan="2"', "wide")
                + _pptx_tc('hMerge="1"')
                + _pptx_tc('hMerge="1"')
                + _pptx_tc("", "after"),
                (
                    4,
                    [
                        (0, 0, 2, 1, False, False, "wide"),
                        (0, 1, 1, 1, True, False, ""),
                        (0, 2, 1, 1, True, False, ""),
                        (0, 3, 1, 1, False, False, "after"),
                    ],
                ),
            ),
        ],
        ids=[
            "contradictory-continuation-span",
            "leading-orphan",
            "leading-orphan-with-span",
            "extra-continuation",
        ],
    )
    def test_pptx_table_keeps_malformed_merge_spans_inside_the_table(
        self, cells: str, expected: PptxGrid
    ) -> None:
        assert _pptx_merge_grid(cells) == expected

    def test_pptx_table_reports_an_empty_table_with_zero_columns(self) -> None:
        assert _pptx_merge_grid() == (0, [])

    def test_pptx_table_clamps_an_oversized_continuation_span_without_shifting_cells(
        self,
    ) -> None:
        first_row = (
            _pptx_tc('gridSpan="2"', "wide")
            + _pptx_tc('hMerge="1" gridSpan="4294967295" rowSpan="4294967295"')
            + _pptx_tc("", "after")
        )

        assert _pptx_merge_grid(first_row, _pptx_tc("", "next row")) == (
            1001,
            [
                (0, 0, 2, 1, False, False, "wide"),
                (0, 1, 1000, 1000, True, False, ""),
                (0, 2, 1, 1, False, False, "after"),
                (1, 0, 1, 1, False, False, "next row"),
            ],
        )

    def test_odt_payload_pins(self) -> None:
        """The odt payload over the structure fixture: the heading and its
        style name, the space run, the titled hyperlink, the nested list
        depths, the footnote/endnote/comment bodies, the frame's image
        metadata, and the table grid."""
        report = document_structure(data=generate_odt_structure())
        assert report.format == "odt"
        assert isinstance(report.payload, OdtStructure)
        odt = report.payload
        assert odt.entries_truncated is False
        assert odt.text_truncated is False
        assert odt.unreadable_parts == []

        blocks = odt.blocks
        assert blocks[0].kind == "heading"
        assert blocks[0].text == STRUCTURE_H1
        assert blocks[0].level == 1
        assert blocks[0].style_name == "Heading_20_1"
        assert blocks[1].text == "Alpha   Beta\tGamma\nDelta"
        assert blocks[2].text.startswith("See the ")
        assert len(blocks[2].links) == 1
        assert blocks[2].links[0].text == RICH_LINK_LABEL
        assert blocks[2].links[0].href == STRUCTURE_LINK_URL
        assert blocks[2].links[0].title == "the guide"

        kinds = {(block.kind, block.level, block.text) for block in blocks}
        assert ("list", 0, "") in kinds
        assert ("list_item", 0, "first") in kinds
        assert ("list_item", 0, "second") in kinds
        assert ("list", 1, "") in kinds
        assert ("list_item", 1, "nested") in kinds

        assert [block.text for block in odt.footnotes] == ["the footnote"]
        assert [block.text for block in odt.endnotes] == ["the endnote"]
        assert [block.text for block in odt.comments] == ["the comment"]

        frame = next(block for block in blocks if block.kind == "frame")
        assert [(image.href, image.name, image.alt_text) for image in frame.images] == [
            ("Pictures/chart.png", "Chart 1", "torque chart")
        ]

        table = next(block.table for block in blocks if block.table is not None)
        assert (table.name, table.rows, table.cols, table.header_rows) == ("units", 2, 2, 1)
        cells = table.cells
        assert [(cell.row, cell.col, cell.text) for cell in cells] == [
            (0, 0, "Unit"),
            (0, 1, "Status"),
            (1, 0, "T-101"),
            (1, 1, "healthy"),
        ]
        assert cells[0].value == "Unit"

        # Direct leaf structural equality across distinct reads (never pointer identity).
        second_odt = document_structure(data=generate_odt_structure()).payload
        assert isinstance(second_odt, OdtStructure)
        second_frame = next(block for block in second_odt.blocks if block.kind == "frame")
        second_table = next(block.table for block in second_odt.blocks if block.table is not None)
        assert blocks[2].links[0] == second_odt.blocks[2].links[0]
        assert blocks[2].links[0] is not second_odt.blocks[2].links[0]
        assert frame.images[0] == second_frame.images[0]
        assert frame.images[0] is not second_frame.images[0]
        assert cells[0] == second_table.cells[0]
        assert cells[0] is not second_table.cells[0]
        assert cells[0] != cells[1]

    def test_odt_table_cell_links_and_images_attach_to_table_block(self) -> None:
        """Hyperlinks and inline images inside ODT table cells attach to the
        owning table block in row-major order, and nested frames inside cells
        follow the table block in document preorder."""
        content = (
            '<?xml version="1.0"?>'
            f'<office:document-content xmlns:office="{_ODT_OFFICE}"'
            f' xmlns:text="{_ODT_TEXT}"'
            ' xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0"'
            ' xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0"'
            ' xmlns:xlink="http://www.w3.org/1999/xlink">'
            '<office:body><office:text><table:table table:name="refs">'
            "<table:table-row>"
            '<table:table-cell office:value-type="string"><text:p>'
            '<text:a xlink:href="https://example.com/a" xlink:title="ref a">first</text:a>'
            '<draw:frame draw:name="nested"><draw:text-box><text:p>inside</text:p>'
            "</draw:text-box></draw:frame></text:p></table:table-cell>"
            '<table:table-cell><text:p><draw:image xlink:href="Pictures/i.png"/>'
            "</text:p></table:table-cell>"
            "</table:table-row></table:table></office:text></office:body>"
            "</office:document-content>"
        )
        package = _odf_bytes(
            "application/vnd.oasis.opendocument.text",
            [("content.xml", content.encode("utf-8"))],
        )
        odt = document_structure(data=package, format="odt").payload
        assert isinstance(odt, OdtStructure)
        assert [block.kind for block in odt.blocks] == ["table", "frame"]
        table_block = odt.blocks[0]
        assert [(link.text, link.href, link.title) for link in table_block.links] == [
            ("first", "https://example.com/a", "ref a")
        ]
        assert [(img.href, img.name, img.alt_text) for img in table_block.images] == [
            ("Pictures/i.png", None, None)
        ]
        assert odt.blocks[1].text == "inside"

    def test_ods_payload_pins(self) -> None:
        """The ods payload over the structure fixture: typed values as the
        file states them, a formula, a span with its covered continuation,
        and a grid extent the trailing empty filler repeats never grow."""
        report = document_structure(data=generate_ods_structure())
        assert report.format == "ods"
        assert isinstance(report.payload, OdsStructure)
        ods = report.payload
        assert ods.entries_truncated is False
        assert ods.text_truncated is False
        assert len(ods.sheets) == 1
        sheet = ods.sheets[0]
        assert (sheet.name, sheet.rows, sheet.cols, sheet.header_rows) == (
            "units",
            4,
            3,
            1,
        )
        values = {(cell.row, cell.col): (cell.value, cell.text) for cell in sheet.cells}
        assert values[(0, 0)] == ("Unit", "Unit")
        assert values[(1, 0)] == ("T-101", "T-101")
        assert values[(1, 1)] == (12.5, "12.5")
        assert values[(2, 0)] == (True, "TRUE")
        assert values[(2, 1)] == ("2026-01-02", "2026-01-02")
        formula = next(cell for cell in sheet.cells if cell.formula is not None)
        assert formula.formula == "of:=SUM([.B2:.B2])"
        spanning = next(cell for cell in sheet.cells if cell.col_span == 2)
        assert (spanning.row, spanning.col) == (3, 1)
        assert spanning.text == "span\tcol\nnext"
        assert spanning.value == "span\tcol\nnext"
        covered = next(cell for cell in sheet.cells if cell.covered)
        assert (covered.row, covered.col) == (3, 2)
        assert covered.value is None
        assert spanning != covered

    def test_odp_payload_pins(self) -> None:
        """The odp payload over the structure fixture: page order and names,
        frame blocks, joined text-box paragraphs, speaker notes, and the
        slide comment."""
        report = document_structure(data=generate_odp_structure())
        assert report.format == "odp"
        assert isinstance(report.payload, OdpStructure)
        odp = report.payload
        assert odp.entries_truncated is False
        assert odp.text_truncated is False
        assert [slide.index for slide in odp.slides] == [0, 1]
        intro = odp.slides[0]
        assert intro.name == "Intro"
        assert [block.kind for block in intro.blocks] == ["frame", "frame"]
        assert intro.blocks[0].text == SLIDE1_TITLE
        assert intro.blocks[1].text == "\n".join(SLIDE1_BODY)
        assert [block.text for block in intro.notes] == ["speaker cue"]
        assert [block.text for block in intro.comments] == ["slide comment"]
        assert odp.slides[1].name == "Closing"

    def test_ods_max_cell_chars_caps_the_value_not_the_prose(self) -> None:
        """The widened knob on ods uses the XLSX semantics: the typed value
        is capped on a scalar boundary, the cell's prose text is untouched,
        and the payload reports the loss."""
        ods = document_structure(data=generate_ods_structure(), max_cell_chars=2).payload
        cell = next(cell for cell in ods.sheets[0].cells if cell.text == "T-101")
        assert (cell.value, cell.value_truncated) == ("T-", True)
        assert cell.text == "T-101"
        assert ods.text_truncated is True
        assert ods.entries_truncated is False
        formula = next(cell for cell in ods.sheets[0].cells if cell.formula is not None)
        assert (formula.formula, formula.formula_truncated) == ("of", True)

    def test_the_odf_body_and_manifest_laws(self) -> None:
        """A mismatched body refuses by name; an encryption-data manifest
        refuses fail-closed; a corrupt manifest is reported only when the
        plaintext content parsed cleanly."""
        ods = generate_ods_structure()
        with pytest.raises(ValueError, match="carries an office:spreadsheet body") as raised:
            document_structure(data=ods, format="odt")
        assert "resolved format is odt" in str(raised.value)

        content = (
            '<?xml version="1.0"?>'
            f'<office:document-content xmlns:office="{_ODT_OFFICE}"'
            f' xmlns:text="{_ODT_TEXT}"><office:body><office:text>'
            "<text:p>secret</text:p></office:text></office:body>"
            "</office:document-content>"
        )
        manifest = (
            '<?xml version="1.0"?>'
            '<manifest:manifest xmlns:manifest='
            '"urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
            '<manifest:file-entry manifest:full-path="content.xml">'
            '<manifest:encryption-data/></manifest:file-entry></manifest:manifest>'
        )
        package = _odf_bytes(
            "application/vnd.oasis.opendocument.text",
            [
                ("content.xml", content.encode("utf-8")),
                ("META-INF/manifest.xml", manifest.encode("utf-8")),
            ],
        )
        with pytest.raises(ValueError, match="manifest:encryption-data"):
            document_structure(data=package, format="odt")

        corrupt = _odf_bytes(
            "application/vnd.oasis.opendocument.text",
            [
                ("content.xml", content.encode("utf-8")),
                ("META-INF/manifest.xml", b"<manifest:manifest"),
            ],
        )
        odt = document_structure(data=corrupt, format="odt").payload
        assert [block.text for block in odt.blocks] == ["secret"]
        assert len(odt.unreadable_parts) == 1
        assert odt.unreadable_parts[0].startswith("META-INF/manifest.xml:")

    def test_pptx_payload_is_value_equal_across_reads(self) -> None:
        """The pptx payload is deterministic: two reads compare equal while
        their nested objects are distinct wrappers (the shared-view contract's
        value semantics, never pointer identity)."""
        first = document_structure(data=generate_pptx_structure())
        second = document_structure(data=generate_pptx_structure())
        assert first == second
        assert first.payload == second.payload
        assert first.payload is not second.payload
        assert first.payload.slides[0] == second.payload.slides[0]
        assert first.payload.slides[0] is not second.payload.slides[0]
        assert first.payload.slides[0].shapes[4].table == second.payload.slides[0].shapes[4].table
        assert first.payload.slides[0].comments[0].author == "Alice"

    def test_the_fuzz_seed_carries_a_parseable_deck(self) -> None:
        """The committed fuzz seed is a framed deck (a 4-byte variant selector,
        a 2-byte payload-length ceiling, then the ZIP), and the payload really
        parses into the pptx structure: a seed that stopped being a deck would
        silently leave the fuzz lane's pptx contract unexercised."""
        seed = (
            Path(__file__).resolve().parent.parent
            / "fuzz/seeds/documents_nonpdf/pptx_structure"
        ).read_bytes()
        selector, ceiling = struct.unpack("<IH", seed[:6])
        # arbitrary's derive maps the selector into the enum's 18 variants with
        # a multiply-shift: bucket 7 is `NonPdfFormat::Pptx`, the `PptxStructure` lane.
        assert (selector * 18) >> 32 == 7
        assert ceiling == len(seed) - 6
        payload = document_structure(data=seed[6:]).payload
        assert isinstance(payload, PptxStructure)
        texts = [
            paragraph.text
            for shape in payload.slides[0].shapes
            for paragraph in shape.paragraphs
        ]
        assert "Seed Deck" in texts
        table = next(shape.table for shape in payload.slides[0].shapes if shape.table)
        # The seed's table is the canonical 3-column horizontal merge: if a
        # continuation cell ever shifts right or inflates `cols` again, this
        # exact placement fails instead of the fuzzer silently passing.
        assert table.cols == 3
        assert [
            (cell.row, cell.col, cell.col_span, cell.h_merge, cell.text)
            for cell in table.cells
        ] == [
            (0, 0, 2, False, "cell"),
            (0, 1, 1, True, ""),
            (0, 2, 1, False, "after"),
        ]
        assert [note.text for note in payload.slides[0].notes] == ["seed note"]

    def test_the_odf_fuzz_seeds_carry_parseable_documents(self) -> None:
        """The committed ODF fuzz seeds are framed the same 6 bytes and really
        parse into their payloads: a seed that stopped being an ODF document
        would silently leave the fuzz lane's ODF contract unexercised."""
        for name, bucket, cls in (
            ("odt_structure", 9, OdtStructure),
            ("ods_structure", 10, OdsStructure),
            ("odp_structure", 11, OdpStructure),
        ):
            seed = (
                Path(__file__).resolve().parent.parent
                / "fuzz/seeds/documents_nonpdf"
                / name
            ).read_bytes()
            selector, ceiling = struct.unpack("<IH", seed[:6])
            assert (selector * 18) >> 32 == bucket, name
            assert ceiling == len(seed) - 6, name
            payload = document_structure(data=seed[6:]).payload
            assert isinstance(payload, cls), name

    def test_the_transcript_fuzz_seeds_replay_through_the_live_surface(self) -> None:
        """The committed framed VTT/SRT seeds replay through the live Python
        `document_structure` entry point: a parseable seed produces a
        VttStructure in its framed dialect, while a committed empty or
        cue-less SRT seed (which cannot be sniffed) fails closed with the
        specified conversion error."""
        directory = (
            Path(__file__).resolve().parent.parent / "fuzz/seeds/documents_nonpdf"
        )
        replayed: set[str] = set()
        for seed_path in sorted(directory.iterdir()):
            if not seed_path.is_file():
                continue
            seed = seed_path.read_bytes()
            assert len(seed) > 6, seed_path.name
            selector, ceiling = struct.unpack("<IH", seed[:6])
            bucket = (selector * 18) >> 32
            if bucket not in (16, 17):
                continue
            expected_format = "vtt" if bucket == 16 else "srt"
            payload = seed[6:]
            assert ceiling == len(payload), seed_path.name
            replayed.add(expected_format)
            if shim_sniff(data=payload) in (Format.VTT, Format.SRT):
                report = shim_document_structure(data=payload, format=expected_format)
                assert report.format == expected_format, seed_path.name
                assert isinstance(report.payload, VttStructure), seed_path.name
            else:
                assert expected_format == "srt", seed_path.name
                with pytest.raises(ValueError) as exc_info:
                    shim_document_structure(data=payload, format="srt")
                assert str(exc_info.value) == "srt: no valid subtitle cues", seed_path.name
        assert replayed == {"vtt", "srt"}

    # --- the html payload -------------------------------------------------

    def test_html_payload_pins(self) -> None:
        """The html payload over the structure fixture: the node kinds,
        the heading id attributes (the anchor work's handle), the link
        annotation's byte range + url + title, images with src/alt (no
        dimensions — the disclosed v1 gap), the table grids with
        header/span cells, the Group tree (parents precede children), and
        NO node carrying the script/style junk."""
        report = document_structure(data=generate_html_structure())
        assert report.format == "html"
        assert isinstance(report.payload, HtmlStructure)
        html = report.payload
        nodes = html.nodes
        # the reachable kinds this fixture reaches; the junk variants
        # (definition/raw/metadata) cannot be emitted at all
        kinds = {node.kind for node in nodes}
        assert {"heading", "paragraph", "image", "table", "group"} <= kinds
        # parents precede children
        for index, node in enumerate(nodes):
            if node.parent is not None:
                assert node.parent < index
        # the headings carry their id attributes
        headings = [node for node in nodes if node.kind == "heading"]
        assert [node.attributes.get("id") for node in headings] == ["top", "sub"]
        # the groups the headings create: the creating heading's level
        # rides in `level` and its text is the label (a group carries no
        # text of its own)
        groups = [node for node in nodes if node.kind == "group"]
        by_label = {node.label: node for node in groups}
        assert by_label[STRUCTURE_H1].level == 1
        assert by_label[STRUCTURE_H2].level == 2
        assert all(node.text is None for node in groups)
        # the link annotation: byte range into the node's text
        paragraph = next(node for node in nodes if node.kind == "paragraph")
        (link,) = [a for a in paragraph.annotations if a.kind == "link"]
        assert link.url == STRUCTURE_LINK_URL
        assert link.title == "the guide"
        assert paragraph.text[link.start : link.end] == "field handbook"
        # images: src/alt carried; dimensions do not exist (attributes is
        # None on image nodes — the collector drops img attributes)
        images = [node for node in nodes if node.kind == "image"]
        assert [image.src for image in images] == [
            "https://example.com/units-chart.png",
            "https://example.com/deco.png",
        ]
        assert [image.alt for image in images] == ["units chart", None]
        assert all(image.attributes is None for image in images)
        # tables: the th-less table's first bare row is the collector's
        # own header inference; the nested table's inner grid is ALSO
        # collected (its own Table node) while the outer cell carries the
        # flattened text (the observed 3.19.0 behavior, disclosed)
        tables = [node for node in nodes if node.kind == "table"]
        assert len(tables) == 3
        first = tables[0].grid
        assert (first.rows, first.cols) == (2, 2)
        assert first.cells[0].is_header is True  # the first bare row
        assert first.cells[0].content == "plain"
        assert first.cells[2].is_header is False
        # document order closes the INNER table first (its node precedes
        # the outer table's): the 1x1 inner grid, then the outer 2x1
        nested_inner, nested_outer = tables[1], tables[2]
        assert (nested_inner.grid.rows, nested_inner.grid.cols) == (1, 1)
        assert nested_inner.grid.cells[0].content == "inner cell"
        assert (nested_outer.grid.rows, nested_outer.grid.cols) == (2, 1)
        assert any(
            cell.content == "inner cell" for cell in nested_outer.grid.cells
        )
        # no node's text carries <head> boilerplate (<title>, <style>, <script>)
        for node in nodes:
            for junk in ("structure junk", "color: junk", "Structure Page"):
                assert junk not in (node.text or ""), node.id

    def test_html_fragments_and_binary_refusals(self) -> None:
        """Fragments resolve through format="html" (the pinned
        looks_like_html policy keeps them unresolvable without a name);
        the malformed document matches the conversion lane's own
        recovery; binary bytes named html hit the conversion lane's
        binary-input refusal."""
        with pytest.raises(ValueError, match="unrecognized content"):
            document_structure(data=HTML_FRAGMENT_DOCUMENT.encode())
        report = document_structure(data=generate_html_fragment(), format="html")
        assert report.format == "html"
        assert any(
            node.text == "just a fragment" for node in report.payload.nodes
        )
        # malformed: served with the lane's own recovery
        report = document_structure(data=b"<html><body><h1>messy<p>text</body>")
        assert any(
            node.kind == "heading" and "messy" in node.text
            for node in report.payload.nodes
        )
        # binary: the lane's own typed refusal
        with pytest.raises(ValueError, match="binary data"):
            document_structure(data=b"PK\x03\x04junkjunkjunk", format="html")

    def test_html_truncation_keeps_the_indices_sound(self) -> None:
        """The cap on html nodes, measured on the real fixture:
        200_001 `<p>` nodes truncate to the 200_000-node kept prefix
        with the marker set, and the prefix stays index-sound — parents
        precede children, children filtered to kept indices, no parent
        past the array (parents are always earlier, so the prefix is
        closed under `parent`). The boundary numbers themselves are
        pinned on the xlsx cap (the same constant, one test each
        side)."""
        report = document_structure(data=generate_html_nodes(200_001))
        html = report.payload
        assert html.entries_truncated is True
        assert len(html.nodes) == 200_000
        indices = {node_index for node_index, _ in enumerate(html.nodes)}
        for node in html.nodes:
            assert node.parent is None or node.parent in indices
            assert all(child in indices for child in node.children)
        # the untruncated face: the structure fixture fits, all markers down
        report = document_structure(data=generate_html_structure())
        assert report.payload.entries_truncated is False
        indices = {node_index for node_index, _ in enumerate(report.payload.nodes)}
        for node in report.payload.nodes:
            assert node.parent is None or node.parent in indices
            assert all(child in indices for child in node.children)

    # --- the refusals ------------------------------------------------------

    def test_every_refused_format_refuses_gil_side_without_a_body_read(
        self, tmp_path: Path
    ) -> None:
        """With path= + format="pdf" on a >32 MiB pdf, the capability
        refusal fires rather than a size-ceiling refusal: the refusal is
        decided from the format name alone without reading the body (a
        33 MiB read would refuse with the ceiling message instead). Every
        other refused kind refuses GIL-side from the name too; the messages
        carry the format and never claim impossibility."""
        fat_pdf = tmp_path / "fat.pdf"
        with open(fat_pdf, "wb") as handle:
            handle.write(b"%PDF-1.4\n")
            handle.truncate(33 * 1024 * 1024)  # sparse: a 33 MiB file
        with pytest.raises(ValueError) as raised:
            document_structure(str(fat_pdf), format="pdf")
        message = str(raised.value)
        assert message == (
            "document_structure cannot serve pdf: pdf has no structure surface here — "
            "page_layout and page_tables serve PDF pages (spans, lines, images, per-cell "
            "table boxes); document_structure serves the office/html/msg families' containers"
        )
        expected = {
            "doc": "converter-internal IR (no raw layer)",
            "ppt": "converter-internal IR (no raw layer)",
            "rtf": "no structure surface exists for rtf",
            "epub": "no structure surface exists for epub",
            "csv": "no structure surface exists for csv",
        }
        for format_name, needle in expected.items():
            with pytest.raises(ValueError) as raised:
                document_structure(data=b"junk", format=format_name)
            message = str(raised.value)
            assert message.startswith(f"document_structure cannot serve {format_name}"), message
            assert needle in message, message
            assert "unreadable" not in message, message
        # the format converts fine: the rtf/epub/csv rows say so
        with pytest.raises(ValueError, match="converts fine") as raised:
            document_structure(data=b"junk", format="rtf")
        assert "cannot serve rtf" in str(raised.value)

    def test_the_ole_container_refuses_with_the_union_message(self) -> None:
        """The Excel kind's OLE container: a legacy xls workbook OR an
        encrypted xlsx package (both CFB, indistinguishable without a
        full legacy parse) — one union message naming both, the
        container-aware "xls" spelling, on every backend."""
        ole = (
            b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 40
        )
        for backend in ("auto", "oxide", "anydoc"):
            with pytest.raises(ValueError) as raised:
                document_structure(data=ole, format="xlsx", backend=backend)
            message = str(raised.value)
            assert message.startswith("document_structure cannot serve xls"), message
            assert "legacy xls workbook" in message, message
            assert "encrypted xlsx package" in message, message

    def test_the_name_decided_refusal_never_touches_the_filesystem(self, tmp_path: Path) -> None:
        """A format-name refusal must not open the path first: with an
        explicit ``format=`` naming an unsupported non-Excel kind, the
        capability refusal fires before any filesystem open (so chmod-000,
        directory, and missing paths raise the capability ValueError rather
        than PermissionError, IsADirectoryError, or FileNotFoundError).
        Without ``format=``, the OSError surfaces as expected."""
        # the unreadable trio
        unreadable = tmp_path / "unreadable.pdf"
        unreadable.write_bytes(b"%PDF-1.4\n")
        unreadable.chmod(0o000)
        directory = tmp_path / "a-directory"  # no suffix: not a pdf name
        directory.mkdir()
        missing = tmp_path / "no-such-file.pdf"
        try:
            for path, format_name in (
                (unreadable, "pdf"),
                (directory, "pdf"),
                (missing, "pdf"),
            ):
                with pytest.raises(ValueError) as raised:
                    document_structure(str(path), format=format_name)
                message = str(raised.value)
                assert message.startswith("document_structure cannot serve pdf"), (
                    f"{path}: the OSError buried the refusal: {message}"
                )
        finally:
            unreadable.chmod(0o644)
        # without format= the filesystem error keeps its place: the read
        # is the call's next step, and OSError is its true answer
        with pytest.raises(OSError):
            document_structure(str(missing))

    def test_the_encrypted_cfb_without_a_format_is_unknown_format(self) -> None:
        """Content sniffing does not resolve an encrypted CFB (anydoc's
        detector returns None for EncryptedPackage), so a data= call with
        no format raises UnknownFormat — surfacing the password error
        requires naming the format. With format="docx", the engine raises
        its typed password-protected error."""
        cfb = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 40
        with pytest.raises(ValueError, match="unrecognized content"):
            document_structure(data=cfb)
        with pytest.raises(ValueError, match="password-protected") as raised:
            document_structure(data=cfb, format="docx")
        assert "encrypted" in str(raised.value)

    def test_backend_rules_on_every_row(self, tmp_path: Path) -> None:
        """The backend matrix: (pdf, anydoc) raises the pdf capability
        refusal (the format-level check precedes the backend check); the
        served office rows refuse anydoc as a capability; auto/oxide are
        identical on the served rows; html's forced backends raise
        conversion's UnsupportedBackend errors, byte-identical."""
        docx_path = tmp_path / "s.docx"
        docx_path.write_bytes(generate_docx_structure())
        with pytest.raises(ValueError, match="cannot serve pdf"):
            document_structure(data=ENGINES_CORPUS["pdf"], backend="anydoc")
        with pytest.raises(
            ValueError,
            match='backend "anydoc" cannot serve document_structure for docx',
        ):
            document_structure(path=str(docx_path), backend="anydoc")
        with pytest.raises(ValueError, match="cannot serve document_structure for xlsx"):
            document_structure(data=generate_xlsx_structure(), backend="anydoc")
        with pytest.raises(ValueError, match="cannot serve document_structure for pptx"):
            document_structure(data=generate_pptx_structure(), backend="anydoc")
        # odt/ods/odp are served by this crate's own reader on auto only:
        # oxide is conversion's UnsupportedBackend refusal, while anydoc is a
        # capability refusal because anydoc serves ODF markdown conversion only.
        for name, data in (
            ("odt", generate_odt_structure()),
            ("ods", generate_ods_structure()),
            ("odp", generate_odp_structure()),
        ):
            report = document_structure(data=data)
            assert report.format == name
            with pytest.raises(ValueError) as raised:
                document_structure(data=data, backend="oxide")
            assert str(raised.value) == (
                f'backend "oxide" cannot read format "{name}": use backend=\'auto\''
            ), str(raised.value)
            with pytest.raises(ValueError) as raised:
                document_structure(data=data, backend="anydoc")
            assert str(raised.value) == (
                f'backend "anydoc" cannot serve document_structure for {name}: '
                "no structure surface for that backend (its ODF lane is "
                "whole-document markdown; ODF structure is served by this "
                "crate's own reader); use backend='auto' here"
            ), str(raised.value)
        # auto/oxide identical on the served office rows
        assert document_structure(data=generate_docx_structure(), backend="oxide") == (
            document_structure(data=generate_docx_structure(), backend="auto")
        )
        # html's forced backends: conversion's own UnsupportedBackend row,
        # byte-identical
        with pytest.raises(ValueError) as raised:
            document_structure(data=generate_html_structure(), backend="oxide")
        message = str(raised.value)
        assert message == (
            'backend "oxide" cannot read format "html": use backend=\'auto\''
        ), message
        with pytest.raises(ValueError) as raised:
            document_structure(data=generate_html_structure(), backend="anydoc")
        message = str(raised.value)
        assert message == (
            'backend "anydoc" cannot read format "html": use backend=\'auto\''
        ), message

    def test_format_is_trusted_and_never_re_sniffed(self) -> None:
        """An explicit format= is trusted rather than re-sniffed:
        format="html" on binary bytes hits the HTML lane's binary refusal
        (verified above), and format="docx" on pdf bytes raises the office
        reader's typed parse error. The report's format field uses the
        container-aware spelling (an xlsm ZIP package reports xlsx)."""
        with pytest.raises(ValueError, match="office_oxide"):
            document_structure(data=ENGINES_CORPUS["pdf"], format="docx")
        report = document_structure(data=generate_xlsx_structure(), format="xlsm")
        assert report.format == "xlsx"  # the resolved kind's own spelling

    def test_data_and_path_answer_identically(self, tmp_path: Path) -> None:
        """Verify data= and path= return identical structures for every served format."""
        pairs = [
            ("s.docx", generate_docx_structure()),
            ("s.xlsx", generate_xlsx_structure()),
            ("s.html", generate_html_structure()),
        ]
        for name, data in pairs:
            path = tmp_path / name
            path.write_bytes(data)
            assert document_structure(str(path)) == document_structure(data=data)

    def test_docm_xlsm_and_ppsx_are_served(self) -> None:
        """OOXML alias containers resolve onto their served base kinds
        (docm -> docx, xlsm -> xlsx, ppsx -> pptx) and return the same
        structure payload as their base fixtures."""
        docm = document_structure(data=ENGINES_CORPUS["docm_rich"])
        assert docm.format == "docx"
        assert isinstance(docm.payload, DocxStructure)
        assert docm.payload.sections == 1
        xlsm = document_structure(data=ENGINES_CORPUS["xlsm"])
        assert xlsm.format == "xlsx"
        assert isinstance(xlsm.payload, XlsxStructure)
        assert xlsm.payload.sheets[0].name == "Samples"
        ppsx = document_structure(data=ENGINES_CORPUS["ppsx_rich"])
        pptx = document_structure(data=ENGINES_CORPUS["pptx_rich"])
        assert ppsx.format == "pptx"
        assert isinstance(ppsx.payload, PptxStructure)
        assert ppsx.payload == pptx.payload

    # --- the spine cells ---------------------------------------------------

    @pytest.mark.timing
    def test_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
        self, tmp_path: Path
    ) -> None:
        """The GIL-release claim on the structure surface (the office
        leg): the whole read+resolve+structure pass runs under py.detach
        and returns a handle in O(1), so a to_thread wrap keeps the 10ms
        heartbeat alive through a workbook big enough to make the pass
        measurable under the strict default ratio_budget=0.30.

        Reading ``report.payload`` clones and later drops the 200k-cell
        payload under the GIL, so the timed worker call collects each
        returned report and the ``entries_truncated`` check runs after
        ``asyncio.run(...)``."""
        from test_gil_release import _assert_loop_stays_responsive

        path = tmp_path / "structure_cells.xlsx"
        # 1 sheet header + 1 tab + 199,998 cells == MAX_STRUCTURE_ENTRIES (200,000).
        path.write_bytes(generate_xlsx_cells(199_998))

        reports = []

        def op() -> None:
            reports.append(document_structure(str(path)))

        asyncio.run(
            _assert_loop_stays_responsive(
                lambda: asyncio.to_thread(op),
            )
        )
        assert reports and all(r.payload.entries_truncated is False for r in reports)

    def test_the_aio_spelling_wraps_the_typed_surface(self, tmp_path: Path) -> None:
        """The aio parity: the awaitable spelling carries the same typed
        answer and the same refusals through the thread hop — both aio
        modules (payload + shim), the input-scaling membership included
        (document_structure joined _WRAPPED as the twelfth)."""
        import tors_documents.aio as payload_aio

        import tors.documents.aio as shim_aio

        path = tmp_path / "s.html"
        path.write_bytes(generate_html_structure())
        for aio_module in (payload_aio, shim_aio):
            assert "document_structure" in aio_module.__all__
            report = asyncio.run(aio_module.document_structure(str(path)))
            assert report.format == "html"
            assert isinstance(report.payload, HtmlStructure)
            with pytest.raises(ValueError, match="cannot serve pdf"):
                asyncio.run(aio_module.document_structure(str(path), format="pdf"))
            pptx_report = asyncio.run(
                aio_module.document_structure(data=generate_pptx_structure())
            )
            assert pptx_report.format == "pptx"
            assert isinstance(pptx_report.payload, PptxStructure)


class TestStructureValueSemantics:
    """The payload classes' value semantics: ``==`` is structural over the
    complete projected payload (never pointer identity), and every getter
    materializes a fresh native object per access without disturbing the
    report's own state."""

    def test_two_independent_parses_are_value_equal_and_distinct_objects(self) -> None:
        """Two parses of the same bytes answer structurally equal reports,
        payloads and nested leaves — and are distinct objects, so equality
        is the payload's value, not a shared handle (a pointer-identity
        shortcut would still pass here, which is why the inequality half
        below is pinned too)."""
        first = document_structure(data=generate_docx_structure())
        second = document_structure(data=generate_docx_structure())
        assert first == second
        assert first is not second
        assert first.payload == second.payload
        assert first.payload is not second.payload
        assert first.payload.blocks == second.payload.blocks
        assert first.payload.blocks[0] == second.payload.blocks[0]
        assert first.payload.section_breaks == second.payload.section_breaks

        xlsx_first = document_structure(data=generate_xlsx_structure()).payload
        xlsx_second = document_structure(data=generate_xlsx_structure()).payload
        assert xlsx_first == xlsx_second
        assert xlsx_first.sheets[0] == xlsx_second.sheets[0]
        assert xlsx_first.sheets[0].cells[0] == xlsx_second.sheets[0].cells[0]
        assert xlsx_first.defined_names == xlsx_second.defined_names

        html_first = document_structure(data=generate_html_structure()).payload
        html_second = document_structure(data=generate_html_structure()).payload
        assert html_first == html_second
        assert html_first.nodes == html_second.nodes
        assert html_first.nodes[0] == html_second.nodes[0]

    def test_distinct_payload_leaves_compare_unequal(self) -> None:
        """Value equality must also say NO: different payload families, and
        sibling leaves that differ in a projected field, compare unequal
        (an `==` that always answered True would pass the equality pin
        above)."""
        docx = document_structure(data=generate_docx_structure()).payload
        xlsx = document_structure(data=generate_xlsx_structure()).payload
        html = document_structure(data=generate_html_structure()).payload
        assert docx != xlsx
        assert xlsx != html
        assert docx != html

        assert docx.blocks[0] != docx.blocks[1]
        assert xlsx.sheets[0].cells[0] != xlsx.sheets[0].cells[1]
        assert html.nodes[0] != html.nodes[1]
        table = next(block for block in docx.blocks if block.table is not None)
        assert table.table.cells[0] != table.table.cells[1]
        linked = next(block for block in docx.blocks if block.links)
        assert linked.links[0] != docx.blocks[0]

    def test_repeated_reads_answer_equal_fresh_objects(self) -> None:
        """Every getter is a pure function of the payload: reading it twice
        answers structurally equal values, in a fresh native object each
        time (the caller owns the list it gets, and the payload's own state
        is not consumed by the read)."""
        docx = document_structure(data=generate_docx_structure()).payload
        assert docx.blocks == docx.blocks
        assert docx.blocks is not docx.blocks
        assert docx.section_breaks == docx.section_breaks
        assert docx.unreadable_parts == docx.unreadable_parts
        table_block = next(block for block in docx.blocks if block.table is not None)
        assert table_block.table.cells == table_block.table.cells
        assert table_block.table.col_widths_twips == table_block.table.col_widths_twips
        linked_block = next(block for block in docx.blocks if block.links)
        assert linked_block.links == linked_block.links
        assert linked_block.links is not linked_block.links
        imaged_block = next(block for block in docx.blocks if block.images)
        assert imaged_block.images == imaged_block.images
        assert imaged_block.images[0].relationship_id == imaged_block.images[0].relationship_id

        xlsx = document_structure(data=generate_xlsx_structure()).payload
        assert xlsx.sheets == xlsx.sheets
        assert xlsx.sheets is not xlsx.sheets
        assert xlsx.chartsheets == xlsx.chartsheets
        assert xlsx.defined_names == xlsx.defined_names
        sheet = xlsx.sheets[0]
        assert sheet.cells == sheet.cells
        assert sheet.cells is not sheet.cells
        assert sheet.merged_cells == sheet.merged_cells
        assert sheet.hyperlinks == sheet.hyperlinks
        assert sheet.comments == sheet.comments
        assert sheet.cells[0].value == sheet.cells[0].value

        html = document_structure(data=generate_html_structure()).payload
        assert html.nodes == html.nodes
        assert html.nodes is not html.nodes
        node = html.nodes[0]
        assert node.children == node.children
        assert node.annotations == node.annotations
        table_node = next(node for node in html.nodes if node.grid is not None)
        assert table_node.grid == table_node.grid
        assert table_node.grid.cells == table_node.grid.cells
        assert table_node.grid.cells is not table_node.grid.cells
        assert table_node.grid.cells[0] == table_node.grid.cells[0]
        annotated_node = next(node for node in html.nodes if node.annotations)
        assert annotated_node.annotations == annotated_node.annotations
        assert annotated_node.annotations is not annotated_node.annotations
        assert annotated_node.annotations[0].url == annotated_node.annotations[0].url


class TestStructureAcrossSourceLanes:
    """The ``path=`` and ``data=`` lanes run every structure slice at once:
    the probing read's single open, source routing and borrowing where
    supported, the binding-private ``Arc`` views, and the bounded repr must
    answer the same report whichever lane supplied the bytes."""

    _FIXTURES = {
        "docx": ("blocks", generate_docx_structure),
        "xlsx": ("sheets", generate_xlsx_structure),
        "odt": ("blocks", generate_odt_structure),
        "ods": ("sheets", generate_ods_structure),
        "odp": ("slides", generate_odp_structure),
        "html": ("nodes", generate_html_structure),
    }

    @pytest.mark.parametrize("kind", sorted(_FIXTURES))
    def test_both_lanes_report_the_same_shared_payload(
        self, kind: str, tmp_path: Path
    ) -> None:
        """One file, two spellings: the report, its payload, its entry list
        and its bounded repr are value-equal across the lanes, while the
        payloads remain distinct objects. Pointer-comparing ``Arc`` equality
        would fail; the resource-bound suite separately proves each source
        lane's allocation behaviour."""
        field, generate = self._FIXTURES[kind]
        raw = generate()
        path = tmp_path / f"sample.{kind}"
        path.write_bytes(raw)
        by_path = document_structure(str(path))
        by_data = document_structure(data=raw)
        assert by_path == by_data
        assert by_path.payload == by_data.payload
        assert by_path.payload is not by_data.payload
        assert getattr(by_path.payload, field) == getattr(by_data.payload, field)
        assert repr(by_path) == repr(by_data)
        assert repr(by_path.payload) == repr(by_data.payload)

    def test_a_retained_leaf_outlives_its_parent_identically_on_both_lanes(
        self, tmp_path: Path
    ) -> None:
        """A leaf kept from each lane's report is value-equal and quotes the
        same bounded repr once both parents are dropped: the shared view
        holds storage the caller owns, never a pointer into a parent the
        report releases, and the repr stays the codepoint preview."""
        text = "é" * 100 + "漢" * 40  # 140 codepoints, 320 UTF-8 bytes
        raw = generate_docx_shared_leaves(1, text)
        path = tmp_path / "shared.docx"
        path.write_bytes(raw)

        def retain(report: DocumentStructure) -> tuple[DocxCell, str]:
            cell = report.payload.blocks[0].table.cells[0]
            return cell, repr(cell)

        from_path = retain(document_structure(path=str(path)))
        from_data = retain(document_structure(data=raw))
        gc.collect()
        # Both parents are gone and collected: the retained leaves still answer
        # and still quote the same bounded preview they quoted alongside them.
        assert repr(from_path[0]) == from_path[1]
        assert repr(from_data[0]) == from_data[1]
        assert from_path[0] == from_data[0]
        assert from_path[1] == from_data[1]
        assert from_path[0].text == text
        assert from_path[1].startswith(
            'DocxCell(row=0, col=0, text="' + text[:120] + '" + 60 more bytes,'
        )
        assert "\ufffd" not in from_path[1]


class TestDocumentStructureSpinePins:
    """Additional structure edge-case regressions: path= with explicit
    format="html", unreadable_sheets/unreadable_parts and salvaged
    worksheet damage reporting, and headings nested inside HTML table
    cells."""

    def test_path_with_format_html_serves_the_real_structure(self, tmp_path: Path) -> None:
        """With `path=` + `format="html"`, the file is read and its real
        HTML structure is returned (never an empty no-read placeholder).
        Beside it, `path=` + `format="rtf"` refuses the unsupported format
        before reading the file."""
        path = tmp_path / "page.html"
        path.write_bytes(generate_html_structure())
        report = document_structure(str(path), format="html")
        assert report.format == "html"
        assert isinstance(report.payload, HtmlStructure)
        nodes = report.payload.nodes
        assert len(nodes) > 5, "the no-read trap answered with an empty structure"
        assert any(node.kind == "heading" for node in nodes)
        refused = tmp_path / "doc.rtf"
        refused.write_bytes(b"not rtf content")
        with pytest.raises(ValueError, match="cannot serve rtf"):
            document_structure(str(refused), format="rtf")

    def test_xlsx_unreadable_sheets_report_the_loss(self) -> None:
        """The report-the-loss law's xlsx half: a sheet whose part does
        not parse leaves the intact sheets served and the loss on record
        (the raw layer's own unreadable_sheets precedent) — never a
        whole-file refusal, never a silent skip."""
        report = document_structure(data=generate_xlsx_damaged())
        xlsx = report.payload
        assert [sheet.name for sheet in xlsx.sheets] == ["Intact"]
        assert xlsx.unreadable_sheets == ["Damaged"]
        assert xlsx.sheets[0].cells[0].value == "intact label"

    def test_xlsx_malformed_styles_degrades_safely_and_reports_unreadable_parts(
        self,
    ) -> None:
        """When ``xl/styles.xml`` fails to parse, numeric date serials degrade
        safely to ordinary ``"number"`` cells (no decoded date, no
        ``raw_serial``, no ``number_format_id``), ``xlsx.unreadable_parts``
        records ``"xl/styles.xml"``, ``repr()`` surfaces it cleanly, and
        ``max_cell_chars`` bounds long part names with ``text_truncated=True``."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{main}"><sheetData>'
            '<row r="1"><c r="A1" s="1"><v>46037</v></c></row>'
            "</sheetData></worksheet>"
        )
        data = _xlsx_package(sheet_xml, styles_xml="<styleSheet><broken")

        xlsx = document_structure(data=data).payload
        cell = xlsx.sheets[0].cells[0]
        assert cell.type == "number"
        assert cell.value == 46_037.0
        assert cell.raw_serial is None
        assert cell.number_format_id is None
        assert cell.number_format is None
        assert xlsx.unreadable_parts == ["xl/styles.xml"]
        assert xlsx.entries_truncated is False
        assert xlsx.text_truncated is False
        assert 'unreadable_parts=["xl/styles.xml"]' in repr(xlsx)

        # Capping unreadable_parts at max_cell_chars truncates cleanly and sets text_truncated.
        capped = document_structure(data=data, max_cell_chars=8).payload
        assert capped.unreadable_parts == ["xl/style"]
        assert capped.text_truncated is True
        assert capped.entries_truncated is False

    def test_xlsx_truncated_worksheet_salvages_rows_and_surfaces_damage(self) -> None:
        """When a worksheet's XML is truncated part-way through, complete rows
        before the damage are salvaged, ``sheet.damage`` records the loss,
        ``repr(sheet)`` includes ``damage=``, and ``max_cell_chars`` caps
        ``sheet.damage`` cleanly with ``text_truncated=True``."""
        main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        truncated_sheet = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<worksheet xmlns="{main}"><sheetData>'
            '<row r="1"><c r="A1"><v>10</v></c></row>'
            '<row r="2"><c r="A2"><v>20</v></c></row>'
            '<row r="3"><c r="A3"><v>30</v></c></row>'
            '<row r="4"><c r="A4"><v>99'
        )
        data = _xlsx_package(truncated_sheet)

        xlsx = document_structure(data=data).payload
        assert len(xlsx.sheets) == 1
        sheet = xlsx.sheets[0]
        assert sheet.used_range == "A1:A3"
        assert [cell.value for cell in sheet.cells] == [10.0, 20.0, 30.0]
        assert isinstance(sheet.damage, str) and sheet.damage
        assert "damage=" in repr(sheet)
        assert xlsx.entries_truncated is False
        assert xlsx.text_truncated is False

        capped = document_structure(data=data, max_cell_chars=8).payload
        capped_sheet = capped.sheets[0]
        assert isinstance(capped_sheet.damage, str)
        assert len(capped_sheet.damage) == 8
        assert sheet.damage.startswith(capped_sheet.damage)
        assert capped.text_truncated is True
        assert capped.entries_truncated is False

    def test_a_heading_inside_a_table_cell_is_table_content(self) -> None:
        """The disclosed shape: a heading inside a table cell
        produces NO Heading node (the collector's in_table_cell gate) —
        its text is the table cell's content, exactly where the
        conversion lane renders it. Structure and conversion agree; the
        disclosure is that a heading's position inside a table is not
        separately represented."""
        html = (
            b"<html><body><table><tr><td><h1>Inside heading</h1>cell text</td>"
            b"<td>b</td></tr></table><h2>Outside heading</h2></body></html>"
        )
        report = document_structure(data=html)
        nodes = report.payload.nodes
        assert not any(
            node.kind == "heading" and node.text == "Inside heading"
            for node in nodes
        )
        tables = [node for node in nodes if node.kind == "table"]
        assert any(
            "Inside heading" in cell.content
            for grid in (t.grid for t in tables if t.grid)
            for cell in grid.cells
        )
        # the outside heading is a heading node, as everywhere
        assert any(
            node.kind == "heading" and node.text == "Outside heading"
            for node in nodes
        )


class TestStructureReadSpine:
    """The capability probe's opened handle and 64 KiB sniff prefix feed the
    authoritative read exactly once: path=/data= parity across the sniff
    seam, the exact budget boundaries the probe's prefix introduces, the
    zero-budget sequenced refusal, the pinned non-regular outcomes, the
    refusal precedence the probe keeps, and fd hygiene on every exit."""

    _SNIFF_PREFIX = 64 * 1024
    _SEAM_MARKER = b"SEAMMARK_STARTS_HERE"

    def _seam_html(self) -> bytes:
        """An HTML document whose marker paragraph straddles the 64 KiB sniff
        seam, so a read that restarts at the probe's prefix (duplicating or
        truncating it) cannot hide."""
        head = b"<!doctype html><html><body>"
        filler = b"<p>lorem ipsum dolor sit amet</p>\n"
        # Pad so the marker (after its "<p>") starts just before the sniff
        # seam and runs past it.
        data = head + filler * ((self._SNIFF_PREFIX - 6 - len(head)) // len(filler))
        data += b"x" * (self._SNIFF_PREFIX - 6 - len(data))
        data += b"<p>" + self._SEAM_MARKER + b"</p>"
        data += filler * 50 + b"</body></html>"
        start = data.index(self._SEAM_MARKER)
        assert start < self._SNIFF_PREFIX < start + len(self._SEAM_MARKER)
        return data

    @pytest.mark.parametrize(
        "lead",
        [b"\x0b\x0b\t ", "\u3000\u2028\u00a0".encode()],
        ids=["ascii-vertical-tab", "non-ascii-whitespace"],
    )
    def test_leading_utf8_whitespace_resolves_the_html_marker_on_both_lanes(
        self, tmp_path: Path, lead: bytes
    ) -> None:
        """The marker scan skips leading whitespace the way ``str.trim_start``
        does — ``0x0B`` is whitespace to ``char`` but not to
        ``u8::is_ascii_whitespace``, and non-ASCII whitespace is decided from
        its own bytes — and a name-less file resolves through the probe's
        prefix: both lanes answer the same report under an exact-length
        budget, so the sniffing slice and the single-open read agree."""
        body = b"<!doctype html><html><body><p>leading</p></body></html>"
        data = lead + body
        path = tmp_path / "extensionless"
        path.write_bytes(data)
        by_path = document_structure(str(path))
        assert by_path.format == "html"
        assert by_path == document_structure(data=data, max_bytes=len(data))
        assert by_path == document_structure(str(path), max_bytes=len(data))

    def test_the_sniff_prefix_feeds_one_read_across_the_seam(
        self, tmp_path: Path
    ) -> None:
        """The probe's prefix and the authoritative read are one open: the
        path= report equals the data= report and the seam-straddling marker
        survives exactly once (a duplicated prefix would show it twice)."""
        data = self._seam_html()
        path = tmp_path / "seam.html"
        path.write_bytes(data)
        from_path = document_structure(str(path))
        from_data = document_structure(data=data)
        assert from_path == from_data
        texts = [node.text for node in from_path.payload.nodes if node.text]
        assert sum(text.count(self._SEAM_MARKER.decode()) for text in texts) == 1

    def test_a_late_zip_directory_uses_content_for_structure_decisions(
        self, tmp_path: Path
    ) -> None:
        """Content resolution, not a misleading extension, owns the decision.

        A stored workbook whose central directory lies past the 64 KiB probe
        prefix is still XLSX: the probe resolves the container from the file's
        own tail directory, so the XLSX-only option check and the format-level
        refusal both key on the container rather than on the suffix.
        """
        import zipfile

        source = generate_xlsx_shared_text("é" * 100, 1)
        for suffix, cap in (("html", 10), ("pdf", None)):
            path = tmp_path / f"workbook.{suffix}"
            with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
                with zipfile.ZipFile(io.BytesIO(source)) as original:
                    for item in original.infolist():
                        archive.writestr(item, original.read(item.filename))
                archive.writestr("padding.bin", b"x" * (128 * 1024))

            expected = document_structure(data=path.read_bytes(), max_cell_chars=cap)
            assert expected.format == "xlsx"
            assert expected.payload.sheets[0].cells[0].value == "é" * (cap or 100)
            assert document_structure(str(path), max_cell_chars=cap) == expected

    def test_an_embedded_archive_does_not_name_the_outer_container(
        self, tmp_path: Path
    ) -> None:
        """An inner ZIP footer must not outrank the outer document's directory."""
        import zipfile

        path = tmp_path / "outer.pdf"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as outer:
            outer.writestr("embedded.odt", ENGINES_CORPUS["odt_rich"])
            with zipfile.ZipFile(io.BytesIO(generate_docx_structure())) as source:
                for item in source.infolist():
                    outer.writestr(item, source.read(item.filename))
            outer.writestr("padding.bin", b"x" * (128 * 1024))

        raw = path.read_bytes()
        expected = document_structure(data=raw, format="docx")
        assert expected.format == "docx"
        assert document_structure(data=raw) == expected
        assert document_structure(str(path)) == expected
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            document_structure(str(path), max_bytes=0)

    def test_a_budget_at_the_sniff_prefix_passes_and_one_byte_under_refuses(
        self, tmp_path: Path
    ) -> None:
        """The probe's prefix length is the read's first boundary: a file of
        exactly the 64 KiB sniff prefix reads to EOF under an equal budget,
        while one byte under refuses before the read with the pinned
        explicit-budget message."""
        head = b"<!doctype html><html><body><p>exact</p>"
        tail = b"</body></html>"
        data = head + b"y" * (self._SNIFF_PREFIX - len(head) - len(tail)) + tail
        assert len(data) == self._SNIFF_PREFIX
        path = tmp_path / "exact.html"
        path.write_bytes(data)
        exact_budget = document_structure(str(path), max_bytes=len(data))
        assert exact_budget.format == "html"
        assert exact_budget == document_structure(data=data, max_bytes=len(data))
        with pytest.raises(ValueError) as raised:
            document_structure(str(path), max_bytes=len(data) - 1)
        message = str(raised.value)
        assert f"the document is {len(data)} bytes" in message, message
        assert f"the input ceiling is {len(data) - 1} bytes" in message, message

    def test_the_zero_budget_reuses_the_prefix_and_defers_to_the_core(
        self, tmp_path: Path
    ) -> None:
        """A zero budget binds maximally but is the core's sequenced refusal:
        the probe's prefix feeds the resolve and the call answers the core's
        ``max_bytes must be positive`` — never a ceiling error, and with the
        same message on both input spellings."""
        data = self._seam_html()
        path = tmp_path / "zero"
        path.write_bytes(data)
        with pytest.raises(ValueError, match="max_bytes must be positive") as from_path:
            document_structure(str(path), max_bytes=0)
        with pytest.raises(ValueError, match="max_bytes must be positive") as from_data:
            document_structure(data=data, max_bytes=0)
        assert str(from_path.value) == str(from_data.value)
        assert "ceiling" not in str(from_path.value)

    def test_a_content_io_failure_defers_to_the_option_then_read_errors(
        self, tmp_path: Path
    ) -> None:
        """The probe's own I/O failures defer: the option parse runs first
        (a missing path plus a bad max_bytes is the TypeError), and with
        valid options the read raises the pinned OSError. A directory defers
        the probe's EISDIR to the read's own pinned error."""
        missing = tmp_path / "missing.html"
        with pytest.raises(TypeError, match="max_bytes must be an int"):
            document_structure(str(missing), max_bytes="nope")
        with pytest.raises(FileNotFoundError):
            document_structure(str(missing))
        with pytest.raises(IsADirectoryError if os.name == "posix" else OSError):
            document_structure(str(tmp_path))

    def test_a_capability_refusal_precedes_the_option_parse(self, tmp_path: Path) -> None:
        """A probe that resolves and refuses precedes option parsing: the
        readable PDF's content resolves to the refused row, so a nonsense
        max_bytes never fires the option TypeError first."""
        pdf = tmp_path / "refused"
        pdf.write_bytes(b"%PDF-1.4\n" + b"0" * 64)
        with pytest.raises(ValueError, match="cannot serve pdf"):
            document_structure(str(pdf))
        with pytest.raises(ValueError, match="cannot serve pdf"):
            document_structure(str(pdf), max_bytes="nope")

    def test_every_exit_releases_the_retained_file_handle(self, tmp_path: Path) -> None:
        """Success, capability refusal, option-parse error, and I/O error all
        drop the probe's handle: the open-fd count returns to its baseline
        after every loop, so no exit path leaks a descriptor."""
        fd_table = Path("/proc/self/fd")
        if not fd_table.is_dir():
            fd_table = Path("/dev/fd")
        if not fd_table.is_dir():
            pytest.skip("this platform exposes no fd table to count")
        good = tmp_path / "good.html"
        good.write_bytes(b"<!doctype html><html><body><p>x</p></body></html>")
        refused = tmp_path / "refused.pdf"
        refused.write_bytes(b"%PDF-1.4\n" + b"0" * 64)

        def run_every_exit() -> None:
            document_structure(str(good))
            with pytest.raises(ValueError, match="cannot serve pdf"):
                document_structure(str(refused))
            with pytest.raises(TypeError):
                document_structure(str(good), max_bytes="nope")
            with pytest.raises(FileNotFoundError):
                document_structure(str(tmp_path / "missing.html"))

        run_every_exit()  # warm up lazy imports before the baseline
        before = len(os.listdir(fd_table))
        for _ in range(20):
            run_every_exit()
        assert len(os.listdir(fd_table)) == before

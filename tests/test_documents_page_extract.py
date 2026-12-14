"""The page-extraction lane's Python surfaces: the per-cell table boxes
(``page_tables``), the image entries (``page_images``), the char boxes
(``page_text_chars``), and the field contract of the layout classes they all
return.

The three probes answer over the same declared render space as
``page_layout``, so they are held together: their box goldens and
frame-coherence gates, their caps and typed failures, the shared refusal
spine, and the layout classes' exact read-only getter sets. Fixtures and
corpus come from tests/documents.py, the matrix constants from
tests/documents_gates.py. The suite imports the payload surface from
``tors_documents`` (the tors-documents wheel) and skips cleanly when the
payload wheel is not installed.
"""

from __future__ import annotations

import asyncio
import os
import threading
from collections.abc import Callable
from pathlib import Path

import pytest
from documents_gates import (
    BOX_TOL,
    FORMAT_NAMES,
    assert_box_near,
)

from documents import (
    ENGINES_CORPUS,
    JP2_SIGNATURE_BOX,
    encrypted_pdf,
    generate_docx_pgsz,
    generate_pdf_encrypted_dct,
    generate_pdf_encrypted_jpx,
    generate_pdf_layout,
    generate_pdf_layout_baseline,
    generate_pdf_layout_broken_flate,
    generate_pdf_layout_broken_image,
    generate_pdf_layout_ccitt,
    generate_pdf_layout_columns,
    generate_pdf_layout_crop,
    generate_pdf_layout_dct,
    generate_pdf_layout_filter_chain,
    generate_pdf_layout_gradient,
    generate_pdf_layout_gradient_images,
    generate_pdf_layout_gradient_source,
    generate_pdf_layout_huge_image,
    generate_pdf_layout_image,
    generate_pdf_layout_indexed,
    generate_pdf_layout_jpx,
    generate_pdf_layout_missing_colorspace,
    generate_pdf_layout_pages,
    generate_pdf_layout_rail,
    generate_pdf_layout_rotated,
    generate_pdf_layout_two_images,
    generate_pdf_layout_wmode1,
    generate_pdf_table_cap,
    generate_pdf_table_cluster_shared_x,
    generate_pdf_table_crop_survivor,
    generate_pdf_table_crop_vanished,
    generate_pdf_table_grid,
    generate_pdf_table_long_cell,
    generate_pdf_table_mixed_spans,
    generate_pdf_table_multi,
    generate_pdf_table_pages,
    generate_pdf_table_prose,
    generate_pdf_table_ruled,
    generate_pdf_table_sideways_ruled,
    generate_pdf_table_sideways_text_only,
    generate_pdf_table_stack_disjoint,
    generate_pdf_table_symmetric,
    generate_pdf_table_text_only,
    generate_pdf_table_text_only_rot180,
    generate_pdf_table_toc,
    generate_pdf_tables_quad,
    materialize_engine,
)

try:  # the payload wheel (tors[documents])
    import tors_documents  # noqa: F401 -- availability probe for the skip guard below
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
        Cell,
        ColumnLayout,
        ImageBox,
        ImageBytes,
        PageCharsData,
        PageImageEntry,
        PageImagesData,
        PageLayout,
        PageTables,
        PdfPermissions,
        PdfSecurity,
        Row,
        Table,
        TextChar,
        TextLine,
        TextSpan,
        Word,
        page_geometry,
        page_images,
        page_layout,
        page_tables,
        page_text_chars,
        pdf_security,
    )


class TestPageTables:
    """Per-cell table-box contract (spec A1-A13): every Some bbox in the
    page's declared render space (the same frame `page_layout` maps;
    unclipped), the A1 frame-coherence gate (three coherent classes served;
    incoherent /Rotate combinations refused with `tables_refused`), the A6
    primitive edge cap, per-cell goldens, the A11 merge/cluster row-order
    pins, the A9 refused-marker reading rule, pages='s byte-pinned refusals
    and reorder-with-page_index law, auto==oxide as plain `==`, the office
    rows' capability statement, and the shared refusal spine."""

    def test_the_rot0_intersection_golden(self) -> None:
        """The ruled 2×2 at rotation 0: the engine's cells are the ruling
        rectangles (A (100,700,200,100) etc.), one table, col_count 2, the
        table bbox is the ruled rectangle, and has_header is False (the
        intersection branch never sets it — the pinned engine limitation).
        The boxes ride past the 792pt page (the y=800 rule): unclipped, the
        cell-boxes-are-geometry law."""
        (entry,) = page_tables(data=generate_pdf_table_ruled())
        assert entry.page_index == 0 and entry.format == "pdf"
        assert not entry.tables_refused
        assert (entry.geometry.width_pt, entry.geometry.height_pt) == (612.0, 792.0)
        assert len(entry.tables) == 1
        table = entry.tables[0]
        assert (table.col_count, table.has_header) == (2, False)
        assert_box_near(table.bbox, (100.0, 600.0, 400.0, 200.0))
        assert [len(row.cells) for row in table.rows] == [2, 2]
        assert not any(row.is_header for row in table.rows), (
            "the intersection branch's has_header limitation, pinned"
        )
        expected = [
            ("A", (100.0, 700.0, 200.0, 100.0)),
            ("B", (300.0, 700.0, 200.0, 100.0)),
            ("C", (100.0, 600.0, 200.0, 100.0)),
            ("D", (300.0, 600.0, 200.0, 100.0)),
        ]
        got = [(cell.text, cell.bbox) for row in table.rows for cell in row.cells]
        assert got == [
            (text, pytest.approx(box, abs=BOX_TOL)) for (text, box) in expected
        ]
        # the merge-span pass-through (the flagged pin: the measured
        # engine never merges in these fixtures)
        assert all(
            cell.colspan == 1 and cell.rowspan == 1 for row in table.rows for cell in row.cells
        )

    def test_the_frame_incoherent_classes_are_refused(self) -> None:
        """The A1 refusals, pinned with the A9 marker: a ruled 2×2 on
        /Rotate 180 (the engine detects NOTHING — measured out.txt) and
        the 180-SYMMETRIC grid on /Rotate 180 (the engine DOES detect it
        with every cell's text 180°-swapped — measured out2: r0c0 = "D"
        where the raw top-left held "A") both answer `tables: []` +
        `tables_refused: true` with the geometry intact; sideways text
        under rulings at 90/270 refuses the same way. The control: the
        symmetric grid at rotation 0 SERVES with the upright cells."""
        for fixture in (
            generate_pdf_table_ruled(rotate=180),
            generate_pdf_table_symmetric(rotate=180),
        ):
            (entry,) = page_tables(data=fixture)
            assert entry.tables == []
            assert entry.tables_refused is True, "the A9 marker on every refusal"
            assert entry.geometry is not None and entry.geometry.rotation == 180
            assert entry.format == "pdf"
        for rotate in (90, 270):
            (entry,) = page_tables(data=generate_pdf_table_sideways_ruled(rotate))
            assert entry.tables == []
            assert entry.tables_refused is True
            assert entry.geometry.rotation == rotate
        # the control: the symmetric grid at 0 serves upright
        (served,) = page_tables(data=generate_pdf_table_symmetric())
        assert not served.tables_refused
        assert [cell.text for cell in served.tables[0].rows[0].cells] == ["A", "B"]

    def test_the_mixed_span_classes_are_refused(self) -> None:
        """The A12 mixed-span refusals: a pathless page whose spans MIX
        engine-mapped (sideways) and raw (upright) runs — the detector
        would compare two text frames — refuses at 90 and 270, fail-closed
        (the unlisted combination), geometry intact."""
        for rotate in (90, 270):
            (entry,) = page_tables(data=generate_pdf_table_mixed_spans(rotate))
            assert entry.tables == []
            assert entry.tables_refused is True
            assert entry.geometry.rotation == rotate

    def test_the_90_270_upright_classes_forward_map_exactly(self) -> None:
        """The coherent 90/270 class (upright text): the raw boxes
        forward-map exactly — the ruled grid's cells (ruling rects) and
        the text-only table's span-union cells both land on the forward
        rule's goldens (derived from the raw boxes)."""
        (ruled,) = page_tables(data=generate_pdf_table_ruled(rotate=90))
        assert not ruled.tables_refused
        assert ruled.geometry.rotation == 90
        assert (ruled.geometry.width_pt, ruled.geometry.height_pt) == (792.0, 612.0)
        assert_box_near(ruled.tables[0].bbox, (600.0, 112.0, 200.0, 400.0))
        assert_box_near(ruled.tables[0].rows[0].cells[0].bbox, (700.0, 312.0, 100.0, 200.0))

        (text_only,) = page_tables(data=generate_pdf_table_text_only(rotate=90))
        assert not text_only.tables_refused
        assert_box_near(text_only.tables[0].bbox, (550.0, 281.32, 162.0, 230.684))
        assert_box_near(text_only.tables[0].rows[0].cells[0].bbox, (700.0, 473.98, 12.0, 38.016))

        (flipped,) = page_tables(data=generate_pdf_table_text_only(rotate=270))
        assert not flipped.tables_refused
        assert_box_near(flipped.tables[0].bbox, (80.0, 100.0, 162.0, 230.684))
        assert_box_near(flipped.tables[0].rows[0].cells[0].bbox, (80.0, 100.0, 12.0, 38.016))

    def test_the_sideways_text_only_class_serves_via_unmap_then_forward(self) -> None:
        """The A12 served class: a pathless page whose every span is
        engine-mapped — the sideways text-only table at 270 (measured
        out3: a 4×4 grid with None-padded cells) serves through
        unmap→forward, the identity here (no crop: the frames coincide),
        so the boxes are the engine's mapped numbers verbatim. The 90 arm
        is coherent too and the detector finds NOTHING there (measured
        out3) — served empty, `tables_refused` FALSE (the detector's
        sideways limit at 90, not a refusal)."""
        (entry,) = page_tables(data=generate_pdf_table_sideways_text_only(270))
        assert not entry.tables_refused
        assert entry.geometry.rotation == 270
        assert len(entry.tables) == 1
        table = entry.tables[0]
        assert (table.col_count, table.has_header) == (4, False)
        assert_box_near(table.bbox, (80.0, 100.0, 174.012, 230.684))
        r0 = table.rows[0].cells
        assert [(c.text, c.bbox is None) for c in r0] == [
            ("Value", False),
            ("", True),
            ("", True),
            ("", True),
        ]
        assert_box_near(r0[0].bbox, (80.0, 300.0, 30.684, 30.684))
        r1 = table.rows[1].cells
        assert r1[0].text == "" and r1[0].bbox is None
        assert_box_near(r1[1].bbox, (130.0, 300.0, 20.016, 20.016))
        assert_box_near(r1[3].bbox, (230.0, 300.0, 20.016, 20.016))
        # the pads' shape: the None cells INSIDE the detected table (A2)
        assert table.rows[2].cells[0].text == "Region"
        assert_box_near(table.rows[2].cells[0].bbox, (80.0, 100.0, 38.016, 38.016))

        # the 90 arm: coherent, served, the detector declines
        (empty,) = page_tables(data=generate_pdf_table_sideways_text_only(90))
        assert not empty.tables_refused
        assert empty.tables == []

    def test_the_180_text_only_class_serves_via_unmap_then_forward(self) -> None:
        """The A12 served class's 180 arm: a pathless page whose every
        span is engine-mapped (at 180 the engine maps ALL spans) — the
        text-only 4×2 on /Rotate 180 (measured out.txt: detected, one
        table, every cell's bbox the span's own) serves through
        unmap→forward, the identity here (no crop: the frames coincide),
        so the boxes are the engine's mapped numbers verbatim."""
        (entry,) = page_tables(data=generate_pdf_table_text_only_rot180())
        assert not entry.tables_refused
        assert entry.geometry.rotation == 180
        assert len(entry.tables) == 1
        table = entry.tables[0]
        assert (table.col_count, table.has_header) == (2, False)
        assert_box_near(table.bbox, (281.316, 80.0, 230.684, 162.0))
        # the measured grid (out.txt, mapped verbatim): the rows are the
        # MAPPED frame's y-bands — 560/East on top (the raw bottom row,
        # mapped), the Region/Value column heads last; every cell's bbox
        # is the span's own (the span-union branch's cell == span law).
        expected = [
            [("560", (291.984, 230.0, 20.016, 12.0)), ("East", (487.988, 230.0, 24.012, 12.0))],
            [("340", (291.984, 180.0, 20.016, 12.0)), ("South", (480.644, 180.0, 31.356, 12.0))],
            [("120", (291.984, 130.0, 20.016, 12.0)), ("North", (482.66, 130.0, 29.34, 12.0))],
            [("Value", (281.316, 80.0, 30.684, 12.0)), ("Region", (473.984, 80.0, 38.016, 12.0))],
        ]
        assert len(table.rows) == 4
        for row, want_row in zip(table.rows, expected, strict=True):
            assert len(row.cells) == 2
            for cell, (want_text, want_box) in zip(row.cells, want_row, strict=True):
                assert cell.text == want_text
                assert_box_near(cell.bbox, want_box)

    def test_the_crop_laws(self) -> None:
        """The unclipped law and the text-side asymmetry (both measured
        out2): under the [110 550 550 800] crop the ruled grid survives
        with cell A's box OUTSIDE the visible box ((100−110, 700−550,
        200, 100) = (−10, 150, 200, 100) — a negative x on a 440-wide
        page), returned unclipped, the consumer clips; under [150 600 550
        800] the crop drops the LEFT column's text (the TEXT side IS
        crop-filtered) and the table VANISHES — `tables: []` with
        `tables_refused` FALSE (no tables found ≠ a refusal)."""
        (survivor,) = page_tables(data=generate_pdf_table_crop_survivor())
        assert not survivor.tables_refused
        assert len(survivor.tables) == 1
        assert (survivor.geometry.width_pt, survivor.geometry.height_pt) == (440.0, 242.0)
        assert_box_near(survivor.tables[0].rows[0].cells[0].bbox, (-10.0, 150.0, 200.0, 100.0))
        assert survivor.tables[0].rows[0].cells[0].bbox[0] < 0.0, (
            "the box lies outside the page box: the consumer clips"
        )

        (vanished,) = page_tables(data=generate_pdf_table_crop_vanished())
        assert vanished.tables == []
        assert not vanished.tables_refused, "a vanished table is the engine's answer"
        assert vanished.geometry is not None

    def test_no_tables_pages_serve_empty_not_refused(self) -> None:
        """The no-tables law: prose pages (the two-page fixture; the
        three-line page) and the inline-leader TOC answer `tables: []`
        with `tables_refused` FALSE — never an error, never a refusal
        (the detector-limit pins: these two filters are engine
        heuristics, so the FIXTURE BYTES are pinned, not the rule — all
        three measured out3; the measured boundary stated in
        documents.py: a TWO-column TOC shape IS detected by the same
        engine)."""
        for fixture in (
            ENGINES_CORPUS["pdf_two_page"],
            generate_pdf_table_prose(),
            generate_pdf_table_toc(),
        ):
            for entry in page_tables(data=fixture):
                assert entry.tables == []
                assert entry.tables_refused is False
                assert entry.geometry is not None

    def test_a_multi_table_page_returns_two_tables_bottom_first(self) -> None:
        """The multi-table pin (measured out4): two ruled grids stacked
        far apart (disjoint x, a 100pt gap) come back as TWO tables in
        the engine's own order — the BOTTOM grid first — each a clean 2×2
        of ruling-rect cells."""
        (entry,) = page_tables(data=generate_pdf_table_multi())
        assert not entry.tables_refused
        assert len(entry.tables) == 2
        assert [cell.text for cell in entry.tables[0].rows[0].cells] == ["B1", "B2"]
        assert_box_near(entry.tables[0].bbox, (350.0, 300.0, 200.0, 200.0))
        assert [cell.text for cell in entry.tables[1].rows[0].cells] == ["T1", "T2"]
        assert_box_near(entry.tables[1].bbox, (100.0, 600.0, 200.0, 200.0))

    def test_the_disjoint_x_vertical_merge_is_bottom_group_first(self) -> None:
        """A11's merge-path pin (measured out2): two disjoint-x ruled
        grids with a 20pt gap merge into ONE table whose rows are
        BOTTOM-GROUP-FIRST (the merge sorts by top-y ascending and
        appends; the engine never re-sorts after merging), every cell a
        ruling-rect box. Branch-deterministic, pinned as documented
        engine behaviour."""
        (entry,) = page_tables(data=generate_pdf_table_stack_disjoint())
        assert not entry.tables_refused
        assert len(entry.tables) == 1
        table = entry.tables[0]
        assert table.col_count == 2
        assert_box_near(table.bbox, (100.0, 380.0, 450.0, 420.0))
        assert [len(row.cells) for row in table.rows] == [2, 2, 2, 2]
        assert [
            [cell.text for cell in row.cells] for row in table.rows
        ] == [
            ["B1", "B2"],
            ["B3", "B4"],
            ["T1", "T2"],
            ["T3", "T4"],
        ], "bottom group first, measured"
        assert_box_near(table.rows[0].cells[0].bbox, (350.0, 480.0, 100.0, 100.0))
        assert_box_near(table.rows[2].cells[0].bbox, (100.0, 700.0, 100.0, 100.0))

    def test_the_shared_x_cluster_path_is_top_first_with_none_pads(self) -> None:
        """A11's cluster-path pin + A13's cluster goldens (measured out2):
        two SHARED-x grids (2-col over 3-col, gap 20) route to the
        line-cluster branch — one table, TOP-GROUP-FIRST, has_header TRUE
        (the cluster branch's second header source), the table bbox the
        cluster's LINE-EXTENT × ROW-EXTENT (99.75/400.5 — the 0.5pt
        stroke widths included, NOT the member-span union), and the
        2-col group's rows padded to the 3-col grid with `"" None`
        cells."""
        (entry,) = page_tables(data=generate_pdf_table_cluster_shared_x())
        assert not entry.tables_refused
        assert len(entry.tables) == 1
        table = entry.tables[0]
        assert table.col_count == 3
        assert table.has_header is True
        assert_box_near(table.bbox, (99.75, 380.0, 400.5, 333.0))
        assert [[cell.text for cell in row.cells] for row in table.rows] == [
            ["T1", "T2", ""],
            ["B1", "B2", "B3"],
        ], "top group first, measured"
        assert table.rows[0].cells[2].bbox is None, "the None pad, measured"
        assert table.rows[0].is_header is True
        assert_box_near(table.rows[1].cells[1].bbox, (250.0, 480.0, 14.676, 12.0))

    def test_the_shape_invariants_hold_on_every_served_fixture(self) -> None:
        """A2's shape invariants, swept over the served fixtures:
        `col_count` is the grid's column count and a row is never LONGER
        than it (merges only shorten — the measured pad shape keeps
        length equality); every cell carries colspan/rowspan ≥ 1. The
        colspan>1/rowspan>1 merge itself is flagged (spec §6's "fixture
        still to build"): six fixture shapes aimed at the detector's two
        merge triggers all either declined detection or returned colspan=1
        — the pass-through fields are pinned == 1 so an engine bump that
        starts merging cannot arrive silently."""
        served = (
            generate_pdf_table_ruled(),
            generate_pdf_table_stack_disjoint(),
            generate_pdf_table_cluster_shared_x(),
            generate_pdf_table_text_only(),
            generate_pdf_table_text_only(rotate=90),
            generate_pdf_table_text_only_rot180(),
            generate_pdf_table_sideways_text_only(270),
            generate_pdf_table_crop_survivor(),
            generate_pdf_table_symmetric(),
        )
        for fixture in served:
            for entry in page_tables(data=fixture):
                for table in entry.tables:
                    assert table.col_count >= 2
                    assert table.bbox is not None, "Some on every returned table (A2)"
                    for row in table.rows:
                        assert len(row.cells) <= table.col_count
                        for cell in row.cells:
                            assert cell.colspan >= 1 and cell.rowspan >= 1
                            assert (cell.colspan, cell.rowspan) == (1, 1), (
                                "the flagged merge pin: a drift re-opens the fixture question"
                            )

    def test_above_the_primitive_cap_skips_detection_and_refuses(self) -> None:
        """The A6 cap: a page with 1502 table primitives (one past the
        markdown lane's own MAX_TABLE_EDGES bail-out) skips detection —
        `tables: []`, `tables_refused: true`, GEOMETRY INTACT. The A9
        reading rule's second half: true at ROTATION 0 names the cap,
        not frame incoherence."""
        (entry,) = page_tables(data=generate_pdf_table_cap())
        assert entry.tables == []
        assert entry.tables_refused is True
        assert entry.geometry is not None and entry.geometry.rotation == 0, (
            "rotation 0 distinguishes the cap from the frame refusals"
        )
        assert (entry.geometry.width_pt, entry.geometry.height_pt) == (612.0, 792.0)

    def test_content_failures_are_empty_not_errors_and_not_refusals(self) -> None:
        """The A6 content-failure law: a page whose content stream fails
        to decode (the broken-Flate fixture) answers `tables: []` with
        the geometry INTACT and `tables_refused` FALSE — the failure is
        UNKNOWABLE (indistinguishable from a no-tables page, by design)."""
        (entry,) = page_tables(data=generate_pdf_layout_broken_flate())
        assert entry.geometry is not None
        assert entry.tables == []
        assert entry.tables_refused is False

    def test_pages_selection_normalizes_and_carries_page_index(self) -> None:
        """The pages= law (page_layout's twin): pages=[2, 0] normalizes to
        document order and every entry carries its page_index; duplicates
        normalize away; the empty and out-of-range selections raise the
        byte-pinned markdown_pages error strings."""
        data = generate_pdf_layout_pages(3)
        whole = page_tables(data=data)
        assert [entry.page_index for entry in whole] == [0, 1, 2]
        assert page_tables(data=data, pages=[2, 1, 0]) == page_tables(data=data, pages=[0, 1, 2])
        assert page_tables(data=data, pages=[1, 0]) == page_tables(data=data, pages=[0, 1])
        subset = page_tables(data=data, pages=[2, 0])
        assert [entry.page_index for entry in subset] == [0, 2]
        with pytest.raises(ValueError) as raised:
            page_tables(data=data, pages=[])
        assert str(raised.value) == "pages= selected no pages: pass None for the whole document"
        with pytest.raises(ValueError) as raised:
            page_tables(data=data, pages=[3])
        assert (
            str(raised.value)
            == "page index 3 is out of range for a 3-page document (pages= is 0-based)"
        )

    def test_the_encrypted_door_precedes_the_pages_validation(self) -> None:
        """A10's PDF-leg order, pinned: the encrypted door (open)
        precedes the pages= validation, so an encrypted document with a
        MALFORMED selection answers the encryption refusal first; the
        right password lets the range error through; unlocked, the entry
        serves."""
        locked = encrypted_pdf()
        with pytest.raises(ValueError, match="encrypted and requires a password"):
            page_tables(data=locked, pages=[99])
        with pytest.raises(ValueError, match="did not unlock"):
            page_tables(data=locked, password="not-the-password", pages=[99])
        entries = page_tables(data=locked, password="torque")
        assert len(entries) == 1
        assert entries[0].geometry.width_pt > 0
        assert entries[0].tables == [] and not entries[0].tables_refused

    def test_page_tables_geometry_is_page_geometry_s_entry(self) -> None:
        """A5's cross-surface identity pin, extended: ``page_tables(x)[i].
        geometry`` IS ``page_geometry(x)[i]`` AND ``page_layout(x)[i].
        geometry`` — structural ``==`` — on the PDF lane (the probe's
        PageBox through the shared map) and on an office fixture (the
        office PageGeometry→PageBox back-map: no field drop)."""
        data = generate_pdf_layout_crop()
        tables_entry = page_tables(data=data)[0]
        geometry_entry = page_geometry(data=data)[0]
        layout_entry = page_layout(data=data)[0]
        assert tables_entry.geometry == geometry_entry == layout_entry.geometry
        office = generate_docx_pgsz()
        tables_office = page_tables(data=office)[0]
        assert tables_office.geometry == page_geometry(data=office)[0]
        assert tables_office.geometry == page_layout(data=office)[0].geometry

    def test_the_office_rows_are_the_capability_statement(self) -> None:
        """The office rows (A9's third false case): the declared geometry
        with `tables: []` and `tables_refused` FALSE — the per-format
        capability statement (tables are PDF-only in v1), the entry's
        `format` field the marker; the no-geometry row answers one
        geometry-None entry the same way; and the row-count parity with
        `page_geometry`/`page_layout` holds over the corpus."""
        (sized,) = page_tables(data=generate_docx_pgsz())
        assert (sized.geometry.width_pt, sized.geometry.height_pt) == (612.0, 792.0)
        assert sized.geometry.rotation == 0 and sized.geometry.crop is None
        assert sized.tables == [] and sized.tables_refused is False
        assert sized.format == "docx"
        (flow,) = page_tables(data=ENGINES_CORPUS["html_rich"])
        assert flow.geometry is None
        assert flow.tables == [] and flow.tables_refused is False
        assert flow.format == "html"
        assert page_tables(data=ENGINES_CORPUS["html_rich"], backend="anydoc") == [flow]

    def test_capability_refusals_are_byte_pinned(self, tmp_path: Path) -> None:
        """The capability refusal is the geometry table's own — byte-
        identical to page_geometry's/page_layout's — on the pdf row and
        the office row, and it precedes the pages=/password-kind/zero
        refusals."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        with pytest.raises(ValueError) as raised:
            page_tables(path, backend="anydoc")
        assert (
            str(raised.value)
            == 'backend "anydoc" cannot serve the declared page-box geometry (no per-page box '
            "surface): anydoc's PDF surface is whole-document conversion only — "
            "to_markdown/to_text with backend=\"anydoc\" (NeedsOcrError is that lane's "
            "scanned-page signal); use backend='auto' or 'oxide' here"
        )
        docx = materialize_engine(tmp_path, "docx_rich")
        with pytest.raises(ValueError) as raised:
            page_tables(docx, backend="anydoc")
        assert str(raised.value) == (
            'backend "anydoc" cannot serve page geometry for docx: anydoc has no '
            "geometry surface; use backend='auto' or 'oxide' here"
        )
        # the refusal precedes the password-kind and zero refusals
        with pytest.raises(ValueError, match="cannot serve page geometry"):
            page_tables(data=generate_docx_pgsz(), backend="anydoc", password="torque")
        with pytest.raises(ValueError, match="cannot serve page geometry"):
            page_tables(data=generate_docx_pgsz(), backend="anydoc", max_bytes=0)
        # the password-kind refusal precedes the zero refusal
        with pytest.raises(ValueError, match="password= applies to PDF documents only"):
            page_tables(data=generate_docx_pgsz(), password="torque", max_bytes=0)
        # pages= is PDF-only (page_layout's own typed refusal, byte-pinned)
        with pytest.raises(ValueError) as raised:
            page_tables(data=generate_docx_pgsz(), pages=[0])
        assert str(raised.value) == 'pages= applies to PDF documents only, not "docx"'

    def test_auto_equals_oxide_with_plain_equality(self) -> None:
        """auto == oxide compared with `==` DIRECTLY — the native
        pyclasses' Rust-side structural __eq__, lists elementwise (the
        geometry lane is a property of the format, not a choice, on the
        tables surface too)."""
        data = generate_pdf_table_ruled()
        assert page_tables(data=data) == page_tables(data=data, backend="oxide")
        docx = generate_docx_pgsz()
        assert page_tables(data=docx) == page_tables(data=docx, backend="oxide")
        assert page_tables(data=data) != page_tables(data=generate_pdf_table_text_only())

    def test_the_double_reporting_overlap_is_stated_as_fact(self) -> None:
        """A3's double-reporting pin, stated as fact: on the ruled
        fixture `page_layout` STILL returns the four cell texts as spans
        (the drop is the markdown assembly's consumer filter, not the
        core) and `page_tables` returns them as cells — the surfaces
        overlap; neither de-dups the other and there is no identity
        join. Asserted as the overlap, never a de-dup."""
        data = generate_pdf_table_ruled()
        laid = page_layout(data=data)[0]
        tabled = page_tables(data=data)[0]
        span_texts = {span.text for span in laid.spans}
        cell_texts = {cell.text for row in tabled.tables[0].rows for cell in row.cells}
        assert {"A", "B", "C", "D"} <= span_texts, "page_layout still serves the members"
        assert {"A", "B", "C", "D"} == cell_texts, "page_tables serves them as cells"
        assert span_texts & cell_texts == {"A", "B", "C", "D"}, "the overlap, as fact"

    def test_aio_carries_the_tables_lane(self, tmp_path: Path) -> None:
        """The awaitable spellings (both aio modules) wrap the typed
        wrapper: the same entries through the thread hop, the same
        refusals."""
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        path = tmp_path / "tables_aio.pdf"
        path.write_bytes(generate_pdf_table_ruled())
        expected = page_tables(str(path))
        for aio_module in (payload_aio, shim_aio):
            assert asyncio.run(aio_module.page_tables(str(path))) == expected
            assert asyncio.run(aio_module.page_tables(str(path), backend="oxide")) == expected
            with pytest.raises(ValueError, match="cannot serve the declared page-box geometry"):
                asyncio.run(aio_module.page_tables(str(path), backend="anydoc"))
            with pytest.raises(ValueError, match="ceiling"):
                asyncio.run(aio_module.page_tables(str(path), max_bytes=1))

    def test_concurrent_tables_calls_are_identical(self) -> None:
        """The concurrency identity on the tables surface: 8 threads over
        the same bytes, every answer equal to the single-threaded one."""
        data = generate_pdf_table_ruled()
        expected = page_tables(data=data)
        results: list[object] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(8)

        def worker() -> None:
            try:
                barrier.wait()
                results.append(page_tables(data=data))
            except BaseException as exc:  # noqa: BLE001 -- recorded, asserted below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        assert all(result == expected for result in results)

    def test_office_row_count_parity_over_the_corpus(self) -> None:
        """A5's office row-count parity: over the corpus's office and
        single-flow kinds, page_tables' entry count equals
        page_geometry's equals page_layout's — one geometry lane, three
        surfaces."""
        for kind in (
            "docx_rich",
            "docm_rich",
            "pptx_rich",
            "ppsx_rich",
            "xlsx",
            "xlsm",
            "csv_rich",
            "rtf",
        ):
            data = ENGINES_CORPUS[kind]
            tables_entries = page_tables(data=data)
            assert len(tables_entries) == len(page_geometry(data=data)), kind
            assert len(tables_entries) == len(page_layout(data=data)), kind
            assert {entry.format for entry in tables_entries} == {FORMAT_NAMES[kind]}, kind

    @pytest.mark.timing
    def test_page_tables_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
        self, tmp_path: Path
    ) -> None:
        """The GIL cell, tables side: the post-detach marshalling is
        O(pages) entry construction and the getter access is O(pages ×
        tables × cells) nested construction (read through every getter,
        the realistic consumer). The fixture: the cap-adjacent ruled page
        × 300 pages (the native walk makes the call's wall several
        heartbeat ticks, the sibling cells' regime), and the whole
        read+parse pass must keep the 10ms heartbeat alive in a to_thread
        wrap."""
        from test_gil_release import _assert_loop_stays_responsive

        builder = generate_pdf_table_pages(2000)
        path = tmp_path / "tables_2000x.pdf"
        path.write_bytes(builder)
        entries = page_tables(data=builder)
        assert len(entries) == 2000
        assert all(len(entry.tables) == 1 for entry in entries)

        def op() -> None:
            for entry in page_tables(str(path)):
                # the nested marshalling: every table, row, and cell, every
                # entry — the O(pages × tables × cells) construction
                _ = entry.geometry.rotation
                for table in entry.tables:
                    _ = (table.col_count, table.has_header, table.bbox)
                    for row in table.rows:
                        _ = row.is_header
                        for cell in row.cells:
                            _ = (cell.text, cell.bbox, cell.colspan, cell.rowspan)

        asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


class TestLayoutClassContracts:
    """The six layout classes' surface pins (§9 item 13 + D6's field
    bar): each class's getter set is EXACTLY the §5/D6 field list
    (documented in the stub), read-only, and structurally comparable."""

    @pytest.mark.parametrize(
        ("klass", "fields"),
        [
            (
                PageLayout,
                [
                    "page_index",
                    "format",
                    "geometry",
                    "spans",
                    "lines",
                    "images",
                    "columns",
                    "visual_order",
                ],
            ),
            (
                ColumnLayout,
                [
                    "column_count",
                    "gutter",
                    "left_line_count",
                    "right_line_count",
                    "vertical_overlap_ratio",
                    "crossing_ratio",
                ],
            ),
            (TextSpan, [
                "text",
                "bbox",
                "font_size",
                "font_name",
                "is_bold",
                "is_italic",
                "rotation_degrees",
                "is_artifact",
            ]),
            (TextLine, ["text", "bbox", "words"]),
            (Word, ["text", "bbox"]),
            (ImageBox, ["bbox", "width_px", "height_px", "rotation_degrees", "paint_order"]),
            (PageTables, ["page_index", "format", "geometry", "tables", "tables_refused"]),
            (Table, ["rows", "has_header", "col_count", "bbox"]),
            (Row, ["cells", "is_header"]),
            (Cell, ["text", "bbox", "colspan", "rowspan"]),
            (
                PageImagesData,
                ["page_index", "format", "geometry", "images"],
            ),
            (
                PageImageEntry,
                [
                    "bbox",
                    "width_px",
                    "height_px",
                    "rotation_degrees",
                    "paint_order",
                    "color_space",
                    "color_space_declared",
                    "indexed_base",
                    "bits_per_component",
                    "byte_size_compressed",
                    "filters",
                    "is_inline",
                    "data",
                ],
            ),
            (
                ImageBytes,
                [
                    "kind",
                    "bytes",
                    "container",
                    "pixels",
                    "width_px",
                    "height_px",
                    "components",
                    "bpc",
                    "pixel_format",
                    "samples_are_raw",
                    "decode_folded_in",
                    "icc",
                    "ccitt",
                    "error_kind",
                    "message",
                    "scope",
                    "limit_bytes",
                    "needed_bytes",
                ],
            ),
            (PageCharsData, ["page_index", "format", "geometry", "chars"]),
            (
                TextChar,
                ["char", "bbox", "span_index", "index_in_span", "wmode", "x_measured"],
            ),
            (
                PdfSecurity,
                [
                    "encrypted",
                    "unlocked_with_supplied_password",
                    "permissions",
                    "owner_password_only",
                ],
            ),
            (
                PdfPermissions,
                [
                    "print_low_res",
                    "modify",
                    "copy",
                    "annotate",
                    "fill_forms",
                    "accessibility",
                    "assemble",
                    "print_high_res",
                    "raw_p",
                ],
            ),
        ],
    )
    def test_the_getter_set_is_exactly_the_field_list_and_read_only(
        self, klass: type, fields: list[str]
    ) -> None:
        """The D6 field bar, pinned: the class exposes exactly the §5/D6
        fields (nothing cut earlier, nothing added later without a
        breaking-shape decision), and every field is read-only (a setter
        attempt raises AttributeError)."""
        assert sorted(name for name in vars(klass) if not name.startswith("_")) == sorted(fields), (
            (klass.__name__, sorted(vars(klass)))
        )
        # read-only, on a live instance (the ImageBox from an image-bearing
        # fixture — the baseline page carries none; the tables classes from
        # the ruled fixture; PdfPermissions's live sample from an ENCRYPTED
        # fixture — the class has no constructor, and only an encrypted
        # document carries a /P dict to report). pyo3's getters are the
        # native type's own descriptors (not `property` objects); the
        # read-only half is the setattr refusal.
        page = page_layout(data=generate_pdf_layout_baseline())[0]
        two_column = page_layout(data=generate_pdf_layout_columns())[0]
        image_page = page_layout(data=generate_pdf_layout_image())[0]
        tabled = page_tables(data=generate_pdf_table_ruled())[0]
        security = pdf_security(data=encrypted_pdf())
        # Image and character-box classes' live samples: the image entry
        # from a decoded gradient page (the data arm's raw), the char from
        # the baseline page's span parse
        images_entry = page_images(data=generate_pdf_layout_gradient(), decode="pixels")[0]
        chars_page = page_text_chars(data=generate_pdf_layout_baseline())[0]
        samples: dict[type, object] = {
            PageLayout: page,
            ColumnLayout: two_column.columns,
            TextSpan: page.spans[0],
            TextLine: page.lines[0],
            Word: page.lines[0].words[0],
            ImageBox: image_page.images[0],
            PageTables: tabled,
            Table: tabled.tables[0],
            Row: tabled.tables[0].rows[0],
            Cell: tabled.tables[0].rows[0].cells[0],
            PageImagesData: images_entry,
            PageImageEntry: images_entry.images[0],
            ImageBytes: images_entry.images[0].data,
            PageCharsData: chars_page,
            TextChar: chars_page.chars[0],
            PdfSecurity: security,
            PdfPermissions: security.permissions,
        }
        live = samples[klass]
        for field in fields:
            with pytest.raises(AttributeError):
                setattr(live, field, getattr(live, field))

    def test_equality_is_structural_and_repr_round_trips_the_name(self) -> None:
        """The native __eq__ (all fields) and __repr__ (the class name and
        every field): equal entries compare equal, a changed field
        compares unequal, and the repr names the class — the PageLayout
        repr carries the format marker too."""
        page = page_layout(data=generate_pdf_layout_baseline())[0]
        same = page_layout(data=generate_pdf_layout_baseline())[0]
        assert page == same
        assert page.spans[0] == same.spans[0]
        assert page.lines[0] == same.lines[0]
        assert page.lines[0].words[0] == same.lines[0].words[0]
        assert page.geometry == same.geometry
        assert page is not same
        # the column evidence: structural equality on both classes, and the
        # one-column and no-layout pages are distinguishable from it
        two_column = page_layout(data=generate_pdf_layout_columns())[0]
        two_column_same = page_layout(data=generate_pdf_layout_columns())[0]
        assert two_column == two_column_same
        assert two_column.columns == two_column_same.columns
        assert two_column.visual_order == two_column_same.visual_order
        assert two_column.columns != page_layout(data=generate_pdf_layout_rail())[0].columns
        assert two_column.columns != page_layout(data=generate_pdf_layout_rotated(90))[0].columns
        assert repr(two_column.columns).startswith("ColumnLayout(column_count=2, gutter=(")
        # the tables classes: the same structural equality, nested
        tables_entry = page_tables(data=generate_pdf_table_ruled())[0]
        tables_same = page_tables(data=generate_pdf_table_ruled())[0]
        assert tables_entry == tables_same
        assert tables_entry.tables[0] == tables_same.tables[0]
        assert tables_entry.tables[0].rows[0] == tables_same.tables[0].rows[0]
        assert tables_entry.tables[0].rows[0].cells[0] == tables_same.tables[0].rows[0].cells[0]
        assert tables_entry.geometry == tables_same.geometry
        # Image and character-box classes: the same structural equality,
        # nested
        images_entry = page_images(data=generate_pdf_layout_gradient(), decode="pixels")[0]
        images_same = page_images(data=generate_pdf_layout_gradient(), decode="pixels")[0]
        assert images_entry == images_same
        assert images_entry.images[0] == images_same.images[0]
        assert images_entry.images[0].data == images_same.images[0].data
        chars_entry = page_text_chars(data=generate_pdf_layout_baseline())[0]
        chars_same = page_text_chars(data=generate_pdf_layout_baseline())[0]
        assert chars_entry == chars_same
        assert chars_entry.chars[0] == chars_same.chars[0]
        assert repr(images_entry.images[0].data).startswith("ImageBytes(")
        # repr: the class name and no crash
        for value in (
            page,
            page.spans[0],
            page.lines[0],
            page.lines[0].words[0],
            page.geometry,
            two_column.columns,
            images_entry.images[0],
            images_entry.images[0].data,
            chars_entry.chars[0],
        ):
            assert type(value).__name__ in repr(value)
        for value in (
            tables_entry,
            tables_entry.tables[0],
            tables_entry.tables[0].rows[0],
            tables_entry.tables[0].rows[0].cells[0],
        ):
            assert type(value).__name__ in repr(value)
        # the format marker rides the repr (the provenance is surface, not
        # a hidden field), and so does the analysis
        assert 'format="pdf"' in repr(page), repr(page)
        assert 'format="pdf"' in repr(tables_entry), repr(tables_entry)
        assert "columns=ColumnLayout(column_count=2" in repr(two_column), repr(two_column)
        assert "visual_order=[" in repr(two_column), repr(two_column)
        # a page whose detector declines says so, in the same shape
        declined = repr(page_layout(data=generate_pdf_layout_rotated(90))[0])
        assert "columns=None, visual_order=None" in declined, declined
        # the refused marker rides the repr too
        assert "tables_refused=False" in repr(tables_entry), repr(tables_entry)
        # the security classes: structural equality (two calls over the
        # same encrypted bytes — pypdf salts per call, so the reports can
        # differ in NO field; the same call twice is the same answer) and
        # the repr naming the class and the fields
        locked = encrypted_pdf()
        report = pdf_security(data=locked)
        same = pdf_security(data=locked)
        assert report == same
        assert repr(report).startswith("PdfSecurity(encrypted=True")
        assert "owner_password_only=" in repr(report)
        # PdfPermissions's repr carries every named bit and the raw integer
        perms_repr = repr(report.permissions)
        assert perms_repr.startswith("PdfPermissions(")
        assert "print_low_res=" in perms_repr and "raw_p=" in perms_repr

    def test_the_page_reprs_are_capped(self) -> None:
        """`PageLayout.__repr__`/`PageCharsData.__repr__` print a capped
        list preview (3 entries + ellipsis count) rather than serializing
        every element (on a 4,288-char page an uncapped repr exceeded
        500 KB; a repr is a shape preview, not a serialization)."""
        from documents import generate_pdf_big

        page = page_layout(data=generate_pdf_big(300))[0]
        assert len(page.spans) > 3
        layout_repr = repr(page)
        assert "more" in layout_repr, layout_repr[:200]
        assert len(layout_repr) < 5_000, len(layout_repr)

        # `visual_order` is a second page-sized list, capped the same way: an
        # analyzed page's permutation has one entry per span
        analyzed = page_layout(data=generate_pdf_layout_columns())[0]
        assert analyzed.visual_order is not None and len(analyzed.visual_order) > 3
        order_repr = repr(analyzed).rsplit("visual_order=", 1)[1]
        assert order_repr.startswith("[") and "…" in order_repr, order_repr

        chars = page_text_chars(data=generate_pdf_big(300))[0]
        assert len(chars.chars) > 3
        chars_repr = repr(chars)
        assert "more" in chars_repr, chars_repr[:200]
        assert len(chars_repr) < 5_000, len(chars_repr)

    def test_the_tables_and_image_reprs_are_capped(self) -> None:
        """The tables classes and the image entries print capped list
        previews (three entries + the exact ``… N more`` remainder) on every
        list the engine can grow — a page's tables, a table's rows, a row's
        cells, a page's images — and a cell's own text is a codepoint-bounded
        preview (a ruling cell can carry a long unwrapped run)."""
        quad = page_tables(data=generate_pdf_tables_quad())[0]
        assert len(quad.tables) == 4
        assert repr(quad).count("Table(rows=") == 3, repr(quad)
        assert repr(quad).endswith("… 1 more], tables_refused=False)"), repr(quad)

        tall = page_tables(data=generate_pdf_table_grid(4, 2))[0].tables[0]
        assert len(tall.rows) == 4
        assert all(len(row.cells) == 2 for row in tall.rows)
        assert ", … 1 more]" in repr(tall), repr(tall)

        wide = page_tables(data=generate_pdf_table_grid(2, 4))[0].tables[0]
        assert all(len(row.cells) == 4 for row in wide.rows)
        assert ", … 1 more]" in repr(wide.rows[0]), repr(wide.rows[0])

        long_table = page_tables(data=generate_pdf_table_long_cell())[0].tables[0]
        long_cell = max(
            (cell for row in long_table.rows for cell in row.cells),
            key=lambda cell: len(cell.text),
        )
        assert len(long_cell.text) == 130
        assert repr(long_cell).startswith(
            f'Cell(text="{long_cell.text[:120]}" + 10 more bytes,'
        ), repr(long_cell)

        images = page_images(data=generate_pdf_layout_gradient_images(8, 5))[0]
        assert len(images.images) == 5
        assert repr(images).count("PageImageEntry(") == 3, repr(images)
        assert repr(images).endswith("… 2 more])"), repr(images)
        assert len(repr(images)) < 1_500, len(repr(images))

        chained = page_images(data=generate_pdf_layout_filter_chain())[0].images[0]
        assert len(chained.filters) == 4
        assert 'filters=["ASCIIHexDecode", "ASCIIHexDecode", "ASCIIHexDecode", … 1 more]' in (
            repr(chained)
        ), repr(chained)

    def test_long_unknown_filter_names_are_bounded_text_previews(self) -> None:
        """An unrecognised PDF filter keeps its raw, file-controlled name in
        the public metadata; each shown name is previewed independently of
        the filter-list cap, with the exact omitted UTF-8 byte count."""
        name = "Custom" + "x" * 124
        entry = page_images(data=generate_pdf_layout_filter_chain(name))[0].images[0]
        assert entry.filters == [name] * 4

        rendered = repr(entry)

        assert f'filters=["{name[:120]}" + 10 more bytes,' in rendered, rendered
        assert "… 1 more]" in rendered, rendered
        assert name not in rendered, rendered

    def test_image_error_messages_are_bounded_text_previews(self) -> None:
        """A failed decode keeps its complete message on the getter, while the
        owning image entry's repr previews that file-controlled text too."""
        name = "Custom" + "x" * 124
        entry = page_images(
            data=generate_pdf_layout_filter_chain(name), decode="pixels"
        )[0].images[0]
        assert entry.data.error_kind == "unsupported"
        assert entry.data.message == name

        rendered = repr(entry)

        assert f'message="{name[:120]}" + 10 more bytes' in rendered, rendered
        assert name not in rendered, rendered

    def test_the_small_table_and_image_reprs_are_byte_identical(self) -> None:
        """Under the cap nothing changes: the leaves keep their exact Python
        shape, and each container repr is exactly its leaves' reprs (the
        bounding only engages past three entries)."""
        entry = page_tables(data=generate_pdf_table_ruled())[0]
        assert repr(entry.tables[0].rows[1].cells[0]) == (
            'Cell(text="C", bbox=(100.0, 600.0, 200.0, 100.0), colspan=1, rowspan=1)'
        )
        assert repr(entry.tables[0].rows[1]) == (
            'Row(cells=[Cell(text="C", bbox=(100.0, 600.0, 200.0, 100.0), colspan=1, '
            'rowspan=1), Cell(text="D", bbox=(300.0, 600.0, 200.0, 100.0), colspan=1, '
            "rowspan=1)], is_header=False)"
        )
        assert repr(entry.tables[0]) == (
            f"Table(rows={entry.tables[0].rows!r}, has_header=False, col_count=2, "
            f"bbox={entry.tables[0].bbox!r})"
        )
        assert repr(entry) == (
            f'PageTables(page_index=0, format="pdf", geometry={entry.geometry!r}, '
            f"tables={entry.tables!r}, tables_refused=False)"
        )

        images = page_images(data=generate_pdf_layout_gradient())[0]
        assert repr(images.images[0]) == (
            'PageImageEntry(bbox=(50.0, 600.0, 100.0, 100.0), width_px=64, height_px=64, '
            'rotation_degrees=0, paint_order=0, color_space="DeviceGray", '
            "color_space_declared=true, indexed_base=None, bits_per_component=8, "
            'byte_size_compressed=165, filters=["FlateDecode"], is_inline=false, '
            "data=ImageBytes(kind='not_requested'))"
        )
        assert repr(images) == (
            f'PageImagesData(page_index=0, format="pdf", geometry={images.geometry!r}, '
            f"images={images.images!r})"
        )


# --- page_images and page_text_chars surfaces -----------------------------------


class TestPageImages:
    """``page_images`` Python contract: decode modes, the four-arm data
    law, container sniffing, byte caps, typed failures, honesty flags, and
    class invariants against the built wheel."""

    def test_handles_mode_is_the_default_and_decodes_nothing(self) -> None:
        """decode=None (the default): every entry's data.kind is
        'not_requested' and the caps never run (the cheap law) — even for
        the 1.2 GB estimate fixture."""
        from tors_documents import page_images

        for fixture in (generate_pdf_layout_two_images(), generate_pdf_layout_huge_image()):
            for entry in page_images(data=fixture)[0].images:
                assert entry.data.kind == "not_requested"
                assert entry.data.bytes is None
                assert entry.data.pixels is None
                assert entry.data.error_kind is None

    def test_pixels_mode_decodes_the_gradient_deterministically(self) -> None:
        """decode='pixels' on the 64×64 gradient: Raw, Grayscale, 4096
        bytes == the gradient source bytes (deterministic), bpc 8,
        samples_are_raw TRUE (R25: nothing transformed this buffer — the
        common case, not a footnote)."""
        from tors_documents import page_images

        entry = page_images(data=generate_pdf_layout_gradient(), decode="pixels")[0].images[0]
        assert entry.data.kind == "raw"
        assert entry.data.pixel_format == "grayscale"
        assert entry.data.pixels == generate_pdf_layout_gradient_source()
        assert (entry.data.components, entry.data.bpc) == (1, 8)
        assert entry.data.samples_are_raw is True
        assert entry.data.decode_folded_in is False
        # the entry's dictionary metadata is its own (R22): dims on the
        # entry, buffer dims on the payload
        assert (entry.width_px, entry.height_px, entry.bits_per_component) == (64, 64, 8)

    def test_container_mode_on_dct_and_the_filter_leaves_flate_alone(self) -> None:
        """decode='container': the DCT fixture serves Container{jpeg}
        starting ff d8 (the committed 301-byte JPEG's own bytes); the
        Flate gradient stays not_requested (the same fixture decodes in
        pixels mode — pinned both ways, so the filter cannot silently
        become a decoder)."""
        from tors_documents import page_images

        entry = page_images(data=generate_pdf_layout_dct(), decode="container")[0].images[0]
        assert entry.data.kind == "container"
        assert entry.data.container == "jpeg"
        assert entry.data.bytes[:2] == b"\xff\xd8"
        assert len(entry.data.bytes) == 301

        filtered = page_images(
            data=generate_pdf_layout_gradient(), decode="container"
        )[0].images[0]
        assert filtered.data.kind == "not_requested"
        assert filtered.data.bytes is None
        assert filtered.filters == ["FlateDecode"]
        decoded = page_images(
            data=generate_pdf_layout_gradient(), decode="pixels"
        )[0].images[0]
        assert decoded.data.kind == "raw"

    def test_container_mode_never_parses_the_jpeg(self) -> None:
        """The R19 pin: a 1-byte garbage /DCTDecode payload still comes
        back as Container{jpeg} — a parsed JPEG would error; the
        passthrough never parses."""
        from tors_documents import page_images

        entry = page_images(data=generate_pdf_layout_dct(garbage=True), decode="pixels")[
            0
        ].images[0]
        assert entry.data.kind == "container"
        assert entry.data.bytes == b"\x00"
        assert entry.data.container == "jpeg"

    def test_the_bare_jpx_container_sniff_and_the_shipped_unsupported(self) -> None:
        """The shipped wheel cannot decode JPX at all (R2, feature-gated):
        the bare-/JPXDecode stream's container is the only JPX content the
        surface can ever serve — 'jp2' for the signature box, 'j2k_codestream'
        for the SOC marker, the typed 'decode' error for neither; in
        pixels mode the engine's own classification rides (typed, never
        silent — the shipped wheel's feature-naming string verbatim)."""
        from tors_documents import page_images

        jp2 = page_images(data=generate_pdf_layout_jpx("jp2"), decode="container")[0].images[0]
        assert jp2.data.kind == "container"
        assert jp2.data.container == "jp2"
        assert jp2.data.bytes[:12] == JP2_SIGNATURE_BOX

        soc = page_images(data=generate_pdf_layout_jpx("soc"), decode="container")[0].images[0]
        assert soc.data.kind == "container"
        assert soc.data.container == "j2k_codestream"

        junk = page_images(data=generate_pdf_layout_jpx("junk"), decode="container")[0].images[0]
        assert junk.data.kind == "error"
        assert junk.data.error_kind == "decode"
        assert "neither a JP2 file" in junk.data.message

        pixels = page_images(data=generate_pdf_layout_jpx("jp2"), decode="pixels")[0].images[0]
        assert pixels.data.kind == "error"
        assert pixels.data.error_kind == "unsupported"
        assert "rebuild with the `jpeg2000` feature to decode" in pixels.data.message

    def test_the_encrypted_dct_container_is_decrypted(self) -> None:
        """The R1 pin against the built wheel: the encrypted PDF's DCT
        container comes back DECRYPTED (ff d8 — the JPEG's own bytes);
        the raw stream bytes are ciphertext and are never served."""
        from tors_documents import page_images

        entry = page_images(
            data=generate_pdf_encrypted_dct(), password="user", decode="container"
        )[0].images[0]
        assert entry.data.kind == "container"
        assert entry.data.container == "jpeg"
        assert entry.data.bytes[:2] == b"\xff\xd8"
        assert len(entry.data.bytes) == 301

    def test_the_encrypted_jpx_container_is_refused_naming_the_cause(self) -> None:
        """The F1 pin against the built wheel: an encrypted bare-/JPXDecode
        image's container would be ciphertext — the typed 'unsupported'
        refusal carries the engine's feature-naming string verbatim AND
        names the encrypted-document cause."""
        from tors_documents import page_images

        entry = page_images(
            data=generate_pdf_encrypted_jpx(), password="user", decode="container"
        )[0].images[0]
        assert entry.data.kind == "error"
        assert entry.data.error_kind == "unsupported"
        assert "rebuild with the `jpeg2000` feature to decode" in entry.data.message
        assert "encrypted" in entry.data.message
        assert entry.data.bytes is None

    def test_a_decode_failure_is_a_typed_entry_with_siblings_intact(self) -> None:
        """The truncated FlateDecode stream: a typed 'decode' entry with
        every handle field intact, the sibling intact, the paint_order
        sequence complete."""
        from tors_documents import page_images

        page = page_images(data=generate_pdf_layout_broken_image(), decode="pixels")[0]
        assert [entry.paint_order for entry in page.images] == [0, 1]
        assert page.images[0].data.kind == "raw"
        failed = page.images[1]
        assert failed.data.kind == "error"
        assert failed.data.error_kind == "decode"
        assert failed.data.message
        assert (failed.width_px, failed.height_px) == (2, 2)
        assert failed.filters == ["FlateDecode"]

    def test_the_caps_refuse_before_the_labour(self) -> None:
        """The 1.2 GB estimate fixture: the typed 'size_cap' entry
        (scope 'image', limit 256 MiB, needed 1.2 GB) BEFORE the decode
        — the corrupt deflate body is the discriminator (a labouring
        engine would answer 'decode'); the override lifts the per-image
        cap; the 100 MP DCT's small container is SERVED."""
        from tors_documents import page_images

        entry = page_images(data=generate_pdf_layout_huge_image(), decode="pixels")[0].images[0]
        assert entry.data.kind == "error"
        assert entry.data.error_kind == "size_cap"
        assert entry.data.scope == "image"
        assert entry.data.limit_bytes == 256 * 1024 * 1024
        assert entry.data.needed_bytes == 20_000 * 20_000 * 3
        assert (
            entry.data.limit_bytes < entry.data.needed_bytes
        ), "the refusal must be the arithmetic's, before the labour"

        # the 100 MP DCT: the estimate is the CONTAINER's own size
        giant_dct = generate_pdf_layout_dct()
        served = page_images(data=giant_dct, decode="pixels")[0].images[0]
        assert served.data.kind == "container", served.data.error_kind

    def test_a_degenerate_frame_gates_the_bbox_never_the_bytes(self) -> None:
        """Degenerate MediaBox frame-gate invariant: when ``geometry`` is
        ``None``, ``bbox`` is gated to ``None`` across all surfaces (never
        mapped through a zero-extent frame), while image bytes remain
        enumerated independently of the page frame."""
        from documents import generate_pdf_layout_zero_mediabox

        data = generate_pdf_layout_zero_mediabox()
        # geometry: None on both
        assert page_geometry(data=data) == [None]
        layout = page_layout(data=data)[0]
        assert layout.geometry is None
        images = page_images(data=data, decode="pixels")[0]
        assert images.geometry is None
        chars = page_text_chars(data=data)[0]
        assert chars.geometry is None
        assert chars.chars == []
        # the image: enumerated with bytes, box None
        (entry,) = images.images
        assert entry.bbox is None, entry.bbox
        assert entry.data.kind == "raw"
        assert len(entry.data.pixels) == 3
        # page_layout's own walk answers empty on a degenerate page
        # (every layout surface serves nothing when geometry is None)
        assert layout.images == []

    def test_the_caps_bind_on_actual_bytes_not_the_estimate(self) -> None:
        """The Flate→DCT under-estimate (measured: 3,898 stored bytes →
        4,000,000 container bytes — the engine applies the filters
        innermost-first, so the container is the INFLATED stream while
        the estimate reads the STORED bytes): max_image_bytes=1_000_000
        SERVED the 4 MB container pre-fix. The estimate is advisory; the
        ACTUAL check refuses the result before it enters the payload —
        per-image here, scope 'image', needed the real bytes."""
        from documents import generate_pdf_layout_flate_dct

        entry = page_images(
            data=generate_pdf_layout_flate_dct(), decode="container", max_image_bytes=1_000_000
        )[0].images[0]
        assert entry.data.kind == "error"
        assert entry.data.error_kind == "size_cap"
        assert entry.data.scope == "image"
        assert entry.data.limit_bytes == 1_000_000
        assert entry.data.needed_bytes == 4_000_000
        assert "actual" in entry.data.message, entry.data.message

    # The call budget's own end-to-end pin is the subprocess cell
    # (test_documents_hardening.py::test_the_cumulative_image_budget_refuses_on_actuals):
    # an honest refusal needs the payload to HOLD over-budget actuals
    # (three 200 MB inflations from one ~584 KB PDF), and that is subprocess
    # work by the engines suite's convention (tests/test_documents_engines.py).
    # The refusal arithmetic is pinned Rust-side
    # (images_the_call_budget_refuses_on_actuals).

    def test_the_ccitt_payload_carries_all_seven_params(self) -> None:
        """The packed codestream verbatim (in == out, measured), and the
        seven /DecodeParms fields — without them the consumer could not
        decode the payload at all."""
        from tors_documents import page_images

        entry = page_images(data=generate_pdf_layout_ccitt(), decode="pixels")[0].images[0]
        assert entry.data.kind == "raw"
        assert entry.filters == ["CCITTFaxDecode"]
        assert entry.data.pixels == bytes(range(9))
        assert (entry.data.components, entry.data.bpc) == (1, 1)
        assert entry.data.samples_are_raw is True
        ccitt = entry.data.ccitt
        assert ccitt is not None
        k, columns, rows, black_is_1, end_of_line, encoded_byte_align, end_of_block = ccitt
        assert (k, columns, rows) == (-1, 8, 8)
        assert (black_is_1, end_of_line, encoded_byte_align, end_of_block) == (
            False,
            False,
            False,
            True,
        )

    def test_the_indexed_payload_and_the_missing_colorspace_flag(self) -> None:
        """Indexed: the buffer is the EXPANDED palette RGB (192 bytes,
        samples_are_raw False, the payload's own components/bpc) while the
        entry's dictionary bpc stays 8 (R22) and indexed_base names the
        base. The missing /ColorSpace: the DeviceRGB default flagged
        (color_space_declared False) with the typed decode failure."""
        from tors_documents import page_images

        entry = page_images(data=generate_pdf_layout_indexed(), decode="pixels")[0].images[0]
        assert (entry.color_space, entry.indexed_base) == ("Indexed", "DeviceRGB")
        assert entry.bits_per_component == 8
        assert entry.data.kind == "raw"
        assert len(entry.data.pixels) == 192
        assert (entry.data.components, entry.data.bpc) == (3, 8)
        assert entry.data.samples_are_raw is False

        missing = page_images(
            data=generate_pdf_layout_missing_colorspace(), decode="pixels"
        )[0].images[0]
        assert (missing.color_space, missing.color_space_declared) == ("DeviceRGB", False)
        assert missing.data.kind == "error"
        assert missing.data.error_kind == "decode"

    def test_the_identity_pairs_with_page_layout_and_the_empty_laws(self) -> None:
        """The (page_index, paint_order) identity pairs with page_layout's
        images elementwise; the office row carries images: [] with format
        provenance; the content-failure page is images: [] with the
        geometry intact; the refusals are page_layout's byte-pinned
        strings; the encrypted door fails closed."""
        from tors_documents import page_images, page_layout

        data = generate_pdf_layout_image()
        images = page_images(data=data)[0]
        layout = page_layout(data=data)[0]
        assert [entry.paint_order for entry in images.images] == [
            handle.paint_order for handle in layout.images
        ]
        assert images.images[0].bbox == layout.images[0].bbox

        office = page_images(data=generate_docx_pgsz())
        assert len(office) == 1
        assert office[0].images == []
        assert office[0].format == "docx"

        broken = page_images(data=generate_pdf_layout_broken_flate())[0]
        assert broken.images == []
        assert broken.geometry is not None

        with pytest.raises(ValueError, match="pages= selected no pages"):
            page_images(data=generate_pdf_layout_baseline(), pages=[])
        with pytest.raises(ValueError, match="out of range"):
            page_images(data=generate_pdf_layout_baseline(), pages=[9])
        with pytest.raises(ValueError, match="encrypted and requires a password"):
            page_images(data=encrypted_pdf())
        with pytest.raises(ValueError, match="(?i)decode must be one of"):
            page_images(data=generate_pdf_layout_image(), decode="junk")
        with pytest.raises(TypeError, match="(?i)decode must be one of"):
            page_images(data=generate_pdf_layout_image(), decode=1)

    def test_the_pages_shape_refusal_precedes_the_encrypted_door(self) -> None:
        """Two-tier refusal precedence at the binding: binding-level shape
        refusals (``pages=[]``, negatives, non-index types) run before the
        encrypted-PDF door, whereas core range validation (out-of-range page
        indices) runs after the door."""
        locked = encrypted_pdf()
        with pytest.raises(ValueError, match="pages= selected no pages"):
            page_images(data=locked, pages=[])
        with pytest.raises(ValueError, match="pages= selected no pages"):
            page_layout(data=locked, pages=[])
        with pytest.raises(ValueError, match="pages= selected no pages"):
            page_tables(data=locked, pages=[])
        with pytest.raises(ValueError, match="pages= selected no pages"):
            page_text_chars(data=locked, pages=[])
        # the RANGE refusal is the core's, junior to the door: locked +
        # out-of-range answers the encryption refusal
        with pytest.raises(ValueError, match="encrypted"):
            page_images(data=locked, pages=[9])

    def test_two_parses_agree_by_value_and_distinct_leaves_compare_unequal(self) -> None:
        """The page/image classes' value semantics: two independent parses
        answer structurally equal entries (distinct objects — no shared
        handle), while leaves that differ in any projected field compare
        unequal (an `==` that answered True unconditionally would pass the
        equality half alone)."""
        from tors_documents import page_images

        first = page_images(data=generate_pdf_layout_gradient(), decode="pixels")[0]
        second = page_images(data=generate_pdf_layout_gradient(), decode="pixels")[0]
        assert first == second
        assert first is not second
        assert first.images == second.images
        assert first.images is not second.images
        assert first.images[0] == second.images[0]
        assert first.images[0] is not second.images[0]
        assert first.images[0].data == second.images[0].data
        assert first.images[0].data is not second.images[0].data

        two = page_images(data=generate_pdf_layout_two_images())[0]
        assert two.images[0] != two.images[1]
        undecoded = page_images(data=generate_pdf_layout_gradient())[0].images[0]
        assert undecoded != first.images[0]
        assert undecoded.data != first.images[0].data
        office = page_images(data=generate_docx_pgsz())[0]
        assert office == page_images(data=generate_docx_pgsz())[0]
        assert office != first

    def test_repeated_reads_answer_equal_fresh_objects(self) -> None:
        """Every getter is a pure function of one extraction: reading twice
        answers structurally equal values in a fresh native object each
        time, and a read never consumes the entry's own state."""
        from tors_documents import page_images

        page = page_images(data=generate_pdf_layout_gradient(), decode="pixels")[0]
        assert page.images == page.images
        assert page.images is not page.images
        assert page.geometry == page.geometry
        entry = page.images[0]
        assert entry.filters == entry.filters
        assert entry.filters is not entry.filters
        assert entry.color_space == entry.color_space
        assert entry.indexed_base == entry.indexed_base
        assert entry.data == entry.data
        assert entry.data is not entry.data
        assert entry.data.pixels == entry.data.pixels
        assert repr(entry) == repr(entry)
        indexed = page_images(data=generate_pdf_layout_indexed(), decode="pixels")[0].images[0]
        assert indexed.indexed_base == "DeviceRGB"
        assert indexed.data == indexed.data

    def test_the_four_arms_copy_exactly_their_own_bytes(self) -> None:
        """Each arm serves its bytes through a fresh Python ``bytes`` object
        (exactly `bytes`, never `bytearray`/`memoryview`, never an alias):
        the container arm exactly the engine's container, the raw arm exactly
        the decoded samples, and the two byte-less arms exactly None."""
        from tors_documents import page_images

        arms = {
            "not_requested": page_images(data=generate_pdf_layout_gradient())[0].images[0].data,
            "container": page_images(data=generate_pdf_layout_dct(), decode="container")[
                0
            ].images[0].data,
            "raw": page_images(data=generate_pdf_layout_gradient(), decode="pixels")[
                0
            ].images[0].data,
            "error": page_images(data=generate_pdf_layout_broken_image(), decode="pixels")[
                0
            ].images[1].data,
        }
        assert {name: data.kind for name, data in arms.items()} == {
            "not_requested": "not_requested",
            "container": "container",
            "raw": "raw",
            "error": "error",
        }
        assert arms["raw"].pixels == generate_pdf_layout_gradient_source()
        assert len(arms["container"].bytes) == 301
        assert arms["container"].bytes[:2] == b"\xff\xd8"
        for arm in ("bytes", "pixels"):
            for name, data in arms.items():
                first = getattr(data, arm)
                second = getattr(data, arm)
                if name != {"bytes": "container", "pixels": "raw"}[arm]:
                    assert first is None and second is None, (name, arm)
                    continue
                assert type(first) is bytes, (name, arm, type(first))
                assert first == second, (name, arm)
                assert first is not second, (
                    f"{name}.{arm} must be a fresh bytes object per access"
                )


class TestPageTextChars:
    """The char-boxes probe's Python pins (§2.6's Python half): the join
    law, the span-constant flags, the 180-page mirror fix, the WMode-1
    fiction, the sub-span arithmetic, and the empty/office laws."""

    def test_the_join_law_and_the_span_constant_flags(self) -> None:
        """For every span: the chars join to the span's text EXACTLY
        (two opens — page_layout's), the flags are span-constant, and
        index_in_span is the code-point order."""
        from tors_documents import page_layout, page_text_chars

        data = generate_pdf_layout_baseline()
        chars = page_text_chars(data=data)[0]
        layout = page_layout(data=data)[0]
        for span_index, span in enumerate(layout.spans):
            mine = [c for c in chars.chars if c.span_index == span_index]
            joined = "".join(c.char for c in mine)
            assert joined == span.text
            for i, c in enumerate(mine):
                assert c.index_in_span == i
                assert (c.x_measured, c.wmode) == (mine[0].x_measured, mine[0].wmode)

    def test_the_measured_arm_starts_the_baseline_and_the_d2_height(self) -> None:
        """The (72, 700) 'Hello' golden: 'H' box x starts at 72.0 ± 0.5,
        every box height == 24.0 (the D2 pin, per char)."""
        from tors_documents import page_text_chars

        page = page_text_chars(data=generate_pdf_layout_baseline())[0]
        hello = page.chars[:5]
        assert [c.char for c in hello] == list("Hello")
        assert abs(hello[0].bbox[0] - 72.0) <= 0.5
        assert all(c.bbox[3] == 24.0 for c in hello)
        assert all(c.x_measured for c in hello)

    def test_pages_selection_projects_the_whole_document(self) -> None:
        """Ascending, unsorted, duplicated, and single-page selections
        return exactly the corresponding whole-document char entries;
        empty and out-of-range selections keep their exact refusals."""
        data = generate_pdf_layout_pages(3)
        whole = page_text_chars(data=data)
        for selection in ([0, 1, 2], [2, 1, 0], [0, 0, 1, 1, 2, 2]):
            assert page_text_chars(data=data, pages=selection) == whole, selection
        assert page_text_chars(data=data, pages=[2]) == [whole[2]]

        with pytest.raises(ValueError) as empty:
            page_text_chars(data=data, pages=[])
        assert str(empty.value) == "pages= selected no pages: pass None for the whole document"
        with pytest.raises(ValueError) as out_of_range:
            page_text_chars(data=data, pages=[3])
        assert (
            str(out_of_range.value)
            == "page index 3 is out of range for a 3-page document (pages= is 0-based)"
        )

    def test_the_180_page_chars_run_right_to_left_with_the_mirror_fix(self) -> None:
        """The R4 pin: on a /Rotate 180 page the char boxes DESCEND in x
        along the run (glyph order right-to-left in the displayed frame),
        'W' — the first char — carries the ink's right edge (pre-fix: ~35
        pt displaced, the 'e' box on the 'W'); the union of the char
        boxes still equals the mapped span box."""
        from tors_documents import page_layout, page_text_chars

        data = generate_pdf_layout_rotated(180)
        # Use a TJ run so the stamp/measure machinery is exercised
        data = generate_pdf_layout(
            b"BT /F1 24 Tf 72 700 Td [(W) -120 (i) -120 (de)] TJ ET", rotate=180
        )
        page = page_text_chars(data=data)[0]
        assert [c.char for c in page.chars] == list("Wide")
        xs = [c.bbox[0] for c in page.chars]
        assert xs[0] > xs[1] > xs[2] > xs[3], xs
        # the union == the mapped span box
        layout = page_layout(data=data)[0]
        union_x = min(c.bbox[0] for c in page.chars)
        union_r = max(c.bbox[0] + c.bbox[2] for c in page.chars)
        span_box = layout.spans[0].bbox
        assert abs(union_x - span_box[0]) <= 0.01
        assert abs(union_r - (span_box[0] + span_box[2])) <= 0.01

    def test_the_wmode1_chars_carry_the_flattened_fiction_flagged(self) -> None:
        """The WMode-1 pin: every char wmode == 1, x_measured False, and
        the boxes are the measured normalized shape — 'A' (276, 700, 24,
        24), 'B' (252, 700, 24, 24) — displaced one advance LEFT, stacked
        along x; the divergence from the true ink column stays pinned."""
        from tors_documents import page_text_chars

        page = page_text_chars(data=generate_pdf_layout_wmode1())[0]
        assert [(c.char, c.wmode, c.x_measured) for c in page.chars] == [
            ("A", 1, False),
            ("B", 1, False),
        ]
        a, b = page.chars
        for char_box, expected in (
            (a.bbox, (276.0, 700.0, 24.0, 24.0)),
            (b.bbox, (252.0, 700.0, 24.0, 24.0)),
        ):
            assert (
                round(char_box[0], 3),
                round(char_box[1], 3),
                round(char_box[2], 3),
                round(char_box[3], 3),
            ) == expected
        # the fiction: no char box contains the true ink column
        # (300, 652, 24, 72)
        for c in page.chars:
            x, y, w, h = c.bbox
            contains = (
                300 >= x - 0.5
                and 652 >= y - 0.5
                and 324 <= x + w + 0.5
                and 724 <= y + h + 0.5
            )
            assert not contains

    def test_the_sub_span_union_and_the_whole_span_box(self) -> None:
        """The sub-span grounding: chars [1:3]'s union is the hand
        computed box; chars [0, len)'s union == the span's mapped box on
        the plain LTR fixture (where they provably coincide)."""
        from tors_documents import page_layout, page_text_chars

        data = generate_pdf_layout_baseline()
        page = page_text_chars(data=data)[0]
        layout = page_layout(data=data)[0]
        hello = page.chars[:5]
        mid = hello[1:3]
        mid_union = (
            min(c.bbox[0] for c in mid),
            min(c.bbox[1] for c in mid),
            max(c.bbox[0] + c.bbox[2] for c in mid),
            max(c.bbox[1] + c.bbox[3] for c in mid),
        )
        assert abs(mid_union[0] - mid[0].bbox[0]) <= 0.01
        assert abs((mid_union[2] - mid_union[0]) - (mid[0].bbox[2] + mid[1].bbox[2])) <= 0.01
        whole = (
            min(c.bbox[0] for c in hello),
            min(c.bbox[1] for c in hello),
            max(c.bbox[0] + c.bbox[2] for c in hello),
            max(c.bbox[1] + c.bbox[3] for c in hello),
        )
        span_box = layout.spans[0].bbox
        assert abs(whole[0] - span_box[0]) <= 0.01
        assert abs(whole[1] - span_box[1]) <= 0.01
        assert abs((whole[2] - whole[0]) - span_box[2]) <= 0.01
        assert abs((whole[3] - whole[1]) - span_box[3]) <= 0.01

    def test_the_empty_and_office_laws(self) -> None:
        """The empty laws: the content-failure page is chars: [] with the
        geometry intact; the office row is chars: [] with format
        provenance; the crop never adds content beyond the span parse."""
        from tors_documents import page_text_chars

        broken = page_text_chars(data=generate_pdf_layout_broken_flate())[0]
        assert broken.chars == []
        assert broken.geometry is not None

        office = page_text_chars(data=generate_docx_pgsz())
        assert len(office) == 1
        assert office[0].chars == []
        assert office[0].format == "docx"

        # the crop-dropped run stays beyond the span parse
        page = page_text_chars(data=generate_pdf_layout_crop())[0]
        assert [c.char for c in page.chars] == list("Inside")


class TestGeometryReadSpine:
    """The anydoc capability probe's opened handle and 64 KiB sniff prefix
    feed the authoritative geometry read exactly once: a file larger than the
    prefix serves under a budget exactly equal to its length (a duplicated
    prefix would overflow that budget), and the path=/data= answers agree."""

    _SNIFF_PREFIX = 64 * 1024

    def _large_html(self) -> bytes:
        filler = b"<p>lorem ipsum dolor sit amet</p>\n"
        data = b"<!doctype html><html><body>" + filler * (self._SNIFF_PREFIX // len(filler) + 1)
        data += b"</body></html>"
        assert len(data) > self._SNIFF_PREFIX
        return data

    @pytest.mark.parametrize(
        "call",
        [page_tables, page_images, page_text_chars],
        ids=["page_tables", "page_images", "page_text_chars"],
    )
    def test_the_anydoc_handle_feeds_the_read_once(
        self, call: Callable[..., object], tmp_path: Path
    ) -> None:
        data = self._large_html()
        path = tmp_path / "large.html"
        path.write_bytes(data)
        expected = call(data=data, backend="anydoc")
        assert call(str(path), backend="anydoc") == expected
        assert call(str(path), backend="anydoc", max_bytes=len(data)) == expected

    @pytest.mark.parametrize(
        "call",
        [page_tables, page_images, page_text_chars],
        ids=["page_tables", "page_images", "page_text_chars"],
    )
    def test_zero_budget_on_a_retained_input_defers_to_the_core(
        self, call: Callable[..., object], tmp_path: Path
    ) -> None:
        """The content phase has already read the sniff prefix when max_bytes=0
        reaches the read; the core still owns the sequenced positive-value error."""
        path = tmp_path / "zero"
        path.write_bytes(b"<!doctype html><html><body><p>zero</p></body></html>")

        with pytest.raises(ValueError, match="max_bytes must be positive"):
            call(str(path), backend="anydoc", max_bytes=0)

    @pytest.mark.parametrize(
        "call",
        [page_tables, page_images, page_text_chars],
        ids=["page_tables", "page_images", "page_text_chars"],
    )
    def test_content_capability_refusal_precedes_option_errors(
        self, call: Callable[..., object], tmp_path: Path
    ) -> None:
        """A readable PDF resolves to a refused anydoc row before max_bytes=
        is parsed, so a malformed option cannot mask the capability error."""
        path = tmp_path / "refused"
        path.write_bytes(b"%PDF-1.4\n" + b"0" * 64)

        with pytest.raises(ValueError, match="cannot serve the declared page-box geometry"):
            call(str(path), backend="anydoc", max_bytes="nope")

    @pytest.mark.parametrize(
        "call",
        [page_tables, page_images, page_text_chars],
        ids=["page_tables", "page_images", "page_text_chars"],
    )
    def test_content_io_failure_defers_to_option_errors(
        self, call: Callable[..., object], tmp_path: Path
    ) -> None:
        """A missing input cannot resolve a capability, so option parsing runs
        before the authoritative read raises its FileNotFoundError."""
        path = tmp_path / "missing.html"

        with pytest.raises(TypeError, match="max_bytes must be an int"):
            call(str(path), backend="anydoc", max_bytes="nope")
        with pytest.raises(FileNotFoundError):
            call(str(path), backend="anydoc")

    @pytest.mark.parametrize(
        "call",
        [page_tables, page_images, page_text_chars],
        ids=["page_tables", "page_images", "page_text_chars"],
    )
    def test_a_directory_defers_to_the_pinned_eisdir(
        self, call: Callable[..., object], tmp_path: Path
    ) -> None:
        """The probe's own EISDIR deferral keeps the read's pinned error: a
        directory is opened by the probe, fails its prefix read, and the
        authoritative read raises the same IsADirectoryError a fresh read
        would — the probe never invents a capability answer."""
        with pytest.raises(IsADirectoryError if os.name == "posix" else OSError):
            call(str(tmp_path), backend="anydoc")

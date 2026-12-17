"""The geometry lane's Python surfaces, held apart from the cross-format
matrix: ``page_geometry`` (the page-box probe) and ``page_layout`` (every
box in the page's declared render space).

The two probes share one lane and one refusal spine, so they are held
together: the length law over the fixture corpus, the PDF and raw-layer
goldens, the rotation/crop forward and inverse maps, the reading frame each
cardinal page turn and sideways run selects, the table and stacked-band
reading order, the backend capability table (auto == oxide; anydoc refused
where geometry is obtainable), the join/union laws, the handle-based image
lane, and ``pages=``'s law. Fixtures
and corpus come from tests/documents.py, the matrix constants from
tests/documents_gates.py, and the committed legacy OLE fixtures from
tests/legacy_corpus/. The suite imports the payload surface from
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
    SINGLE_FLOW_KINDS,
    UNIT_COUNTS,
    assert_box_near,
)

from documents import (
    ENGINES_CORPUS,
    encrypted_pdf,
    engine_format_name,
    generate_docx_margins_only,
    generate_docx_pgsz,
    generate_pdf_big,
    generate_pdf_crop,
    generate_pdf_crop_partial,
    generate_pdf_layout,
    generate_pdf_layout_ambiguous_wrapped_table,
    generate_pdf_layout_artifact,
    generate_pdf_layout_artifact_bmc,
    generate_pdf_layout_baseline,
    generate_pdf_layout_bold_mid_line,
    generate_pdf_layout_broken_flate,
    generate_pdf_layout_bullets,
    generate_pdf_layout_columns,
    generate_pdf_layout_corrupt_xobject,
    generate_pdf_layout_count_exceeds_kids,
    generate_pdf_layout_crop,
    generate_pdf_layout_crop_partial_span,
    generate_pdf_layout_dangling_contents,
    generate_pdf_layout_dangling_cropbox,
    generate_pdf_layout_dangling_mediabox,
    generate_pdf_layout_dangling_resources,
    generate_pdf_layout_drawn_image_xobject,
    generate_pdf_layout_grid,
    generate_pdf_layout_image,
    generate_pdf_layout_kerned,
    generate_pdf_layout_margin_stamp_beside_prose,
    generate_pdf_layout_mediabox_dangling_element,
    generate_pdf_layout_mirrored_run,
    generate_pdf_layout_missing_mediabox,
    generate_pdf_layout_non_stream_contents,
    generate_pdf_layout_null_second_page,
    generate_pdf_layout_pages,
    generate_pdf_layout_paragraph_flow,
    generate_pdf_layout_partial_contents_array,
    generate_pdf_layout_prose_and_table,
    generate_pdf_layout_rotated,
    generate_pdf_layout_rotated_label_in_body,
    generate_pdf_layout_rotated_run,
    generate_pdf_layout_sideways_columns,
    generate_pdf_layout_sideways_prose,
    generate_pdf_layout_skewed_run,
    generate_pdf_layout_stacked_tables,
    generate_pdf_layout_table_dominant_page,
    generate_pdf_layout_title_beside_sideways_table,
    generate_pdf_layout_two_images,
    generate_pdf_layout_wide_schedule,
    generate_pdf_layout_wmode1,
    generate_pdf_layout_wrapped_table,
    generate_pdf_layout_wrapped_table_blank_cell,
    generate_pdf_layout_wrapped_table_bottom_aligned,
    generate_pdf_layout_wrapped_table_middle_aligned,
    generate_pdf_layout_wrapped_table_subheader,
    generate_pdf_media_origin,
    generate_pdf_rotate,
    generate_pdf_zero_pages,
    generate_pptx_empty,
    generate_pptx_sldsz,
    generate_xlsx_chart,
    materialize_engine,
    pdf_paragraph_flow_lines,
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
        PageGeometry,
        document_structure,
        page_geometry,
        page_layout,
        page_text_chars,
        pdf_extract,
        pdf_page_count,
        sniff,
        to_markdown,
    )


# --- the page-geometry probe (the geometry lane's contract) -----------------------


class TestPageGeometry:
    """The geometry probe's contract, held over the fixture corpus and
    the dedicated geometry fixtures: the length law (§9 item 10's
    property sweep — PDF lengths == pdf_page_count, office lengths the
    §6 matrix's counts, single-flow exactly one), the entry values (the
    raw-layer and PDF goldens), the backend matrix (auto == oxide;
    anydoc refused where geometry is obtainable, answered [None]
    elsewhere), and the shared source/refusal spine."""

    @pytest.mark.parametrize("kind", sorted(ENGINES_CORPUS), ids=lambda kind: kind)
    def test_lengths_follow_the_matrix_and_the_entry_kinds(
        self, tmp_path: Path, kind: str
    ) -> None:
        """§9 item 10's property test, over the whole fixture corpus: the
        list length is the §6 rule (pdf: the page count; docx: the
        converter's section count; pptx: the slide count; xlsx: the raw
        worksheet count; single-flow: exactly one). PDF pages declare
        their MediaBox, so their entries are Some; no committed office or
        single-flow fixture declares a page size, so theirs are None."""
        path = materialize_engine(tmp_path, kind)
        entries = page_geometry(path)
        assert len(entries) >= 1, "only a zero-unit document may answer []"
        if kind.startswith("pdf"):
            assert len(entries) == pdf_page_count(path), kind
            for entry in entries:
                assert entry is not None, kind
                assert entry.width_pt > 0 and entry.height_pt > 0, kind
                assert entry.rotation == 0, kind
                assert entry.crop is None, kind
        else:
            assert len(entries) == UNIT_COUNTS[kind], kind
            assert all(entry is None for entry in entries), kind

    def test_the_ppsx_alias_serves_cleanly_on_the_geometry_lane(
        self, tmp_path: Path
    ) -> None:
        """The ppsx slideshow container resolves as pptx and serves cleanly on
        the geometry lane, matching the base pptx fixture. Under
        backend='anydoc' the capability refusal still fires."""
        ppsx_path = materialize_engine(tmp_path, "ppsx_rich")
        pptx_path = materialize_engine(tmp_path, "pptx_rich")
        assert page_geometry(ppsx_path) == page_geometry(pptx_path)
        assert len(page_geometry(ppsx_path)) == UNIT_COUNTS["ppsx_rich"]
        with pytest.raises(ValueError, match="cannot serve page geometry for pptx"):
            page_geometry(ppsx_path, backend="anydoc")

    def test_pdf_pages_align_with_the_page_count_probe(self, tmp_path: Path) -> None:
        """The length law's PDF half, explicit: one entry per page of the
        page-count probe, index == page number (the content-id contract
        the full-length surface keeps)."""
        path = materialize_engine(tmp_path, "pdf_mixed")
        entries = page_geometry(path)
        assert len(entries) == pdf_page_count(path) == 2
        for entry in entries:
            assert entry is not None
            assert entry.width_pt > 0 and entry.height_pt > 0

    def test_the_pdf_geometry_goldens(self, tmp_path: Path) -> None:
        """The probe goldens, through the Python surface: rotation 0 is
        the identity (612×792 verbatim — and the crop corners come back
        y-up, never mirrored); the crop-subset fixture reads 400×600 with
        crop Some((100, 100, 500, 700)); a /Rotate 90 page swaps the
        render extent (792×612); a non-right-angle /Rotate reports 0 in
        the unrotated frame; the zero-page document is the one [] answer."""
        data = generate_pdf_crop()
        (entry,) = page_geometry(data=data)
        assert (entry.width_pt, entry.height_pt) == (400.0, 600.0)
        assert entry.rotation == 0
        assert entry.crop == (100.0, 100.0, 500.0, 700.0)  # y-up, no flip

        (rotated,) = page_geometry(data=generate_pdf_rotate(90))
        assert (rotated.width_pt, rotated.height_pt) == (792.0, 612.0)
        assert rotated.rotation == 90
        (upside_down,) = page_geometry(data=generate_pdf_rotate(180))
        assert (upside_down.width_pt, upside_down.height_pt) == (612.0, 792.0)

        (askew,) = page_geometry(data=generate_pdf_rotate(45))
        assert (askew.width_pt, askew.height_pt) == (612.0, 792.0)
        assert askew.rotation == 0  # a non-right-angle /Rotate reports 0

        (origin,) = page_geometry(data=generate_pdf_media_origin())
        assert (origin.width_pt, origin.height_pt) == (400.0, 600.0)
        assert origin.crop == (100.0, 100.0, 500.0, 700.0)  # corners, not extents

        assert page_geometry(data=generate_pdf_zero_pages()) == []

    def test_the_partial_overlap_crop_is_the_intersection(self) -> None:
        """Partial-overlap crop golden: a CropBox hanging off the MediaBox's
        edge ([300 300 800 900] on [0 0 612 792]) crops to the intersection —
        the engine only exposes the intersection, so the entry is its extent
        (312×492) and its normalized corners as the crop provenance, never
        the declared box's own 500×600. The crop wording ("the declared
        CropBox reduced to the MediaBox — the effective crop") is this
        fixture's shape."""
        (entry,) = page_geometry(data=generate_pdf_crop_partial())
        assert (entry.width_pt, entry.height_pt) == (312.0, 492.0)
        assert entry.rotation == 0
        assert entry.crop == (300.0, 300.0, 612.0, 792.0)

    def test_docx_geometry_reads_the_raw_layer(self) -> None:
        """§9 item 8: a pgSz-bearing section is Some(612.0, 792.0) exact
        (twips ÷ 20); a margins-only section is None — the raw-layer
        amendment's own pinning test, which FAILS under the to_ir() path
        that fabricates Letter for it; a `<w:pgSz>` without attributes
        reports the engine's Letter default (the named engine
        limitation); office entries always carry rotation 0 and no crop."""
        (sized,) = page_geometry(data=generate_docx_pgsz())
        assert isinstance(sized, PageGeometry)
        assert (sized.width_pt, sized.height_pt) == (612.0, 792.0)
        assert sized.rotation == 0 and sized.crop is None
        assert page_geometry(data=generate_docx_margins_only()) == [None]
        # the attribute-less pgSz: the engine's Letter default, documented
        import io
        import zipfile

        with zipfile.ZipFile(io.BytesIO(generate_docx_pgsz())) as src:
            entries = [(i.filename, src.read(i.filename)) for i in src.infolist()]
        stripped = [
            (
                name,
                data.replace(b' w:w="12240" w:h="15840"', b"")
                if name == "word/document.xml"
                else data,
            )
            for name, data in entries
        ]
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in stripped:
                archive.writestr(name, data)
        (bare,) = page_geometry(data=buffer.getvalue())
        assert (bare.width_pt, bare.height_pt) == (612.0, 792.0)

    def test_pptx_geometry_is_the_raw_emu_layer(self) -> None:
        """§9 item 8's PPTX pins: a declared sldSz (12192000×6858000 EMU)
        is Some(960.0, 540.0) exactly (EMU ÷ 12700.0 in float), one entry
        per slide; an undeclared deck is None everywhere (the corpus's
        rich pptx); the 0-slide deck is the other [] answer."""
        entries = page_geometry(data=generate_pptx_sldsz())
        assert len(entries) == 2
        for entry in entries:
            assert entry is not None
            assert (entry.width_pt, entry.height_pt) == (960.0, 540.0)
            assert entry.rotation == 0 and entry.crop is None
        assert page_geometry(data=generate_pptx_empty()) == []

    def test_xlsx_geometry_is_none_at_the_raw_worksheet_count(self) -> None:
        """§9 item 8/10's XLSX doctrine pin: a workbook whose chart text
        gives the IR a "Charts" section (so the converter's section count
        is 2) still answers ONE entry — the raw worksheet count — and
        None (a pageSetup-bearing sheet would be None anyway: the
        worksheet is an unbounded grid, not a page)."""
        entries = page_geometry(data=generate_xlsx_chart())
        assert entries == [None]
        # the witness that the IR count really did run to two: the chart
        # text surfaces on the oxide conversion lane
        _, markdown = to_markdown(data=generate_xlsx_chart(), backend="oxide")
        assert "Units per quarter" in markdown

    def test_a_chartsheet_is_not_a_geometry_unit(self) -> None:
        """Chartsheets are not geometry units: geometry surfaces
        (``page_geometry``, ``page_layout``, and office-lane siblings) count
        only worksheets — matching ``document_structure``'s filter rather
        than raw worksheet+chartsheet/dialog counts — so both surfaces agree
        on the same workbook."""
        from documents import generate_xlsx_structure

        geometry = page_geometry(data=generate_xlsx_structure())
        layout = page_layout(data=generate_xlsx_structure())
        structure = document_structure(data=generate_xlsx_structure())
        # 3 worksheets + 1 chartsheet: the geometry unit count is 3
        assert len(geometry) == 3
        assert all(entry is not None and entry.geometry is None for entry in layout)
        assert len(layout) == 3
        # ...and the structure surface's served-sheet list agrees
        assert len(structure.payload.sheets) == 3
        assert structure.payload.chartsheets == ["ChartTab"]
        assert len(structure.payload.sheets) == len(geometry), (
            "the surfaces must count the same units: worksheets, never "
            "chartsheets"
        )

    def test_the_legacy_trio_fixtures_answer_all_none_at_the_ir_count(
        self,
    ) -> None:
        """§4's legacy row, end to end on real OLE bytes (the committed
        soffice-generated fixtures under tests/legacy_corpus/ — no
        in-test builder can fake a [MS-CFB] container; see that
        directory's README for provenance): t.doc → [None] (the one
        document section), book3.xls → [None, None, None] (one IR section
        per worksheet), deck3.ppt → [None, None, None] (one per slide).
        The xls fixture also guards against requiring the xlsx raw layer on
        legacy Excel workbooks (which must return ``[None, None, None]``
        rather than raising on missing xlsx raw-layer metadata)."""
        fixtures = Path(__file__).resolve().parent / "legacy_corpus"
        expected = {
            "t.doc": [None],
            "book3.xls": [None, None, None],
            "deck3.ppt": [None, None, None],
        }
        for name, want in expected.items():
            entries = page_geometry(str(fixtures / name))
            assert entries == want, name
        # and the container decision rides the bytes, not the name: the
        # same workbook named .xlsx still routes the legacy parser
        # (all-None at three), with the container's own name reported
        assert page_geometry(str(fixtures / "book3.xls"), format="xlsx") == [
            None,
            None,
            None,
        ]
        assert sniff((fixtures / "book3.xls").read_bytes()) == "xls"

    def test_single_flow_formats_answer_one_none_on_every_backend(
        self, tmp_path: Path
    ) -> None:
        """§9 item 9: the no-geometry row is the backend-independent
        [None] — one entry, unit = whole document, for auto, oxide, AND
        anydoc (no refusal: nothing runs, nothing is fallen back) — the
        same by content-marker sniff and by explicit format= name."""
        for kind in SINGLE_FLOW_KINDS:
            path = materialize_engine(tmp_path, kind)
            name = engine_format_name(kind)
            for backend in ("auto", "oxide", "anydoc"):
                entries = page_geometry(path, backend=backend)
                assert entries == [None], f"{kind} x {backend}"
            assert page_geometry(path, format=name) == [None], kind
            assert page_geometry(data=ENGINES_CORPUS[kind], backend="oxide") == [None], kind

    def test_auto_and_oxide_are_the_same_lane_compared_as_pyclasses(
        self, tmp_path: Path
    ) -> None:
        """auto == oxide on this surface for every format — a documented
        divergence from Backend.AUTO's conversion contract — and the
        equality is the native pyclass's structural __eq__ (list ==
        compares entries with ==)."""
        for kind in ("pdf_two_page", "docx_rich", "pptx_rich", "xlsx"):
            path = materialize_engine(tmp_path, kind)
            assert page_geometry(path) == page_geometry(path, backend="oxide"), kind
            assert page_geometry(path, backend="auto") == page_geometry(
                path, backend="auto"
            ), kind
        # __eq__ is structural: a different document's geometry differs
        crop, plain = (
            page_geometry(data=generate_pdf_crop())[0],
            page_geometry(data=generate_pdf_rotate(0))[0],
        )
        assert crop is not None and plain is not None
        assert crop != plain
        assert crop == page_geometry(data=generate_pdf_crop())[0]

    def test_anydoc_refusals_are_format_aware_and_pinned(self, tmp_path: Path) -> None:
        """The capability refusal: on a PDF it is the historical PDF
        doctrine text with this probe's capability named; on an office
        format it is the second message, byte-pinned per the spec. The
        refusal precedes the encrypted door (a locked PDF under anydoc
        surfaces the refusal), precedes the password-kind refusal, and
        never fires on the no-geometry row (the test above)."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        with pytest.raises(ValueError) as raised:
            page_geometry(path, backend="anydoc")
        pdf_message = str(raised.value)
        assert 'backend "anydoc" cannot serve the declared page-box geometry' in pdf_message
        assert 'to_markdown/to_text with backend="anydoc"' in pdf_message
        assert "backend='auto' or 'oxide'" in pdf_message

        office_path = materialize_engine(tmp_path, "docx_rich")
        with pytest.raises(ValueError) as raised:
            page_geometry(office_path, backend="anydoc")
        assert str(raised.value) == (
            'backend "anydoc" cannot serve page geometry for docx: anydoc has no '
            "geometry surface; use backend='auto' or 'oxide' here"
        )
        # the refusal names the CONTAINER the bytes are (resolved_name's
        # one container-aware case): a legacy OLE workbook under anydoc
        # says xls, never the Excel kind's default xlsx spelling
        ole_workbook = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 4096
        with pytest.raises(
            ValueError,
            match=r'cannot serve page geometry for xls',
        ):
            page_geometry(data=ole_workbook, format="xlsx", backend="anydoc")
        # the refusal precedes the door: an encrypted PDF under anydoc
        locked = encrypted_pdf()
        with pytest.raises(ValueError, match="cannot serve the declared page-box geometry"):
            page_geometry(data=locked, backend="anydoc")
        # ...and precedes the password-kind refusal
        with pytest.raises(ValueError, match="cannot serve page geometry for docx"):
            page_geometry(office_path, backend="anydoc", password="torque")

    def test_password_on_a_non_pdf_format_is_refused(self, tmp_path: Path) -> None:
        """A password on a non-PDF is refused on this surface too (never a
        silently-ignored argument), naming the parameter and the format —
        on the office row and the no-geometry row alike."""
        office_path = materialize_engine(tmp_path, "docx_rich")
        with pytest.raises(
            ValueError, match=r'password= applies to PDF documents only, not "docx"'
        ):
            page_geometry(office_path, password="torque")
        csv_path = materialize_engine(tmp_path, "csv_rich")
        with pytest.raises(
            ValueError, match=r'password= applies to PDF documents only, not "csv"'
        ):
            page_geometry(csv_path, password="torque")

    def test_encrypted_pdfs_fail_closed_and_owner_passwords_read(
        self,
    ) -> None:
        """§9 item 6 on the geometry probe: a locked PDF is a fail-closed
        ValueError (never empty output, never a partial list); the right
        password unlocks (the page's geometry comes through); a wrong one
        is its own error."""
        locked = encrypted_pdf()
        with pytest.raises(ValueError, match="encrypted and requires a password"):
            page_geometry(data=locked)
        with pytest.raises(ValueError, match="did not unlock"):
            page_geometry(data=locked, password="not-the-password")
        # the layout probe's door, the same pin (the fail-closed-without-
        # password half is the PDF-surface suite's entry sweep)
        with pytest.raises(ValueError, match="did not unlock"):
            page_layout(data=locked, password="not-the-password")
        unlocked = page_geometry(data=locked, password="torque")
        assert len(unlocked) == 1
        assert unlocked[0] is not None
        assert unlocked[0].width_pt > 0 and unlocked[0].height_pt > 0

    def test_an_encrypted_ooxml_container_is_a_typed_refusal_never_none(
        self,
    ) -> None:
        """§9 item 6's office half: an encrypted OOXML package is a CFB
        container — through the geometry lane it is a typed ValueError
        naming the encryption, never None, never [], never a password
        prompt; and a mis-sniff as the legacy xls (the OLE magic's own
        resolution) fails the same typed way."""
        ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 128
        with pytest.raises(ValueError, match="(?i)encrypted"):
            page_geometry(data=ole, format="docx")
        with pytest.raises(ValueError):
            page_geometry(data=ole, format="xlsx")  # the mis-sniff: legacy parse, typed failure

    def test_the_argument_contracts_match_the_family(self, tmp_path: Path) -> None:
        """The shared spine's refusals: a missing file is an OSError, a
        garbage document a ValueError, a bad backend name a ValueError
        naming backend — on the geometry probe as on the conversion pair."""
        with pytest.raises(OSError):
            page_geometry(str(tmp_path / "nope.pdf"))
        with pytest.raises(ValueError):
            page_geometry(data=b"not a document at all")
        with pytest.raises(ValueError, match="(?i)backend"):
            page_geometry(
                materialize_engine(tmp_path, "pdf_two_page"), backend="turbo"
            )
        with pytest.raises(TypeError, match="(?i)backend"):
            page_geometry(data=b"junk", backend=123)

    def test_format_and_data_parity_follow_the_matrix(self, tmp_path: Path) -> None:
        """The format=/data= parity: for every matrix row, the data= call
        (resolved by sniff, or by format= where the bytes are
        signature-less) answers byte-identically to the path= call, and
        an explicit format= never changes the answer."""
        for kind in sorted(ENGINES_CORPUS):
            path = materialize_engine(tmp_path, kind)
            data = Path(path).read_bytes()
            name = engine_format_name(kind)
            by_path = page_geometry(path)
            assert page_geometry(data=data) == by_path, kind
            assert page_geometry(data=data, format=name) == by_path, kind

    def test_max_bytes_binds_on_the_geometry_lane_too(self, tmp_path: Path) -> None:
        """§9 item 11: zero is refused as nonsense; an explicit budget
        binds pre-read (path and data, the same ceiling ValueError); and
        None keeps the 32 MiB default as the OFFICE leg's post-read check
        — a 33 MiB docx refuses by default, converts with a raised
        budget — while the pdf lane stays unmolested by it."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        data = Path(path).read_bytes()
        with pytest.raises(ValueError, match="(?i)positive"):
            page_geometry(data=data, max_bytes=0)
        for source in ({"path": path}, {"data": data}):
            with pytest.raises(ValueError, match="ceiling") as raised:
                page_geometry(**source, max_bytes=1)
            assert "max_bytes" in str(raised.value)
        assert page_geometry(path, max_bytes=len(data)) == page_geometry(path)

        # the office leg's default ceiling: a >32 MiB docx refuses under
        # None (post-read, the office_oxide lane named) and converts with
        # a raised budget. The fat part is STORED (no compression): the
        # ceiling keys on the input bytes, and a deflated filler would
        # shrink the fixture far under it.
        import io
        import zipfile

        with zipfile.ZipFile(io.BytesIO(ENGINES_CORPUS["docx_rich"])) as src:
            entries = [(i.filename, src.read(i.filename)) for i in src.infolist()]
        filler = b"<w:p><w:r><w:t>geometry filler paragraph</w:t></w:r></w:p>" * 700_000
        fattened = [
            (
                name,
                data.replace(b"</w:body>", filler + b"</w:body>")
                if name == "word/document.xml"
                else data,
            )
            for name, data in entries
        ]
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            for name, part in fattened:
                archive.writestr(name, part)
        fat = buffer.getvalue()
        assert len(fat) > 32 * 1024 * 1024
        fat_path = tmp_path / "fat_geometry.docx"
        fat_path.write_bytes(fat)
        # path= under None: the shared source spine meters the office lane
        # during the read (the docx conversion lane's 32 MiB), so the
        # refusal is the read-phase one
        with pytest.raises(ValueError, match="default read ceiling") as raised:
            page_geometry(str(fat_path))
        # data= under None: the resident bytes cannot grow, so the read
        # passes and the CORE's post-read office-leg default fires — the
        # office_oxide lane named by name
        with pytest.raises(ValueError, match="input ceiling") as raised:
            page_geometry(data=fat)
        assert "office_oxide" in str(raised.value)

    def test_the_read_ceiling_keys_on_the_geometry_table_not_the_conversion_table(
        self, tmp_path: Path
    ) -> None:
        """§6's ceiling law on this surface: only the office row meters
        at the 32 MiB default. A 40 MiB HTML is answered [None] on both
        ``path=`` and ``data=`` (no engine runs on HTML here, so the
        conversion table's ceiling must not refuse ``path=``), and a
        34 MiB PDF under backend='anydoc' surfaces the capability refusal
        rather than a ceiling refusal — refused before the read, matching
        the sibling PDF queries."""
        fat_html = (
            b"<!DOCTYPE html><html><body><p>x</p>"
            + b" " * (40 * 1024 * 1024)
            + b"</body></html>"
        )
        html_path = tmp_path / "big.html"
        html_path.write_bytes(fat_html)
        # path/data parity on the no-geometry row, with and without format=
        assert page_geometry(str(html_path)) == [None]
        assert page_geometry(data=fat_html) == [None]
        assert page_geometry(str(html_path), format="html") == [None]
        assert page_geometry(data=fat_html, format="html") == [None]
        # and the row answers [None] for anydoc too — refused nowhere
        assert page_geometry(str(html_path), backend="anydoc") == [None]

        fat_pdf = generate_pdf_big(410_000)  # ≈ 33.6 MB > the 32 MiB default
        assert len(fat_pdf) > 32 * 1024 * 1024
        pdf_path = tmp_path / "big_geometry.pdf"
        pdf_path.write_bytes(fat_pdf)
        for source in ({"path": str(pdf_path)}, {"data": fat_pdf}):
            with pytest.raises(ValueError) as raised:
                page_geometry(**source, backend="anydoc")
            assert "cannot serve the declared page-box geometry" in str(raised.value)
            assert "read ceiling" not in str(raised.value)
        # the pdf row's own read is unmetered on this surface: the same
        # file answers under the default budget
        assert len(page_geometry(str(pdf_path))) == 1

    def test_a_late_zip_container_overrides_a_misleading_anydoc_suffix(
        self, tmp_path: Path
    ) -> None:
        """A ZIP directory beyond the probe prefix can still displace the suffix.

        ODT is a no-geometry row, so an anydoc call must answer it rather than
        refusing the PDF row merely because the misleading filename ends in
        `.pdf`.
        """
        import io
        import zipfile

        path = tmp_path / "document.pdf"
        with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
            with zipfile.ZipFile(io.BytesIO(ENGINES_CORPUS["odt_rich"])) as original:
                for item in original.infolist():
                    archive.writestr(item, original.read(item.filename))
            archive.writestr("padding.bin", b"x" * (128 * 1024))

        assert page_geometry(str(path), backend="anydoc") == [None]
        layout = page_layout(str(path), backend="anydoc")
        assert len(layout) == 1
        assert layout[0].format == "odt"
        assert layout[0].geometry is None
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            page_geometry(str(path), backend="anydoc", max_bytes=0)

    def test_the_anydoc_handle_feeds_the_geometry_read_once(
        self, tmp_path: Path
    ) -> None:
        """A file larger than the 64 KiB sniff prefix serves under a budget
        exactly equal to its length: the probe's prefix and the read are one
        open, so the prefix is never re-read (which would overflow the
        budget) and path=/data= agree."""
        data = (
            b"<!doctype html><html><body>"
            + b"<p>lorem ipsum dolor sit amet</p>\n" * 3000
            + b"</body></html>"
        )
        assert len(data) > 64 * 1024
        path = tmp_path / "large.html"
        path.write_bytes(data)
        for call in (page_geometry, page_layout):
            expected = call(data=data, backend="anydoc")
            assert call(str(path), backend="anydoc") == expected
            assert call(str(path), backend="anydoc", max_bytes=len(data)) == expected

    @pytest.mark.parametrize("call", [page_geometry, page_layout], ids=["geometry", "layout"])
    def test_zero_budget_on_a_retained_input_defers_to_the_core(
        self, call: Callable[..., object], tmp_path: Path
    ) -> None:
        """The content phase has already read the sniff prefix when max_bytes=0
        reaches the read; the core still owns the sequenced positive-value error."""
        path = tmp_path / "zero"
        path.write_bytes(b"<!doctype html><html><body><p>zero</p></body></html>")

        with pytest.raises(ValueError, match="max_bytes must be positive"):
            call(str(path), backend="anydoc", max_bytes=0)

    @pytest.mark.parametrize("call", [page_geometry, page_layout], ids=["geometry", "layout"])
    def test_content_capability_refusal_precedes_option_errors(
        self, call: Callable[..., object], tmp_path: Path
    ) -> None:
        """A readable PDF resolves to a refused anydoc row before max_bytes=
        is parsed, so a malformed option cannot mask the capability error."""
        path = tmp_path / "refused"
        path.write_bytes(b"%PDF-1.4\n" + b"0" * 64)

        with pytest.raises(ValueError, match="cannot serve the declared page-box geometry"):
            call(str(path), backend="anydoc", max_bytes="nope")

    @pytest.mark.parametrize("call", [page_geometry, page_layout], ids=["geometry", "layout"])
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

    @pytest.mark.parametrize("call", [page_geometry, page_layout], ids=["geometry", "layout"])
    def test_directory_defers_to_the_authoritative_read(
        self, call: Callable[..., object], tmp_path: Path
    ) -> None:
        """A directory's failed content read defers to the pinned EISDIR from
        the authoritative read rather than inventing a capability answer."""
        with pytest.raises(IsADirectoryError if os.name == "posix" else OSError):
            call(str(tmp_path), backend="anydoc")

    def test_the_refusal_order_matches_the_locked_precedence(self, tmp_path: Path) -> None:
        """§6's refusal order, pinned on the Python surface (the core test
        only sees the core): resolve/format → capability refusal (name-only
        under the GIL, or resolved off-GIL by the content probe) →
        password-kind refusal → max_bytes → encrypted door. A zero max_bytes
        must not mask the capability refusal (or the password-kind refusal
        behind it), and a resolve failure on garbage precedes everything (a
        capability refusal cannot name a format it has not resolved)."""
        docx = generate_docx_pgsz()
        # the capability refusal precedes the zero-max_bytes refusal...
        with pytest.raises(ValueError, match="cannot serve page geometry for docx"):
            page_geometry(data=docx, backend="anydoc", max_bytes=0)
        # ...and precedes the password-kind refusal that sits between them
        with pytest.raises(ValueError, match="cannot serve page geometry for docx"):
            page_geometry(data=docx, backend="anydoc", max_bytes=0, password="torque")
        # auto backend: capability passes, the password-kind refusal
        # precedes the zero refusal
        with pytest.raises(
            ValueError, match=r'password= applies to PDF documents only, not "docx"'
        ):
            page_geometry(data=docx, max_bytes=0, password="torque")
        # the zero refusal itself, sequenced last of the three — the
        # core's own message, on the data lane and the path lane alike
        # (the binding's parse threads zero through on this surface)
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            page_geometry(data=docx, max_bytes=0)
        zero_path = tmp_path / "zero_budget.docx"
        zero_path.write_bytes(docx)
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            page_geometry(str(zero_path), max_bytes=0)
        # and under anydoc the same path call surfaces the capability
        # refusal, never the zero
        with pytest.raises(ValueError, match="cannot serve page geometry for docx"):
            page_geometry(str(zero_path), backend="anydoc", max_bytes=0)
        # resolve/format precedes the capability refusal: garbage has no
        # format to name, so the resolve error is the answer
        with pytest.raises(ValueError, match="(?i)unrecognized"):
            page_geometry(data=b"garbage", backend="anydoc")
        # ...even when max_bytes is nonsense too: resolve first (§6)
        with pytest.raises(ValueError, match="(?i)unrecognized"):
            page_geometry(data=b"garbage", backend="anydoc", max_bytes=0)
        # the door stays last: an encrypted PDF under a zero budget
        # surfaces the zero refusal, never the encrypted door
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            page_geometry(data=encrypted_pdf(), max_bytes=0)

    @pytest.mark.parametrize(
        "surface", [page_geometry, page_layout], ids=["page_geometry", "page_layout"]
    )
    def test_an_explicit_no_geometry_name_answers_the_data_lane_without_the_bytes(
        self, surface: Callable[..., object], tmp_path: Path
    ) -> None:
        """The no-read door covers ``data=`` as well as ``path=``: an explicit
        no-geometry ``format=`` settles the single-flow row before any engine
        sees the caller's bytes, which is what lets the binding hand the core
        an empty slice instead of a copy. The answer is the ``path=`` answer,
        and the budget gate still runs first."""
        page = b"<!doctype html><html><body>" + b"<p>lorem ipsum</p>" * 20_000 + b"</body></html>"
        assert len(page) > 64 * 1024, "the fixture must exceed the sniff prefix"
        path = tmp_path / "single_flow.html"
        path.write_bytes(page)

        expected = surface(str(path), format="html")
        assert surface(data=page, format="html") == expected
        assert len(expected) == 1, f"the single-flow row must be one unit: {expected!r}"

        # The budget gate precedes the door, so a resident buffer over an
        # explicit budget still refuses rather than answering from nothing.
        with pytest.raises(ValueError, match="ceiling"):
            surface(data=page, format="html", max_bytes=1)

    def test_aio_carries_the_geometry_lane(self, tmp_path: Path) -> None:
        """The awaitable spellings (both aio modules) wrap the typed
        wrapper: the same entries, the same refusals, the same budget
        behavior through the thread hop."""
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        path = materialize_engine(tmp_path, "pdf_two_page")
        expected = page_geometry(path)
        for aio_module in (payload_aio, shim_aio):
            assert asyncio.run(aio_module.page_geometry(path)) == expected
            assert asyncio.run(aio_module.page_geometry(path, backend="oxide")) == expected
            with pytest.raises(ValueError, match="cannot serve the declared page-box geometry"):
                asyncio.run(aio_module.page_geometry(path, backend="anydoc"))
            with pytest.raises(ValueError, match="ceiling"):
                asyncio.run(aio_module.page_geometry(path, max_bytes=1))

    def test_concurrent_geometry_calls_are_identical(self, tmp_path: Path) -> None:
        """The concurrency identity on the new surface (the §9 item-12
        property's load-insensitive half): 8 threads, one geometry call
        each over three formats — every thread's answer equals the
        single-threaded one."""
        paths = [
            materialize_engine(tmp_path, kind)
            for kind in ("pdf_two_page", "docx_rich", "pptx_rich")
        ] * 2
        paths += [materialize_engine(tmp_path, "xlsx"), materialize_engine(tmp_path, "csv_rich")]
        expected = [page_geometry(path) for path in paths]
        results: list[object] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(len(paths))

        def worker(path: str) -> None:
            try:
                barrier.wait()
                results.append(page_geometry(path))
            except BaseException as exc:  # noqa: BLE001 -- recorded, asserted below
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(path,)) for path in paths]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        assert sorted(map(repr, results)) == sorted(map(repr, expected))


# --- the pre-inspection page ceiling on the geometry lane -----------------------


class TestPageInspectionCeilingIsPdfOnly:
    """``max_pages=`` on ``page_geometry``/``page_layout`` is strictly
    PDF-only: a page index cannot name a section, slide, or worksheet, so any
    other row refuses the ceiling with the same typed ``ValueError`` that
    ``pages=`` carries. The refusal sits after the capability and
    password-kind refusals and before the ``max_bytes`` zero check and the
    engine dispatch, so it fires on every row without the bytes being read.
    Both probes share the spine, so one class covers them."""

    @staticmethod
    def _probes() -> tuple[Callable[..., object], ...]:
        return (page_geometry, page_layout)

    def test_max_pages_is_pdf_only_refused_on_every_non_pdf_row(self) -> None:
        for kind in ("docx_rich", "pptx_rich", "xlsx", "html_rich"):
            expected = f'max_pages= applies to PDF documents only, not "{kind.split("_")[0]}"'
            for probe in self._probes():
                with pytest.raises(ValueError) as raised:
                    probe(data=ENGINES_CORPUS[kind], max_pages=1)
                assert str(raised.value) == expected, kind
                # The applicability refusal is not the caller's ceiling.
                assert getattr(raised.value, "kind", None) is None, kind

    def test_the_no_geometry_zero_read_rows_refuse_without_reading(self) -> None:
        """An explicit ``format=`` on the no-geometry row answers ``[None]``
        without touching the bytes; the ceiling refusal still fires there, so
        a row whose contents are never read cannot slip past it."""
        for name in ("html", "csv", "rtf", "epub", "odt", "ods", "odp", "msg"):
            expected = f'max_pages= applies to PDF documents only, not "{name}"'
            for probe in self._probes():
                with pytest.raises(ValueError) as raised:
                    probe(data=b"", format=name, max_pages=1)
                assert str(raised.value) == expected, name
                assert getattr(raised.value, "kind", None) is None, name
        # the same rows with no budget still take the zero-read door
        assert page_geometry(data=b"", format="html") == [None]
        assert len(page_layout(data=b"", format="msg")) == 1

    def test_the_capability_and_password_refusals_keep_precedence(self) -> None:
        """Invalid ``max_pages`` values fail under the GIL before PDF-only
        applicability; a valid ceiling reports after the lane's capability
        refusal and the password-kind refusal, and before the ``max_bytes``
        zero check."""
        docx = ENGINES_CORPUS["docx_rich"]
        with pytest.raises(ValueError) as raised:
            page_layout(data=docx, pages=[0], password="secret", max_pages=1)
        assert str(raised.value) == 'pages= applies to PDF documents only, not "docx"'
        assert getattr(raised.value, "kind", None) is None
        for probe in self._probes():
            with pytest.raises(ValueError, match="max_pages must be positive") as raised:
                probe(data=docx, max_pages=0)
            assert getattr(raised.value, "kind", None) is None
            with pytest.raises(ValueError, match="cannot serve page geometry") as raised:
                probe(data=docx, backend="anydoc", max_pages=1)
            assert getattr(raised.value, "kind", None) is None
            with pytest.raises(ValueError) as raised:
                probe(data=docx, password="secret", max_pages=1)
            assert str(raised.value) == (
                'password= applies to PDF documents only, not "docx"'
            )
            assert getattr(raised.value, "kind", None) is None
            with pytest.raises(ValueError) as raised:
                probe(data=docx, max_pages=1, max_bytes=0)
            assert str(raised.value) == (
                'max_pages= applies to PDF documents only, not "docx"'
            )
            with pytest.raises(ValueError) as raised:
                probe(data=docx, max_bytes=0)
            assert str(raised.value) == "max_bytes must be positive"
            assert getattr(raised.value, "kind", None) is None


class TestPageLayout:
    """``page_layout`` contract (spec §5, ruling D1–D4/D6): every box in
    the page's declared render space (bottom-left origin, y-up, /Rotate
    applied, unclipped), box-level goldens, join/union laws, handles-only
    image lane, pages='s byte-pinned refusals and reorder-with-page_index
    law, auto==oxide as plain `==`, and the shared refusal spine — plus the
    text-layout evidence it reports beside the engine's order: the column
    verdict, `visual_order` as a permutation of spans whose span order and
    `TextChar.span_index` join are left untouched, and the pages the detector
    declines."""

    def test_the_visual_order_permutes_the_spans_without_touching_them(self) -> None:
        """`visual_order` is a full permutation of `0..spans.len()` and `spans`
        itself keeps the untouched engine order on every verified page: the char
        boxes' `span_index` still indexes it and joins back to each span's text,
        so the reading order is a second view, never a second span list. Held
        over prose, tables, stacked bands, and every reading frame a cardinal
        page turn or a sideways run selects."""
        for data in (
            generate_pdf_layout_columns(),
            generate_pdf_layout_bullets(),
            generate_pdf_layout_kerned(),
            generate_pdf_layout_wrapped_table(),
            generate_pdf_layout_wrapped_table(sideways=True, rotate=90),
            generate_pdf_layout_title_beside_sideways_table(),
            generate_pdf_layout_stacked_tables(),
            generate_pdf_layout_prose_and_table(),
            generate_pdf_layout_margin_stamp_beside_prose(),
            generate_pdf_layout_columns(right_rows=5, rotate=180),
            generate_pdf_layout_sideways_columns(rotate=90),
        ):
            (page,) = page_layout(data=data)
            order = page.visual_order
            assert order is not None
            assert page.columns is not None, "the verdict and the order live together"
            assert sorted(order) == list(range(len(page.spans)))
            chars = page_text_chars(data=data)[0]
            for span_index, span in enumerate(page.spans):
                joined = "".join(c.char for c in chars.chars if c.span_index == span_index)
                assert joined == span.text
            for line in page.lines:
                assert " ".join(word.text for word in line.words) == line.text

        # The two-column page's engine order is not its reading order: the
        # engine places the banner's second run between the left and right
        # columns even though the content stream drew both banner runs first.
        (page,) = page_layout(data=generate_pdf_layout_columns())
        assert page.visual_order != list(range(len(page.spans)))
        assert page_layout(data=generate_pdf_layout_columns())[0].visual_order == page.visual_order
        assert page.spans[1].text == "left column body line number one"
        assert [page.spans[index].text for index in page.visual_order][:2] == [
            "annual review of the quarterly",
            "engineering program across both columns and the appendix",
        ]

    @pytest.mark.parametrize(
        "pdf",
        [
            pytest.param(generate_pdf_layout_rotated(90), id="single-run-rotated-page"),
            pytest.param(generate_pdf_layout_grid(), id="dense-grid"),
            pytest.param(generate_pdf_layout_skewed_run(), id="skewed-run"),
            pytest.param(generate_pdf_layout_wmode1(), id="vertical-writing"),
            pytest.param(generate_pdf_layout_baseline(), id="below-the-row-floor"),
            pytest.param(generate_pdf_layout_mirrored_run(), id="mirrored-runs"),
            pytest.param(
                generate_pdf_layout_rotated_label_in_body(), id="rotated-label-in-the-body"
            ),
            pytest.param(
                generate_pdf_layout_ambiguous_wrapped_table(), id="ambiguous-wrapped-table"
            ),
            pytest.param(generate_pdf_layout_table_dominant_page(), id="table-dominant-page"),
            pytest.param(
                generate_pdf_layout_wide_schedule(columns=17), id="above-the-table-column-cap"
            ),
            pytest.param(generate_pdf_layout_sideways_columns(), id="sideways-two-columns"),
            pytest.param(
                generate_pdf_layout_sideways_columns(rotate=180),
                id="half-turned-sideways-two-columns",
            ),
            pytest.param(generate_pdf_layout_columns(rotate=90), id="quarter-turned-two-columns"),
        ],
    )
    def test_pages_outside_the_detectors_evidence_report_no_text_layout(
        self, pdf: bytes
    ) -> None:
        """Both column fields answer `None` on the pages the detector cannot
        reason about: a page below the row and span floors, three columns (two
        gutter candidates), one 45-degree run among upright rows, vertical
        writing, a mirrored reflection, a rotated label overlapping the body on
        both axes, a wrapped table whose continuations have no alignment
        evidence, a table carrying over a quarter of a two-column page's text,
        a grid wider than the sixteen-column table cap, and two-column prose
        whose gutter runs along the reading frame's other axis, whether the page
        turn or the content turn puts it there. Absence is stated, never
        fabricated as a single column."""
        (page,) = page_layout(data=pdf)
        assert page.columns is None
        assert page.visual_order is None

    def test_the_rot0_identity_golden_no_y_flip(self) -> None:
        """The D2 resolution made permanent on the Python surface: the run
        at Td(72,700), 24pt lands at (72, 700, ~54.67, 24) — span, line,
        and word alike — with NO y-flip anywhere."""
        (page,) = page_layout(data=generate_pdf_layout_baseline())
        assert page.page_index == 0
        assert (page.geometry.width_pt, page.geometry.height_pt) == (612.0, 792.0)
        assert page.geometry.rotation == 0 and page.geometry.crop is None
        (span, world) = (page.spans[0], page.spans[1])
        assert span.text == "Hello" and world.text == "World"
        assert_box_near(span.bbox, (72.0, 700.0, 54.67, 24.0))
        assert_box_near(world.bbox, (72.0, 100.0, 31.33, 12.0))
        assert (span.font_size, span.font_name) == (24.0, "Helvetica")
        assert not (span.is_bold or span.is_italic or span.is_artifact)
        assert span.rotation_degrees == 0.0
        (line,) = (line for line in page.lines if line.text == "Hello")
        assert_box_near(line.bbox, (72.0, 700.0, 54.67, 24.0))
        assert line.words[0].text == "Hello"
        assert_box_near(line.words[0].bbox, (72.0, 700.0, 54.67, 24.0))

    def test_the_quarter_turn_goldens(self) -> None:
        """§9 item 3's forward-rule goldens through Python: at 90 the
        horizontal run maps to (700, 612−72−54.67, 24, 54.67) with the
        page swapped to 792×612; at 180 to (485.33, 68, 54.67, 24); a
        non-right-angle /Rotate 45 reports rotation 0 in the unrotated
        frame (T10)."""
        (rotated,) = page_layout(data=generate_pdf_layout_rotated(90))
        assert (rotated.geometry.width_pt, rotated.geometry.height_pt) == (792.0, 612.0)
        assert rotated.geometry.rotation == 90
        assert_box_near(rotated.spans[0].bbox, (700.0, 485.33, 24.0, 54.67))
        assert_box_near(rotated.lines[0].bbox, (700.0, 485.33, 24.0, 54.67))
        assert_box_near(rotated.lines[0].words[0].bbox, (700.0, 485.33, 24.0, 54.67))
        (upside_down,) = page_layout(data=generate_pdf_layout_rotated(180))
        assert upside_down.geometry.rotation == 180
        assert_box_near(upside_down.spans[0].bbox, (485.33, 68.0, 54.67, 24.0))
        (askew,) = page_layout(data=generate_pdf_layout_rotated(45))
        assert askew.geometry.rotation == 0
        assert (askew.geometry.width_pt, askew.geometry.height_pt) == (612.0, 792.0)
        assert_box_near(askew.spans[0].bbox, (72.0, 700.0, 54.67, 24.0))

    def test_the_crop_goldens(self) -> None:
        """§9 item 1 + item 2's layout pins: on the [100 100 500 700] crop
        the Inside run lands at (50, 500, 64.03, 24), the Outside run is
        ABSENT (the engine's drop law), the page is 400×600 with
        crop=Some((100, 100, 500, 700)); a span hanging past the crop edge
        is kept and UNCLIPPED (T7); the nonzero MediaBox origin is
        translated away (a run at the box's own origin lands at (0, 0) —
        the origin law)."""
        (cropped,) = page_layout(data=generate_pdf_layout_crop())
        assert (cropped.geometry.width_pt, cropped.geometry.height_pt) == (400.0, 600.0)
        assert cropped.geometry.crop == (100.0, 100.0, 500.0, 700.0)
        assert len(cropped.spans) == 1, "the fully-outside span is dropped"
        assert cropped.spans[0].text == "Inside"
        assert_box_near(cropped.spans[0].bbox, (50.0, 500.0, 64.03, 24.0))

        (hanging,) = page_layout(data=generate_pdf_layout_crop_partial_span())
        assert len(hanging.spans) == 1, "the partial overlap is kept"
        box = hanging.spans[0].bbox
        assert_box_near(box, (380.0, 500.0, 57.36, 24.0))
        assert box[0] + box[2] > 400.0, "the box extends past the 400pt page, unclipped"

        # the origin law: a run at the MediaBox's own origin → (0, 0)
        (origin,) = page_layout(
            data=generate_pdf_layout(
                b"BT /F1 12 Tf 50 50 Td (Origin) Tj ET", mediabox="[50 50 662 842]"
            )
        )
        box = origin.spans[0].bbox
        assert abs(box[0]) <= BOX_TOL and abs(box[1]) <= BOX_TOL, (
            f"the source origin is translated away, never re-added: {box}"
        )

    def test_page_layout_geometry_is_page_geometry_s_entry(self) -> None:
        """The cross-surface identity pin: ``page_layout(x)[i].geometry``
        IS ``page_geometry(x)[i]`` — ``==`` structural (the phase-1
        pyclass equality) — on the PDF lane (the probe's PageBox through
        the shared map) and on an office fixture (the office
        PageGeometry→PageBox back-map into the layout entry: no field
        drop)."""
        (laid,) = page_layout(data=generate_pdf_layout_crop())
        (geometry,) = page_geometry(data=generate_pdf_layout_crop())
        assert laid.geometry == geometry
        (laid_office,) = page_layout(data=generate_docx_pgsz())
        (geometry_office,) = page_geometry(data=generate_docx_pgsz())
        assert laid_office.geometry == geometry_office

    def test_the_rotated_run_inverse_map(self) -> None:
        """The T3 pins (§9 item 3's inverse-map case): on a /Rotate 90
        page the engine's pre-mapped rotated run comes back into the SAME
        frame as the horizontal runs — the engine-mapped (300, 263.98,
        24, 48.02) round-trips exactly (no crop: the frames coincide),
        with the honest rotation_degrees=90 flag; on a CROPPED rotated
        page the inverse is load-bearing: the engine mapped about the
        MediaBox, tors maps about the visible box, so the rotated run at
        raw (250, 350) — reported by the engine at (350, 313.98, 24,
        48.02) — lands at (250, 201.98, 24, 48.02). The line box is the
        engine's degraded SQUARE (to_chars re-lays the run over the
        mapped box), pinned as measured and carried by rotation_degrees,
        never re-derived."""
        (mixed,) = page_layout(data=generate_pdf_layout_rotated_run())
        hello = next(span for span in mixed.spans if span.text == "Hello")
        side = next(span for span in mixed.spans if span.text == "Side")
        assert_box_near(hello.bbox, (700.0, 485.33, 24.0, 54.67))
        assert_box_near(side.bbox, (300.0, 263.98, 24.0, 48.02))
        assert side.rotation_degrees == 90.0 and hello.rotation_degrees == 0.0
        side_line = next(line for line in mixed.lines if line.text == "Side")
        assert_box_near(side_line.bbox, (300.0, 263.98, 48.02, 48.02))

        # the decisive case: the same content, cropped — the engine's
        # verbatim number would be (350, 313.98, ...); tors's frame
        # correction lands it at (250, 201.98, ...).
        cropped = generate_pdf_layout(
            b"BT /F1 24 Tf 200 400 Td (Hello) Tj ET\n"
            b"BT /F1 24 Tf 0 1 -1 0 250 350 Tm (Side) Tj ET",
            rotate=90,
            cropbox="[100 100 500 700]",
        )
        (mixed,) = page_layout(data=cropped)
        hello = next(span for span in mixed.spans if span.text == "Hello")
        side = next(span for span in mixed.spans if span.text == "Side")
        assert_box_near(hello.bbox, (300.0, 245.33, 24.0, 54.67))
        assert_box_near(side.bbox, (250.0, 201.98, 24.0, 48.02))
        assert side.rotation_degrees == 90.0

    def test_images_come_from_handles(self) -> None:
        """Handle-based image extraction: the 1×1 image surfaces via the
        handles path (extract_images' silent <8×8 filter would return zero);
        its box is the forward rule over the always-raw handle bbox — on a
        /Rotate 90 page forward-normalized to (200, 312, 100, 100); a rotated
        CTM reports rotation_degrees 90; a two-image page pins paint_order to
        content-stream order."""
        (plain,) = page_layout(data=generate_pdf_layout_image())
        assert len(plain.images) == 1
        image = plain.images[0]
        assert_box_near(image.bbox, (200.0, 200.0, 100.0, 100.0))
        assert (image.width_px, image.height_px) == (1, 1)
        assert (image.rotation_degrees, image.paint_order) == (0.0, 0)

        (turned,) = page_layout(data=generate_pdf_layout_image(rotate=90))
        assert_box_near(turned.images[0].bbox, (200.0, 312.0, 100.0, 100.0))
        assert turned.images[0].rotation_degrees == 0.0, (
            "the handle's CTM rotation, never the page's"
        )

        (two,) = page_layout(data=generate_pdf_layout_two_images())
        assert [image.paint_order for image in two.images] == [0, 1]
        assert_box_near(two.images[0].bbox, (100.0, 100.0, 50.0, 50.0))
        assert_box_near(two.images[1].bbox, (300.0, 400.0, 60.0, 60.0))

    def test_the_join_and_union_laws(self) -> None:
        """The grounding law (§5's join contract), pinned per line: the
        line's text is its words' texts joined with single spaces (the
        engine's own TextLine::new rule — a bare concat is the two-word
        case's PRE-space text and is not the law), and every word's box
        is inside the line's box (the union law)."""
        (page,) = page_layout(data=generate_pdf_layout_baseline())
        for line in page.lines:
            assert " ".join(word.text for word in line.words) == line.text
            for word in line.words:
                # the invariant that keeps the single-space law true across
                # engine bumps: a word's text can never carry whitespace
                # (the line builder drops every whitespace character before
                # forming a word) — so the join separator is always exactly
                # one U+0020 and the offset arithmetic above stays sound
                assert not any(ch.isspace() for ch in word.text), word.text
                assert word.bbox[0] >= line.bbox[0] - BOX_TOL
                assert word.bbox[1] >= line.bbox[1] - BOX_TOL
                assert word.bbox[0] + word.bbox[2] <= line.bbox[0] + line.bbox[2] + BOX_TOL
                assert word.bbox[1] + word.bbox[3] <= line.bbox[1] + line.bbox[3] + BOX_TOL

    def test_bold_mid_line_spans_split_where_lines_merge(self) -> None:
        """D3's bold-mid-line pin: two runs on one baseline — one bold —
        are TWO spans (the font evidence) in ONE line (lines merge where
        spans split)."""
        (page,) = page_layout(data=generate_pdf_layout_bold_mid_line())
        assert len(page.spans) == 2
        hello = next(span for span in page.spans if span.text == "Hello")
        world = next(span for span in page.spans if span.text == "World")
        assert not hello.is_bold and world.is_bold
        assert len(page.lines) == 1
        assert len(page.lines[0].words) == 2
        assert " ".join(word.text for word in page.lines[0].words) == page.lines[0].text

    def test_declared_artifacts_are_flagged(self) -> None:
        """D6's is_artifact pin: the typed-/Artifact-tagged header run
        reports is_artifact=True; the body run False — declared furniture
        distinguishable from body."""
        (page,) = page_layout(data=generate_pdf_layout_artifact())
        header = next(span for span in page.spans if span.text == "Header")
        body = next(span for span in page.spans if span.text == "Body")
        assert header.is_artifact and not body.is_artifact

    def test_the_bmc_artifact_form_is_not_flagged(self) -> None:
        """T11's limitation pin (deliberately, not as a bug to fix
        silently): this single-page bare ``/Artifact BMC`` header (no
        properties dictionary) reports ``is_artifact=False`` on this surface
        (the engine's BMC handler leaves the declared artifact type unset,
        and this single-page fixture earns no heuristic stamp because
        ``page_count < 2`` leaves running-artifact detection inactive and the
        text is non-numeric so no standalone page-number stamp applies),
        exactly like the body run beside it. The consumer law that follows:
        ``is_artifact == false`` is NOT evidence of body text. An engine bump
        that starts classifying BMC form fails here and must re-open the spec
        caveat."""
        (page,) = page_layout(data=generate_pdf_layout_artifact_bmc())
        assert len(page.spans) == 2
        header = next(span for span in page.spans if span.text == "Header")
        body = next(span for span in page.spans if span.text == "Body")
        assert not header.is_artifact, (
            "the BMC form's limitation pin: not flagged on this surface"
        )
        assert not body.is_artifact

    def test_a_multi_page_flow_keeps_later_page_visual_order(self) -> None:
        """The engine's running-chrome heuristic stamps rows 4-6 of paragraph 1
        on each later page as pagination chrome, and ``is_artifact`` still
        reports that raw stamp here (the documented divergence). The reading
        order does not treat it as furniture: every body row keeps its
        geometric place, so later pages read in document order, including a
        selected-page read."""
        for page_count in (2, 3):
            data = generate_pdf_layout_paragraph_flow(page_count)
            pages = page_layout(data=data)
            second = pages[1]

            for page in pages:
                assert page.columns is not None
                assert page.columns.column_count == 1
            for index, page in enumerate(pages):
                if index > 0:
                    stamped = [span.text for span in page.spans if span.is_artifact]
                    assert any(
                        text.startswith(f"page {index} paragraph 1 ") for text in stamped
                    ), (
                        f"page {index} must reproduce the engine's running-chrome stamp, "
                        f"got {stamped!r}"
                    )
                assert page.visual_order is not None
                assert [page.spans[i].text for i in page.visual_order] == [
                    line
                    for paragraph in pdf_paragraph_flow_lines(index)
                    for line in paragraph
                ], f"page {index} reads top to bottom"

            (selected,) = page_layout(data=data, pages=[1], max_pages=1)
            assert selected == second

    def test_pages_is_pdf_only_refused_on_every_non_pdf_row(self) -> None:
        """F1's law (pages= is PDF-only — a page index cannot name a
        section/slide/worksheet): a non-None selection on every non-PDF
        row raises the conversion lane's own typed refusal
        (byte-identical wording), never the silent whole-document answer
        the phase-2 diff shipped (pages=[0] on a two-section docx
        returned BOTH sections). The capability refusal still wins first;
        on the PDF lane pages=[] keeps its empty-selection error."""
        for kind in ("docx_rich", "pptx_rich", "xlsx", "html_rich"):
            with pytest.raises(ValueError) as raised:
                page_layout(data=ENGINES_CORPUS[kind], pages=[0])
            # the message is the core's own `{:?}` spelling: double quotes
            assert str(raised.value) == (
                f'pages= applies to PDF documents only, not "{kind.split("_")[0]}"'
            ), kind
        # the capability refusal still wins first (anydoc on a docx names
        # the capability, not pages=)
        with pytest.raises(ValueError) as raised:
            page_layout(data=ENGINES_CORPUS["docx_rich"], backend="anydoc", pages=[0])
        assert "cannot serve page geometry" in str(raised.value)
        # and the PDF lane's pages=[] keeps the empty-selection error
        data = generate_pdf_layout_pages(2)
        with pytest.raises(ValueError) as raised:
            page_layout(data=data, pages=[])
        assert str(raised.value) == "pages= selected no pages: pass None for the whole document"

    def test_the_270_inverse_map_and_180_crop_goldens(self) -> None:
        """270° inverse-map and 180°+crop goldens on the Python surface:
        the rotated-content run whose raw box is (300, 300, 48.02, 24) lands
        at (468, 300, 24, 48.02) on a /Rotate 270 page, (376, 200, 24, 48.02)
        with the [100 100 500 700] crop; and the 180+crop golden — the
        crop-subset fixture's run on a /Rotate 180 page lands at
        (285.97, 76, 64.03, 24) (inverse about the MediaBox, forward
        about the visible box)."""
        side = b"BT /F1 24 Tf 0 1 -1 0 300 300 Tm (Side) Tj ET"
        (plain,) = page_layout(data=generate_pdf_layout(side, rotate=270))
        assert_box_near(plain.spans[0].bbox, (468.0, 300.0, 24.0, 48.02))
        assert plain.spans[0].rotation_degrees == 90.0
        (cropped,) = page_layout(
            data=generate_pdf_layout(side, rotate=270, cropbox="[100 100 500 700]")
        )
        assert_box_near(cropped.spans[0].bbox, (376.0, 200.0, 24.0, 48.02))
        (flipped,) = page_layout(
            data=generate_pdf_layout(
                b"BT /F1 24 Tf 150 600 Td (Inside) Tj ET",
                rotate=180,
                cropbox="[100 100 500 700]",
            )
        )
        assert_box_near(flipped.spans[0].bbox, (285.97, 76.0, 64.03, 24.0))

    def test_image_boxes_are_never_visibility_filtered(self) -> None:
        """T12's no-drop law, Python side: the engine's 2 pt
        visibility-drop law is the TEXT walk's only — an image wholly
        outside the visible box is still RETURNED, with out-of-range
        coordinates (raw (30,30,100,100) on the [100 100 500 700] crop
        → (-70, -70, 100, 100)), while a text run at the same place is
        dropped. The consumer clips to the page box, and never reads
        "image present" as "image visible"."""
        (page,) = page_layout(
            data=generate_pdf_layout(
                b"BT /F1 24 Tf 30 30 Td (Outside) Tj ET",
                cropbox="[100 100 500 700]",
                image_ops=b"100 0 0 100 30 30",
            )
        )
        assert page.spans == [], "a text run at (30, 30) is dropped"
        assert len(page.images) == 1, "the same-position image is returned"
        assert_box_near(page.images[0].bbox, (-70.0, -70.0, 100.0, 100.0))
        assert page.images[0].bbox[0] < 0 and page.images[0].bbox[1] < 0, (
            "out-of-range coordinates: never clipped, never dropped"
        )

    def test_scanned_and_junk_pages_yield_empty_lists_not_errors(self) -> None:
        """§7's empty-lists-not-errors engine law, Python side: a scanned
        page (image-only) and a junk content stream both answer entries
        with the geometry intact and EMPTY spans/lines/images — never an
        error, never fabricated content."""
        (scan,) = page_layout(data=ENGINES_CORPUS["pdf_scanned"])
        assert scan.geometry is not None and scan.geometry.width_pt == 612.0
        assert scan.spans == [] and scan.lines == []
        junk = generate_pdf_layout(b"this is not a content stream, just junk tokens")
        (page,) = page_layout(data=junk)
        assert page.geometry is not None
        assert page.spans == [] and page.lines == [] and page.images == []

    def test_corrupt_content_and_resources_fail_closed(self) -> None:
        """Single-stream broken `/FlateDecode`, non-stream `/Contents` targets,
        and unreadable indirect `/XObject` dictionary targets fail closed with
        ``ValueError`` carrying 0-based page-index and read-stage context
        instead of returning empty entries. An undefined indirect
        `/Contents 99 0 R` resolves to ``null`` inside ``pdf_oxide`` per
        ISO 32000-1 §7.3.9, matching ``pdf_extract``."""
        for fixture in (
            generate_pdf_layout_broken_flate(),
            generate_pdf_layout_non_stream_contents(),
        ):
            with pytest.raises(ValueError, match="page 0"):
                page_layout(data=fixture)

        with pytest.raises(ValueError, match=r"page 0 \(images\)"):
            page_layout(data=generate_pdf_layout_corrupt_xobject())

        dangling = generate_pdf_layout_dangling_contents()
        assert pdf_extract(data=dangling) == ([""], "")
        (page,) = page_layout(data=dangling)
        assert page.geometry is not None
        assert page.geometry.width_pt == 612.0 and page.geometry.height_pt == 792.0
        assert page.spans == [] and page.lines == [] and page.images == []

    def test_corrupt_drawn_image_xobject_pins_upstream_tolerance(self) -> None:
        """Pins ``pdf_oxide 0.3.78``'s surviving tolerance in ``Operator::Do``
        (``collect_handles_from_do``): intact ``/Im1 6 0 R`` yields 1 image,
        while corrupting object 6's xref entry currently succeeds with
        ``images == []`` so an engine upgrade that tightens it is visible."""
        (intact,) = page_layout(data=generate_pdf_layout_drawn_image_xobject(corrupt_target=False))
        assert len(intact.images) == 1
        assert [span.text for span in intact.spans] == ["Valid text"]

        (corrupt,) = page_layout(data=generate_pdf_layout_drawn_image_xobject(corrupt_target=True))
        assert corrupt.images == []
        assert [span.text for span in corrupt.spans] == ["Valid text"]

    def test_upstream_engine_tolerances_pinned(self) -> None:
        """Pins ``pdf_oxide 0.3.78``'s internal tolerances that are not
        surfaced as errors to ``page_layout`` so an upstream upgrade that
        hardens them makes the contract change visible:

        - broken member in a ``/Contents`` array returns partial text;
        - dangling element in ``/MediaBox [0 0 612 8 0 R]`` coerces to a
          degenerate ``geometry=None`` entry;
        - dangling ``/CropBox 9 0 R`` falls back to ``/MediaBox`` with
          ``crop=None``;
        - dangling ``/Resources 99 0 R`` falls back to default font metrics.
        """
        (partial,) = page_layout(data=generate_pdf_layout_partial_contents_array())
        assert partial.geometry is not None
        assert [span.text for span in partial.spans] == ["First part"]

        (dangling_mb_elem,) = page_layout(data=generate_pdf_layout_mediabox_dangling_element())
        assert dangling_mb_elem.geometry is None
        assert (
            dangling_mb_elem.spans == []
            and dangling_mb_elem.lines == []
            and dangling_mb_elem.images == []
        )

        (dangling_crop,) = page_layout(data=generate_pdf_layout_dangling_cropbox())
        assert dangling_crop.geometry is not None
        assert dangling_crop.geometry.width_pt == 612.0
        assert dangling_crop.geometry.height_pt == 792.0
        assert dangling_crop.geometry.crop is None
        assert [span.text for span in dangling_crop.spans] == ["Cropped text"]

        (intact_font,) = page_layout(
            data=generate_pdf_layout(b"BT /F1 12 Tf 50 700 Td (Valid text) Tj ET")
        )
        (dangling_res,) = page_layout(data=generate_pdf_layout_dangling_resources())
        assert dangling_res.geometry is not None
        assert [span.text for span in dangling_res.spans] == ["Valid text"]
        assert dangling_res.spans[0].font_name == "F1"
        assert dangling_res.spans[0].bbox[2] != intact_font.spans[0].bbox[2]

    def test_truncated_and_null_page_objects_fail_closed_without_poisoning_valid_selection(
        self,
    ) -> None:
        """A null page object or ``/Count > /Kids`` fails closed on
        whole-document layout (matching ``pdf_extract``), selecting only the
        valid page via ``pages=[0]`` succeeds without inspecting the broken
        sibling, and selecting ``pages=[1]`` reports absolute ``page 1``
        (not selection-relative ``page 0``)."""
        for fixture in (
            generate_pdf_layout_null_second_page(),
            generate_pdf_layout_count_exceeds_kids(),
        ):
            with pytest.raises(ValueError):
                pdf_extract(data=fixture)
            with pytest.raises(ValueError, match="page 1"):
                page_layout(data=fixture)
            with pytest.raises(ValueError, match="page 1"):
                page_layout(data=fixture, pages=[1])

            (only_zero,) = page_layout(data=fixture, pages=[0])
            assert only_zero.page_index == 0
            assert only_zero.geometry is not None
            assert [span.text for span in only_zero.spans] == ["Page zero succeeds"]

    def test_missing_and_dangling_mediabox_fail_closed(self) -> None:
        """Missing ``/MediaBox`` and dangling indirect ``/MediaBox`` references
        fail closed with ``ValueError`` carrying page-index and media-box stage
        context (distinct from a valid degenerate ``/MediaBox [0 0 0 0]``,
        covered via ``generate_pdf_layout_zero_mediabox``)."""
        for fixture in (
            generate_pdf_layout_missing_mediabox(),
            generate_pdf_layout_dangling_mediabox(),
        ):
            with pytest.raises(ValueError, match=r"page 0 \(media box\)"):
                page_layout(data=fixture)

    def test_t9_vertical_writing_is_measured_and_the_flag_does_not_cover_it(self) -> None:
        """T9, VERIFIED (was "known-unverified"): a WMode-1 tategaki run
        (a Type0 font whose /Encoding is /Identity-V — the engine reads
        the writing mode from the FONT on Tf) carries
        ``rotation_degrees == 0.0`` while its box is the flattened
        fiction at its worst: measured, a 24pt 2-glyph run at (300, 700)
        reports bbox (300, 700, -48, 24) — the run's vertical advance
        (-24 pt/glyph, the spec /DW2 default w1y=-1000) flattened onto x
        as a NEGATIVE width — while the glyphs' true ink is a column
        stepping DOWN 24pt per glyph ('A' at (300, 700, 24, 24), 'B' at
        (300, 676, 24, 24), per the engine's own chars). The line
        surface is wrong one level up: it re-lays the glyphs over the
        normalized box and reports the REVERSED text ("BA" for "AB"),
        box (252, 700, 48, 24). The consumer law that replaces the
        unknown: a highlight box for text that may be vertical writing
        cannot be validated by rotation_degrees alone."""
        (page,) = page_layout(data=generate_pdf_layout_wmode1())
        assert page.geometry is not None
        assert len(page.spans) == 1
        span = page.spans[0]
        assert span.text == "AB"
        assert span.rotation_degrees == 0.0, "the T9 gap: the flag does not fire"
        assert_box_near(span.bbox, (300.0, 700.0, -48.0, 24.0))
        assert len(page.lines) == 1
        assert page.lines[0].text == "BA", "the line's re-lay reverses the run"
        assert_box_near(page.lines[0].bbox, (252.0, 700.0, 48.0, 24.0))
        # and the format marker is on the entry (the fixture's own lane)
        assert page.format == "pdf"

    def test_format_names_the_resolved_format_on_every_matrix_row(self) -> None:
        """The format provenance marker, per matrix row (the entry-level
        answer to the office empty-lists ambiguity): pdf → "pdf"; the
        office families → their resolved kind's name, the alias
        containers resolving onto their base (docm → "docx", xlsm →
        "xlsx": the RESOLVED VOCABULARY name, never the file extension —
        the same string to_markdown reports); the no-geometry row → its
        own name. page_geometry keeps its bare-list return (user-locked):
        the marker lives on the page_layout entry, which is where the
        ambiguity lived."""
        expectations = [
            (generate_pdf_layout_baseline(), "pdf"),
            (generate_docx_pgsz(), "docx"),
            (generate_pptx_sldsz(), "pptx"),
            (generate_xlsx_chart(), "xlsx"),
            (ENGINES_CORPUS["docm_rich"], "docx"),
            (ENGINES_CORPUS["xlsm"], "xlsx"),
            (ENGINES_CORPUS["html_rich"], "html"),
            (ENGINES_CORPUS["csv_rich"], "csv"),
            (ENGINES_CORPUS["rtf"], "rtf"),
        ]
        for data, name in expectations:
            entries = page_layout(data=data)
            assert {entry.format for entry in entries} == {name}, (
                f"expected format={name!r} on every entry"
            )

    def test_pages_selection_normalizes_and_carries_page_index(self) -> None:
        """§9 item 13's pages= law: pages=[1, 0] == pages=[0, 1] (the
        output is parallel to the NORMALIZED selection and every entry
        carries its page_index); duplicates normalize away; and the empty
        and out-of-range selections raise the byte-pinned markdown_pages
        error strings."""
        data = generate_pdf_layout_pages(3)
        sorted_pages = page_layout(data=data, pages=[0, 1, 2])
        assert page_layout(data=data, pages=[2, 1, 0]) == sorted_pages
        assert page_layout(data=data, pages=[1, 0]) == page_layout(data=data, pages=[0, 1])
        by_index = {entry.page_index: entry for entry in page_layout(data=data, pages=[2, 0])}
        assert sorted(by_index) == [0, 2]
        assert by_index[2].spans[0].text == by_index[0].spans[0].text
        assert by_index[2].page_index == 2 and by_index[0].page_index == 0
        # the byte-pinned refusals
        with pytest.raises(ValueError) as raised:
            page_layout(data=data, pages=[])
        assert str(raised.value) == "pages= selected no pages: pass None for the whole document"
        with pytest.raises(ValueError) as raised:
            page_layout(data=data, pages=[3])
        assert (
            str(raised.value)
            == "page index 3 is out of range for a 3-page document (pages= is 0-based)"
        )

    def test_auto_equals_oxide_with_plain_equality(self) -> None:
        """§9 item 13: auto == oxide compared with `==` DIRECTLY — the
        native pyclasses' Rust-side structural __eq__, lists elementwise:
        the geometry lane is a property of the format, not a choice, on
        the layout surface too."""
        data = generate_pdf_layout_baseline()
        assert page_layout(data=data) == page_layout(data=data, backend="oxide")
        assert page_layout(data=data, backend="auto") == page_layout(data=data, backend="auto")
        docx = generate_docx_pgsz()
        assert page_layout(data=docx) == page_layout(data=docx, backend="oxide")
        # and the equality is field-structural: a different call's entries
        # are not equal
        assert page_layout(data=data) != page_layout(data=generate_pdf_layout_rotated(90))

    def test_layout_repr_bounds_long_spans_and_multiword_lines(self) -> None:
        """Long ``TextSpan``/``Word`` text and ``TextSpan.font_name`` preview at
        120 codepoints with exact byte remainder, and ``TextLine`` caps its
        inline ``words`` preview at 3 entries while leaving short layouts
        byte-identical."""
        long_text = "x" * 150
        (long_page,) = page_layout(
            data=generate_pdf_layout(
                b"BT /F1 10 Tf 10 700 Td (" + long_text.encode("ascii") + b") Tj ET"
            )
        )
        assert len(long_page.spans) == 1
        span = long_page.spans[0]
        assert span.text == long_text
        assert "+ 30 more bytes" in repr(span), repr(span)
        assert len(repr(span)) < 400, repr(span)
        assert "+ 30 more bytes" in repr(long_page.lines[0]), repr(long_page.lines[0])
        assert "+ 30 more bytes" in repr(long_page.lines[0].words[0]), repr(
            long_page.lines[0].words[0]
        )

        (multiword_page,) = page_layout(
            data=generate_pdf_layout(
                b"BT /F1 10 Tf 10 700 Td (one two three four five) Tj ET"
            )
        )
        assert len(multiword_page.lines) == 1
        line = multiword_page.lines[0]
        assert len(line.words) == 5
        assert ", … 2 more]" in repr(line), repr(line)

        (short_page,) = page_layout(
            data=generate_pdf_layout(b"BT /F1 10 Tf 10 700 Td (one two) Tj ET")
        )
        assert "more" not in repr(short_page.lines[0])
        assert repr(short_page.spans[0]) == (
            'TextSpan(text="one two", bbox=(10.0, 700.0, 35.020004, 10.0), '
            'font_size=10.0, font_name="Helvetica", '
            "is_bold=False, is_italic=False, rotation_degrees=0.0, is_artifact=False)"
        )
        assert repr(short_page.lines[0].words[0]) == (
            'Word(text="one", bbox=(10.0, 700.0, 16.68, 10.0))'
        )

        long_font = "F" * 5_000
        (long_font_page,) = page_layout(
            data=generate_pdf_layout(
                b"BT /F2 10 Tf 10 700 Td (hi) Tj ET",
                fonts=[long_font],
            )
        )
        assert len(long_font_page.spans) == 1
        long_font_span = long_font_page.spans[0]
        assert long_font_span.font_name == long_font
        assert len(long_font_span.font_name) == 5_000
        long_font_repr = repr(long_font_span)
        assert "+ 4880 more bytes" in long_font_repr, long_font_repr
        assert len(long_font_repr) < 400, long_font_repr

    def test_the_office_and_no_geometry_rows(self) -> None:
        """The capability table applies to page_layout identically, with
        layout content PDF-only: the office rows serve their declared
        geometry with EMPTY spans/lines/images; the no-geometry row
        answers exactly one geometry-None entry on every backend. The
        format marker names the resolved format on every row — the
        entry-level provenance that kills the office empty-lists
        ambiguity (a consumer holding only an entry reads
        ``entry.format`` and knows why the lists are empty)."""
        (sized,) = page_layout(data=generate_docx_pgsz())
        assert (sized.geometry.width_pt, sized.geometry.height_pt) == (612.0, 792.0)
        assert sized.geometry.rotation == 0 and sized.geometry.crop is None
        assert sized.spans == [] and sized.lines == [] and sized.images == []
        assert sized.format == "docx"
        (flow,) = page_layout(data=ENGINES_CORPUS["html_rich"])
        assert flow.geometry is None
        assert flow.spans == [] and flow.lines == [] and flow.images == []
        assert flow.format == "html"
        assert page_layout(data=ENGINES_CORPUS["html_rich"], backend="anydoc") == [flow]
        assert page_layout(data=ENGINES_CORPUS["csv_rich"], backend="anydoc") == (
            page_layout(data=ENGINES_CORPUS["csv_rich"])
        )

    @pytest.mark.parametrize("kind", sorted(ENGINES_CORPUS), ids=lambda kind: kind)
    def test_lengths_follow_the_matrix_on_the_layout_surface(
        self, tmp_path: Path, kind: str
    ) -> None:
        """§6's length rule, on page_layout: pdf → the page count (or the
        normalized pages= selection's length); office → the §6 matrix's
        unit counts with EMPTY layout lists; single-flow → exactly one
        entry with geometry None. The shared corpus sweeps it."""
        path = materialize_engine(tmp_path, kind)
        entries = page_layout(path)
        if kind.startswith("pdf"):
            assert len(entries) == pdf_page_count(path), kind
            for entry in entries:
                assert entry.geometry is not None, kind
        else:
            assert len(entries) == UNIT_COUNTS[kind], kind
        # the format provenance marker: every entry names the RESOLVED
        # format's vocabulary name (the to_markdown spelling — the
        # container-aware Excel case included: xlsm bytes report "xlsx")
        assert {entry.format for entry in entries} == {FORMAT_NAMES[kind]}, kind
        # and pages= parallels the normalized selection (the pdf half)
        if kind.startswith("pdf"):
            subset = page_layout(path, pages=[0])
            assert len(subset) == 1
            assert subset[0].page_index == 0

    def test_the_refusal_order_matches_the_locked_precedence(self, tmp_path: Path) -> None:
        """§6's amended order, on the layout surface: the capability
        refusal (the table's own, byte-identical to page_geometry's)
        precedes the password-kind refusal, which precedes the zero
        max_bytes refusal, which precedes the engine's doors; resolve
        comes first (garbage has no format to name)."""
        docx = generate_docx_pgsz()
        with pytest.raises(ValueError) as raised:
            page_layout(data=docx, backend="anydoc")
        assert (
            str(raised.value)
            == 'backend "anydoc" cannot serve page geometry for docx: anydoc has no '
            "geometry surface; use backend='auto' or 'oxide' here"
        )
        # the capability refusal precedes the password-kind refusal
        with pytest.raises(ValueError) as raised:
            page_layout(data=docx, backend="anydoc", password="torque")
        assert "cannot serve page geometry" in str(raised.value)
        # the password-kind refusal precedes the zero-max_bytes refusal
        with pytest.raises(ValueError) as raised:
            page_layout(data=docx, password="torque", max_bytes=0)
        assert "password= applies to PDF documents only" in str(raised.value)
        # zero max_bytes refused core-side (never pre-empting)
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            page_layout(data=docx, max_bytes=0)
        # resolve/format first: garbage under anydoc has no format to name
        with pytest.raises(ValueError, match="(?i)unrecognized"):
            page_layout(data=b"garbage", backend="anydoc")
        # and the door stays last: an encrypted PDF under a zero budget
        # surfaces the zero refusal
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            page_layout(data=encrypted_pdf(), max_bytes=0)

    def test_aio_carries_the_layout_lane(self, tmp_path: Path) -> None:
        """The awaitable spellings (both aio modules) wrap the typed
        wrapper: the same entries through the thread hop, the same
        refusals."""
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        path = tmp_path / "layout_aio.pdf"
        path.write_bytes(generate_pdf_layout_columns())
        expected = page_layout(str(path))
        assert expected[0].visual_order is not None, "the analysis must cross the aio hop"
        for aio_module in (payload_aio, shim_aio):
            assert asyncio.run(aio_module.page_layout(str(path))) == expected
            assert asyncio.run(aio_module.page_layout(str(path), backend="oxide")) == expected
            with pytest.raises(ValueError, match="cannot serve the declared page-box geometry"):
                asyncio.run(aio_module.page_layout(str(path), backend="anydoc"))
            with pytest.raises(ValueError, match="ceiling"):
                asyncio.run(aio_module.page_layout(str(path), max_bytes=1))

    def test_concurrent_layout_calls_are_identical(self, tmp_path: Path) -> None:
        """The concurrency identity on the layout surface: 8 threads over
        the same bytes, every answer equal to the single-threaded one."""
        data = generate_pdf_layout_baseline()
        expected = page_layout(data=data)
        results: list[object] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(8)

        def worker() -> None:
            try:
                barrier.wait()
                results.append(page_layout(data=data))
            except BaseException as exc:  # noqa: BLE001 -- recorded, asserted below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        assert all(result == expected for result in results)

    @pytest.mark.timing
    def test_page_layout_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
        self, tmp_path: Path
    ) -> None:
        """§9 item 12's GIL cell, on the surface where it matters most:
        page_layout's post-detach marshalling is O(pages × boxes) NESTED
        Python-object construction (spans, lines, words, images — read
        through every getter, the realistic consumer). The fixture: 500
        pages × 12 lines (the native span walk makes the call's wall
        ~120ms — several heartbeat ticks, the sibling cells' regime, so
        the marshalling's GIL-held fraction is small against it) — and
        the whole read+parse pass must keep the 10ms heartbeat alive in a
        to_thread wrap."""
        from test_gil_release import _assert_loop_stays_responsive

        data = generate_pdf_layout_pages(500, lines=12)
        path = tmp_path / "layout_500x12.pdf"
        path.write_bytes(data)
        entries = page_layout(data=data)
        assert len(entries) == 500
        assert all(len(entry.spans) == 12 for entry in entries)

        def op() -> None:
            for entry in page_layout(str(path)):
                # the nested marshalling: every box-bearing field, every
                # entry — the O(pages × boxes) construction post-detach
                _ = entry.geometry.width_pt
                for span in entry.spans:
                    _ = (span.text, span.bbox, span.font_size, span.is_bold)
                for line in entry.lines:
                    _ = (line.text, line.bbox, [(w.text, w.bbox) for w in line.words])
                for image in entry.images:
                    _ = (image.bbox, image.width_px, image.paint_order)

        asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


# --- rotated reading frames and table pages --------------------------------------


class TestRotatedPageReadingFrames:
    """The reading frame a page's runs sit in, as the public probe reports it.

    `gutter` always means the page's declared render space, so a page whose
    reading turn is a half turn publishes the mirrored corridor and the swapped
    render-left/render-right row counts while still reading its reading-left
    column first, a viewer-upright quarter turn reads the two columns it looks
    like it has, and two columns whose corridor runs along the frame's other
    axis decline because a render-X gutter cannot name them."""

    def test_a_half_turned_two_column_page_mirrors_the_gutter_and_swaps_the_counts(self) -> None:
        """A `/Rotate 180` page whose content is drawn upright reads the same
        two columns, but the corridor is published in render space and the row
        counts describe the render sides: the reading-left column is the
        render-right one there, so the counts arrive swapped while the reading
        order is unchanged."""
        upright_pdf = generate_pdf_layout_columns(right_rows=5)
        half_pdf = generate_pdf_layout_columns(right_rows=5, rotate=180)
        (upright,) = page_layout(data=upright_pdf)
        (half,) = page_layout(data=half_pdf)
        assert upright.columns is not None and half.columns is not None

        assert upright.columns.column_count == 2
        assert half.columns.column_count == 2
        (gutter_x0, gutter_x1) = upright.columns.gutter
        (half_x0, half_x1) = half.columns.gutter
        width = upright.geometry.width_pt
        assert_box_near(
            (half_x0, half_x1, 0.0, 0.0),
            (width - gutter_x1, width - gutter_x0, 0.0, 0.0),
        )
        assert (upright.columns.left_line_count, upright.columns.right_line_count) == (6, 5)
        assert (half.columns.left_line_count, half.columns.right_line_count) == (5, 6), (
            "render-left is the reading-right column on a half-turned page"
        )

        ordered = [half.spans[index].text for index in half.visual_order]
        assert ordered[:3] == [
            "annual review of the quarterly",
            "engineering program across both columns and the appendix",
            "left column body line number one",
        ]
        assert ordered[8] == "right column text line number one"
        assert ordered[-1] == "right column text line number five"

    def test_a_viewer_upright_quarter_turn_reads_its_two_columns(self) -> None:
        """A `/Rotate 90` page whose content is drawn a quarter turn down the
        user space is the landscape page a reader sees upright: two columns with a
        render-X gutter, read left column then right."""
        (page,) = page_layout(data=generate_pdf_layout_sideways_columns(rotate=90))
        assert (page.geometry.width_pt, page.geometry.height_pt) == (792.0, 612.0)
        assert page.geometry.rotation == 90
        columns = page.columns
        assert columns is not None
        assert columns.column_count == 2
        gutter_x0, gutter_x1 = columns.gutter
        assert 0.0 <= gutter_x0 < gutter_x1 <= page.geometry.width_pt
        assert (columns.left_line_count, columns.right_line_count) == (8, 5)

        ordered = [page.spans[index].text for index in page.visual_order]
        assert ordered[0] == "left column line 0 of the report"
        assert ordered[7] == "left column line 7 of the report"
        assert ordered[8] == "right column note 0 of the report"
        assert ordered[-1] == "right column note 4 of the report"

    def test_a_half_turned_reading_frame_mirrors_its_quarter_turned_twin(self) -> None:
        """The same sideways two columns on a `/Rotate 270` page read in a frame
        a half turn from the display: the corridor is mirrored in render space
        and the render row counts are swapped, exactly as an upright page
        declared `/Rotate 180` reports them."""
        upright_twin = page_layout(data=generate_pdf_layout_sideways_columns(rotate=90))[0]
        (page,) = page_layout(data=generate_pdf_layout_sideways_columns(rotate=270))
        assert page.geometry.rotation == 270
        columns = page.columns
        assert columns is not None
        assert columns.column_count == 2
        assert (columns.left_line_count, columns.right_line_count) == (5, 8)

        assert upright_twin.columns is not None
        (twin_x0, twin_x1) = upright_twin.columns.gutter
        (half_x0, half_x1) = columns.gutter
        width = page.geometry.width_pt
        assert_box_near(
            (half_x0, half_x1, 0.0, 0.0),
            (width - twin_x1, width - twin_x0, 0.0, 0.0),
        )

        ordered = [page.spans[index].text for index in page.visual_order]
        assert ordered[0] == "left column line 0 of the report", "reading-left still reads first"
        assert ordered[-1] == "right column note 4 of the report"

    @pytest.mark.parametrize(
        "rotate", [None, 90, 180, 270], ids=["upright", "quarter", "half", "three-quarter"]
    )
    def test_a_sideways_table_reads_as_one_flow_in_every_cardinal_frame(
        self, rotate: int | None
    ) -> None:
        """A table drawn a quarter turn down the page is the same table on every
        page declaration: one flow, no render-X gutter (a quarter turn has none to
        publish), six record rows, and an exact permutation of its spans."""
        (page,) = page_layout(data=generate_pdf_layout_wrapped_table(sideways=True, rotate=rotate))
        columns = page.columns
        assert columns is not None
        assert (columns.column_count, columns.gutter) == (1, None)
        assert columns.left_line_count == 6
        assert sorted(page.visual_order) == list(range(len(page.spans)))
        ordered = [page.spans[index].text for index in page.visual_order]
        assert ordered[:3] == [
            "HVAC Rooftop Unit Replacement and",
            "Controls Upgrade Phase 2",
            "12,500",
        ]

    @pytest.mark.parametrize(
        "rotate", [None, 90, 180, 270], ids=["upright", "quarter", "half", "three-quarter"]
    )
    def test_sideways_prose_reads_as_one_flow_on_every_page_declaration(
        self, rotate: int | None
    ) -> None:
        """A quarter-turned single flow is still one flow: no render-X gutter is
        needed, so the page reads its rows in order however the page is turned,
        including the two frames where the prose sits sideways to the reader."""
        (page,) = page_layout(data=generate_pdf_layout_sideways_prose(rotate=rotate))
        columns = page.columns
        assert columns is not None
        assert (columns.column_count, columns.gutter) == (1, None)
        assert columns.left_line_count == 8
        assert [page.spans[index].text for index in page.visual_order] == [
            f"body line {row} of the quarterly report" for row in range(8)
        ]

    def test_an_upright_title_beside_a_sideways_table_reads_first(self) -> None:
        """Two rows and two axes: an upright title clear of a sideways table is a
        reading frame of its own, so it contributes its own row to the single flow
        and reads before the table's records."""
        (page,) = page_layout(data=generate_pdf_layout_title_beside_sideways_table())
        columns = page.columns
        assert columns is not None
        assert (columns.column_count, columns.gutter) == (1, None)
        assert columns.left_line_count == 7, "the title's row plus the table's six"
        ordered = [page.spans[index].text for index in page.visual_order]
        assert ordered[:3] == [
            "Quarterly schedule",
            "HVAC Rooftop Unit Replacement and",
            "Controls Upgrade Phase 2",
        ]
        assert ordered[-1] == "$12,000"

    def test_a_sideways_margin_stamp_reads_after_the_columns(self) -> None:
        """A thin sideways `arXiv:` stamp clear of upright two-column prose in X
        is a reading frame of its own: the columns keep their verdict and gutter,
        and the stamp reads last inside the crossing cap."""
        stamp_pdf = generate_pdf_layout_margin_stamp_beside_prose()
        (page,) = page_layout(data=stamp_pdf)
        columns = page.columns
        assert columns is not None
        assert columns.column_count == 2
        assert (columns.left_line_count, columns.right_line_count) == (8, 8)
        assert columns.crossing_ratio is not None
        assert 0.0 < columns.crossing_ratio <= 0.25
        ordered = [page.spans[index].text for index in page.visual_order]
        assert ordered[-1] == "arXiv:2401.12345"
        assert ordered[0] == "quarterly engineering report"

    def test_literal_180_and_270_text_matrices_read_in_order_with_disjoint_minor_frames(
        self,
    ) -> None:
        """Real PDF runs drawn with literal `-1 0 0 -1` (180) and `0 -1 1 0`
        (270) text matrices verify the physical hull coordinates and reading
        order directly without an inverse-projection helper. Minor upright
        frames placed tightly above and beside each hull stay disjoint only
        when the hull hangs on the true side of the baseline."""
        # 180-degree content on an upright Letter page (612 x 792):
        # baseline runs left from x = 540, height (10 pt) hangs down from y,
        # so rows at y = 200..284 occupy display y in [190, 284] and x <= 540.
        # In the 180-degree upright reading frame, smaller raw y reads first
        # and larger raw x reads left of smaller raw x. Placing an upright
        # folio at y = 286 (2 pt above y = 284) and a 90-degree tag at x = 558
        # (display x in [548, 558], 8 pt right of x = 540) stays disjoint only
        # when the 180-degree hull hangs down and left from the baseline.
        ops_180 = [
            "BT /F1 10 Tf 420 286 Td (Top upright folio) Tj ET",
            "BT /F1 10 Tf 0 1 -1 0 558 200 Tm (Sideways tag) Tj ET",
            # Emit rows in reverse order so visual_order must genuinely sort them.
            *(
                f"BT /F1 10 Tf -1 0 0 -1 540 {200 + 12 * row} Tm "
                f"(upside down line {row} body text) Tj ET"
                for row in reversed(range(1, 8))
            ),
            # Row 0 split across two runs: x=540 reads before x=454 in 180 frame.
            "BT /F1 10 Tf -1 0 0 -1 454 200 Tm (second half) Tj ET",
            "BT /F1 10 Tf -1 0 0 -1 540 200 Tm (upside down line 0) Tj ET",
        ]
        (page_180,) = page_layout(data=generate_pdf_layout("\n".join(ops_180).encode("ascii")))
        assert page_180.columns is not None
        assert (page_180.columns.column_count, page_180.columns.gutter) == (1, None)
        assert page_180.columns.left_line_count == 10
        assert page_180.visual_order is not None
        assert sorted(page_180.visual_order) == list(range(len(page_180.spans)))
        ordered_180 = [page_180.spans[i].text for i in page_180.visual_order]
        assert ordered_180 == [
            "Top upright folio",
            "upside down line 0",
            "second half",
            *(f"upside down line {row} body text" for row in range(1, 8)),
            "Sideways tag",
        ]

        # 270-degree content on an upright Letter page (612 x 792):
        # `0 -1 1 0 e f Tm` runs downward from y = f and hangs height (10 pt)
        # rightward from x = e, so rows at e = 300, 288, ..., 216 with f = 700
        # occupy display x in [216, 310] and y <= 700. In the 270-degree
        # reading frame, larger raw e reads first and larger raw f reads left.
        ops_270 = [
            "BT /F1 10 Tf 220 704 Td (Top upright header) Tj ET",
            "BT /F1 10 Tf -1 0 0 -1 420 620 Tm (Inverted side tag) Tj ET",
            *(
                f"BT /F1 10 Tf 0 -1 1 0 {300 - 12 * row} 700 Tm "
                f"(downward line {row} body text) Tj ET"
                for row in reversed(range(1, 8))
            ),
            # Row 0 split across two runs: f=700 reads before f=624 in 270 frame.
            "BT /F1 10 Tf 0 -1 1 0 300 624 Tm (second part) Tj ET",
            "BT /F1 10 Tf 0 -1 1 0 300 700 Tm (downward line 0) Tj ET",
        ]
        (page_270,) = page_layout(data=generate_pdf_layout("\n".join(ops_270).encode("ascii")))
        assert page_270.columns is not None
        assert (page_270.columns.column_count, page_270.columns.gutter) == (1, None)
        assert page_270.columns.left_line_count == 10
        assert page_270.visual_order is not None
        assert sorted(page_270.visual_order) == list(range(len(page_270.spans)))
        ordered_270 = [page_270.spans[i].text for i in page_270.visual_order]
        assert ordered_270 == [
            "Top upright header",
            "downward line 0",
            "second part",
            *(f"downward line {row} body text" for row in range(1, 8)),
            "Inverted side tag",
        ]

    def test_a_cropped_and_rotated_two_column_page_shifts_the_gutter_in_render_space(
        self,
    ) -> None:
        """A non-square `/Rotate 90 /CropBox [100 50 500 750]` two-column page
        has rotated display extents `(700, 400)`. Placing all eight rows at raw
        `x = 408..492` (above the unrotated cropped width `400` yet inside
        `[100, 500]`) and right-column runs at raw `y = 420` (display x
        `370..530`, past `400`) makes the test deletion-sensitive to `- cx0`,
        `- cy0`, and rotated visible extents simultaneously."""
        ops = []
        for row in range(8):
            raw_x = 408 + 12 * row
            ops.append(
                f"BT /F1 10 Tf 0 1 -1 0 {raw_x} 120 Tm (left cropped line {row} of report) Tj ET"
            )
            ops.append(
                f"BT /F1 10 Tf 0 1 -1 0 {raw_x} 420 Tm (right cropped line {row} of report) Tj ET"
            )
        stream = "\n".join(ops).encode("ascii")

        (uncropped,) = page_layout(data=generate_pdf_layout(stream, rotate=90))
        (cropped,) = page_layout(
            data=generate_pdf_layout(stream, rotate=90, cropbox="[100 50 500 750]")
        )
        assert (cropped.geometry.width_pt, cropped.geometry.height_pt) == (700.0, 400.0)
        assert cropped.geometry.rotation == 90
        assert uncropped.columns is not None and cropped.columns is not None
        assert uncropped.columns.column_count == 2
        assert cropped.columns.column_count == 2
        assert (cropped.columns.left_line_count, cropped.columns.right_line_count) == (8, 8)
        assert uncropped.columns.gutter is not None and cropped.columns.gutter is not None

        u_x0, u_x1 = uncropped.columns.gutter
        c_x0, c_x1 = cropped.columns.gutter
        assert_box_near((c_x0, c_x1, 0.0, 0.0), (u_x0 - 50.0, u_x1 - 50.0, 0.0, 0.0))

        assert cropped.visual_order is not None
        assert [cropped.spans[i].text for i in cropped.visual_order] == [
            *(f"left cropped line {row} of report" for row in range(8)),
            *(f"right cropped line {row} of report" for row in range(8)),
        ]


class TestTablePageReadingOrder:
    """A page of table bands through the layout probe: one flow whose rows are
    the records, a wrapped description's lines inside their record, and a page
    that mixes two-column prose with a table, which keeps the two-column verdict
    only while the table stays inside the crossing cap."""

    def test_a_wrapped_description_reads_inside_its_record(self) -> None:
        (page,) = page_layout(data=generate_pdf_layout_wrapped_table())
        columns = page.columns
        assert columns is not None
        assert (columns.column_count, columns.gutter) == (1, None)
        assert columns.left_line_count == 6, "five records, one of them two rows tall"
        assert [page.spans[index].text for index in page.visual_order] == [
            "HVAC Rooftop Unit Replacement and",
            "Controls Upgrade Phase 2",
            "12,500",
            "$450,000",
            "Window resealing and glazing works",
            "3,200",
            "$180,000",
            "Lobby millwork refinishing works",
            "1,800",
            "$96,000",
            "Roof drainage improvement works",
            "900",
            "$9,000",
            "Gutter and downpipe renewal works",
            "2,400",
            "$12,000",
        ]

    def test_a_bottom_aligned_wrapped_record_reads_like_the_top_aligned_one(self) -> None:
        """Where the continuation is drawn does not change what a reader takes
        in: the values still close the record."""
        top = page_layout(data=generate_pdf_layout_wrapped_table())[0]
        bottom = page_layout(data=generate_pdf_layout_wrapped_table_bottom_aligned())[0]
        assert [top.spans[index].text for index in top.visual_order] == [
            bottom.spans[index].text for index in bottom.visual_order
        ]
        assert bottom.columns is not None
        assert bottom.columns.left_line_count == 6

    def test_a_middle_aligned_wrapped_record_keeps_its_lines_together(self) -> None:
        """The values sit on the record's middle row, and the region gap between
        the two records is what says which lines belong to which record."""
        (page,) = page_layout(data=generate_pdf_layout_wrapped_table_middle_aligned())
        columns = page.columns
        assert columns is not None
        assert columns.left_line_count == 6
        assert [page.spans[index].text for index in page.visual_order] == [
            "HVAC Rooftop Unit Replacement and",
            "Controls Upgrade Phase 2",
            "Window resealing and glazing works",
            "18,400",
            "$230,000",
            "Lobby millwork refinishing works",
            "Roof drainage improvement works",
            "Gutter and downpipe renewal works",
            "3,200",
            "$41,000",
        ]

    def test_a_blank_middle_cell_is_its_own_record(self) -> None:
        """A row whose quantity is blank still carries a price, so it opens a
        record instead of continuing the description above it."""
        (page,) = page_layout(data=generate_pdf_layout_wrapped_table_blank_cell())
        columns = page.columns
        assert columns is not None
        assert columns.left_line_count == 6
        ordered = [page.spans[index].text for index in page.visual_order]
        assert ordered[:4] == [
            "HVAC Rooftop Unit Replacement and",
            "12,500",
            "$450,000",
            "Window resealing and glazing works",
        ]
        assert ordered[4] == "$180,000", "the blank quantity stays blank and the price its own"
        assert ordered[-3:] == ["Controls Upgrade Phase 2", "700", "$5,000"]

    def test_a_bold_subheader_reads_between_the_records(self) -> None:
        """A bold row with no values of its own is a subheader, not the wrapped
        continuation of the description above it."""
        (page,) = page_layout(data=generate_pdf_layout_wrapped_table_subheader())
        columns = page.columns
        assert columns is not None
        assert columns.left_line_count == 6, "the subheader's own row plus five records"
        assert [page.spans[index].text for index in page.visual_order][:4] == [
            "HVAC Rooftop Unit Replacement and",
            "1,200",
            "$10,000",
            "Fascia repairs",
        ]

    def test_a_stacked_table_page_reads_its_bands_top_to_bottom(self) -> None:
        """A section of prose, a three-column table, a heading of its own, and a
        four-column table: one flow whose rows run down the page in that order, so
        the second table keeps its own schema and its own place."""
        (page,) = page_layout(data=generate_pdf_layout_stacked_tables())
        columns = page.columns
        assert columns is not None
        assert (columns.column_count, columns.gutter) == (1, None)
        assert columns.left_line_count == 10, (
            "three prose rows, three records, the heading, and three more records"
        )
        section = "Quarterly engineering report covering the whole program, its appendix"
        ordered = [page.spans[index].text for index in page.visual_order]
        assert ordered[:3] == [section] * 3
        assert ordered[3:12] == [
            "HVAC Rooftop Unit Replacement and",
            "12,500",
            "$450,000",
            "Window resealing and glazing works",
            "3,200",
            "$180,000",
            "Lobby millwork refinishing works",
            "1,800",
            "$96,000",
        ]
        assert ordered[12] == "Schedule two"
        assert ordered[13:17] == [
            "HVAC Rooftop Unit Replacement and",
            "12,500",
            "$450,000",
            "March",
        ]
        assert ordered[-1] == "May", "the second table's own fourth column closes the page"

    def test_a_table_below_two_column_prose_keeps_the_two_column_verdict(self) -> None:
        """The table's descriptions reach back into the prose gutter, so the table
        is its own band and its records stay whole, while the page still reports
        the two columns it reads first."""
        (page,) = page_layout(data=generate_pdf_layout_prose_and_table())
        columns = page.columns
        assert columns is not None
        assert columns.column_count == 2
        gutter_x0, gutter_x1 = columns.gutter
        assert 0.0 <= gutter_x0 < gutter_x1 <= page.geometry.width_pt
        assert (columns.left_line_count, columns.right_line_count) == (8, 8)
        assert columns.crossing_ratio is not None
        assert 0.0 < columns.crossing_ratio <= 0.25, (
            "the table sits inside the crossing cap a mixed page is read within"
        )
        ordered = [page.spans[index].text for index in page.visual_order]
        assert ordered[-12:] == [
            "HVAC Rooftop Unit Replacement and",
            "12,500",
            "$450,000",
            "Window resealing and glazing works",
            "3,200",
            "$180,000",
            "Lobby millwork refinishing works",
            "1,800",
            "$96,000",
            "Roof drainage improvement works",
            "900",
            "$9,000",
        ]

    @pytest.mark.parametrize("column_count", [12, 16], ids=["twelve", "sixteen"])
    def test_a_wide_schedule_reads_up_to_the_column_cap(self, column_count: int) -> None:
        """A schedule of short value columns reads as one flow with one record per
        row, up to the sixteen-column cap the table rules hold."""
        (page,) = page_layout(data=generate_pdf_layout_wide_schedule(columns=column_count))
        columns = page.columns
        assert columns is not None
        assert (columns.column_count, columns.gutter) == (1, None)
        assert columns.left_line_count == 6
        assert sorted(page.visual_order) == list(range(len(page.spans)))
        assert len(page.spans) == 6 * column_count

    def test_blank_rightmost_cells_preserve_records_and_refuse_ambiguous_mixed_rows(
        self,
    ) -> None:
        """A blank rightmost numeric cell still anchors via its numeric sibling,
        a blank rightmost scalar cell still anchors in an all-scalar table, and
        a uniform-pitch non-numeric cell beside a blank numeric column fails
        closed instead of corrupting record order."""
        from documents import pdf_table_ops

        base_numeric = [
            ("HVAC Rooftop Unit Replacement and", "12,500", "$450,000"),
            ("Window resealing and glazing works", "3,200", "$180,000"),
            ("Lobby millwork refinishing works", "1,800", "$96,000"),
            ("Roof drainage improvement works", "900", "$9,000"),
            ("Gutter and downpipe renewal works", "2,400", "$12,000"),
            ("Controls Upgrade Phase 2", "700", "$5,000"),
        ]
        for blank_row in (0, 3, 5):
            rows = [
                (desc, qty, "" if idx == blank_row else price)
                for idx, (desc, qty, price) in enumerate(base_numeric)
            ]
            pdf = generate_pdf_layout("\n".join(pdf_table_ops(rows)).encode("ascii"))
            (page,) = page_layout(data=pdf)
            assert page.columns is not None
            assert (page.columns.column_count, page.columns.gutter) == (1, None)
            assert page.columns.left_line_count == 6
            assert page.visual_order is not None
            expected = [cell for row in rows for cell in row if cell]
            assert [page.spans[i].text for i in page.visual_order] == expected

        all_scalar_rows = [
            ("HVAC Rooftop Unit Replacement and", "Alice", "Open"),
            ("Window resealing and glazing works", "Bob", ""),
            ("Lobby millwork refinishing works", "Carol", "Closed"),
            ("Roof drainage improvement works", "Dave", "Open"),
            ("Gutter and downpipe renewal works", "Erin", "Closed"),
            ("Controls Upgrade Phase 2", "Frank", ""),
        ]
        scalar_pdf = generate_pdf_layout(
            "\n".join(pdf_table_ops(all_scalar_rows)).encode("ascii")
        )
        (scalar_page,) = page_layout(data=scalar_pdf)
        assert scalar_page.columns is not None
        assert scalar_page.columns.left_line_count == 6
        assert scalar_page.visual_order is not None
        assert [scalar_page.spans[i].text for i in scalar_page.visual_order] == [
            cell for row in all_scalar_rows for cell in row if cell
        ]

        ambiguous_rows = [
            ("HVAC Rooftop Unit Replacement and", "Open", "$450,000"),
            ("Window resealing and glazing works", "Pending", ""),
            ("Lobby millwork refinishing works", "Closed", "$96,000"),
            ("Roof drainage improvement works", "Open", "$9,000"),
            ("Gutter and downpipe renewal works", "Closed", "$12,000"),
            ("Controls Upgrade Phase 2", "Open", "$5,000"),
        ]
        ambiguous_pdf = generate_pdf_layout(
            "\n".join(pdf_table_ops(ambiguous_rows)).encode("ascii")
        )
        (ambiguous_page,) = page_layout(data=ambiguous_pdf)
        assert ambiguous_page.columns is None
        assert ambiguous_page.visual_order is None

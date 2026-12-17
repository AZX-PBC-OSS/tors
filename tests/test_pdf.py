"""The PDF surface (`pdf_extract`/`pdf_page_count`/`pdf_page_markdown`/
`pdf_page_text`): correctness over real PDF bytes, the structure-preservation
properties that motivated the surface (headings, links, column separation,
reading-order layout), error mapping, concurrent correctness under real
parallelism (the GIL is
released, so N threads run the native core simultaneously: the property pdfium
does not have), and the GIL-release band, pinned with the suite's shared
heartbeat methodology.

Why this surface exists (the caller's history): the knowledge-indexing
caller routed born-digital PDFs through pypdf (pure Python, GIL-held at
bytecode granularity, no structure output, merges visual lines across column
gaps) and pdfium entered its tree only as a transitive of the heavy OCR
fallback, where it is lock-guarded inside that library and isolated in a child
process; but pdfium itself is not thread-safe and its bindings hold the GIL
per call, so it could never be the fast path. pdf_oxide measured better on
every axis that matters here (structure, links, columns, speed, 100% pass rate
on the veraPDF/pdf.js/SafeDocs corpora); and called directly from Rust under
``py.detach``, its whole open+extract+convert pass is GIL-free.

Fixtures are hand-built PDF bytes (the same byte-deterministic object-graph
pattern as ``documents.generate_pdf``), so every property under test (a
/Link annotation, a two-column content stream, a 24pt heading line, a
contentless page) is visible and greppable in this file rather than hidden
inside a binary blob. The corpus document (``documents.generate_pdf()``) adds
a FlateDecode + WinAnsi non-ASCII case the hand-built fixtures don't cover.

GIL band (measured on the dev box, ambient load noted per cell,
the corrected ``_gap_and_wall_during`` harness, 5 samples):

- ``pdf_extract`` over a ~470KB single-page document (6,000 lines): walls
  130-160ms, worst gaps 10.7-13.9ms (ratio 0.07-0.10): the 10ms ping floor
  plus the O(output) return marshalling (one str per page, here one, plus the
  markdown string), the same marshalling class as ``finalize``'s two output
  strings. A detach regression holds the whole ~140ms wall (ratio ~1.0) and
  fails both budgets by an order of magnitude; the red side was also measured
  directly against the official pdf_oxide pyo3 wheel (GIL-held per call:
  worst gap 23.6ms on a 9-page/33KB document under a 10ms ping), the
  hazard this wrapper exists to remove.
- Budgets: the suite's shared 0.30 ratio and 100ms ceiling hold ~3x margin on
  the worst measured ratio and ~7x on the worst measured gap.

Concurrency: 8 threads, one ``pdf_extract`` each over the same file: with the
GIL released these are 8 simultaneously-running native extractions (pdfium
cannot do this without an external global lock; its own bindings document the
hazard). The assertion is not just "no crash": every thread's result must be
byte-identical to the single-threaded answer.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from pathlib import Path

import pytest
from test_gil_release import _assert_loop_stays_responsive

from documents import (
    PDF_TEXT,
    generate_pdf,
    generate_pdf_encrypted_dct,
    generate_pdf_invisible_sidecar,
    generate_pdf_layout_ambiguous_wrapped_table,
    generate_pdf_layout_article,
    generate_pdf_layout_baseline,
    generate_pdf_layout_bullets,
    generate_pdf_layout_columns,
    generate_pdf_layout_grid,
    generate_pdf_layout_kerned,
    generate_pdf_layout_link,
    generate_pdf_layout_margin_stamp_beside_prose,
    generate_pdf_layout_mirrored_run,
    generate_pdf_layout_paragraph_gap,
    generate_pdf_layout_paragraph_heading,
    generate_pdf_layout_paragraph_indent,
    generate_pdf_layout_paragraph_list,
    generate_pdf_layout_paragraph_prose,
    generate_pdf_layout_paragraph_wrapped_heading,
    generate_pdf_layout_prose_and_table,
    generate_pdf_layout_rail,
    generate_pdf_layout_rotated,
    generate_pdf_layout_rotated_label_in_body,
    generate_pdf_layout_sideways_columns,
    generate_pdf_layout_sideways_prose,
    generate_pdf_layout_skewed_run,
    generate_pdf_layout_space_run,
    generate_pdf_layout_stacked_tables,
    generate_pdf_layout_table_dominant_page,
    generate_pdf_layout_title_beside_sideways_table,
    generate_pdf_layout_wide_schedule,
    generate_pdf_layout_wmode1,
    generate_pdf_layout_wrapped_table,
    generate_pdf_layout_wrapped_table_blank_cell,
    generate_pdf_layout_wrapped_table_bottom_aligned,
    generate_pdf_layout_wrapped_table_middle_aligned,
    generate_pdf_layout_wrapped_table_subheader,
    generate_pdf_mixed,
    generate_pdf_scanned,
    generate_pdf_script_page,
    generate_pdf_two_page,
    generate_pdf_unicode_text,
    generate_pdf_zero_pages,
    pdf_from_objects,
    pdf_page_objects,
    pdf_prose_and_table_page_text,
    pdf_records_text,
    pdf_stacked_tables_page_text,
    pdf_wrapped_table_page_text,
    script_letters,
)
from tors.documents import (
    page_geometry,
    page_layout,
    pdf_classify,
    pdf_extract,
    pdf_link_uris,
    pdf_page_count,
    pdf_page_labels,
    pdf_page_markdown,
    pdf_page_text,
    to_markdown,
)


def _write(tmp_path: Path, name: str, blob: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(blob)
    return str(path)


def _digital_pdf(text: str, *, font_size: int = 12) -> bytes:
    content = f"BT /F1 {font_size} Tf 50 700 Td ({text}) Tj ET".encode("ascii")
    return pdf_from_objects(pdf_page_objects(content))


def _text_run(text: str, *, y: int = 400, rendering: int = 0) -> bytes:
    """One Helvetica run at a mid-page baseline: ``y=400`` keeps a lone
    page-number digit out of the engine's running-artifact band, where it would
    be dropped from the page's text entirely."""
    return f"BT /F1 12 Tf {rendering} Tr 50 {y} Td ({text}) Tj ET".encode("ascii")


def _content_pdf(content: bytes, *, image: bytes | None = None) -> bytes:
    """One page carrying ``content``: the font is always ``/F1``, and ``image``
    (when given) is the page's ``/Im0`` XObject."""
    return pdf_from_objects(pdf_page_objects(content, image=image))


def _blank_pdf() -> bytes:
    return pdf_from_objects(
        [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]
    )


def _multi_page_pdf(page_count: int) -> bytes:
    """N single-line pages (including N=0), built with the shared xref writer."""
    objects: list[bytes] = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"",  # slot 2: filled once page object IDs are known
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    kids: list[bytes] = []
    for idx in range(page_count):
        page_id = len(objects) + 1
        stream_id = page_id + 1
        kids.append(f"{page_id} 0 R".encode("ascii"))
        content = f"BT /F1 12 Tf 50 700 Td (Page {idx} body text) Tj ET".encode("ascii")
        objects.append(
            (
                "<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >>"
                f" /MediaBox [0 0 612 792] /Contents {stream_id} 0 R >>"
            ).encode("ascii")
        )
        objects.append(
            f"<< /Length {len(content)} >>\nstream\n".encode("ascii") + content + b"\nendstream"
        )
    objects[1] = (
        b"<< /Type /Pages /Kids [" + b" ".join(kids) + f"] /Count {page_count} >>".encode("ascii")
    )
    return pdf_from_objects(objects)


def _two_page_pdf(first: str, second: str) -> bytes:
    """Two pages, one line each: pins page order and the per-page list shape."""
    c1 = f"BT /F1 12 Tf 50 700 Td ({first}) Tj ET".encode("ascii")
    c2 = f"BT /F1 12 Tf 50 700 Td ({second}) Tj ET".encode("ascii")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >>"
        b" /MediaBox [0 0 612 792] /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(c1)} >>\nstream\n".encode("ascii") + c1 + b"\nendstream",
        b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >>"
        b" /MediaBox [0 0 612 792] /Contents 7 0 R >>",
        f"<< /Length {len(c2)} >>\nstream\n".encode("ascii") + c2 + b"\nendstream",
    ]
    return pdf_from_objects(objects)


def _two_column_pdf() -> bytes:
    """A left column (x=50) and a right column (x=350), three lines each: the
    layout where plain-text extraction interleaves columns into single visual
    lines and the markdown reading-order pass must not."""
    content = (
        b"BT /F1 12 Tf 50 700 Td (LEFT-A first line) Tj 0 -14 Td (LEFT-A second) Tj"
        b" 0 -14 Td (LEFT-A third) Tj ET\n"
        b"BT /F1 12 Tf 350 700 Td (RIGHT-B first line) Tj 0 -14 Td (RIGHT-B second)"
        b" Tj 0 -14 Td (RIGHT-B third) Tj ET"
    )
    return pdf_from_objects(pdf_page_objects(content))


def _link_pdf() -> bytes:
    """A page whose only text sits under a /Link annotation with a /URI action:
    the fixture that pins [text](uri) in the markdown output."""
    content = b"BT /F1 12 Tf 72 700 Td (Visit the handbook) Tj ET"
    annot = (
        b"<< /Type /Annot /Subtype /Link /Rect [72 695 200 715]"
        b" /A << /Type /Action /S /URI /URI (https://handbook.example.com/guide) >>"
        b" /Border [0 0 1] >>"
    )
    return pdf_from_objects(pdf_page_objects(content, annots=True) + [annot])


def _heading_pdf() -> bytes:
    """A 24pt line over 12pt body: heading detection keys off font size."""
    content = (
        b"BT /F1 24 Tf 50 700 Td (Quarterly Report) Tj ET\n"
        b"BT /F1 12 Tf 50 660 Td (Revenue grew twelve percent.) Tj ET"
    )
    return pdf_from_objects(pdf_page_objects(content))


def _placed_image(width: int, height: int, x: int, y: int) -> bytes:
    """The ``cm`` that paints ``/Im0`` at ``(x, y)`` across ``width`` x
    ``height`` user-space points."""
    return f"q {width} 0 0 {height} {x} {y} cm /Im0 Do Q".encode("ascii")


# The classification fixtures' two shared content streams: a full-page scan
# draw, and an OCR sidecar's wholly invisible `3 Tr` text layer.
_FULL_PAGE_SCAN = _placed_image(612, 792, 0, 0)
_INVISIBLE_SIDECAR_TEXT = (
    b"BT /F1 12 Tf 3 Tr 50 700 Td "
    b"(Searchable invisible OCR text layer over scanned page.) Tj ET"
)


def _big_pdf(lines: int) -> bytes:
    """One page, `lines` text-showing operators: the input-scaling cell for the
    GIL band (a ~80-byte sentence per line, so 6,000 lines is ~470KB of text)."""
    sentence = "The transformer maintenance schedule covers 138kV oil-filled units."
    moves = ["BT", "/F1 12 Tf 50 750 Td"]
    for _ in range(lines):
        moves.append(f"({sentence}) Tj")
        moves.append("0 -12 Td")
    moves.append("ET")
    content = "\n".join(moves).encode("ascii")
    return pdf_from_objects(pdf_page_objects(content))


def _rich_multi_page_pdf() -> bytes:
    """A real fpdf2 document rewritten by pypdf: four pages carrying a
    heading, a GFM table, a link, and a two-column block (page 0), a
    contentless blank page (page 1), a literal `---` line over body text
    (page 2), and an appendix (page 3), under a custom pypdf /PageLabels
    tree (lower-roman, then two prefixed decimal ranges). The fixture pins
    per-page alignment with the page count, label, and layout probes on a
    document a real writer produced."""
    import io

    from fpdf import FPDF
    from pypdf import PdfWriter
    from pypdf.constants import PageLabelStyle

    pdf = FPDF()
    pdf.set_auto_page_break(False)
    pdf.add_page()
    pdf.set_font("helvetica", size=24)
    pdf.set_xy(20, 20)
    pdf.cell(0, 12, "Quarterly Torque Report")
    pdf.set_font("helvetica", size=11)
    pdf.set_xy(20, 45)
    pdf.multi_cell(170, 6, "Revenue grew twelve percent across the field fleet.")
    with pdf.table(col_widths=(40, 40), text_align="LEFT") as table:
        row = table.row()
        row.cell("Unit")
        row.cell("Status")
        row = table.row()
        row.cell("T-101")
        row.cell("healthy")
    pdf.set_xy(20, 150)
    pdf.cell(0, 8, "Visit the handbook", link="https://handbook.example.com/guide")
    pdf.set_xy(20, 180)
    pdf.multi_cell(80, 6, "LEFT column first line\nLEFT column second line")
    pdf.set_xy(110, 180)
    pdf.multi_cell(80, 6, "RIGHT column first line\nRIGHT column second line")
    pdf.add_page()
    pdf.add_page()
    pdf.set_font("helvetica", size=12)
    pdf.set_xy(20, 20)
    pdf.cell(0, 8, "---")
    pdf.set_xy(20, 60)
    pdf.multi_cell(170, 6, "Body text under the rule.")
    pdf.add_page()
    pdf.set_font("helvetica", size=11)
    pdf.set_xy(20, 20)
    pdf.multi_cell(170, 6, "Appendix page for label coverage.")
    writer = PdfWriter()
    writer.append(io.BytesIO(bytes(pdf.output())))
    writer.set_page_label(0, 1, PageLabelStyle.LOWERCASE_ROMAN, start=1)
    writer.set_page_label(2, 2, PageLabelStyle.DECIMAL, prefix="A-", start=1)
    writer.set_page_label(3, 3, PageLabelStyle.DECIMAL, prefix="B-", start=1)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


class TestPdfExtract:
    def test_born_digital_page_text_and_markdown(self, tmp_path: Path) -> None:
        path = _write(
            tmp_path,
            "digital.pdf",
            _digital_pdf("This PDF has a genuine text layer with plenty of characters."),
        )
        pages, markdown = pdf_extract(path)
        assert pages == ["This PDF has a genuine text layer with plenty of characters."]
        assert "genuine text layer" in markdown

    def test_corpus_document_with_flate_and_winansi(self, tmp_path: Path) -> None:
        """The corpus fixture: FlateDecode content stream, WinAnsi font, non-ASCII
        (e-acute) text: the encoded-stream path the bare fixtures don't cover."""
        path = _write(tmp_path, "corpus.pdf", generate_pdf())
        pages, markdown = pdf_extract(path)
        assert len(pages) == 1
        for line in PDF_TEXT.splitlines():
            assert line in pages[0]
            assert line in markdown

    def test_two_pages_come_back_in_page_order(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "two.pdf", _two_page_pdf("first page line", "second page line"))
        pages, markdown = pdf_extract(path)
        assert pages == ["first page line", "second page line"]
        assert "first page line" in markdown
        assert "second page line" in markdown

    @pytest.mark.parametrize("page_count", [0, 1, 8, 9, 12])
    def test_multi_page_markdown_matches_to_markdown(self, page_count: int) -> None:
        blob = _multi_page_pdf(page_count)
        pages, markdown = pdf_extract(data=blob)
        fmt, whole_markdown = to_markdown(data=blob)
        assert fmt == "pdf"
        assert len(pages) == page_count
        assert pages == [f"Page {idx} body text" for idx in range(page_count)]
        assert markdown == whole_markdown

    def test_rich_multi_page_markdown_matches_to_markdown_and_page_markdown(self) -> None:
        blob = _rich_multi_page_pdf()
        pages, markdown = pdf_extract(data=blob)
        fmt, whole_markdown = to_markdown(data=blob)
        per_page = pdf_page_markdown(data=blob)
        assert fmt == "pdf"
        assert len(pages) == len(per_page)
        assert markdown == whole_markdown == "\n---\n\n".join(per_page)

    def test_contentless_page_is_empty_not_an_error(self, tmp_path: Path) -> None:
        """The scanned-PDF routing case: an image-only page has no text layer, which
        must read as empty output (the caller routes to OCR), never as a raise."""
        path = _write(tmp_path, "blank.pdf", _blank_pdf())
        pages, markdown = pdf_extract(path)
        assert pages == [""]
        assert markdown == ""

    def test_unparseable_bytes_raise_value_error(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "garbage.pdf", b"not a pdf at all")
        with pytest.raises(ValueError):
            pdf_extract(path)

    def test_missing_file_raises_oserror(self, tmp_path: Path) -> None:
        with pytest.raises(OSError):
            pdf_extract(str(tmp_path / "nope.pdf"))


class TestStructurePreservation:
    def test_markdown_detects_headings(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "heading.pdf", _heading_pdf())
        _, markdown = pdf_extract(path)
        assert "# Quarterly Report" in markdown
        assert "Revenue grew twelve percent." in markdown

    def test_markdown_renders_link_annotations(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "link.pdf", _link_pdf())
        pages, markdown = pdf_extract(path)
        assert "[Visit the handbook](https://handbook.example.com/guide)" in markdown
        # Links are annotation-derived: the per-page plain text carries the
        # label only, never the URI.
        assert "handbook.example.com" not in pages[0]
        assert "Visit the handbook" in pages[0]

    def test_markdown_renders_link_annotation_alongside_page_image(self, tmp_path: Path) -> None:
        """Combining ``image=...`` (object 6) with ``annots=True`` (object 7)
        keeps both the XObject and the appended ``/Link`` annotation valid."""
        image = (
            b"<< /Type /XObject /Subtype /Image /Width 2 /Height 2 "
            b"/ColorSpace /DeviceGray /BitsPerComponent 8 /Length 4 >>\n"
            b"stream\n\x00\x00\x00\x00\nendstream"
        )
        content = (
            _placed_image(100, 100, 72, 500)
            + b"\nBT /F1 12 Tf 72 700 Td (Visit the handbook) Tj ET"
        )
        annot = (
            b"<< /Type /Annot /Subtype /Link /Rect [72 695 200 715]"
            b" /A << /Type /Action /S /URI /URI (https://handbook.example.com/guide) >>"
            b" /Border [0 0 1] >>"
        )
        blob = pdf_from_objects(pdf_page_objects(content, image=image, annots=True) + [annot])
        path = _write(tmp_path, "image_and_link.pdf", blob)
        pages, markdown = pdf_extract(path)
        assert "[Visit the handbook](https://handbook.example.com/guide)" in markdown
        assert "Visit the handbook" in pages[0]
        from tors.documents import page_images

        (page,) = page_images(path)
        assert len(page.images) == 1
        assert (page.images[0].width_px, page.images[0].height_px) == (2, 2)

    def test_markdown_keeps_columns_as_separate_blocks(self, tmp_path: Path) -> None:
        """The measured failure mode this pins: whole-document plain text joins a
        left and right column into one visual line ("LEFT-A first line RIGHT-B
        first line"); the markdown reading-order pass must keep them apart."""
        path = _write(tmp_path, "twocol.pdf", _two_column_pdf())
        _, markdown = pdf_extract(path)
        left_block = markdown.index("LEFT-A first line")
        right_block = markdown.index("RIGHT-B first line")
        assert left_block < right_block
        for line in markdown.splitlines():
            assert not ("LEFT-A" in line and "RIGHT-B" in line), line


class TestPdfPageCount:
    def test_counts_pages(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "two.pdf", _two_page_pdf("a", "b"))
        assert pdf_page_count(path) == 2

    def test_unparseable_bytes_raise_value_error(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "garbage.pdf", b"not a pdf at all")
        with pytest.raises(ValueError):
            pdf_page_count(path)

    def test_missing_file_raises_oserror(self, tmp_path: Path) -> None:
        with pytest.raises(OSError):
            pdf_page_count(str(tmp_path / "nope.pdf"))


class TestPdfPageMarkdown:
    """The per-page markdown surface: one string per physical page from one
    open, parallel to the page count/labels/layout probes, whose join with
    the whole-document separator is `to_markdown`'s output byte-for-byte.
    Blank and scanned pages keep their own empty entry at their own index
    (never omitted), and `pages=` is the conversion pair's selection
    contract: normalized into document order, so a scanned page can be
    skipped without shifting later indices."""

    def test_a_rich_multi_page_pdf_aligns_with_the_page_count_labels_and_layout(
        self, tmp_path: Path
    ) -> None:
        path = _write(tmp_path, "rich.pdf", _rich_multi_page_pdf())
        pages = pdf_page_markdown(path)
        labels = pdf_page_labels(path)
        layout = page_layout(path)
        assert len(pages) == pdf_page_count(path) == len(labels) == len(layout) == 4
        for index, (markdown, label, unit) in enumerate(zip(pages, labels, layout, strict=True)):
            assert isinstance(markdown, str), index
            assert isinstance(label, str), index
            assert unit.page_index == index
        assert labels == ["i", "ii", "A-1", "B-1"]
        # Page 0's structure survives the conversion: heading, table, link,
        # and the two columns as separate blocks (never one interleaved line).
        assert "# Quarterly Torque Report" in pages[0]
        assert "| Unit | Status |" in pages[0]
        assert "[Visit the handbook](https://handbook.example.com/guide)" in pages[0]
        assert pages[0].index("LEFT column first line") < pages[0].index("RIGHT column first line")
        for line in pages[0].splitlines():
            assert not ("LEFT column" in line and "RIGHT column" in line), line
        # The contentless blank page is its own empty entry, at its own index.
        assert pages[1] == ""
        # A literal `---` line in a page is content, not a page boundary: page
        # 2 stays one entry carrying the rule and the body under it.
        assert pages[2].startswith("---\n")
        assert "Body text under the rule." in pages[2]
        assert "Appendix page for label coverage." in pages[3]
        assert "\n---\n\n".join(pages) == to_markdown(path)[1]

    @pytest.mark.parametrize(
        "path",
        sorted((Path(__file__).parent / "engines_corpus").glob("*.pdf")),
        ids=lambda path: path.name,
    )
    def test_committed_pdfs_preserve_page_alignment_and_the_join_contract(
        self, path: Path
    ) -> None:
        raw = path.read_bytes()
        pages = pdf_page_markdown(data=raw)

        assert len(pages) == pdf_page_count(data=raw)
        assert "\n---\n\n".join(pages) == to_markdown(data=raw)[1]

    @pytest.mark.parametrize(
        "selection",
        [None, 0, [1], [2, 0], [0, 0], (1, 3)],
        ids=["all", "one-int", "one-list", "unsorted", "duplicated", "range"],
    )
    def test_the_list_joins_to_the_whole_document_conversion_for_every_selection(
        self, tmp_path: Path, selection: int | list[int] | tuple[int, int] | None
    ) -> None:
        path = _write(tmp_path, "rich.pdf", _rich_multi_page_pdf())
        pages = pdf_page_markdown(path, pages=selection)
        assert "\n---\n\n".join(pages) == to_markdown(path, pages=selection)[1]

    def test_selections_normalize_into_document_order(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "rich.pdf", _rich_multi_page_pdf())
        whole = pdf_page_markdown(path)
        # Unsorted and duplicated input is the document's own page order, once
        # each: the output is parallel to sorted(set(pages)).
        assert pdf_page_markdown(path, pages=[2, 0, 2]) == [whole[0], whole[2]]
        assert pdf_page_markdown(path, pages=1) == [whole[1]]
        assert pdf_page_markdown(path, pages=(1, 3)) == whole[1:3]

    def test_selection_refusals_match_the_conversion_pair(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "two.pdf", _two_page_pdf("first page line", "second page line"))
        for bad in ([], [99], [-1], 1.5, True):
            with pytest.raises((TypeError, ValueError)) as raised:
                pdf_page_markdown(path, pages=bad)
            with pytest.raises((TypeError, ValueError)) as reference:
                to_markdown(path, pages=bad)
            assert type(raised.value) is type(reference.value), bad
            assert str(raised.value) == str(reference.value), bad
            assert "Invalid PDF" not in str(raised.value), bad

    def test_zero_page_and_blank_documents_keep_the_empty_shape(self, tmp_path: Path) -> None:
        assert pdf_page_markdown(path=_write(tmp_path, "zero.pdf", generate_pdf_zero_pages())) == []
        assert pdf_page_markdown(data=_blank_pdf()) == [""]

    def test_scanned_pages_are_empty_and_skippable(self) -> None:
        scanned = generate_pdf_scanned()
        assert pdf_page_markdown(data=scanned) == [""]
        mixed = generate_pdf_mixed()
        pages = pdf_page_markdown(data=mixed)
        assert len(pages) == 2
        assert "first page line" in pages[0]
        assert pages[1] == ""
        assert "\n---\n\n".join(pages) == to_markdown(data=mixed)[1]
        assert (
            "\n---\n\n".join(pdf_page_markdown(data=mixed, pages=[0]))
            == to_markdown(data=mixed, pages=[0])[1]
        )

    def test_path_data_backend_and_async_spellings_agree(self, tmp_path: Path) -> None:
        import asyncio

        from tors.documents import Backend, aio

        blob = generate_pdf_two_page()
        path = _write(tmp_path, "two.pdf", blob)
        expected = pdf_page_markdown(path)
        assert pdf_page_markdown(Path(path)) == expected
        assert pdf_page_markdown(data=blob) == expected
        assert pdf_page_markdown(path, backend="oxide") == expected
        assert pdf_page_markdown(data=blob, backend=Backend.OXIDE) == expected
        assert "pdf_page_markdown" in aio.__all__
        assert asyncio.run(aio.pdf_page_markdown(path)) == expected
        assert asyncio.run(aio.pdf_page_markdown(data=blob)) == expected

    def test_an_explicit_input_budget_is_binding_before_any_read(self, tmp_path: Path) -> None:
        blob = generate_pdf_two_page()
        path = _write(tmp_path, "two.pdf", blob)
        assert pdf_page_markdown(path, max_bytes=len(blob)) == pdf_page_markdown(path)
        with pytest.raises(ValueError, match="input ceiling"):
            pdf_page_markdown(path, max_bytes=len(blob) - 1)
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            pdf_page_markdown(path, max_bytes=0)

    def test_anydoc_is_refused_before_the_document_is_read(self, tmp_path: Path) -> None:
        # A contract failure precedes work: the capability refusal is raised
        # under the GIL, ahead of the missing-path read and the encrypted
        # door, so neither a FileNotFoundError nor a door error can win.
        missing = str(tmp_path / "not-there.pdf")
        with pytest.raises(ValueError, match="cannot serve per-page GFM markdown"):
            pdf_page_markdown(path=missing, backend="anydoc")
        # The capability refusal precedes the pages= shape refusal too (the
        # family's refusal order: the lane is checked before the selection).
        with pytest.raises(ValueError, match="cannot serve") as pages_refusal:
            pdf_page_markdown(path=missing, backend="anydoc", pages=[])
        assert "selected no pages" not in str(pages_refusal.value)
        with pytest.raises(ValueError, match="cannot serve") as locked:
            pdf_page_markdown(data=generate_pdf_encrypted_dct(), backend="anydoc")
        assert "encrypted" not in str(locked.value).lower()

    def test_encrypted_pdfs_need_their_password(self) -> None:
        locked = generate_pdf_encrypted_dct()
        with pytest.raises(ValueError, match="encrypt"):
            pdf_page_markdown(data=locked)
        with pytest.raises(ValueError, match="did not unlock"):
            pdf_page_markdown(data=locked, password="wrong")
        unlocked = pdf_page_markdown(data=locked, password="user")
        assert len(unlocked) == 1

    def test_parallel_per_page_extractions_are_byte_identical(self, tmp_path: Path) -> None:
        """8 threads, one `pdf_page_markdown` each, GIL released for every
        native pass: every thread's list must equal the single-threaded one
        exactly (the same non-serialized-parallelism property the extraction
        cell pins, held for the per-page surface)."""
        path = _write(tmp_path, "rich.pdf", _rich_multi_page_pdf())
        expected = pdf_page_markdown(path)
        results: list[list[str]] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(8)

        def worker() -> None:
            try:
                barrier.wait()
                results.append(pdf_page_markdown(path))
            except BaseException as exc:  # noqa: BLE001 -- recorded, asserted below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        assert len(results) == 8
        assert all(result == expected for result in results)

    @pytest.mark.timing
    def test_per_page_markdown_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
        self, tmp_path: Path
    ) -> None:
        """The GIL-release claim, on the per-page surface: the whole
        open+convert pass (every page) runs under one `py.detach`, so a
        caller that off-loads to a thread keeps a loop ticking at the
        suite's shared 10ms heartbeat while a ~470KB document converts.
        A timing-lane cell, deselected by the CI matrix legs that run
        `-m "not timing and not sweep"` (one 3.12 leg runs it)."""
        import asyncio

        path = _write(tmp_path, "big.pdf", _big_pdf(6000))
        asyncio.run(
            _assert_loop_stays_responsive(lambda: asyncio.to_thread(pdf_page_markdown, path))
        )


class TestPdfPageText:
    """The per-page plain-text surface: one string per physical page from one
    open, the standalone form of `pdf_extract`'s per-page text, parallel to
    the page count/labels/layout probes. Blank and scanned pages keep their
    own empty entry at their own index (never omitted), and `pages=` is the
    family's selection contract: normalized into document order, so a scanned
    page can be skipped without shifting later indices."""

    def test_a_rich_multi_page_pdf_matches_the_extracted_text_and_the_page_count(
        self, tmp_path: Path
    ) -> None:
        path = _write(tmp_path, "rich.pdf", _rich_multi_page_pdf())
        pages = pdf_page_text(path)
        extracted, _ = pdf_extract(path)
        assert len(pages) == pdf_page_count(path) == 4
        assert pages == extracted
        for index, text in enumerate(pages):
            assert isinstance(text, str), index
        # Page 0's text layer survives whole; the contentless blank page is
        # its own empty entry at its own index; a literal `---` line is just
        # content here (plain text has no page-boundary marker).
        assert "Quarterly Torque Report" in pages[0]
        assert "Revenue grew twelve percent" in pages[0]
        assert pages[1] == ""
        assert pages[2].startswith("---")
        assert "Body text under the rule." in pages[2]
        assert "Appendix page for label coverage." in pages[3]
        # Plain text carries the link's label, never its URI.
        assert "Visit the handbook" in pages[0]
        assert "handbook.example.com" not in pages[0]

    @pytest.mark.parametrize("layout", ["raw", "visual", "paragraphs"])
    @pytest.mark.parametrize(
        "path",
        sorted((Path(__file__).parent / "engines_corpus").glob("*.pdf")),
        ids=lambda path: path.name,
    )
    def test_committed_pdfs_preserve_page_alignment_and_the_extracted_text(
        self, path: Path, layout: str
    ) -> None:
        raw = path.read_bytes()
        pages = pdf_page_text(data=raw, layout=layout)

        assert len(pages) == pdf_page_count(data=raw)
        assert pages == pdf_extract(data=raw, layout=layout)[0]

    def test_selections_normalize_into_document_order(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "rich.pdf", _rich_multi_page_pdf())
        whole = pdf_page_text(path)
        # Unsorted and duplicated input is the document's own page order, once
        # each: the output is parallel to sorted(set(pages)).
        assert pdf_page_text(path, pages=[2, 0, 2]) == [whole[0], whole[2]]
        assert pdf_page_text(path, pages=1) == [whole[1]]
        assert pdf_page_text(path, pages=(1, 3)) == whole[1:3]

    def test_selection_refusals_match_the_markdown_pair(self, tmp_path: Path) -> None:
        path = _write(tmp_path, "two.pdf", _two_page_pdf("first page line", "second page line"))
        for bad in ([], [99], [-1], 1.5, True):
            with pytest.raises((TypeError, ValueError)) as raised:
                pdf_page_text(path, pages=bad)
            with pytest.raises((TypeError, ValueError)) as reference:
                pdf_page_markdown(path, pages=bad)
            assert type(raised.value) is type(reference.value), bad
            assert str(raised.value) == str(reference.value), bad
            assert "Invalid PDF" not in str(raised.value), bad

    def test_zero_page_and_blank_documents_keep_the_empty_shape(self, tmp_path: Path) -> None:
        assert pdf_page_text(path=_write(tmp_path, "zero.pdf", generate_pdf_zero_pages())) == []
        assert pdf_page_text(data=_blank_pdf()) == [""]

    def test_scanned_pages_are_empty_and_skippable(self) -> None:
        scanned = generate_pdf_scanned()
        assert pdf_page_text(data=scanned) == [""]
        mixed = generate_pdf_mixed()
        pages = pdf_page_text(data=mixed)
        assert len(pages) == 2
        assert "first page line" in pages[0]
        assert pages[1] == ""
        assert pages == pdf_extract(data=mixed)[0]
        assert pdf_page_text(data=mixed, pages=[0]) == [pages[0]]

    def test_path_data_backend_and_async_spellings_agree(self, tmp_path: Path) -> None:
        import asyncio

        from tors.documents import Backend, aio

        blob = generate_pdf_two_page()
        path = _write(tmp_path, "two.pdf", blob)
        expected = pdf_page_text(path)
        assert pdf_page_text(Path(path)) == expected
        assert pdf_page_text(data=blob) == expected
        assert pdf_page_text(path, backend="oxide") == expected
        assert pdf_page_text(data=blob, backend=Backend.OXIDE) == expected
        assert "pdf_page_text" in aio.__all__
        assert asyncio.run(aio.pdf_page_text(path)) == expected
        assert asyncio.run(aio.pdf_page_text(data=blob)) == expected

    def test_an_explicit_input_budget_is_binding_before_any_read(self, tmp_path: Path) -> None:
        blob = generate_pdf_two_page()
        path = _write(tmp_path, "two.pdf", blob)
        assert pdf_page_text(path, max_bytes=len(blob)) == pdf_page_text(path)
        with pytest.raises(ValueError, match="input ceiling"):
            pdf_page_text(path, max_bytes=len(blob) - 1)
        with pytest.raises(ValueError, match="max_bytes must be positive"):
            pdf_page_text(path, max_bytes=0)

    def test_anydoc_is_refused_before_the_document_is_read(self, tmp_path: Path) -> None:
        # A contract failure precedes work: the capability refusal is raised
        # under the GIL, ahead of the missing-path read and the encrypted
        # door, so neither a FileNotFoundError nor a door error can win.
        missing = str(tmp_path / "not-there.pdf")
        with pytest.raises(ValueError, match="cannot serve per-page plain text"):
            pdf_page_text(path=missing, backend="anydoc")
        # The capability refusal precedes the pages= shape refusal too (the
        # family's refusal order: the lane is checked before the selection).
        with pytest.raises(ValueError, match="cannot serve") as pages_refusal:
            pdf_page_text(path=missing, backend="anydoc", pages=[])
        assert "selected no pages" not in str(pages_refusal.value)
        with pytest.raises(ValueError, match="cannot serve") as locked:
            pdf_page_text(data=generate_pdf_encrypted_dct(), backend="anydoc")
        assert "encrypted" not in str(locked.value).lower()

    def test_encrypted_pdfs_need_their_password(self) -> None:
        locked = generate_pdf_encrypted_dct()
        with pytest.raises(ValueError, match="encrypt"):
            pdf_page_text(data=locked)
        with pytest.raises(ValueError, match="did not unlock"):
            pdf_page_text(data=locked, password="wrong")
        assert pdf_page_text(data=locked, password="user") == [""]

    def test_parallel_per_page_text_extractions_are_byte_identical(self, tmp_path: Path) -> None:
        """8 threads, one `pdf_page_text` each, GIL released for every native
        pass: every thread's list must equal the single-threaded one exactly
        (the non-serialized-parallelism property the extraction cell pins,
        held for the per-page text surface)."""
        path = _write(tmp_path, "rich.pdf", _rich_multi_page_pdf())
        expected = pdf_page_text(path)
        results: list[list[str]] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(8)

        def worker() -> None:
            try:
                barrier.wait()
                results.append(pdf_page_text(path))
            except BaseException as exc:  # noqa: BLE001 -- recorded, asserted below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        assert len(results) == 8
        assert all(result == expected for result in results)

    @pytest.mark.timing
    def test_per_page_text_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
        self, tmp_path: Path
    ) -> None:
        """The GIL-release claim, on the per-page text surface: the whole
        open+extract pass (every page) runs under one `py.detach`, so a
        caller that off-loads to a thread keeps a loop ticking at the
        suite's shared 10ms heartbeat while a ~470KB document extracts.
        A timing-lane cell, deselected by the CI matrix legs that run
        `-m "not timing and not sweep"` (one 3.12 leg runs it)."""
        import asyncio

        path = _write(tmp_path, "big.pdf", _big_pdf(6000))
        asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(pdf_page_text, path)))


def _two_column_visual_text() -> str:
    """The two-column fixture's visual reading order: the banner, then the
    left column top to bottom, then the right column, blocks separated by a
    blank line."""
    suffixes = ["one", "two", "three", "four", "five", "six"]
    banner = (
        "annual review of the quarterly engineering program across both "
        "columns and the appendix"
    )
    left = [f"left column body line number {suffix}" for suffix in suffixes]
    right = [f"right column text line number {suffix}" for suffix in suffixes]
    return "\n\n".join([banner, "\n".join(left), "\n".join(right)])


class TestPdfTextLayout:
    """The `layout=` option on `pdf_extract`/`pdf_page_text` (sync and
    `aio`): `"raw"` is the default and the legacy text, `"visual"` renders
    the page's verified column structure in reading order (its split words
    joined by the kern law, its marker columns kept inline, its link targets
    never injected), and `"paragraphs"` adds canonical paragraph restoration
    on top of that order (heading blocks, list items and their continuations,
    indented first lines, and short lines that wrapped early). A page without
    a verified layout falls back to `"raw"` byte for byte, and the markdown
    element never moves. The argument's own type/value taxonomy, its position
    ahead of the read, and the column evidence behind the reading order live in
    the PDF-surfaces and layout suites."""

    def test_raw_is_the_default_and_the_legacy_text(self) -> None:
        """`layout="raw"` is byte-identical to the pre-existing answer on
        every surface, and the default is that same answer."""
        for data in (
            generate_pdf_two_page(),
            generate_pdf_layout_columns(),
            generate_pdf_layout_rail(),
        ):
            pages, markdown = pdf_extract(data=data)
            assert pdf_extract(data=data, layout="raw") == (pages, markdown)
            assert pdf_page_text(data=data) == pages
            assert pdf_page_text(data=data, layout="raw") == pages

    def test_paragraph_opens_a_heading_block_without_a_vertical_gap(self) -> None:
        """A larger short line at the body's own 12 pt leading: no vertical gap
        separates it, so only the heading rule can, and the visual order alone
        keeps the uniform leading as soft wraps."""
        data = generate_pdf_layout_paragraph_heading()
        (page,) = page_layout(data=data)
        assert page.columns is not None and page.columns.column_count == 1
        body = "\n".join(["quarterly engineering report"] * 7)
        assert pdf_page_text(data=data, layout="paragraphs") == [
            f"quarterly review\n\n{body}"
        ]
        assert pdf_page_text(data=data, layout="visual") == [f"quarterly review\n{body}"]

    def test_paragraph_keeps_a_wrapped_heading_in_one_block(self) -> None:
        """A heading wrapped onto two rows is one block: its own rows stay soft
        wraps and only its boundaries are paragraph breaks."""
        data = generate_pdf_layout_paragraph_wrapped_heading()
        (page,) = page_layout(data=data)
        assert page.columns is not None and page.columns.column_count == 1
        body = "\n".join(["quarterly engineering report"] * 6)
        assert pdf_page_text(data=data, layout="paragraphs") == [
            f"quarterly engineering review of\nthe whole program\n\n{body}"
        ]

    def test_paragraph_opens_list_items_and_wraps_their_continuations(self) -> None:
        """Each item opens a block, an indented continuation wraps inside it,
        and the dedent back to the body margin closes the list."""
        data = generate_pdf_layout_paragraph_list()
        (page,) = page_layout(data=data)
        assert page.columns is not None and page.columns.column_count == 1
        prose = "\n".join(["quarterly engineering report"] * 4)
        expected = (
            f"{prose}\n\n- quarterly engineering report\ncontinued item text\n\n"
            "1. second quarterly item\ncontinued item text\n\n"
            "quarterly engineering report"
        )
        assert pdf_page_text(data=data, layout="paragraphs") == [expected]

    def test_paragraph_opens_an_indented_first_line(self) -> None:
        """An indented first line opens a paragraph after a full-measure line;
        the rows that follow it soft-wrap inside that paragraph."""
        data = generate_pdf_layout_paragraph_indent()
        (page,) = page_layout(data=data)
        assert page.columns is not None and page.columns.column_count == 1
        body = "quarterly engineering report"
        expected = (
            "\n".join([body] * 4) + f"\n\n{body}\n" + "\n".join([body] * 3)
        )
        assert pdf_page_text(data=data, layout="paragraphs") == [expected]

    def test_paragraph_short_sentence_ends_prose_block(self) -> None:
        """A short sentence with room for the next row's first word ends a
        paragraph without any vertical-gap or style signal."""
        data = generate_pdf_layout_paragraph_prose()
        (page,) = page_layout(data=data)
        assert page.columns is not None and page.columns.column_count == 1
        body = "quarterly engineering report and analysis"
        expected = (
            "\n".join([body] * 4)
            + "\nquarterly report.\n\n"
            + "\n".join([body] * 3)
        )
        assert pdf_page_text(data=data, layout="paragraphs") == [expected]

    def test_paragraph_one_and_a_half_line_gap_opens_a_block(self) -> None:
        """An 18 pt gap among 12 pt pitches is 1.5 times the line pitch and
        opens a block through the real PDF extraction surface."""
        data = generate_pdf_layout_paragraph_gap()
        (page,) = page_layout(data=data)
        assert page.columns is not None and page.columns.column_count == 1
        body = "quarterly engineering report"
        assert pdf_page_text(data=data, layout="paragraphs") == [
            "\n\n".join(("\n".join([body] * 4), "\n".join([body] * 4)))
        ]

    @pytest.mark.parametrize(
        "pdf",
        [
            pytest.param(generate_pdf_layout_rail(), id="right-aligned-rail"),
            pytest.param(generate_pdf_layout_columns(), id="two-column"),
            pytest.param(generate_pdf_layout_bullets(), id="marker-column"),
            pytest.param(generate_pdf_layout_kerned(), id="split-words"),
        ],
    )
    def test_paragraph_adds_no_breaks_a_page_does_not_support(self, pdf: bytes) -> None:
        """A rail value, a marker column, and split words keep their visual
        rendering in paragraph mode: the paragraph rules only add a break where
        the geometry is evidence of one."""
        assert pdf_page_text(data=pdf, layout="paragraphs") == pdf_page_text(
            data=pdf, layout="visual"
        )

    def test_visual_reads_a_verified_single_column_rail_inline(self) -> None:
        """The rail page is a verified single column whose values sit on
        their own row: the raw assembly reads every body line and then every
        value, while visual order keeps each value on its entry's line. The
        detected layout is pinned first, so the assertion cannot pass through
        the raw fallback."""
        data = generate_pdf_layout_rail()
        (page,) = page_layout(data=data)
        assert page.columns is not None
        assert (page.columns.column_count, page.columns.left_line_count) == (1, 6)
        assert page.columns.right_line_count == 0

        raw = pdf_page_text(data=data)[0]
        visual = pdf_page_text(data=data, layout="visual")[0]
        assert visual == "\n".join(["quarterly engineering report 12"] * 6)
        assert raw != visual, "the engine's own order is not the rail's row order"

    def test_visual_reads_a_verified_two_column_page_column_by_column(self) -> None:
        """The tight-gutter two-column page under a banner: the column
        evidence reports two flows and a gutter corridor, `visual_order` is a
        full permutation of the spans that puts the banner first and the left
        column before the right, and the rendered text is the banner then one
        column at a time."""
        data = generate_pdf_layout_columns(right_x=222)
        (page,) = page_layout(data=data)
        assert page.columns is not None
        assert page.columns.column_count == 2
        gutter = page.columns.gutter
        assert gutter is not None
        gutter_x0, gutter_x1 = gutter
        assert 18.0 <= gutter_x1 - gutter_x0 < 20.0, (gutter_x0, gutter_x1)
        assert (page.columns.left_line_count, page.columns.right_line_count) == (6, 6)

        order = page.visual_order
        assert order is not None
        assert sorted(order) == list(range(len(page.spans)))
        ordered_text = [page.spans[index].text for index in order]
        assert ordered_text[0] == "annual review of the quarterly"
        left_index = ordered_text.index("left column body line number one")
        right_index = ordered_text.index("right column text line number one")
        assert left_index < right_index

        expected = _two_column_visual_text()
        assert pdf_page_text(data=data, layout="visual") == [expected]
        assert pdf_page_text(data=data)[0] != expected
        # positional-or-keyword, after max_bytes, like every neighbour
        assert pdf_page_text(None, data, None, "auto", None, None, "visual") == [expected]
        assert pdf_extract(None, data, None, "auto", None, "visual")[0] == [expected]

    def test_realistic_two_column_article_distinguishes_raw_visual_and_paragraphs(self) -> None:
        """A full-width 14 pt heading above two 10 pt wrapped prose columns:
        ``raw`` interleaves the two columns across the narrow print gutter,
        ``visual`` reads banner then left column then right column without
        interleaving, and ``paragraphs`` restores blank lines after the heading
        and between prose paragraphs inside each column."""
        data = generate_pdf_layout_article()
        (page,) = page_layout(data=data)
        assert page.columns is not None
        assert page.columns.column_count == 2

        raw = pdf_page_text(data=data, layout="raw")[0]
        visual = pdf_page_text(data=data, layout="visual")[0]
        paragraphs = pdf_page_text(data=data, layout="paragraphs")[0]

        assert raw != visual
        assert visual != paragraphs
        assert raw != paragraphs

        heading = "Quarterly Transformer Reliability and Fleet Maintenance Review"
        left_p1 = (
            "Field teams inspected forty stations\n"
            "across the northern grid during this\n"
            "quarter to measure bushing wear and\n"
            "track gas trends."
        )
        left_p2 = (
            "Thermal imaging confirmed stable\n"
            "oil temperatures under peak summer\n"
            "load with zero feeder outages."
        )
        right_p1 = (
            "Maintenance crews replaced twelve worn\n"
            "gaskets and recalibrated relays before\n"
            "the autumn storm season arrived at\n"
            "coastal stations."
        )
        right_p2 = (
            "Updated torque schedules now apply\n"
            "to every high voltage unit and weekly\n"
            "sample logs remain within target limits."
        )
        assert "forty stations Maintenance crews" in raw
        assert visual == f"{heading}\n\n{left_p1}\n{left_p2}\n\n{right_p1}\n{right_p2}"
        assert paragraphs == f"{heading}\n\n{left_p1}\n\n{left_p2}\n\n{right_p1}\n\n{right_p2}"

        for layout, expected_text in (
            ("raw", raw),
            ("visual", visual),
            ("paragraphs", paragraphs),
        ):
            assert pdf_extract(data=data, layout=layout)[0] == [expected_text]

    @pytest.mark.parametrize(
        ("right_x", "min_gutter", "max_gutter"),
        [
            pytest.param(217, 12.0, 14.0, id="sub-14pt-indesign-band"),
            pytest.param(214, 9.0, 12.0, id="sub-12pt-latex-band"),
        ],
    )
    def test_narrow_two_column_gutters_down_to_floor_stay_two_columns(
        self, right_x: int, min_gutter: float, max_gutter: float
    ) -> None:
        """Gutters in [12, 14) pt (e.g. 13.6 pt) and [9, 12) pt (e.g. 10.6 pt,
        covering LaTeX's 10 pt default and InDesign's 12 pt default) are
        detected as two columns rather than fused or misclassified as one
        column, and never interleave the two columns."""
        data = generate_pdf_layout_columns(right_x=right_x)
        (page,) = page_layout(data=data)
        assert page.columns is not None
        assert page.columns.column_count == 2
        assert page.columns.gutter is not None
        gutter_width = page.columns.gutter[1] - page.columns.gutter[0]
        assert min_gutter <= gutter_width < max_gutter, page.columns.gutter

        visual = pdf_page_text(data=data, layout="visual")[0]
        assert "number one right column" not in visual
        assert visual == _two_column_visual_text()

    def test_sub_floor_gutter_declines_to_raw_without_claiming_one_column(self) -> None:
        """A two-column gutter narrower than the 9 pt corridor floor (right_x=211,
        ~7.6 pt gap) declines cleanly (`columns is None`, `visual_order is None`,
        on both `page_layout` and `pdf_classify`) and falls back to raw byte for
        byte rather than publishing a false single-column verdict."""
        data = generate_pdf_layout_columns(right_x=211)
        (page,) = page_layout(data=data)
        assert page.columns is None
        assert page.visual_order is None
        assert pdf_classify(data=data).pages[0].columns is None

        raw = pdf_page_text(data=data, layout="raw")[0]
        visual = pdf_page_text(data=data, layout="visual")[0]
        assert visual == raw

    def test_sub_merge_cap_gutter_declines_to_raw_without_claiming_one_column(self) -> None:
        """A two-column gutter below the intra-row merge cap (right_x=209,
        ~5.6 pt gap at 10 pt type) declines cleanly (`columns is None`,
        `visual_order is None`, on both `page_layout` and `pdf_classify`) and
        falls back to raw byte for byte rather than publishing a false
        single-column verdict that interleaves both columns."""
        data = generate_pdf_layout_columns(right_x=209)
        (page,) = page_layout(data=data)
        assert page.columns is None
        assert page.visual_order is None
        assert pdf_classify(data=data).pages[0].columns is None

        raw = pdf_page_text(data=data, layout="raw")[0]
        visual = pdf_page_text(data=data, layout="visual")[0]
        assert visual == raw

    @pytest.mark.parametrize(
        "pdf",
        [
            pytest.param(generate_pdf_layout_columns(), id="two-column"),
            pytest.param(generate_pdf_layout_bullets(), id="marker-column"),
            pytest.param(generate_pdf_layout_kerned(), id="split-words"),
            pytest.param(generate_pdf_layout_wrapped_table(), id="wrapped-table"),
            pytest.param(
                generate_pdf_layout_wrapped_table(sideways=True, rotate=90),
                id="sideways-table-upright-on-the-display",
            ),
            pytest.param(generate_pdf_layout_stacked_tables(), id="stacked-tables"),
            pytest.param(generate_pdf_layout_prose_and_table(), id="prose-and-table"),
            pytest.param(
                generate_pdf_layout_title_beside_sideways_table(), id="title-beside-table"
            ),
            pytest.param(
                generate_pdf_layout_margin_stamp_beside_prose(), id="margin-stamp"
            ),
            pytest.param(
                generate_pdf_layout_columns(right_rows=5, rotate=180), id="half-turned-columns"
            ),
            pytest.param(
                generate_pdf_layout_sideways_columns(rotate=90),
                id="sideways-columns-upright-on-the-display",
            ),
            pytest.param(
                generate_pdf_layout_sideways_prose(rotate=90),
                id="sideways-prose-upright-on-the-display",
            ),
        ],
    )
    def test_extract_and_page_text_agree_in_every_layout(self, pdf: bytes) -> None:
        """The cross-surface oracle, per layout: `pdf_page_text` is
        `pdf_extract[0]` at the normalized indices under the same option, the
        markdown element never changes with the layout, a `pages=` subset
        selects the same page the whole-document call renders, and the `aio`
        lane forwards the option unchanged."""
        import asyncio

        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        for layout in ("raw", "visual", "paragraphs"):
            pages, markdown = pdf_extract(data=pdf, layout=layout)
            assert pdf_page_text(data=pdf, layout=layout) == pages
            assert pdf_page_text(data=pdf, pages=[0], layout=layout) == pages
            assert pdf_extract(data=pdf, layout="raw")[1] == markdown
            for aio_module in (payload_aio, shim_aio):
                assert asyncio.run(aio_module.pdf_page_text(data=pdf, layout=layout)) == pages
                assert asyncio.run(aio_module.pdf_extract(data=pdf, layout=layout))[0] == pages

        two_page = generate_pdf_two_page()
        for layout in ("raw", "visual", "paragraphs"):
            whole = pdf_page_text(data=two_page, layout=layout)
            subset = pdf_page_text(data=two_page, pages=[1], layout=layout)
            assert subset == [whole[1]]
            assert subset == [pdf_extract(data=two_page, layout=layout)[0][1]]
            limited = pdf_extract(data=two_page, layout=layout, max_pages=2)
            assert limited[0] == whole
            assert pdf_page_text(data=two_page, layout=layout, max_pages=2) == limited[0]
            for aio_module in (payload_aio, shim_aio):
                assert (
                    asyncio.run(
                        aio_module.pdf_page_text(data=two_page, layout=layout, max_pages=2)
                    )
                    == limited[0]
                )
                assert (
                    asyncio.run(
                        aio_module.pdf_extract(data=two_page, layout=layout, max_pages=2)
                    )[0]
                    == limited[0]
                )

    def test_visual_joins_a_split_word_and_separates_an_overlapping_run(self) -> None:
        """The join law at the renderer: a face change with no gap at all stays
        inside one word (`engineer` + `ing`), while a run starting 15 pt back
        inside the run before it is overlapping ink and keeps its space
        (`super` + `word`). The page is pinned as a verified single column first,
        so the reading cannot be the raw fallback."""
        data = generate_pdf_layout_kerned()
        (page,) = page_layout(data=data)
        assert page.columns is not None and page.columns.column_count == 1
        assert [span.text for span in page.spans[:4]] == ["engineer", "ing", "super", "word"]
        assert pdf_page_text(data=data, layout="visual") == [
            "\n".join(["engineering super word"] * 6)
        ]

    def test_visual_preserves_a_producers_standalone_space_span(self) -> None:
        """A producer can draw a space as its own run between two word runs.
        That explicit whitespace must separate the words even when their boxes
        are close enough that the geometric kern rule would otherwise join them."""
        data = generate_pdf_layout_space_run()
        (page,) = page_layout(data=data)
        assert page.columns is not None, "the visual renderer must run"
        assert [span.text for span in page.spans[:3]] == ["hello", " ", "world"]
        assert pdf_page_text(data=data, layout="visual") == [
            "\n".join(["hello world"] * 8)
        ]

    def test_visual_reads_an_indented_marker_column_inline(self) -> None:
        """Three numbered items whose marker column shares no baseline with
        the prose: the raw assembly reads every prose line and then trails the
        markers after it, while visual order keeps each marker within its own
        item's wrapped rows."""
        data = generate_pdf_layout_bullets()
        (page,) = page_layout(data=data)
        assert page.columns is not None
        assert (page.columns.column_count, page.columns.left_line_count) == (1, 12)
        raw_lines = [line for line in pdf_page_text(data=data)[0].splitlines() if line]
        visual_lines = [
            line for line in pdf_page_text(data=data, layout="visual")[0].splitlines() if line
        ]
        assert raw_lines[:9] == ["quarterly engineering report"] * 9
        assert raw_lines[9:] == ["1.", "2.", "3."]
        assert visual_lines.index("1.") == 1
        assert visual_lines.index("2.") == 5
        assert visual_lines.index("3.") == 9

    def test_a_verified_page_never_injects_a_link_uri_into_its_text(self) -> None:
        """The reading-order renderers never read the link annotations: the
        verified one-column page's text stays free of the URI in every layout,
        while `pdf_link_uris` and the markdown element still carry it."""
        data = generate_pdf_layout_link()
        (page,) = page_layout(data=data)
        assert page.columns is not None, "the reading order has to have run"
        link_uri = "https://handbook.example.com/report"
        for layout in ("raw", "visual", "paragraphs"):
            text = pdf_page_text(data=data, layout=layout)[0]
            assert "http" not in text, layout
            assert link_uri not in text, layout
        assert pdf_link_uris(data=data) == [[link_uri]]
        markdown = pdf_extract(data=data)[1]
        assert link_uri in markdown
        assert pdf_extract(data=data, layout="visual")[1] == markdown
        assert pdf_extract(data=data, layout="paragraphs")[1] == markdown

    @pytest.mark.parametrize(
        "pdf",
        [
            pytest.param(generate_pdf_layout_rotated(90), id="below-the-evidence-floor"),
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
    def test_ordered_layouts_fall_back_to_raw_where_the_layout_is_unknown(
        self, pdf: bytes
    ) -> None:
        """A page the detector declines reads `"raw"` byte for byte in both
        ordered modes, rather than a half-read page. The evidence itself —
        both fields `None` — belongs to the layout suite. Both async modules
        forward the same fallback through the text and extraction APIs."""
        import asyncio

        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        raw_pages = pdf_page_text(data=pdf)
        raw_extract = pdf_extract(data=pdf)
        for layout in ("visual", "paragraphs"):
            assert pdf_page_text(data=pdf, layout=layout) == raw_pages
            assert pdf_extract(data=pdf, layout=layout) == raw_extract
            for aio_module in (payload_aio, shim_aio):
                assert asyncio.run(aio_module.pdf_page_text(data=pdf, layout=layout)) == raw_pages
                assert asyncio.run(aio_module.pdf_extract(data=pdf, layout=layout)) == raw_extract


class TestPdfTableTextLayout:
    """`layout="visual"` and `"paragraphs"` over table pages: a record's own
    lines are soft wraps, a blank line separates records, a wrapped description
    stays inside its record instead of its values splitting it, and the
    paragraph rules add nothing of their own to a record."""

    def test_visual_rebuilds_wrapped_table_records(self) -> None:
        """The description's second line stays inside its record, the values
        close the record, and the paragraph rules leave the same text alone."""
        data = generate_pdf_layout_wrapped_table()
        raw = pdf_page_text(data=data)[0]
        expected = pdf_wrapped_table_page_text()

        assert pdf_page_text(data=data, layout="visual") == [expected]
        assert pdf_page_text(data=data, layout="paragraphs") == [expected]
        assert raw != expected, "the engine's own order is not the record order"
        assert expected.split("\n\n")[0] == (
            "HVAC Rooftop Unit Replacement and\n"
            "Controls Upgrade Phase 2 12,500 $450,000"
        )

    @pytest.mark.parametrize(
        ("rotate", "sideways"),
        [
            pytest.param(None, False, id="upright"),
            pytest.param(90, False, id="upright-content-quarter-turn"),
            pytest.param(180, False, id="upright-content-half-turn"),
            pytest.param(270, False, id="upright-content-three-quarter-turn"),
            pytest.param(None, True, id="sideways-content-upright-page"),
            pytest.param(90, True, id="sideways-content-upright-on-the-display"),
            pytest.param(180, True, id="sideways-content-half-turn"),
            pytest.param(270, True, id="sideways-content-three-quarter-turn"),
        ],
    )
    def test_a_table_reads_identically_in_every_cardinal_frame(
        self, rotate: int | None, sideways: bool
    ) -> None:
        """A quarter turn of the page or of the content is the same table to a
        reader: the records come back in the same order with the same wraps."""
        data = generate_pdf_layout_wrapped_table(rotate=rotate, sideways=sideways)
        expected = pdf_wrapped_table_page_text()
        assert pdf_page_text(data=data, layout="visual") == [expected]
        assert pdf_page_text(data=data, layout="paragraphs") == [expected]

    def test_every_span_word_survives_the_reading_order(self) -> None:
        """The rendered page carries every span's ink exactly once, in the
        reading order the layout probe reports: reordering never drops, repeats,
        or invents a word. Holds over prose, a rail, a table, stacked bands, and
        a mixed page."""
        for data in (
            generate_pdf_layout_columns(),
            generate_pdf_layout_rail(),
            generate_pdf_layout_article(),
            generate_pdf_layout_wrapped_table(),
            generate_pdf_layout_wrapped_table_middle_aligned(),
            generate_pdf_layout_stacked_tables(),
            generate_pdf_layout_prose_and_table(),
            generate_pdf_layout_title_beside_sideways_table(),
        ):
            (page,) = page_layout(data=data)
            assert page.visual_order is not None
            inked = "".join(
                "".join(page.spans[index].text.split()) for index in page.visual_order
            )
            rendered = "".join(pdf_page_text(data=data, layout="visual")[0].split())
            assert rendered == inked

    def test_a_blank_middle_cell_keeps_its_price_on_its_own_record(self) -> None:
        """A row whose quantity is blank still reads as a record of its own, and
        a bold subheader between two records opens its own block instead of
        joining the description above it."""
        blank = generate_pdf_layout_wrapped_table_blank_cell()
        assert pdf_page_text(data=blank, layout="visual") == [
            pdf_records_text(
                (
                    ("HVAC Rooftop Unit Replacement and", "12,500", "$450,000"),
                    ("Window resealing and glazing works", "$180,000"),
                    ("Lobby millwork refinishing works", "1,800", "$96,000"),
                    ("Roof drainage improvement works", "900", "$9,000"),
                    ("Gutter and downpipe renewal works", "2,400", "$12,000"),
                    ("Controls Upgrade Phase 2", "700", "$5,000"),
                )
            )
        ]

        subheader = generate_pdf_layout_wrapped_table_subheader()
        assert pdf_page_text(data=subheader, layout="visual") == [
            pdf_records_text(
                (
                    ("HVAC Rooftop Unit Replacement and", "1,200", "$10,000"),
                    ("Fascia repairs",),
                    ("Window resealing and glazing works", "800", "$6,000"),
                    ("Lobby millwork refinishing works", "2,400", "$12,000"),
                    ("Roof drainage improvement works", "900", "$9,000"),
                    ("Gutter and downpipe renewal works", "2,000", "$11,000"),
                )
            )
        ]

    def test_a_middle_aligned_record_keeps_its_lines_inside_it(self) -> None:
        """The values belong to the record whose middle line they sit on: the
        record's own lines stay soft wraps and its values close the last one,
        wherever in the record they were drawn."""
        data = generate_pdf_layout_wrapped_table_middle_aligned()
        assert pdf_page_text(data=data, layout="visual") == [
            "HVAC Rooftop Unit Replacement and\n"
            "Controls Upgrade Phase 2\n"
            "Window resealing and glazing works 18,400 $230,000\n\n"
            "Lobby millwork refinishing works\n"
            "Roof drainage improvement works\n"
            "Gutter and downpipe renewal works 3,200 $41,000"
        ]

        bottom = generate_pdf_layout_wrapped_table_bottom_aligned()
        assert pdf_page_text(data=bottom, layout="visual") == [pdf_wrapped_table_page_text()]

    def test_sideways_prose_reads_its_rows_in_order(self) -> None:
        """A quarter-turned single flow renders its rows in reading order, on both
        frames where the prose sits sideways to the display."""
        expected = "\n".join(f"body line {row} of the quarterly report" for row in range(8))
        for pdf in (
            generate_pdf_layout_sideways_prose(),
            generate_pdf_layout_sideways_prose(rotate=180),
        ):
            assert pdf_page_text(data=pdf, layout="visual") == [expected]
            assert pdf_page_text(data=pdf, layout="paragraphs") == [expected]

    def test_a_stacked_table_page_reads_band_by_band(self) -> None:
        """Prose, a table, a heading, and a table with its own columns: every
        block keeps its place and its own record boundaries."""
        data = generate_pdf_layout_stacked_tables()
        expected = pdf_stacked_tables_page_text()
        assert pdf_page_text(data=data, layout="visual") == [expected]
        assert pdf_page_text(data=data, layout="paragraphs") == [expected]

    def test_a_two_column_page_with_a_table_reads_its_columns_then_its_records(self) -> None:
        """The columns read to their end before the table, which keeps its own
        records, and the paragraph rules add no break the geometry does not
        support."""
        data = generate_pdf_layout_prose_and_table()
        expected = pdf_prose_and_table_page_text()
        assert pdf_page_text(data=data, layout="visual") == [expected]
        assert pdf_page_text(data=data, layout="paragraphs") == [expected]

    def test_a_title_and_a_margin_stamp_read_in_their_own_frames(self) -> None:
        """An upright title beside a sideways table reads before it, and a
        sideways margin stamp reads after the columns it sits beside: a minor
        reading frame is its own block, not a line interleaved with another
        frame's rows."""
        titled = generate_pdf_layout_title_beside_sideways_table()
        assert pdf_page_text(data=titled, layout="visual") == [
            f"Quarterly schedule\n\n{pdf_wrapped_table_page_text()}"
        ]

        stamped = generate_pdf_layout_margin_stamp_beside_prose()
        (text,) = pdf_page_text(data=stamped, layout="visual")
        assert text.endswith("\n\narXiv:2401.12345")
        assert text.count("quarterly engineering report") == 16

    def test_blank_rightmost_cells_preserve_record_order_and_refuse_ambiguous_mixed_rows(
        self,
    ) -> None:
        """Blank rightmost numeric cells (boundary, interior, tail) and blank
        rightmost scalar cells in an all-scalar table render intact records,
        while a uniform-pitch non-numeric status beside a blank numeric price
        falls back to raw."""
        from documents import generate_pdf_layout, pdf_table_ops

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
            expected = pdf_records_text(tuple(tuple(c for c in row if c) for row in rows))
            assert pdf_page_text(data=pdf, layout="visual") == [expected]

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
        expected_scalar = pdf_records_text(
            tuple(tuple(c for c in row if c) for row in all_scalar_rows)
        )
        assert pdf_page_text(data=scalar_pdf, layout="visual") == [expected_scalar]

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
        assert pdf_page_text(data=ambiguous_pdf, layout="visual") == pdf_page_text(
            data=ambiguous_pdf, layout="raw"
        )

    @pytest.mark.parametrize("gap", [24, 40], ids=["inside-gap-limit", "beyond-gap-limit"])
    @pytest.mark.parametrize("mixed_style", [False, True], ids=["same-style", "mixed-style"])
    def test_one_line_captions_and_notes_preserve_order_across_the_band_gap_limit(
        self, gap: int, mixed_style: bool
    ) -> None:
        """One-line table captions above and notes below a wrapped table stay in
        place both inside (24 pt) and beyond (40 pt) the band gap limit, whether
        same-style or mixed-style."""
        from documents import (
            PDF_TABLE_DESCRIPTION_X,
            PDF_TABLE_FIRST_BASELINE,
            PDF_TABLE_PITCH,
            PDF_WRAPPED_TABLE_RECORDS,
            generate_pdf_layout,
            pdf_table_ops,
        )

        rows: list[tuple[str, ...]] = []
        for description, quantity, price in PDF_WRAPPED_TABLE_RECORDS:
            rows.append((description[0], quantity, price))
            rows.extend((line, "", "") for line in description[1:])

        caption_y = PDF_TABLE_FIRST_BASELINE + gap
        last_table_y = PDF_TABLE_FIRST_BASELINE - PDF_TABLE_PITCH * (len(rows) - 1)
        note_y = last_table_y - gap

        ops: list[str] = []
        if mixed_style:
            ops.append(
                f"BT /F2 10 Tf {PDF_TABLE_DESCRIPTION_X} {caption_y} Td (Table 1:) Tj ET"
            )
            ops.append(
                f"BT /F1 10 Tf {PDF_TABLE_DESCRIPTION_X + 41} {caption_y} Td "
                "(Quarterly capital works) Tj ET"
            )
        else:
            ops.append(
                f"BT /F1 10 Tf {PDF_TABLE_DESCRIPTION_X} {caption_y} Td "
                "(Table 1: Quarterly capital works) Tj ET"
            )
        ops.extend(pdf_table_ops(rows))
        if mixed_style:
            ops.append(
                f"BT /F3 10 Tf {PDF_TABLE_DESCRIPTION_X} {note_y} Td (Note:) Tj ET"
            )
            ops.append(
                f"BT /F1 10 Tf {PDF_TABLE_DESCRIPTION_X + 27} {note_y} Td "
                "(all amounts exclude tax) Tj ET"
            )
        else:
            ops.append(
                f"BT /F1 10 Tf {PDF_TABLE_DESCRIPTION_X} {note_y} Td "
                "(Note: all amounts exclude tax) Tj ET"
            )

        pdf = generate_pdf_layout(
            "\n".join(ops).encode("ascii"),
            fonts=["Helvetica-Bold", "Helvetica-Oblique"] if mixed_style else None,
        )
        expected = (
            "Table 1: Quarterly capital works\n\n"
            f"{pdf_wrapped_table_page_text()}\n\n"
            "Note: all amounts exclude tax"
        )
        assert pdf_page_text(data=pdf, layout="visual") == [expected]
        assert pdf_page_text(data=pdf, layout="paragraphs") == [expected]


class TestConcurrency:
    def test_parallel_extracts_are_byte_identical(self, tmp_path: Path) -> None:
        """8 threads, one pdf_extract each, GIL released for every native pass:
        simultaneously-running extractions, not GIL-serialized ones (the pdfium
        hazard this surface exists to be safe for). Every thread's answer must
        equal the single-threaded answer exactly."""
        path = _write(
            tmp_path,
            "twocol.pdf",
            _two_column_pdf(),
        )
        expected = pdf_extract(path)
        results: list[tuple[list[str], str]] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(8)

        def worker() -> None:
            try:
                barrier.wait()
                results.append(pdf_extract(path))
            except BaseException as exc:  # noqa: BLE001 -- recorded, asserted below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert errors == []
        assert len(results) == 8
        assert all(result == expected for result in results)


@pytest.mark.timing
def test_pdf_extract_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    tmp_path: Path,
) -> None:
    """The GIL-release claim as a test, the suite's shared methodology: the whole
    open+extract+convert pass runs under py.detach, so a caller that off-loads
    to a thread (tors.documents.aio.pdf_extract does exactly this) keeps a loop that ticks
    every ~10ms, where a GIL-held binding (the official pdf_oxide wheel,
    measured: worst gap ~= the whole call) blocks it for the full wall.
    The ~470KB single-page document keeps the wall an order of magnitude over
    the 10ms ping floor so the ratio resolves (the module docstring's guidance).
    A timing-lane cell: the load-sensitive band measurement CI's matrix legs
    deselect (`-m "not timing and not sweep"`), one 3.12 leg running it: the
    marker-split contract every lane cell carries.
    """
    import asyncio

    path = _write(tmp_path, "big.pdf", _big_pdf(6000))

    def op() -> None:
        pdf_extract(path)

    asyncio.run(
        _assert_loop_stays_responsive(lambda: asyncio.to_thread(op)),
    )


def test_aio_spellings_exist_and_await() -> None:
    """The curated large-input subset must include the PDF pair: input cost
    scales with the file, the exact class the aio module exists for."""
    import inspect

    from tors.documents import aio

    assert "pdf_extract" in aio.__all__
    assert "pdf_page_count" in aio.__all__
    assert inspect.iscoroutinefunction(aio.pdf_extract)
    assert inspect.iscoroutinefunction(aio.pdf_page_count)


def test_aio_pdf_extracts(tmp_path: Path) -> None:
    import asyncio

    from tors.documents import aio

    path = _write(tmp_path, "digital.pdf", _digital_pdf("Awaitable extraction."))
    pages, markdown = asyncio.run(aio.pdf_extract(path))
    assert pages == ["Awaitable extraction."]
    assert "Awaitable extraction." in markdown
    assert asyncio.run(aio.pdf_page_count(path)) == 1


class TestMalformedPageTreesAndMaxPages:
    """Cyclic or duplicate `/Kids` page trees and documents exceeding the
    page ceiling must be refused consistently with ``ValueError`` across
    every PDF entry point."""

    @staticmethod
    def _all_pdf_surfaces():
        from tors.documents import (
            page_geometry,
            page_images,
            page_layout,
            page_tables,
            page_text_chars,
            pdf_classify,
            pdf_link_uris,
            pdf_page_labels,
            pdf_page_markdown,
            pdf_page_text,
            pdf_security,
            to_markdown,
            to_text,
        )

        return (
            pdf_page_count,
            pdf_extract,
            pdf_classify,
            pdf_page_labels,
            pdf_page_markdown,
            pdf_page_text,
            pdf_security,
            page_geometry,
            page_layout,
            page_tables,
            page_images,
            page_text_chars,
            pdf_link_uris,
            to_markdown,
            to_text,
        )

    def test_cyclic_page_tree_is_refused_consistently_across_all_surfaces(self) -> None:
        cyclic_self = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [2 0 R] /Count 1 >>",
            ]
        )
        cyclic_two_hop = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Pages /Kids [2 0 R] /Count 1 >>",
            ]
        )
        for blob in (cyclic_self, cyclic_two_hop):
            for fn in self._all_pdf_surfaces():
                with pytest.raises(ValueError, match="page tree"):
                    fn(data=blob)

    def test_duplicate_kids_page_tree_is_refused_consistently_across_all_surfaces(self) -> None:
        kids = b" ".join([b"3 0 R"] * 2_000)
        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [" + kids + b"] /Count 2000 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
            ]
        )
        for fn in self._all_pdf_surfaces():
            with pytest.raises(ValueError, match="page tree"):
                fn(data=blob)

    def test_declared_page_count_above_max_pages_is_refused_before_allocation(self) -> None:
        # 50,001 distinct xref objects so pdf_oxide accepts /Count 50001
        # against xref.len(), exercising the seam's max_pages cap directly.
        over_cap = 50_001
        objects = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            f"<< /Type /Pages /Kids [3 0 R] /Count {over_cap} >>".encode("ascii"),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
        ]
        objects.extend([b"null"] * (over_cap - 2))
        blob = pdf_from_objects(objects)

        for fn in (
            pdf_page_count,
            pdf_extract,
            pdf_classify,
            pdf_page_markdown,
            pdf_page_text,
            pdf_link_uris,
            page_layout,
            page_geometry,
        ):
            with pytest.raises(ValueError, match="max_pages") as capped:
                fn(data=blob)
            assert getattr(capped.value, "kind", None) is None, fn

        # The 50,000-page document safety cap fires when the page tree is
        # counted, before any caller ceiling is consulted: neither a smaller
        # caller budget (1) nor a larger one (100,000) supersedes it.
        expected_cap_error = (
            r"Invalid PDF: PDF page count 50001 exceeds the max_pages ceiling of 50000"
        )
        for budget in (1, 100_000):
            for fn in (
                pdf_extract,
                pdf_page_markdown,
                pdf_page_text,
                pdf_classify,
                pdf_link_uris,
                page_layout,
                page_geometry,
            ):
                with pytest.raises(ValueError, match=expected_cap_error) as capped:
                    fn(data=blob, max_pages=budget)
                # The document's own safety cap is not the caller's policy
                # refusal, so the caller budget never classifies it.
                assert getattr(capped.value, "kind", None) is None, fn

        # Reusable handles reach the same cap at open, before any budgeted
        # method can run, on both the synchronous and asynchronous lanes.
        import asyncio

        from tors_documents import PdfDocument
        from tors_documents import aio as payload_aio

        for open_handle in (
            lambda: PdfDocument.open(data=blob),
            lambda: asyncio.run(payload_aio.AsyncPdfDocument.open(data=blob)),
        ):
            with pytest.raises(ValueError, match=expected_cap_error) as capped:
                open_handle()
            assert getattr(capped.value, "kind", None) is None

    def test_max_pages_is_a_pre_extraction_ceiling_on_the_three_extractors(self) -> None:
        """A page budget at or above the document's count changes nothing;
        one below it raises the plain ceiling ``ValueError`` naming both
        counts, never a partial result and never an engine-prefixed error."""
        import asyncio

        from tors.documents import aio

        blob = generate_pdf_two_page()
        expected = pdf_extract(data=blob)
        assert pdf_extract(data=blob, max_pages=2) == expected
        assert pdf_extract(data=blob, max_pages=3) == expected
        assert pdf_page_markdown(data=blob, max_pages=2) == pdf_page_markdown(data=blob)
        assert pdf_page_text(data=blob, max_pages=2) == pdf_page_text(data=blob)

        for call in (
            lambda: pdf_extract(data=blob, max_pages=1),
            lambda: pdf_page_markdown(data=blob, max_pages=1),
            lambda: pdf_page_text(data=blob, max_pages=1),
            lambda: asyncio.run(aio.pdf_extract(data=blob, max_pages=1)),
            lambda: asyncio.run(aio.pdf_page_markdown(data=blob, max_pages=1)),
            lambda: asyncio.run(aio.pdf_page_text(data=blob, max_pages=1)),
        ):
            with pytest.raises(ValueError) as raised:
                call()
            assert str(raised.value) == (
                "PDF extraction count 2 exceeds the max_pages ceiling of 1"
            )
            assert "Invalid PDF" not in str(raised.value)
            assert type(raised.value) is ValueError
            assert getattr(raised.value, "kind", None) == "page_limit_exceeded"
            assert vars(raised.value) == {"kind": "page_limit_exceeded"}

    def test_max_pages_counts_the_normalized_selection(self) -> None:
        """With ``pages=`` the ceiling bounds the normalized selection, not
        the document: dedup and document order collapse first, and a small
        selection fits a budget below the page count."""
        blob = generate_pdf_two_page()
        whole_text = pdf_page_text(data=blob)
        whole_markdown = pdf_page_markdown(data=blob)

        assert pdf_page_text(data=blob, pages=[1, 0, 1], max_pages=2) == whole_text
        assert pdf_page_markdown(data=blob, pages=[1, 0, 1], max_pages=2) == whole_markdown
        assert pdf_page_text(data=blob, pages=[1], max_pages=1) == [whole_text[1]]
        assert pdf_page_markdown(data=blob, pages=0, max_pages=1) == [whole_markdown[0]]

        for call in (pdf_page_markdown, pdf_page_text):
            for selection in ([0, 0, 1], (0, 2)):
                with pytest.raises(ValueError, match="exceeds the max_pages ceiling") as raised:
                    call(data=blob, pages=selection, max_pages=1)
                assert getattr(raised.value, "kind", None) == "page_limit_exceeded"

        # Range validation is part of selection resolution, so it precedes the
        # ceiling even when the normalized selection is also over budget.
        for call in (pdf_page_markdown, pdf_page_text):
            with pytest.raises(ValueError) as raised:
                call(data=blob, pages=[0, 2], max_pages=1)
            assert str(raised.value) == (
                "page index 2 is out of range for a 2-page document (pages= is 0-based)"
            )
            assert getattr(raised.value, "kind", None) is None

    @pytest.mark.parametrize(
        "call",
        [pdf_extract, pdf_page_markdown, pdf_page_text],
        ids=["extract", "markdown", "text"],
    )
    def test_max_pages_refuses_before_extracting_damaged_content(
        self, call: Callable[..., object]
    ) -> None:
        """A damaged first page cannot mask the ceiling: the extractor
        refuses the two-page document at budget 1 before reading page 0,
        while the same call without a budget reaches that damage."""
        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>",
                b"null",
                b"null",
            ]
        )
        # Structural control: the PDF opens cleanly and counts to 2, and
        # reading page 0 alone within max_pages=1 fails in the engine, proving
        # the unbudgeted failure below comes from damaged page 0 rather than a
        # broken header, xref table, or catalog.
        assert pdf_page_count(data=blob) == 2
        with pytest.raises(ValueError) as page0_damage:
            pdf_page_text(data=blob, pages=[0], max_pages=1)
        assert str(page0_damage.value).startswith("Invalid PDF:")
        # An in-budget page's engine damage is not the caller's ceiling.
        assert getattr(page0_damage.value, "kind", None) is None

        with pytest.raises(ValueError) as limited:
            call(data=blob, max_pages=1)
        limited_message = str(limited.value)
        assert limited_message == "PDF extraction count 2 exceeds the max_pages ceiling of 1"
        assert "max_pages" in limited_message
        assert not limited_message.startswith("Invalid PDF:")
        assert getattr(limited.value, "kind", None) == "page_limit_exceeded"

        with pytest.raises(ValueError) as unbudgeted:
            call(data=blob)
        message = str(unbudgeted.value)
        assert message.startswith("Invalid PDF:")
        assert "max_pages" not in message
        assert getattr(unbudgeted.value, "kind", None) is None

    def test_zero_page_documents_fit_a_positive_page_budget(self) -> None:
        empty = generate_pdf_zero_pages()
        for call in (pdf_extract, pdf_page_markdown, pdf_page_text):
            assert call(data=empty, max_pages=1) == call(data=empty)

    def test_max_pages_accepts_values_above_the_document_hard_cap(self) -> None:
        """A caller budget above 50,000 is not itself refused: the 50,000-page
        document safety cap stays the independent limit enforced at open."""
        blob = generate_pdf_two_page()
        assert pdf_extract(data=blob, max_pages=100_000) == pdf_extract(data=blob)
        assert pdf_page_markdown(data=blob, max_pages=100_000) == pdf_page_markdown(data=blob)
        assert pdf_page_text(data=blob, max_pages=100_000) == pdf_page_text(data=blob)


class TestPdfClassifyEvidence:
    """Per-page classification evidence (the upstream signals, the word-shape
    evidence, and the column evidence), fail-closed per-page error propagation,
    ``ImageText`` hybrid routing, the invisible-text OCR policy, immutability,
    and async parity."""

    @staticmethod
    def _gray_image_obj() -> bytes:
        pixels = b"\x00" * (64 * 64)
        return (
            b"<< /Type /XObject /Subtype /Image /Width 64 /Height 64 "
            b"/ColorSpace /DeviceGray /BitsPerComponent 8 /Length 4096 >>\n"
            b"stream\n" + pixels + b"\nendstream"
        )

    @staticmethod
    def _stream_obj(content: bytes) -> bytes:
        return (
            f"<< /Length {len(content)} >>\nstream\n".encode("ascii")
            + content
            + b"\nendstream"
        )

    @staticmethod
    def _form_obj(content: bytes, xobject_id: int = 6) -> bytes:
        """A Form XObject carrying `content` with its own `/Im0` resource."""
        return (
            f"<< /Type /XObject /Subtype /Form /BBox [0 0 612 792] "
            f"/Resources << /XObject << /Im0 {xobject_id} 0 R >> >> "
            f"/Length {len(content)} >>\nstream\n"
        ).encode("ascii") + content + b"\nendstream"

    @staticmethod
    def _jbig2_image_obj(width: int = 612, height: int = 792) -> bytes:
        """A JBIG2 image XObject whose payload no decoder accepts: the codec
        the shipped wheel cannot read at all, and one no build can read from
        these bytes."""
        payload = b"\x00\x00\x00\x01\x30\x00\x01\x00\x00\x00\x13"
        return (
            f"<< /Type /XObject /Subtype /Image /Width {width} /Height {height} "
            "/ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /JBIG2Decode "
            f"/Length {len(payload)} >>\nstream\n"
        ).encode("ascii") + payload + b"\nendstream"

    @staticmethod
    def _jpx_image_obj(width: int = 612, height: int = 792) -> bytes:
        """The JPEG 2000 twin of `_jbig2_image_obj`: a JP2 signature box with
        no codestream behind it."""
        payload = b"\x00\x00\x00\x0cjP  \r\n\x87\n"
        return (
            f"<< /Type /XObject /Subtype /Image /Width {width} /Height {height} "
            "/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /JPXDecode "
            f"/Length {len(payload)} >>\nstream\n"
        ).encode("ascii") + payload + b"\nendstream"

    def test_missing_mediabox_on_second_page_fails_closed_with_page_index(self) -> None:
        from tors.documents import pdf_classify

        c0 = self._stream_obj(b"BT /F1 12 Tf 50 700 Td (Page zero text) Tj ET")
        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 5 0 R >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                c0,
                b"<< /Type /Page /Parent 2 0 R >>",
            ]
        )
        with pytest.raises(ValueError, match=r"page 1"):
            pdf_classify(data=blob)

    def test_null_page_object_on_second_page_fails_closed_with_page_index(self) -> None:
        from tors.documents import pdf_classify

        c0 = self._stream_obj(b"BT /F1 12 Tf 50 700 Td (Page zero text) Tj ET")
        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 5 0 R >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                c0,
                b"null",
            ]
        )
        with pytest.raises(ValueError, match=r"page 1"):
            pdf_classify(data=blob)

    def test_count_exceeding_kids_fails_closed_with_page_index(self) -> None:
        from tors.documents import pdf_classify

        c0 = self._stream_obj(b"BT /F1 12 Tf 50 700 Td (Page zero text) Tj ET")
        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 3 >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 5 0 R >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                c0,
            ]
        )
        with pytest.raises(ValueError, match=r"page 1"):
            pdf_classify(data=blob)

    def test_zero_page_pdf_returns_empty_classification(self) -> None:
        from tors.documents import pdf_classify

        cls = pdf_classify(data=generate_pdf_zero_pages())
        assert cls.page_count == 0
        assert cls.pages == []
        assert cls.page_kinds == []
        assert cls.pages_needing_ocr == []
        assert cls.has_text is False
        assert cls.image_only is False

    def test_pages_selection_scopes_classification_and_keeps_the_total_count(self) -> None:
        """``pages=`` classifies only the selected pages: the routing answers
        describe the inspected set while ``page_count`` stays the document's
        total, and the OCR indices are physical, not offsets into the subset."""
        from tors.documents import PageKind, pdf_classify

        blob = generate_pdf_mixed()
        whole = pdf_classify(data=blob)
        assert whole.page_count == 2
        assert whole.page_kinds == [PageKind.TEXT, PageKind.SCANNED]

        text_only = pdf_classify(data=blob, pages=[0])
        assert text_only.page_count == 2
        assert text_only.page_kinds == [PageKind.TEXT]
        assert [page.page_index for page in text_only.pages] == [0]
        assert text_only.pages_needing_ocr == []
        assert text_only.has_text is True
        assert text_only.image_only is False

        scan_only = pdf_classify(data=blob, pages=1)
        assert scan_only.page_count == 2
        assert scan_only.page_kinds == [PageKind.SCANNED]
        assert [page.page_index for page in scan_only.pages] == [1]
        assert scan_only.pages_needing_ocr == [1]
        assert scan_only.has_text is False
        assert scan_only.image_only is True

        # The selection normalizes into document order, once per page.
        normalized = pdf_classify(data=blob, pages=[1, 0, 1])
        assert normalized.page_kinds == whole.page_kinds
        assert [page.page_index for page in normalized.pages] == [0, 1]
        ranged = pdf_classify(data=blob, pages=(1, 2))
        assert ranged.pages == scan_only.pages
        assert ranged.page_kinds == scan_only.page_kinds

    @pytest.mark.parametrize(
        "damaged_page",
        [b"null", b"<< /Type /Page /Parent 2 0 R >>"],
        ids=["null-page", "missing-media-box"],
    )
    def test_pages_selection_never_touches_an_unselected_damaged_page(
        self, damaged_page: bytes
    ) -> None:
        """A damaged page outside the selection cannot poison the call,
        while the whole-document call still fails closed naming it."""
        from tors.documents import PageKind, pdf_classify

        c0 = self._stream_obj(b"BT /F1 12 Tf 50 700 Td (Page zero text) Tj ET")
        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 5 0 R >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                c0,
                damaged_page,
            ]
        )
        selected = pdf_classify(data=blob, pages=[0])
        assert selected.page_count == 2
        assert selected.page_kinds == [PageKind.TEXT]
        assert [page.page_index for page in selected.pages] == [0]
        with pytest.raises(ValueError, match=r"page 1"):
            pdf_classify(data=blob)

    def test_pages_and_the_positional_spelling_agree_on_both_lanes(self) -> None:
        """The new parameter is trailing: every pre-existing positional call
        keeps its meaning, and the awaitable twin carries ``pages=`` through
        the thread hop."""
        import asyncio

        from tors.documents import aio

        blob = generate_pdf_mixed()
        expected = pdf_classify(data=blob, pages=[1])
        positional = pdf_classify(None, blob, None, "auto", None, False, [1])
        assert positional.page_kinds == expected.page_kinds
        assert positional.pages == expected.pages
        in_thread = asyncio.run(aio.pdf_classify(data=blob, pages=[1]))
        assert in_thread.page_kinds == expected.page_kinds
        assert in_thread.pages == expected.pages
        awaitable_positional = asyncio.run(
            aio.pdf_classify(None, blob, None, "auto", None, False, [1])
        )
        assert awaitable_positional.page_kinds == expected.page_kinds

    def test_image_text_hybrid_routing_and_ocr_list(self) -> None:
        from tors.documents import PageKind, pdf_classify

        hybrid_stream = self._stream_obj(
            b"q 200 0 0 250 50 50 cm /Im0 Do Q\n"
            b"BT /F1 12 Tf 50 700 Td "
            b"(Quarterly financial report with embedded chart figure.) Tj ET"
        )
        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /Font << /F1 4 0 R >> /XObject << /Im0 5 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 6 0 R >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                self._gray_image_obj(),
                hybrid_stream,
            ]
        )
        cls = pdf_classify(data=blob)
        assert cls.page_count == 1
        assert cls.page_kinds == [PageKind.IMAGE_TEXT]
        assert all(isinstance(kind, PageKind) for kind in cls.page_kinds)
        assert cls.pages_needing_ocr == [0]
        assert cls.has_text is True
        assert cls.image_only is False

        (page,) = cls.pages
        assert page.page_index == 0
        assert type(page.kind) is str
        assert page.kind == PageKind.IMAGE_TEXT
        assert page.reason == "ok"
        assert page.text_char_count >= 24
        assert 0.05 < page.image_area_ratio < 0.80

    @pytest.mark.parametrize(
        "text",
        ["hi", "A", "1", "a b c", "a b c d e abcdefghijklmnopqrs"],
        ids=["two-letters", "one-letter", "one-digit", "three-words", "six-short-words"],
    )
    def test_short_clean_native_text_is_classified_as_text(self, text: str) -> None:
        """Short, clean, image-free born-digital pages are text pages.

        The engine measures the fragmented-word ratio over the whole page with
        no word floor, so one or two short words read as fully fragmented and
        it calls such a page a scan. The page carries a text layer: the repair
        reports it as one, keeps every measured signal, and every document
        answer follows the repaired verdict.
        """
        from tors.documents import PageKind

        cls = pdf_classify(data=_content_pdf(_text_run(text)))
        (page,) = cls.pages
        assert page.kind == PageKind.TEXT
        assert page.reason == "native_text_high_confidence"
        assert page.text_char_count > 0
        assert page.garbled_ratio == 0.0
        assert page.image_area_ratio == 0.0
        assert cls.page_kinds == [PageKind.TEXT]
        assert cls.pages_needing_ocr == []
        assert cls.has_text is True
        assert cls.image_only is False

    def test_short_clean_text_with_a_small_border_or_invisible_ink_stays_text(self) -> None:
        """The repair keys on the text, not on incidental ink: four drawn
        strokes stay far below the engine's outlined-text bar, and a wholly
        invisible short run has no image for the re-OCR policy to reinterpret,
        so both pages stay text under either policy."""
        from tors.documents import PageKind

        border = b"\n".join(
            f"50 {row} m 250 {row} l S".encode("ascii") for row in (600, 620, 640, 660)
        )
        bordered = pdf_classify(data=_content_pdf(_text_run("hi") + b"\n" + border))
        (page,) = bordered.pages
        assert page.vector_path_count == 4
        assert page.kind == PageKind.TEXT
        assert page.reason == "native_text_high_confidence"

        hidden = _content_pdf(_text_run("hi", rendering=3))
        for treat_as_scanned in (False, True):
            cls = pdf_classify(data=hidden, treat_invisible_text_as_scanned=treat_as_scanned)
            (page,) = cls.pages
            assert page.kind == PageKind.TEXT, treat_as_scanned
            assert page.reason == "native_text_high_confidence", treat_as_scanned
            assert page.invisible_text_ratio >= 0.99, treat_as_scanned
            assert cls.pages_needing_ocr == [], treat_as_scanned

    @pytest.mark.parametrize(
        "text",
        [
            "a b c d e f g h",
            "a b c d e f g h i j",
            "1 2 3 4 5 6 7 8 9 0 1 2",
        ],
        ids=["eight-one-letter-words", "ten-one-letter-words", "non-alphabetic-tokens"],
    )
    def test_a_short_page_whose_word_count_reaches_the_floor_stays_a_scan(
        self, text: str
    ) -> None:
        """The repair stops at the engine's own eight-word floor: from eight
        words up the fragmentation ratio describes the page, so a fragmented
        page stays the scan the engine called it, and the quality gate's
        short-text exemption does not override that floor."""
        from tors.documents import PageKind

        cls = pdf_classify(data=_content_pdf(_text_run(text)))
        (page,) = cls.pages
        assert page.kind == PageKind.SCANNED
        assert page.reason == "glyph_mapping_missing"
        assert cls.page_kinds == [PageKind.SCANNED]
        assert cls.pages_needing_ocr == [0]
        assert cls.has_text is False
        assert cls.image_only is True

    def test_a_garbled_short_page_stays_a_scan(self) -> None:
        """Two private-use glyphs: the engine's own garbled ratio is above its
        0.20 ceiling, so the repair leaves the scan verdict and its reason."""
        from tors.documents import PageKind

        cls = pdf_classify(data=generate_pdf_unicode_text("\uf0b7\uf0b7"))
        (page,) = cls.pages
        assert page.garbled_ratio > 0.20
        assert page.kind == PageKind.SCANNED
        assert page.reason == "glyph_mapping_missing"

    def test_a_short_page_with_image_coverage_stays_a_scan(self) -> None:
        """Any raster image blocks promotion: this 200x200 raster covers 8% of
        the Letter page, so the page keeps the engine's scan verdict."""
        from tors.documents import PageKind

        pixels = b"\x00" * (200 * 200)
        image = (
            b"<< /Type /XObject /Subtype /Image /Width 200 /Height 200 "
            b"/ColorSpace /DeviceGray /BitsPerComponent 8 /Length 40000 >>\n"
            b"stream\n" + pixels + b"\nendstream"
        )
        content = b"q 200 0 0 200 0 0 cm /Im0 Do Q\n" + _text_run("hi")
        cls = pdf_classify(data=_content_pdf(content, image=image))
        (page,) = cls.pages
        assert 0.05 <= page.image_area_ratio < 0.80
        assert page.kind == PageKind.SCANNED
        assert page.reason == "glyph_mapping_missing"

    def test_a_zero_area_raster_draw_keeps_the_short_page_a_scan(self) -> None:
        """A raster drawn through a zero CTM contributes no measured image
        area, but the page still carries a raster image: that is the guard
        that keeps the page on the scan side."""
        from tors.documents import PageKind

        content = b"q 0 0 0 0 cm /Im0 Do Q\n" + _text_run("1")
        cls = pdf_classify(data=_content_pdf(content, image=self._gray_image_obj()))
        (page,) = cls.pages
        assert page.image_area_ratio == 0.0
        assert page.kind == PageKind.SCANNED
        assert page.reason == "glyph_mapping_missing"

    def test_undecodable_and_inline_rasters_keep_short_text_pages_scanned(self) -> None:
        """A JBIG2 or JPX Image XObject that `extract_images` cannot decode
        (yielding zero measured image coverage) and an inline image (`BI/ID/EI`)
        over six short clean words all keep the page classified as a scan."""
        from tors.documents import PageKind

        short_text = _text_run("a b c d e f")
        for image in (self._jbig2_image_obj(), self._jpx_image_obj()):
            cls = pdf_classify(
                data=_content_pdf(_FULL_PAGE_SCAN + b"\n" + short_text, image=image)
            )
            (page,) = cls.pages
            assert page.image_area_ratio == 0.0
            assert page.kind == PageKind.SCANNED
            assert page.reason == "glyph_mapping_missing"
            assert cls.pages_needing_ocr == [0]
            assert cls.has_text is False
            assert cls.image_only is True

        inline_content = (
            b"q 100 0 0 100 0 0 cm BI /W 2 /H 2 /CS /G /BPC 8 ID "
            b"\x00\x00\x00\x00 EI Q\n" + short_text
        )
        inline_cls = pdf_classify(data=_content_pdf(inline_content))
        (inline_page,) = inline_cls.pages
        assert 0.0 < inline_page.image_area_ratio < 0.05
        assert inline_page.kind == PageKind.SCANNED
        assert inline_page.reason == "glyph_mapping_missing"
        assert inline_cls.pages_needing_ocr == [0]
        assert inline_cls.has_text is False
        assert inline_cls.image_only is True

    def test_textless_pages_whose_scan_codec_cannot_be_decoded_are_recovered_as_scans(
        self,
    ) -> None:
        """A page whose whole raster is a JBIG2 or JPX image is a scan even
        though the codec cannot be decoded: the engine measures no image
        coverage and calls the page empty, and `pdf_classify` recovers it from
        the drawn image boxes while `image_area_ratio` keeps reporting the
        failed decode."""
        from tors.documents import PageKind

        for image in (self._jbig2_image_obj(), self._jpx_image_obj()):
            cls = pdf_classify(data=_content_pdf(_FULL_PAGE_SCAN, image=image))
            (page,) = cls.pages
            assert page.kind == PageKind.SCANNED
            assert page.reason == "no_text_layer_present"
            assert page.image_area_ratio == 0.0
            assert cls.page_kinds == [PageKind.SCANNED]
            assert cls.pages_needing_ocr == [0]
            assert cls.has_text is False
            assert cls.image_only is True

    def test_a_two_by_two_undecodable_raster_is_eligible_for_recovery(self) -> None:
        """The pixel-dimension filter excludes one-pixel fills and gradients,
        not a genuine 2x2 raster painted across the page."""
        from tors.documents import PageKind

        cls = pdf_classify(
            data=_content_pdf(_FULL_PAGE_SCAN, image=self._jbig2_image_obj(2, 2))
        )
        (page,) = cls.pages
        assert page.kind == PageKind.SCANNED
        assert page.reason == "no_text_layer_present"
        assert page.image_area_ratio == 0.0
        assert cls.pages_needing_ocr == [0]

    def test_inline_and_form_wrapped_undecodable_scans_are_recovered(self) -> None:
        """The drawn boxes are read from every paint operator, so an inline
        JPX scan and a JBIG2 scan inside a Form XObject are recovered like a
        page-level image draw."""
        from tors.documents import PageKind

        inline = _content_pdf(
            b"q 612 0 0 792 0 0 cm\n"
            b"BI /W 612 /H 792 /CS /G /BPC 1 /F /JPXDecode ID\n"
            b"junk-not-a-codestream\nEI\nQ"
        )
        inline_cls = pdf_classify(data=inline)
        assert inline_cls.page_kinds == [PageKind.SCANNED]
        assert inline_cls.pages[0].image_area_ratio == 0.0

        form = self._form_obj(_FULL_PAGE_SCAN)
        wrapped = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /XObject << /Fm0 5 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 4 0 R >>",
                self._stream_obj(b"/Fm0 Do"),
                form,
                self._jbig2_image_obj(),
            ]
        )
        wrapped_cls = pdf_classify(data=wrapped)
        assert wrapped_cls.page_kinds == [PageKind.SCANNED]
        assert wrapped_cls.pages_needing_ocr == [0]

    def test_a_decoded_logo_stays_empty_alone_and_recovers_beside_a_scan(self) -> None:
        """A decodable raster covering well under a hundredth of the page is a
        logo, not a scan, and the page stays empty. The same logo beside a
        page-filling undecodable scan measures as the scan it is."""
        from tors.documents import PageKind

        pixels = b"\x00" * (32 * 32)
        logo = (
            b"<< /Type /XObject /Subtype /Image /Width 32 /Height 32 "
            b"/ColorSpace /DeviceGray /BitsPerComponent 8 "
            + f"/Length {len(pixels)} >>\nstream\n".encode("ascii")
            + pixels
            + b"\nendstream"
        )
        logo_only = _content_pdf(_placed_image(32, 32, 40, 40), image=logo)
        cls = pdf_classify(data=logo_only)
        (page,) = cls.pages
        assert page.kind == PageKind.EMPTY
        assert page.reason == "empty"
        assert 0.0 < page.image_area_ratio < 0.01
        assert cls.pages_needing_ocr == []
        assert cls.image_only is False

        # The scan is wrapped in a Form XObject, which the decode-based image
        # pass does not reach, so the only measured image stays the small logo
        # and the engine calls the page empty. The drawn boxes see both.
        form = self._form_obj(_FULL_PAGE_SCAN, xobject_id=5)
        mixed = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /XObject << /Im0 4 0 R /Fm0 6 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 7 0 R >>",
                logo,
                self._jbig2_image_obj(),
                form,
                self._stream_obj(_placed_image(32, 32, 40, 40) + b"\n/Fm0 Do"),
            ]
        )
        mixed_cls = pdf_classify(data=mixed)
        (mixed_page,) = mixed_cls.pages
        assert mixed_page.kind == PageKind.SCANNED
        assert mixed_page.reason == "no_text_layer_present"
        assert mixed_cls.pages_needing_ocr == [0]

    @pytest.mark.parametrize(
        "width,height,content",
        [
            pytest.param(1, 1, _FULL_PAGE_SCAN, id="one-by-one-fill"),
            pytest.param(1, 792, _FULL_PAGE_SCAN, id="one-pixel-strip"),
            pytest.param(100, 100, _placed_image(1, 1, 20, 20), id="one-point-tracker"),
            pytest.param(612, 792, b"q 0 0 0 0 cm /Im0 Do Q", id="zero-ctm"),
            pytest.param(612, 792, _placed_image(612, 792, 700, 900), id="off-page"),
        ],
    )
    def test_draws_too_small_or_off_the_page_keep_the_page_empty(
        self, width: int, height: int, content: bytes
    ) -> None:
        """A 1x1 stretched fill, a one-pixel strip, a one-point tracker, a
        zero-CTM draw, and a draw entirely off the MediaBox are not scans: each
        page keeps the engine's empty verdict and stays out of the OCR list."""
        from tors.documents import PageKind

        cls = pdf_classify(
            data=_content_pdf(content, image=self._jbig2_image_obj(width, height))
        )
        (page,) = cls.pages
        assert page.kind == PageKind.EMPTY
        assert page.reason == "empty"
        assert cls.pages_needing_ocr == []
        assert cls.image_only is False

    def test_drawn_raster_recovery_starts_at_one_percent_of_the_mediabox(self) -> None:
        """The drawn-box measurement, not only the pure predicate, honors the
        inclusive one-percent boundary and leaves a draw just below it empty."""
        from tors.documents import PageKind

        image = self._jbig2_image_obj(100, 100)
        for height, expected in ((0.99, PageKind.EMPTY), (1, PageKind.SCANNED)):
            content = f"q 100 0 0 {height} 0 0 cm /Im0 Do Q".encode("ascii")
            blob = pdf_from_objects(
                [
                    b"<< /Type /Catalog /Pages 2 0 R >>",
                    b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    b"<< /Type /Page /Parent 2 0 R "
                    b"/Resources << /XObject << /Im0 4 0 R >> >> "
                    b"/MediaBox [0 0 100 100] /Contents 5 0 R >>",
                    image,
                    self._stream_obj(content),
                ]
            )

            cls = pdf_classify(data=blob)

            assert cls.page_kinds == [expected], f"draw height: {height}"
            assert cls.pages[0].image_area_ratio == 0.0
            assert cls.pages_needing_ocr == ([] if expected == PageKind.EMPTY else [0])

    def test_genuine_blanks_and_unused_image_resources_stay_empty(self) -> None:
        """A page with no content stream, and a page carrying an image it
        never paints, have nothing to recover."""
        from tors.documents import PageKind

        assert pdf_classify(data=_blank_pdf()).page_kinds == [PageKind.EMPTY]
        unused = _content_pdf(b"", image=self._jbig2_image_obj())
        cls = pdf_classify(data=unused)
        assert cls.page_kinds == [PageKind.EMPTY]
        assert cls.pages_needing_ocr == []

    def test_a_corrupt_content_stream_fails_closed_naming_the_page(self) -> None:
        """A `/Contents` stream that cannot be decoded is reported with page
        context instead of being guessed to hold no raster, and the selection
        boundary keeps a healthy page from paying for it."""
        junk = b"this is not zlib data, not even close"
        broken = (
            f"<< /Length {len(junk)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + junk
            + b"\nendstream"
        )
        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R 6 0 R] /Count 2 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Contents 4 0 R >>",
                broken,
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 5 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 7 0 R >>",
                self._stream_obj(_text_run("Healthy page one text")),
            ]
        )
        with pytest.raises(ValueError, match=r"page 0"):
            pdf_classify(data=blob)

        from tors.documents import PageKind

        selected = pdf_classify(data=blob, pages=[1])
        assert selected.page_count == 2
        assert selected.page_kinds == [PageKind.TEXT]
        assert [page.page_index for page in selected.pages] == [1]

    @classmethod
    def _shared_form_dag_pdf(
        cls,
        depth: int,
        leaf_content: bytes,
        leaf_image: bytes | None = None,
    ) -> bytes:
        first_form_id = 4
        leaf_form_id = first_form_id + depth
        leaf_image_id = leaf_form_id + 1 if leaf_image is not None else None
        page_content_id = leaf_form_id + (2 if leaf_image is not None else 1)

        objects: list[bytes] = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            (
                f"<< /Type /Page /Parent 2 0 R "
                f"/Resources << /XObject << /F0 {first_form_id} 0 R >> >> "
                f"/MediaBox [0 0 612 792] /Contents {page_content_id} 0 R >>"
            ).encode("ascii"),
        ]
        for level in range(depth):
            next_id = first_form_id + level + 1
            body = b"/Next Do\n/Next Do"
            objects.append(
                (
                    f"<< /Type /XObject /Subtype /Form /BBox [0 0 612 792] "
                    f"/Resources << /XObject << /Next {next_id} 0 R >> >> "
                    f"/Length {len(body)} >>\nstream\n"
                ).encode("ascii")
                + body
                + b"\nendstream"
            )

        if leaf_image_id is not None:
            leaf_header = (
                f"<< /Type /XObject /Subtype /Form /BBox [0 0 612 792] "
                f"/Resources << /XObject << /Im0 {leaf_image_id} 0 R >> >> "
                f"/Length {len(leaf_content)} >>\nstream\n"
            )
        else:
            leaf_header = (
                f"<< /Type /XObject /Subtype /Form /BBox [0 0 612 792] "
                f"/Length {len(leaf_content)} >>\nstream\n"
            )
        objects.append(leaf_header.encode("ascii") + leaf_content + b"\nendstream")
        if leaf_image is not None:
            objects.append(leaf_image)
        objects.append(cls._stream_obj(b"/F0 Do"))
        return pdf_from_objects(objects)

    def test_shared_form_xobject_dag_fails_closed_across_classify_and_layout(self) -> None:
        """A depth-24 binary shared-Form DAG fails closed deterministically
        naming page 0 on `pdf_classify`, `page_layout`, and `page_images` for
        both an empty leaf and a 2x2 zero-area image leaf."""
        from tors.documents import page_images, page_layout

        empty_leaf = self._shared_form_dag_pdf(24, b"")
        zero_area_leaf = self._shared_form_dag_pdf(
            24,
            b"q 0 0 0 0 0 0 cm /Im0 Do Q",
            leaf_image=self._jbig2_image_obj(2, 2),
        )
        for blob in (empty_leaf, zero_area_leaf):
            with pytest.raises(ValueError, match=r"page 0"):
                pdf_classify(data=blob)
            with pytest.raises(ValueError, match=r"page 0"):
                page_layout(data=blob)
            with pytest.raises(ValueError, match=r"page 0"):
                page_images(data=blob)

    def test_repeated_form_xobject_paints_within_budget_recover_as_scanned(self) -> None:
        """Legitimate repeated Form XObject paints within the expansion ceiling
        still recover an undecodable raster scan cleanly."""
        from tors.documents import PageKind

        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /XObject << /F0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 6 0 R >>",
                self._form_obj(_FULL_PAGE_SCAN, xobject_id=5),
                self._jbig2_image_obj(),
                self._stream_obj(b"\n".join([b"/F0 Do"] * 20)),
            ]
        )
        cls = pdf_classify(data=blob)
        assert cls.page_kinds == [PageKind.SCANNED]
        assert cls.pages[0].reason == "no_text_layer_present"
        assert cls.pages_needing_ocr == [0]

    def test_contents_array_skips_corrupt_member_alongside_empty_or_scan_sibling(self) -> None:
        """In a `/Contents` array, a corrupt member stream is skipped by the
        engine rather than failing the page: paired with an empty sibling it
        stays empty, and paired with a valid scan stream it recovers as scanned."""
        from tors.documents import PageKind

        junk = b"this is not zlib data"
        broken = (
            f"<< /Length {len(junk)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
            + junk
            + b"\nendstream"
        )
        empty_sibling = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Contents [4 0 R 5 0 R] >>",
                self._stream_obj(b""),
                broken,
            ]
        )
        empty_cls = pdf_classify(data=empty_sibling)
        assert empty_cls.page_kinds == [PageKind.EMPTY]
        assert empty_cls.pages_needing_ocr == []

        scan_sibling = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /XObject << /Im0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents [5 0 R 6 0 R] >>",
                self._jbig2_image_obj(),
                broken,
                self._stream_obj(_FULL_PAGE_SCAN),
            ]
        )
        scan_cls = pdf_classify(data=scan_sibling)
        assert scan_cls.page_kinds == [PageKind.SCANNED]
        assert scan_cls.pages[0].reason == "no_text_layer_present"
        assert scan_cls.pages_needing_ocr == [0]

    def test_overlapping_undecodable_draws_sum_areas_across_paints(self) -> None:
        """Drawn raster areas are summed across paints (including overlaps): on
        a 612x792 page, 12 stacked 20x20 pt draws sum to 0.99% (empty) while
        13 stacked draws sum to 1.07% (scanned) despite a 0.08% union."""
        from tors.documents import PageKind

        image = self._jbig2_image_obj(20, 20)
        draw = b"q 20 0 0 20 50 50 cm /Im0 Do Q"

        below = pdf_classify(data=_content_pdf(b"\n".join([draw] * 12), image=image))
        assert below.page_kinds == [PageKind.EMPTY]
        assert below.pages_needing_ocr == []

        above = pdf_classify(data=_content_pdf(b"\n".join([draw] * 13), image=image))
        assert above.page_kinds == [PageKind.SCANNED]
        assert above.pages[0].reason == "no_text_layer_present"
        assert above.pages_needing_ocr == [0]

    def test_recovered_scans_join_a_selection_and_the_awaitable_twin(self) -> None:
        """A document of a text page, an undecodable scan, and a blank page
        reports the same verdicts through the selection and through
        `aio.pdf_classify`."""
        import asyncio

        from tors.documents import PageKind, aio

        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [5 0 R 6 0 R 7 0 R] /Count 3 >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                self._jbig2_image_obj(),
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 8 0 R >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /XObject << /Im0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 9 0 R >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                b"/Contents 10 0 R >>",
                self._stream_obj(_text_run("Born digital text page")),
                self._stream_obj(_FULL_PAGE_SCAN),
                self._stream_obj(b""),
            ]
        )
        whole = pdf_classify(data=blob)
        assert whole.page_count == 3
        assert whole.page_kinds == [PageKind.TEXT, PageKind.SCANNED, PageKind.EMPTY]
        assert whole.pages_needing_ocr == [1]

        selected = pdf_classify(data=blob, pages=[1])
        assert selected.page_count == 3
        assert selected.page_kinds == [PageKind.SCANNED]
        assert selected.pages_needing_ocr == [1]

        in_thread = asyncio.run(aio.pdf_classify(data=blob, pages=[1]))
        assert in_thread.page_kinds == selected.page_kinds
        assert in_thread.pages[0].image_area_ratio == 0.0

    def test_the_invisible_text_flag_re_ocrs_an_undecodable_scan(self) -> None:
        """An OCR sidecar over a scan whose codec cannot be decoded has no
        measured image coverage, so the policy measures the drawn boxes
        instead: `treat_invisible_text_as_scanned` flips the page to a scan and
        leaves every measured signal untouched."""
        from tors.documents import PageKind

        for image_obj in (self._jbig2_image_obj(), self._jpx_image_obj()):
            blob = _content_pdf(
                _FULL_PAGE_SCAN + b"\n" + _INVISIBLE_SIDECAR_TEXT, image=image_obj
            )

            kept = pdf_classify(data=blob)
            promoted = pdf_classify(data=blob, treat_invisible_text_as_scanned=True)
            assert (kept.page_kinds, kept.pages_needing_ocr) == ([PageKind.TEXT], [])
            assert (kept.has_text, kept.image_only) == (True, False)
            assert kept.pages[0].image_area_ratio == 0.0
            assert kept.pages[0].invisible_text_ratio >= 0.5

            assert (promoted.page_kinds, promoted.pages_needing_ocr) == (
                [PageKind.SCANNED],
                [0],
            )
            assert (promoted.has_text, promoted.image_only) == (False, True)
            assert promoted.pages[0].reason == "text_layer_below_threshold"
            # the policy reinterprets the verdict; the measurements stand
            assert promoted.pages[0].image_area_ratio == kept.pages[0].image_area_ratio
            assert promoted.pages[0].invisible_text_ratio == kept.pages[0].invisible_text_ratio
            assert promoted.pages[0].text_char_count == kept.pages[0].text_char_count

    def test_the_invisible_text_flag_keeps_a_thumbnail_sidecar_a_text_page(self) -> None:
        """A 60x60 pt image under the sidecar covers well under half the
        page, so the page keeps its text layer under either policy."""
        from tors.documents import PageKind

        blob = _content_pdf(
            _placed_image(60, 60, 0, 0) + b"\n" + _INVISIBLE_SIDECAR_TEXT,
            image=self._jbig2_image_obj(),
        )
        for treat_as_scanned in (False, True):
            cls = pdf_classify(data=blob, treat_invisible_text_as_scanned=treat_as_scanned)
            assert cls.page_kinds == [PageKind.TEXT]
            assert cls.pages_needing_ocr == []

    def test_stamped_undecodable_scan_stays_text_layer(self) -> None:
        """Drawn-raster recovery applies only to textless empty pages, so a
        full-page undecodable JBIG2 scan stamped with clean native text (such
        as a page number) keeps the engine's text verdict and empty OCR list."""
        from tors.documents import PageKind, pdf_extract

        image = self._jbig2_image_obj()

        unstamped = pdf_classify(data=_content_pdf(_FULL_PAGE_SCAN, image=image))
        assert unstamped.page_kinds == [PageKind.SCANNED]
        assert unstamped.pages_needing_ocr == [0]
        assert unstamped.pages[0].image_area_ratio == 0.0

        stamped_pdf = _content_pdf(
            _FULL_PAGE_SCAN + b"\n" + _text_run("Page 3 of 10"),
            image=image,
        )
        classified = pdf_classify(data=stamped_pdf)
        (page,) = classified.pages
        assert page.kind == PageKind.TEXT
        assert page.reason == "native_text_high_confidence"
        assert page.text_char_count == 12
        assert page.image_area_ratio == 0.0
        assert classified.pages_needing_ocr == []
        assert classified.has_text is True
        assert classified.image_only is False

        pages, _markdown = pdf_extract(data=stamped_pdf)
        assert pages == ["Page 3 of 10"]

    def test_mixed_document_with_promoted_short_text_and_scan_rolls_up_cleanly(self) -> None:
        """A two-page document with a promoted short text page and a full-page
        raster scan reports mixed document rollups from the final per-page
        verdicts."""
        from tors.documents import PageKind

        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [5 0 R 6 0 R] /Count 2 >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                self._gray_image_obj(),
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 7 0 R >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 8 0 R >>",
                self._stream_obj(_text_run("hi")),
                self._stream_obj(_FULL_PAGE_SCAN),
            ]
        )
        cls = pdf_classify(data=blob)
        assert cls.page_kinds == [PageKind.TEXT, PageKind.SCANNED]
        assert cls.pages_needing_ocr == [1]
        assert cls.has_text is True
        assert cls.image_only is False
        assert cls.pages[0].reason == "native_text_high_confidence"
        assert cls.pages[1].reason == "no_text_layer_present"

    def test_outlined_text_vectors_keep_the_engines_no_text_layer_verdict(self) -> None:
        """Twenty-four painted paths under two glyphs read as outlined text:
        the engine reports `no_text_layer_present`, a reason the repair never
        touches."""
        from tors.documents import PageKind

        paths = b"\n".join(
            f"{index} 100 m {index + 20} 200 l S".encode("ascii") for index in range(24)
        )
        cls = pdf_classify(data=_content_pdf(_text_run("hi") + b"\n" + paths))
        (page,) = cls.pages
        assert page.vector_path_count == 24
        assert page.kind == PageKind.SCANNED
        assert page.reason == "no_text_layer_present"

    def test_punctuation_tokens_failing_the_quality_gate_keep_their_scan_verdict(self) -> None:
        """Six six-scalar punctuation tokens: the engine's gate rejects the
        page for carrying almost no alphanumeric scalars, and the repair's
        first guard keeps that verdict and its reason."""
        from tors.documents import PageKind

        cls = pdf_classify(
            data=_content_pdf(_text_run("...... ...... ...... ...... ...... ......"))
        )
        (page,) = cls.pages
        assert page.text_char_count >= 16
        assert page.kind == PageKind.SCANNED
        assert page.reason == "text_layer_below_threshold"

    def test_quality_gate_rejection_keeps_short_fragmented_punctuation_a_scan(self) -> None:
        """Seven tokens, six of them one scalar, pass every cheap repair guard.
        The engine's own gate rejects their lack of alphanumeric content, so the
        locally re-evaluated gate must preserve the original scan verdict.
        """
        from tors.documents import PageKind

        cls = pdf_classify(data=_content_pdf(_text_run(". . . . . . ..........")))
        (page,) = cls.pages
        # Sixteen punctuation scalars plus the six separating spaces.
        assert page.text_char_count == 22
        assert page.fragmented_word_ratio is None
        assert page.kind == PageKind.SCANNED
        assert page.reason == "glyph_mapping_missing"
        assert cls.pages_needing_ocr == [0]

    def test_empty_and_whitespace_only_short_pages_keep_their_verdicts(self) -> None:
        """The repair needs a glyph to promote: the empty page stays empty and
        the whitespace-only page, which the engine already reads as clean text,
        keeps its own verdict."""
        from tors.documents import PageKind

        empty = pdf_classify(data=_content_pdf(_text_run(""))).pages[0]
        assert empty.kind == PageKind.EMPTY
        assert empty.reason == "empty"
        assert empty.text_char_count == 0

        whitespace = pdf_classify(data=_content_pdf(_text_run("   "))).pages[0]
        assert whitespace.kind == PageKind.TEXT
        assert whitespace.reason == "native_text_high_confidence"

    @pytest.mark.parametrize(
        "first_codepoint",
        [0x61, 0x0430, 0x03B1, 0x0627, 0x05D0, 0x0915],
        ids=["latin", "cyrillic", "greek", "arabic", "hebrew", "devanagari"],
    )
    def test_supported_scripts_report_the_full_word_shape_evidence(
        self, first_codepoint: int
    ) -> None:
        """The six scripts whose word shape carries signal get every field:
        ten distinct three-scalar words measure no fragmentation, no repeats,
        no run-together compound, and a mean of exactly three scalars a
        word — so the alphabetic scalars of each script are counted, not the
        bytes or the spaces."""
        from tors.documents import PageKind

        page = pdf_classify(data=generate_pdf_script_page(first_codepoint)).pages[0]
        assert page.kind == PageKind.TEXT
        assert page.garbled_ratio == 0.0
        assert page.fragmented_word_ratio == 0.0
        assert page.consecutive_repeat_ratio == 0.0
        assert page.mean_word_length == pytest.approx(3.0)
        assert page.run_together_ratio == 0.0

    @pytest.mark.parametrize(
        "first_codepoint",
        [0x4E00, 0x3041, 0xAC00, 0x0E01, 0x0E81, 0x1780, 0x1000, 0x0F40],
        ids=["han", "hiragana", "hangul", "thai", "lao", "khmer", "myanmar", "tibetan"],
    )
    def test_non_word_scripts_report_only_the_script_agnostic_ratio(
        self, first_codepoint: int
    ) -> None:
        """The eight scripts whose real prose has no inter-word spaces say
        nothing about extraction quality through word shape: the 24-scalar
        shape evidence stays absent, while the repeated-token ratio — which
        needs only an eight-word page — still answers."""
        from tors.documents import PageKind

        page = pdf_classify(data=generate_pdf_script_page(first_codepoint)).pages[0]
        assert page.kind == PageKind.TEXT
        assert page.fragmented_word_ratio is None
        assert page.mean_word_length is None
        assert page.run_together_ratio is None
        assert page.consecutive_repeat_ratio == 0.0

    def test_nfc_and_nfd_diacritics_measure_the_same_word_length(self) -> None:
        """The same word in both normal forms: a combining acute accent
        carries no alphabetic length, so an NFD producer measures exactly what
        an NFC one does."""
        tail = "engineering report covers every planned milestone in remarkable detail"
        nfc = pdf_classify(data=generate_pdf_unicode_text(f"caf\u00e9 {tail}")).pages[0]
        nfd_data = generate_pdf_unicode_text(f"cafe\u0301 {tail}")
        nfd = pdf_classify(data=nfd_data).pages[0]
        assert nfd.mean_word_length is not None
        assert nfd.mean_word_length == nfc.mean_word_length
        assert nfd.run_together_ratio == nfc.run_together_ratio == 0.0
        # the engine hands on the sequence the producer drew, unnormalized
        assert pdf_page_text(data=nfd_data)[0].startswith("cafe\u0301 ")

    def test_conjunct_bearing_hindi_and_persian_zwnj_stay_in_word_shape_sample(self) -> None:
        """Devanagari conjuncts (virama U+094D) and Persian ZWNJ (U+200C)
        remain eligible and length-free rather than dropping the word from
        word-shape metrics, so fused Indic tokens surface run-together ratio."""
        hindi = "शिक्षा कक्षा प्रशिक्षण कार्यक्रम प्रशासन संस्थान अध्ययन परीक्षण"
        plain_hindi = pdf_classify(data=generate_pdf_unicode_text(hindi)).pages[0]
        assert plain_hindi.mean_word_length is not None
        assert plain_hindi.run_together_ratio == 0.0

        fused = f"{hindi} शिक्षणप्रशिक्षणकार्यक्रमप्रशिक्षण"
        fused_hindi = pdf_classify(data=generate_pdf_unicode_text(fused)).pages[0]
        assert fused_hindi.mean_word_length is not None
        assert fused_hindi.run_together_ratio is not None
        assert fused_hindi.run_together_ratio > 0.0

        persian_plain = "میخواهم میروم میگوید کتابها دانشگاه برنامه گزارش تحلیل"
        persian_zwnj = (
            "می\u200cخواهم می\u200cروم می\u200cگوید کتاب\u200cها دانشگاه برنامه گزارش تحلیل"
        )
        plain_fa = pdf_classify(data=generate_pdf_unicode_text(persian_plain)).pages[0]
        zwnj_fa = pdf_classify(data=generate_pdf_unicode_text(persian_zwnj)).pages[0]
        assert zwnj_fa.mean_word_length is not None
        assert zwnj_fa.mean_word_length == pytest.approx(plain_fa.mean_word_length)
        assert zwnj_fa.run_together_ratio == 0.0

    def test_script_and_line_wrap_edge_punctuation_keep_word_shape_invariant(self) -> None:
        """Devanagari danda, Arabic punctuation, and edge line-wrap hyphens are
        trimmed without dropping words, while interior hyphens still exclude
        kebab-case identifiers."""
        hindi_plain = pdf_classify(
            data=generate_pdf_unicode_text(
                "शिक्षा प्रशिक्षण कार्यक्रम प्रशासन संस्थान अध्ययन परीक्षण विश्लेषण"
            )
        ).pages[0]
        hindi_danda = pdf_classify(
            data=generate_pdf_unicode_text(
                "शिक्षा। प्रशिक्षण॥ कार्यक्रम प्रशासन। संस्थान अध्ययन परीक्षण। विश्लेषण॥"
            )
        ).pages[0]
        assert hindi_danda.mean_word_length == pytest.approx(hindi_plain.mean_word_length)

        arabic_plain = pdf_classify(
            data=generate_pdf_unicode_text(
                "التوثيق التحليل البرنامج التقرير المشروع النظام الاختبار الملخص"
            )
        ).pages[0]
        arabic_punct = pdf_classify(
            data=generate_pdf_unicode_text(
                "التوثيق، التحليل؛ البرنامج؟ التقرير، المشروع؛ النظام؟ الاختبار، الملخص؟"
            )
        ).pages[0]
        assert arabic_punct.mean_word_length == pytest.approx(arabic_plain.mean_word_length)

        latin_plain = pdf_classify(
            data=generate_pdf_unicode_text(
                "engineer ing quarterly report analysis summary documentation review"
            )
        ).pages[0]
        latin_hyphen = pdf_classify(
            data=generate_pdf_unicode_text(
                "engineer- ing quarterly report analysis summary documentation review"
            )
        ).pages[0]
        assert latin_hyphen.mean_word_length == pytest.approx(latin_plain.mean_word_length)

        kebab_page = pdf_classify(
            data=generate_pdf_unicode_text(
                "internationalization documentation kebab-case-identifier"
            )
        ).pages[0]
        base_page = pdf_classify(
            data=generate_pdf_unicode_text("internationalization documentation")
        ).pages[0]
        assert kebab_page.mean_word_length == base_page.mean_word_length

    def test_a_pua_bullet_stays_a_small_garbled_ratio_on_a_text_page(self) -> None:
        """One U+F0B7 bullet among seventy letters (1.4% of the page's
        scalars): a private-use glyph is not alphabetic, so it is no word — it
        raises `garbled_ratio` a little, leaves the word-shape evidence where
        the same line without it measures, and never re-routes the page."""
        from tors.documents import PageKind

        body = "quarterly engineering report covers every planned milestone in remarkable detail"
        plain = pdf_classify(data=generate_pdf_unicode_text(body)).pages[0]
        bulleted = pdf_classify(data=generate_pdf_unicode_text(f"\uf0b7 {body}")).pages[0]
        assert bulleted.kind == PageKind.TEXT
        assert 0.005 <= bulleted.garbled_ratio <= 0.015
        assert bulleted.mean_word_length == plain.mean_word_length
        assert bulleted.run_together_ratio == plain.run_together_ratio == 0.0

    def test_the_eight_word_floor_gates_only_the_passed_through_ratios(self) -> None:
        """Seven words: below the floor for the two ratios the engine measures,
        above the 24-scalar floor for the shape metrics, so the page reports
        exactly the half of the evidence its own text supports."""
        page = pdf_classify(
            data=generate_pdf_unicode_text(
                "quarterly engineering report covers every planned milestone"
            )
        ).pages[0]
        assert page.fragmented_word_ratio is None
        assert page.consecutive_repeat_ratio is None
        assert page.mean_word_length is not None
        assert page.run_together_ratio is not None

    def test_the_eligible_alpha_floor_gates_the_length_metrics(self) -> None:
        """Eighteen alphabetic scalars: below the 24-scalar floor, so neither
        length metric is reported."""
        page = pdf_classify(data=generate_pdf_unicode_text("report card analysis")).pages[0]
        assert page.mean_word_length is None
        assert page.run_together_ratio is None

    def test_identifiers_urls_and_digests_are_not_eligible_words(self) -> None:
        """Adding a URL, a snake_case identifier, or an eight-letter hex digest
        leaves the measurement exactly where it was, while a seven-letter word
        moves it: the exclusion is the token filter's, not the length floor's."""
        base = "internationalization documentation"
        measured = pdf_classify(data=generate_pdf_unicode_text(base)).pages[0]
        assert measured.mean_word_length is not None
        for rejected in (
            "https://example.com/documentation",
            "user_identifier_name",
            "deadbeef",
        ):
            page = pdf_classify(data=generate_pdf_unicode_text(f"{base} {rejected}")).pages[0]
            assert page.mean_word_length == measured.mean_word_length, rejected
        accepted = pdf_classify(data=generate_pdf_unicode_text(f"{base} deadbee")).pages[0]
        assert accepted.mean_word_length != measured.mean_word_length

    def test_the_supported_script_share_boundary_is_ninety_percent(self) -> None:
        """81 supported scalars among 90 is exactly the 90% floor; one Han
        letter more puts the page below it, and the shape evidence goes with
        it while the script-agnostic ratio still answers."""
        supported = (
            "quarterly documents important different necessary education technical"
            " colleague afternoon"
        )
        han = script_letters(0x4E00, 10)
        at_floor = pdf_classify(data=generate_pdf_unicode_text(f"{supported} {' '.join(han[:9])}"))
        below_floor = pdf_classify(data=generate_pdf_unicode_text(f"{supported} {' '.join(han)}"))
        assert at_floor.pages[0].mean_word_length == pytest.approx(9.0)
        assert below_floor.pages[0].mean_word_length is None
        assert below_floor.pages[0].run_together_ratio is None
        assert below_floor.pages[0].consecutive_repeat_ratio == 0.0

    def test_run_together_text_keeps_the_text_page_verdict(self) -> None:
        """Two thirty-plus-scalar compounds among six short words: the
        character-weighted run-together ratio names them (0.78) and the page
        stays a text page — the evidence reports, it never re-routes."""
        from tors.documents import PageKind

        page = pdf_classify(
            data=generate_pdf_unicode_text(
                "Rechtsschutzversicherungsgesellschaften"
                " Donaudampfschifffahrtsgesellschaft the and for with from this"
            )
        ).pages[0]
        assert page.kind == PageKind.TEXT
        assert page.run_together_ratio is not None and page.run_together_ratio > 0.5

    def test_per_page_signals_invariants_immutability_equality_and_aio_parity(self) -> None:
        import asyncio

        from tors.documents import PageClassification, PageKind, pdf_classify
        from tors.documents import aio as documents_aio

        text_stream = self._stream_obj(
            b"BT /F1 12 Tf 50 700 Td "
            b"(Quarterly engineering report with clean native text.) Tj ET"
        )
        scan_stream = self._stream_obj(_FULL_PAGE_SCAN)
        sidecar_stream = self._stream_obj(
            _FULL_PAGE_SCAN + b"\n" + _INVISIBLE_SIDECAR_TEXT
        )
        vector_stream = self._stream_obj(b"50 50 200 100 re S\n100 200 m 300 400 l S")

        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [5 0 R 6 0 R 7 0 R 8 0 R 9 0 R] /Count 5 >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                self._gray_image_obj(),
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 10 0 R >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 11 0 R >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /Font << /F1 3 0 R >> /XObject << /Im0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 12 0 R >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 13 0 R >>",
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>",
                text_stream,
                scan_stream,
                sidecar_stream,
                vector_stream,
            ]
        )

        cls = pdf_classify(data=blob)
        assert cls.page_count == 5
        assert len(cls.pages) == cls.page_count == len(cls.page_kinds)
        assert [p.page_index for p in cls.pages] == list(range(cls.page_count))
        assert [p.kind for p in cls.pages] == cls.page_kinds
        assert cls.page_kinds == [
            PageKind.TEXT,
            PageKind.SCANNED,
            PageKind.TEXT,
            PageKind.EMPTY,
            PageKind.EMPTY,
        ]
        assert all(isinstance(kind, PageKind) for kind in cls.page_kinds)
        assert cls.pages_needing_ocr == [1]
        assert cls.has_text is True
        assert cls.image_only is False

        # Born-digital text page
        assert all(type(page.kind) is str for page in cls.pages)
        p_text = cls.pages[0]
        assert isinstance(p_text, PageClassification)
        assert p_text.kind == PageKind.TEXT
        assert p_text.reason == "native_text_high_confidence"
        assert p_text.text_char_count >= 24
        assert p_text.text_area_ratio > 0.0
        assert p_text.image_area_ratio == 0.0
        assert p_text.invisible_text_ratio == 0.0
        assert p_text.garbled_ratio == 0.0

        # Scanned image-only page
        p_scan = cls.pages[1]
        assert p_scan.kind == PageKind.SCANNED
        assert p_scan.reason == "no_text_layer_present"
        assert p_scan.text_char_count == 0
        assert p_scan.image_area_ratio >= 0.99

        # OCR-sidecar 3 Tr invisible text page
        p_sidecar = cls.pages[2]
        assert p_sidecar.kind == PageKind.TEXT
        assert p_sidecar.reason == "native_text_high_confidence"
        assert p_sidecar.invisible_text_ratio >= 0.99
        assert p_sidecar.image_area_ratio >= 0.99

        # Vector-path page
        p_vector = cls.pages[3]
        assert p_vector.kind == PageKind.EMPTY
        assert p_vector.vector_path_count > 0
        assert p_vector.text_char_count == 0

        # Blank page
        p_blank = cls.pages[4]
        assert p_blank.kind == PageKind.EMPTY
        assert p_blank.reason == "empty"
        assert p_blank.text_char_count == 0
        assert p_blank.image_area_ratio == 0.0
        assert p_blank.vector_path_count == 0

        # The word-shape evidence: measured on the pages that carry alphabetic
        # text, absent where there is none to measure. `p_text` is a seven-word
        # sentence (below the eight-word floor for the two count ratios) but
        # past the 24-alphabetic-scalar floor for the length ratios.
        assert p_text.fragmented_word_ratio is None
        assert p_text.consecutive_repeat_ratio is None
        assert p_text.mean_word_length is not None and p_text.mean_word_length > 4.0
        assert p_text.run_together_ratio == 0.0
        assert p_sidecar.fragmented_word_ratio == 0.0
        assert p_sidecar.consecutive_repeat_ratio == 0.0
        for textless in (p_scan, p_vector, p_blank):
            assert textless.fragmented_word_ratio is None
            assert textless.consecutive_repeat_ratio is None
            assert textless.mean_word_length is None
            assert textless.run_together_ratio is None
        # A single text row is below the column detector's evidence floor: the
        # additive evidence reports its absence rather than inventing a column.
        assert p_text.columns is None

        # Immutability on every exposed field
        for attr in (
            "page_index",
            "kind",
            "reason",
            "text_char_count",
            "text_area_ratio",
            "image_area_ratio",
            "invisible_text_ratio",
            "garbled_ratio",
            "vector_path_count",
            "fragmented_word_ratio",
            "consecutive_repeat_ratio",
            "mean_word_length",
            "run_together_ratio",
            "columns",
        ):
            with pytest.raises(AttributeError):
                setattr(p_text, attr, 0)

        # Structural equality and clean repr
        cls_again = pdf_classify(data=blob)
        assert cls.pages == cls_again.pages
        assert p_text == cls_again.pages[0]
        assert p_text != p_scan
        assert p_text != "not a PageClassification"
        text_a_blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 5 0 R >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                self._stream_obj(
                    b"BT /F1 12 Tf 50 700 Td "
                    b"(Quarterly engineering report with clean native text.) Tj ET"
                ),
            ]
        )
        text_b_blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 5 0 R >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                self._stream_obj(
                    b"BT /F1 12 Tf 50 700 Td "
                    b"(Quarterly engineering report with clean native text and extra detail.) Tj ET"
                ),
            ]
        )
        p_text_a = pdf_classify(data=text_a_blob).pages[0]
        p_text_b = pdf_classify(data=text_b_blob).pages[0]
        assert p_text_a.page_index == p_text_b.page_index == 0
        assert p_text_a.kind == p_text_b.kind == "text"
        assert p_text_a.reason == p_text_b.reason == "native_text_high_confidence"
        assert p_text_a.text_char_count != p_text_b.text_char_count
        assert p_text_a != p_text_b
        text_repr = repr(p_text)
        assert text_repr.startswith(
            'PageClassification(page_index=0, kind="text", reason="native_text_high_confidence"'
        )
        # every added evidence field rides the repr in its Python spelling;
        # this page is one text row, below the column detector's floor
        assert "fragmented_word_ratio=" in text_repr, text_repr
        assert "consecutive_repeat_ratio=" in text_repr, text_repr
        assert "mean_word_length=" in text_repr, text_repr
        assert "run_together_ratio=" in text_repr, text_repr
        assert text_repr.endswith("columns=None)"), text_repr
        assert "vector_path_count=0" in text_repr, text_repr

        # Async parity
        aio_cls = asyncio.run(documents_aio.pdf_classify(data=blob))
        assert aio_cls.page_count == cls.page_count
        assert aio_cls.page_kinds == cls.page_kinds
        assert all(isinstance(kind, PageKind) for kind in aio_cls.page_kinds)
        assert aio_cls.pages_needing_ocr == cls.pages_needing_ocr
        assert aio_cls.has_text == cls.has_text
        assert aio_cls.image_only == cls.image_only
        assert aio_cls.pages == cls.pages

    def test_treat_invisible_text_as_scanned_promotes_only_the_sidecar_scan(self) -> None:
        """`treat_invisible_text_as_scanned=True` reports an upstream text-layer
        page whose image covers the page and whose text is invisible `3 Tr`
        drawing as the scan it is, before the routing answers are derived: the
        sidecar page flips to `scanned` / `text_layer_below_threshold` and joins
        `pages_needing_ocr`, while the born-digital page and the image-only scan
        keep their own verdicts and no measured signal moves."""
        import asyncio

        from tors.documents import PageKind, pdf_classify
        from tors.documents import aio as documents_aio

        text_stream = self._stream_obj(
            b"BT /F1 12 Tf 50 700 Td "
            b"(Quarterly engineering report with clean native text.) Tj ET"
        )
        scan_stream = self._stream_obj(_FULL_PAGE_SCAN)
        sidecar_stream = self._stream_obj(
            _FULL_PAGE_SCAN + b"\n" + _INVISIBLE_SIDECAR_TEXT
        )
        blob = pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [5 0 R 6 0 R 7 0 R] /Count 3 >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                self._gray_image_obj(),
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 8 0 R >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /XObject << /Im0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 9 0 R >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /Font << /F1 3 0 R >> /XObject << /Im0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 10 0 R >>",
                text_stream,
                scan_stream,
                sidecar_stream,
            ]
        )

        kept = pdf_classify(data=blob)
        assert kept.page_kinds == [PageKind.TEXT, PageKind.SCANNED, PageKind.TEXT]
        assert kept.pages_needing_ocr == [1]

        promoted = pdf_classify(data=blob, treat_invisible_text_as_scanned=True)
        assert promoted.page_kinds == [PageKind.TEXT, PageKind.SCANNED, PageKind.SCANNED]
        assert promoted.pages_needing_ocr == [1, 2]
        assert promoted.has_text is True
        assert promoted.image_only is False
        assert kept.pages[2].reason == "native_text_high_confidence"
        assert promoted.pages[2].reason == "text_layer_below_threshold"
        # The overlay reinterprets the verdict; it never re-measures the page.
        assert [
            (
                page.text_char_count,
                page.text_area_ratio,
                page.image_area_ratio,
                page.invisible_text_ratio,
                page.garbled_ratio,
                page.fragmented_word_ratio,
                page.consecutive_repeat_ratio,
                page.mean_word_length,
                page.run_together_ratio,
                page.columns,
            )
            for page in kept.pages
        ] == [
            (
                page.text_char_count,
                page.text_area_ratio,
                page.image_area_ratio,
                page.invisible_text_ratio,
                page.garbled_ratio,
                page.fragmented_word_ratio,
                page.consecutive_repeat_ratio,
                page.mean_word_length,
                page.run_together_ratio,
                page.columns,
            )
            for page in promoted.pages
        ]
        # The flag is positional-or-keyword, after max_bytes, like every
        # neighbour, and the aio twin carries it through the same path.
        positional = pdf_classify(None, blob, None, "auto", None, True)
        assert positional.page_kinds == promoted.page_kinds
        assert positional.pages_needing_ocr == promoted.pages_needing_ocr
        assert positional.pages == promoted.pages
        aio_promoted = asyncio.run(
            documents_aio.pdf_classify(data=blob, treat_invisible_text_as_scanned=True)
        )
        assert aio_promoted.page_kinds == promoted.page_kinds
        assert aio_promoted.pages_needing_ocr == promoted.pages_needing_ocr
        assert aio_promoted.pages == promoted.pages

    def _invisible_text_policy_pdf(self) -> bytes:
        """Five pages across the invisible-text policy's boundary: born-digital
        text, a full-page scan under wholly invisible `3 Tr` text (the sidecar
        the policy reinterprets), a forged scan whose image covers 72% of the
        page, invisible text under a thumbnail-sized image, and image-free
        hidden text."""
        stream = self._stream_obj
        return pdf_from_objects(
            [
                b"<< /Type /Catalog /Pages 2 0 R >>",
                b"<< /Type /Pages /Kids [5 0 R 6 0 R 7 0 R 8 0 R 9 0 R] /Count 5 >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                self._gray_image_obj(),
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 10 0 R >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /Font << /F1 3 0 R >> /XObject << /Im0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 11 0 R >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /Font << /F1 3 0 R >> /XObject << /Im0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 12 0 R >>",
                b"<< /Type /Page /Parent 2 0 R "
                b"/Resources << /Font << /F1 3 0 R >> /XObject << /Im0 4 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 13 0 R >>",
                b"<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 3 0 R >> >> "
                b"/MediaBox [0 0 612 792] /Contents 14 0 R >>",
                stream(
                    b"BT /F1 12 Tf 50 700 Td "
                    b"(Quarterly engineering report with clean native text.) Tj ET"
                ),
                stream(_FULL_PAGE_SCAN + b"\n" + _INVISIBLE_SIDECAR_TEXT),
                stream(b"q 500 0 0 700 56 46 cm /Im0 Do Q\n" + _INVISIBLE_SIDECAR_TEXT),
                stream(b"q 100 0 0 100 0 0 cm /Im0 Do Q\n" + _INVISIBLE_SIDECAR_TEXT),
                stream(_INVISIBLE_SIDECAR_TEXT),
            ]
        )

    def test_the_invisible_text_flag_rewrites_only_the_qualified_scan(self) -> None:
        """The policy's boundary on one document: only the page whose image
        covers the whole page under a wholly invisible text layer flips. The
        72% forged scan is already an `image_text` page the engine routes to
        OCR, the thumbnail sidecar and the image-free hidden text have no scan
        to re-OCR, and `page_kinds`, `pages_needing_ocr`, `pages`, `has_text`,
        and `image_only` all keep reporting the same reclassification."""
        from tors.documents import PageClassification, PageKind

        blob = self._invisible_text_policy_pdf()
        kept = pdf_classify(data=blob)
        promoted = pdf_classify(data=blob, treat_invisible_text_as_scanned=True)

        assert kept.page_kinds == [
            PageKind.TEXT,
            PageKind.TEXT,
            PageKind.IMAGE_TEXT,
            PageKind.TEXT,
            PageKind.TEXT,
        ]
        assert kept.pages_needing_ocr == [2]
        assert promoted.page_kinds == [
            PageKind.TEXT,
            PageKind.SCANNED,
            PageKind.IMAGE_TEXT,
            PageKind.TEXT,
            PageKind.TEXT,
        ]
        assert promoted.pages_needing_ocr == [1, 2]
        # the per-page verdicts ride `pages` in step with `page_kinds`
        assert all(isinstance(page, PageClassification) for page in promoted.pages)
        assert [page.kind for page in promoted.pages] == promoted.page_kinds
        assert promoted.pages[1].reason == "text_layer_below_threshold"
        # the forged scan is the engine's own hybrid call (its scan-cover bar is
        # 0.80), so the policy neither promotes it nor moves its reason
        assert 0.70 < promoted.pages[2].image_area_ratio < 0.75
        assert promoted.pages[2].reason == kept.pages[2].reason == "ok"
        assert promoted.pages[3].image_area_ratio < 0.50
        assert promoted.pages[3].reason == "native_text_high_confidence"
        assert promoted.pages[4].image_area_ratio == 0.0
        assert promoted.pages[4].reason == "native_text_high_confidence"
        # a page still carries text, so the document-level answers stay put
        assert (kept.has_text, kept.image_only) == (True, False)
        assert (promoted.has_text, promoted.image_only) == (True, False)

    def test_the_invisible_text_flag_flips_every_derived_answer_together(self) -> None:
        """A document of one sidecar scan: `page_kinds`, `pages_needing_ocr`,
        `has_text`, `image_only`, and the page's own verdict are all derived from
        one page list, so they flip in one step rather than disagreeing."""
        from tors.documents import PageKind

        blob = generate_pdf_invisible_sidecar()

        kept = pdf_classify(data=blob)
        promoted = pdf_classify(data=blob, treat_invisible_text_as_scanned=True)
        assert (kept.page_kinds, kept.pages_needing_ocr) == ([PageKind.TEXT], [])
        assert (kept.has_text, kept.image_only) == (True, False)
        assert (promoted.page_kinds, promoted.pages_needing_ocr) == ([PageKind.SCANNED], [0])
        assert (promoted.has_text, promoted.image_only) == (False, True)
        assert kept.pages[0].reason == "native_text_high_confidence"
        assert promoted.pages[0].reason == "text_layer_below_threshold"
        # the overlay reinterprets the verdict; the measured signals stand
        assert promoted.pages[0].invisible_text_ratio >= 0.99
        assert promoted.pages[0].image_area_ratio >= 0.99
        assert promoted.pages[0].text_char_count == kept.pages[0].text_char_count

    def test_a_corrupt_flate_scan_is_recovered_from_its_drawn_box(self) -> None:
        """A corrupt Flate payload makes the decode-based image pass fail, so
        the engine measures no coverage and calls the page empty. The drawn box
        is what recovers it, while `image_area_ratio` keeps reporting the
        failed decode."""
        import zlib

        from tors.documents import PageKind, pdf_classify

        def _make_flate_image_pdf(payload: bytes) -> bytes:
            image_obj = (
                b"<< /Type /XObject /Subtype /Image /Width 64 /Height 64 "
                b"/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode "
                + f"/Length {len(payload)} >>\nstream\n".encode("ascii")
                + payload
                + b"\nendstream"
            )
            scan_stream = self._stream_obj(_FULL_PAGE_SCAN)
            return pdf_from_objects(
                [
                    b"<< /Type /Catalog /Pages 2 0 R >>",
                    b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                    b"<< /Type /Page /Parent 2 0 R "
                    b"/Resources << /XObject << /Im0 4 0 R >> >> "
                    b"/MediaBox [0 0 612 792] /Contents 5 0 R >>",
                    image_obj,
                    scan_stream,
                ]
            )

        healthy_cls = pdf_classify(data=_make_flate_image_pdf(zlib.compress(b"\x00" * (64 * 64))))
        assert healthy_cls.page_kinds == [PageKind.SCANNED]
        assert all(isinstance(kind, PageKind) for kind in healthy_cls.page_kinds)
        assert healthy_cls.pages_needing_ocr == [0]
        assert healthy_cls.pages[0].reason == "no_text_layer_present"
        assert healthy_cls.pages[0].image_area_ratio >= 0.99

        # The decode failure inside pdf_oxide 0.3.78's best-effort
        # gather_page_signals (extract_images(page).unwrap_or_default()) is
        # swallowed rather than returned as an error, so the page reaches the
        # recovery with zero measured coverage.
        corrupt_cls = pdf_classify(
            data=_make_flate_image_pdf(b"\xff\xfe\xfd\xfcnot-valid-zlib-stream")
        )
        assert corrupt_cls.page_kinds == [PageKind.SCANNED]
        assert all(isinstance(kind, PageKind) for kind in corrupt_cls.page_kinds)
        assert corrupt_cls.pages_needing_ocr == [0]
        assert corrupt_cls.pages[0].reason == "no_text_layer_present"
        assert corrupt_cls.pages[0].image_area_ratio == 0.0
        assert corrupt_cls.has_text is False
        assert corrupt_cls.image_only is True

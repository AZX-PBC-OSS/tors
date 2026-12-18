"""The cross-format validation suite: every documents engine, held to one
contract over generated documents of every working format.

Three generation lanes, one set of gates (tests/documents_gates.py):

- fixed fixtures (tests/documents.py's ``ENGINES_CORPUS``, committed under
  tests/engines_corpus/ and byte-pinned): one structurally rich document
  per format family, plus PDF structural variants (link annotation,
  two-column, oversize heading, blank page, two pages). These gate the
  measured structural facts (style-based docx headings, link rendering,
  GFM table delimiter rows, column separation, NeedsOcr routing) the
  properties the engine choice was made on.
- fuzz (tests/docgen.py, seeded): randomized real-writer documents (fpdf2,
  python-docx, openpyxl, python-pptx) with varying structure, columns,
  links, and formatting, each carrying its ground truth. These gate
  alignment: every emitted content unit must survive conversion (markdown
  and plain-text modes), nothing fabricated, deterministic across calls.
- mutation: corrupted bytes (truncation, flips, splices) must end in a
  typed error or a usable result: never a crash, never a hang.

The API contract is gated where it exists today and skipped with a loud
reason where a surface has not landed yet: the skips disappear the moment the
implementation arrives, and the tests then hold it. The suite imports the
payload surface from ``tors_documents`` (the tors-documents wheel) and skips
cleanly when the payload wheel is not installed.

PDF-only surfaces and page-level geometry/extraction lanes sit in sibling
modules: tests/test_documents_pdf_surfaces.py,
tests/test_documents_page_layout.py, and
tests/test_documents_page_extract.py.
"""

from __future__ import annotations

import asyncio
import random
import threading
import time
import zipfile
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path

import pytest
from docgen import GENERATORS
from documents_gates import (
    align,
    check_alignment,
    check_markdown_structure,
    check_no_leak,
    check_text_clean,
)

from documents import (
    ENGINES_CORPUS,
    ENGINES_DIR,
    ENGINES_FILENAMES,
    PDF_LINK_LABEL,
    PDF_LINK_URL,
    RICH_H1,
    RICH_H2,
    RICH_LINK_LABEL,
    RICH_LINK_URL,
    RICH_LIST_NESTED,
    RICH_NOTES,
    SLIDE1_TITLE,
    SLIDE2_TITLE,
    engine_format_name,
    engine_resolved_name,
    generate_pdf_big,
    generate_pdf_pages,
    generate_pptx_empty,
    materialize_engine,
    oracle_lines,
)
from loop_harness import assert_bounded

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
        NeedsOcrError,
        document_structure,
        has_macros,
        html_links,
        page_geometry,
        pdf_classify,
        pdf_extract,
        pdf_page_count,
        pdf_page_markdown,
        pdf_page_text,
        sniff,
        to_markdown,
        to_text,
    )


SEEDS = (0, 1, 2, 3)
CORRUPTIONS_PER_FIXTURE = 4


# --- the committed corpus pin -------------------------------------------------


def test_engines_corpus_files_are_pinned() -> None:
    """The committed copies under tests/engines_corpus/ are exactly
    ENGINES_CORPUS (the documents.py determinism contract extended to this
    matrix); regenerate with write_engines_corpus() after any generator
    edit."""
    missing = [
        kind for kind in ENGINES_CORPUS if not (ENGINES_DIR / ENGINES_FILENAMES[kind]).exists()
    ]
    assert not missing, f"uncommitted engines fixtures (run write_engines_corpus): {missing}"
    for kind, raw in ENGINES_CORPUS.items():
        committed = (ENGINES_DIR / ENGINES_FILENAMES[kind]).read_bytes()
        assert committed == raw, f"{kind}: committed fixture drifted from the generator"


# --- the fixed-fixture matrix -------------------------------------------------


@pytest.mark.parametrize("kind", sorted(ENGINES_CORPUS), ids=lambda kind: kind)
def test_auto_backend_converts_every_format_and_aligns(tmp_path: Path, kind: str) -> None:
    """The routing default must answer every format in the matrix, and its
    markdown must carry every oracle line (alignment) with no head-noise
    leak (the html fixture's title/style/script)."""
    path = materialize_engine(tmp_path, kind)
    resolved, markdown = to_markdown(path)
    assert resolved, "the resolved format name must be non-empty"
    failures = check_no_leak(markdown)
    assert not failures, failures
    for line in oracle_lines(kind):
        assert align(line) in align(markdown), f"{kind}: oracle line missing: {line!r}"


@pytest.mark.parametrize(
    "kind",
    ["docx_rich", "docm_rich", "xlsx", "xlsm", "pptx_rich", "ppsx_rich"],
    ids=["docx-rich", "docm-rich", "xlsx", "xlsm", "pptx-rich", "ppsx-rich"],
)
def test_the_oxide_forced_backend_converts_the_ooxml_family_and_aligns(
    tmp_path: Path, kind: str
) -> None:
    """The oxide family's working overlap, content-gated: backend="oxide"
    forces office_oxide over the OOXML containers, and the auto lane's
    choice for the office family is anydoc: so without this pin the
    oxide lane's only pytest coverage is its refusals. The same alignment
    gate as the auto lane's matrix (every oracle line survives) plus the
    resolved name; the structural gates stay on the auto lane (lean by
    design: the overlap is content parity, not a second structure
    contract). All three OOXML aliases (docm_rich/xlsm/ppsx_rich) are part
    of the working overlap."""
    path = materialize_engine(tmp_path, kind)
    resolved, markdown = to_markdown(path, backend="oxide")
    assert resolved == engine_resolved_name(kind)
    for line in oracle_lines(kind):
        assert align(line) in align(markdown), f"{kind}: oracle line missing: {line!r}"


class TestStructureGates:
    """The measured structural facts per format family: the properties the
    engine stack was chosen on (see tors-core's documents_impl docs). The
    asserts are semantic (a heading line containing the text, the URL
    present, nesting indented), not exact-shape: any engine spelling that
    carries the semantics passes."""

    def test_docx_styles_render_as_heading_lines(self, tmp_path: Path) -> None:
        _, markdown = to_markdown(materialize_engine(tmp_path, "docx_rich"))
        lines = markdown.splitlines()
        assert any(line.lstrip().startswith("#") and RICH_H1 in line for line in lines), markdown
        assert any(line.lstrip().startswith("##") and RICH_H2 in line for line in lines), markdown

    def test_docx_hyperlink_carries_the_url(self, tmp_path: Path) -> None:
        _, markdown = to_markdown(materialize_engine(tmp_path, "docx_rich"))
        assert RICH_LINK_URL in markdown and RICH_LINK_LABEL in markdown

    def test_docx_nested_list_is_indented(self, tmp_path: Path) -> None:
        _, markdown = to_markdown(materialize_engine(tmp_path, "docx_rich"))
        nested = [line for line in markdown.splitlines() if RICH_LIST_NESTED in line]
        assert nested and nested[0][:1] in (" ", "\t"), markdown

    def test_tables_carry_the_delimiter_row(self, tmp_path: Path) -> None:
        """GFM tables need the |---| delimiter row to be tables at all."""
        for kind in ("docx_rich", "odt_rich", "csv_rich", "html_rich"):
            _, markdown = to_markdown(materialize_engine(tmp_path, kind))
            assert any(
                set(line.replace("|", "").replace(" ", "").replace(":", "")) == {"-"}
                for line in markdown.splitlines()
            ), f"{kind}: no GFM table delimiter row"

    def test_pptx_titles_and_speaker_notes_survive(self, tmp_path: Path) -> None:
        _, markdown = to_markdown(materialize_engine(tmp_path, "pptx_rich"))
        assert SLIDE1_TITLE in markdown and SLIDE2_TITLE in markdown
        assert RICH_NOTES in markdown

    def test_zero_slide_pptx_converts_cleanly_on_all_backends(self) -> None:
        """Valid zero-slide PPTX decks (both empty ``<p:sldIdLst/>`` and
        absent ``<p:sldIdLst>``, as ``python-pptx`` writes for an empty
        ``Presentation()``) convert to ``('pptx', '')`` on default, anydoc,
        and oxide lanes alike."""
        import io

        decks = [generate_pptx_empty()]
        try:
            import pptx

            buf = io.BytesIO()
            pptx.Presentation().save(buf)
            decks.append(buf.getvalue())
        except ImportError:
            pass

        for deck in decks:
            for backend in ("auto", "anydoc", "oxide"):
                assert to_markdown(data=deck, backend=backend) == ("pptx", "")
                assert to_text(data=deck, backend=backend) == ("pptx", "")

    def test_zero_slide_pptx_with_dangling_slide_relationship_refuses(self) -> None:
        """A corrupt PPTX whose ``<p:sldIdLst>`` is absent/empty while
        ``ppt/_rels/presentation.xml.rels`` still declares a slide relationship
        targeting a missing slide part must refuse rather than silently return
        empty output."""
        import io

        ct_ns = "http://schemas.openxmlformats.org/package/2006/content-types"
        rels_ns = "http://schemas.openxmlformats.org/package/2006/relationships"
        rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        pres_ns = "http://schemas.openxmlformats.org/presentationml/2006/main"
        pres_ct = (
            "application/vnd.openxmlformats-officedocument"
            ".presentationml.presentation.main+xml"
        )

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "[Content_Types].xml",
                f'<?xml version="1.0"?><Types xmlns="{ct_ns}">'
                '<Default Extension="rels" '
                'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                f'<Override PartName="/ppt/presentation.xml" ContentType="{pres_ct}"/>'
                "</Types>",
            )
            zf.writestr(
                "_rels/.rels",
                f'<?xml version="1.0"?><Relationships xmlns="{rels_ns}">'
                f'<Relationship Id="rId1" Type="{rel_ns}/officeDocument" '
                'Target="ppt/presentation.xml"/>'
                "</Relationships>",
            )
            zf.writestr(
                "ppt/presentation.xml",
                f'<?xml version="1.0"?><p:presentation xmlns:p="{pres_ns}" xmlns:r="{rel_ns}"/>',
            )
            zf.writestr(
                "ppt/_rels/presentation.xml.rels",
                f'<?xml version="1.0"?><Relationships xmlns="{rels_ns}">'
                f'<Relationship Id="rId1" Type="{rel_ns}/slide" Target="slides/slide1.xml"/>'
                "</Relationships>",
            )
        corrupt = buf.getvalue()

        for backend in ("auto", "anydoc"):
            with pytest.raises(ValueError):
                to_markdown(data=corrupt, backend=backend)
            with pytest.raises(ValueError):
                to_text(data=corrupt, backend=backend)

    def test_deeply_nested_zero_slide_pptx_answers_catchably(self) -> None:
        """An empty deck whose presentation part nests elements far past any
        reader's recursion is answered, never crashed: within anydoc's
        nesting bound the fallback's guarded parse still recognises the
        zero-slide package and returns ``('pptx', '')``; past it the deck is
        a typed refusal. Both lanes run in this process, so an uncatchable
        stack overflow would take the interpreter down rather than fail an
        assertion."""
        import io

        ct_ns = "http://schemas.openxmlformats.org/package/2006/content-types"
        rels_ns = "http://schemas.openxmlformats.org/package/2006/relationships"
        rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        pres_ns = "http://schemas.openxmlformats.org/presentationml/2006/main"
        pres_ct = (
            "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
        )

        def deck(depth: int) -> bytes:
            presentation = (
                f'<?xml version="1.0"?><p:presentation xmlns:p="{pres_ns}">'
                "<p:sldIdLst/>" + "<p:extLst>" * depth + "</p:extLst>" * depth + "</p:presentation>"
            )
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(
                    "[Content_Types].xml",
                    f'<?xml version="1.0"?><Types xmlns="{ct_ns}">'
                    '<Default Extension="rels" '
                    'ContentType="application/vnd.openxmlformats-package'
                    '.relationships+xml"/>'
                    '<Default Extension="xml" ContentType="application/xml"/>'
                    f'<Override PartName="/ppt/presentation.xml" ContentType="{pres_ct}"/>'
                    "</Types>",
                )
                zf.writestr(
                    "_rels/.rels",
                    f'<?xml version="1.0"?><Relationships xmlns="{rels_ns}">'
                    f'<Relationship Id="rId1" Type="{rel_ns}/officeDocument" '
                    'Target="ppt/presentation.xml"/>'
                    "</Relationships>",
                )
                zf.writestr("ppt/presentation.xml", presentation)
            return buf.getvalue()

        nested_but_readable = deck(200)
        for backend in ("auto", "anydoc", "oxide"):
            assert to_markdown(data=nested_but_readable, backend=backend) == (
                "pptx",
                "",
            ), backend
            assert to_text(data=nested_but_readable, backend=backend) == (
                "pptx",
                "",
            ), backend

        past_the_bound = deck(5_000)
        with pytest.raises(ValueError):
            to_markdown(data=past_the_bound)

    def test_oxide_xlsx_sparse_columns_stay_compact(self) -> None:
        """An XLSX sheet with cells only at column XFD (16,384) must not
        amplify into tens of megabytes of empty GFM table padding on
        ``backend='oxide'``."""
        import io

        main_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
        rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
        ct_ns = "http://schemas.openxmlformats.org/package/2006/content-types"
        rels_ns = "http://schemas.openxmlformats.org/package/2006/relationships"
        oo_ns = "application/vnd.openxmlformats-officedocument.spreadsheetml"
        rows = "".join(
            f'<row r="{r}"><c r="XFD{r}" t="inlineStr"><is><t>row{r}</t></is></c></row>'
            for r in range(1, 801)
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "[Content_Types].xml",
                f'<?xml version="1.0"?><Types xmlns="{ct_ns}">'
                '<Default Extension="rels" '
                'ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                '<Default Extension="xml" ContentType="application/xml"/>'
                f'<Override PartName="/xl/workbook.xml" ContentType="{oo_ns}.sheet.main+xml"/>'
                '<Override PartName="/xl/worksheets/sheet1.xml" '
                f'ContentType="{oo_ns}.worksheet+xml"/>'
                "</Types>",
            )
            zf.writestr(
                "_rels/.rels",
                f'<?xml version="1.0"?><Relationships xmlns="{rels_ns}">'
                f'<Relationship Id="rId1" Type="{rel_ns}/officeDocument" '
                'Target="xl/workbook.xml"/>'
                "</Relationships>",
            )
            zf.writestr(
                "xl/workbook.xml",
                f'<?xml version="1.0"?><workbook xmlns="{main_ns}" xmlns:r="{rel_ns}">'
                '<sheets><sheet name="Sparse" sheetId="1" r:id="rId1"/></sheets></workbook>',
            )
            zf.writestr(
                "xl/_rels/workbook.xml.rels",
                f'<?xml version="1.0"?><Relationships xmlns="{rels_ns}">'
                f'<Relationship Id="rId1" Type="{rel_ns}/worksheet" '
                'Target="worksheets/sheet1.xml"/>'
                "</Relationships>",
            )
            zf.writestr(
                "xl/worksheets/sheet1.xml",
                f'<?xml version="1.0"?><worksheet xmlns="{main_ns}">'
                f"<sheetData>{rows}</sheetData></worksheet>",
            )
        resolved, markdown = to_markdown(data=buf.getvalue(), backend="oxide")
        assert resolved == "xlsx"
        assert len(markdown) < 32_768
        assert "| row1 |" in markdown
        assert "| row800 |" in markdown

    def test_docx_structure_handles_many_section_breaks_accurately(self) -> None:
        """A DOCX with a section break on every paragraph assigns every
        block's section index monotonically in document order."""
        import io

        count = 2_000
        w_ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
        ct_ns = "http://schemas.openxmlformats.org/package/2006/content-types"
        rel_ns = "http://schemas.openxmlformats.org/package/2006/relationships"
        xml_decl = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        body = "".join(
            '<w:p><w:pPr><w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr>'
            "</w:pPr><w:r><w:t>p</w:t></w:r></w:p>"
            for _ in range(count)
        )
        entries = [
            (
                "[Content_Types].xml",
                (
                    xml_decl
                    + f'<Types xmlns="{ct_ns}">'
                    '<Default Extension="rels" ContentType='
                    '"application/vnd.openxmlformats-package.relationships+xml"/>'
                    '<Default Extension="xml" ContentType="application/xml"/>'
                    '<Override PartName="/word/document.xml" ContentType='
                    '"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
                    "</Types>"
                ).encode(),
            ),
            (
                "_rels/.rels",
                (
                    xml_decl
                    + f'<Relationships xmlns="{rel_ns}">'
                    '<Relationship Id="rId1" Type='
                    '"http://schemas.openxmlformats.org/officeDocument/2006/'
                    'relationships/officeDocument" '
                    'Target="word/document.xml"/>'
                    "</Relationships>"
                ).encode(),
            ),
            (
                "word/document.xml",
                (
                    f'{xml_decl}<w:document xmlns:w="{w_ns}">'
                    f"<w:body>{body}</w:body></w:document>"
                ).encode(),
            ),
        ]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, payload in entries:
                zf.writestr(name, payload)
        report = document_structure(data=buf.getvalue()).payload
        assert report.sections == count + 1
        assert len(report.blocks) == count
        assert [b.section for b in report.blocks] == list(range(count))

    def test_sniff_rejects_oversized_zip_metadata_and_keeps_large_body_ooxml(self) -> None:
        """ZIP sniffing must bound metadata decompression so a zip-bombed
        ``mimetype`` or ``[Content_Types].xml`` returns ``None`` cleanly,
        while a legitimate DOCX with a multi-MiB ``word/document.xml`` still
        sniffs as ``'docx'``."""
        import io

        def make_zip(entries: list[tuple[str, bytes]]) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for name, payload in entries:
                    zf.writestr(name, payload)
            return buf.getvalue()

        assert sniff(make_zip([("mimetype", b"a" * (16 * 1024))])) is None

        rels = (
            b'<?xml version="1.0"?><Relationships xmlns='
            b'"http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type='
            b'"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            b'Target="word/document.xml"/></Relationships>'
        )
        ct_valid = (
            b'<?xml version="1.0"?><Types xmlns='
            b'"http://schemas.openxmlformats.org/package/2006/content-types">'
            b'<Default Extension="rels" ContentType='
            b'"application/vnd.openxmlformats-package.relationships+xml"/>'
            b'<Default Extension="xml" ContentType="application/xml"/>'
            b'<Override PartName="/word/document.xml" ContentType='
            b'"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            b"</Types>"
        )
        oversized_ct = make_zip(
            [("_rels/.rels", rels), ("[Content_Types].xml", b" " * (3 * 1024 * 1024))]
        )
        assert sniff(oversized_ct) is None
        assert (
            sniff(
                make_zip(
                    [
                        ("[Content_Types].xml", ct_valid),
                        ("_rels/.rels", rels),
                        ("word/document.xml", b"x" * (3 * 1024 * 1024)),
                    ]
                )
            )
            == "docx"
        )

    def test_pdf_link_annotation_carries_the_url(self, tmp_path: Path) -> None:
        _, markdown = to_markdown(materialize_engine(tmp_path, "pdf_link"))
        assert PDF_LINK_URL in markdown and PDF_LINK_LABEL in markdown

    def test_pdf_two_column_layout_stays_separate_blocks(self, tmp_path: Path) -> None:
        """The measured pdf_oxide property (and the anydoc-pdf failure mode
        this pins against): columns must not interleave line-by-line."""
        _, markdown = to_markdown(materialize_engine(tmp_path, "pdf_twocol"))
        left = markdown.index("LEFT-A first line")
        right = markdown.index("RIGHT-B first line")
        assert left < right
        for line in markdown.splitlines():
            assert not ("LEFT-A" in line and "RIGHT-B" in line), line

    def test_pdf_oversize_font_detected_as_heading(self, tmp_path: Path) -> None:
        _, markdown = to_markdown(materialize_engine(tmp_path, "pdf_heading"))
        assert any(
            line.lstrip().startswith("#") and RICH_H1 in line for line in markdown.splitlines()
        )

    def test_classify_separates_empty_blank_from_scanned_image_pages(self, tmp_path: Path) -> None:
        """The classify seam's whole point: a contentless page is ``empty``
        (neither extract nor OCR: not in the OCR list); an image-only page
        is ``scanned`` (in the OCR list, 0-based); a mixed document names
        both kinds and lists only its image page."""
        blank = pdf_classify(materialize_engine(tmp_path, "pdf_blank"))
        assert blank.page_kinds == ["empty"]
        assert blank.pages_needing_ocr == []
        assert not blank.has_text

        scanned = pdf_classify(materialize_engine(tmp_path, "pdf_scanned"))
        assert scanned.page_kinds == ["scanned"]
        assert scanned.pages_needing_ocr == [0]
        assert scanned.image_only

        mixed = pdf_classify(materialize_engine(tmp_path, "pdf_mixed"))
        assert mixed.page_kinds == ["text", "scanned"]
        assert mixed.pages_needing_ocr == [1]
        assert mixed.has_text and not mixed.image_only

    def test_blank_and_scanned_routing_aligns_with_anydoc(self, tmp_path: Path) -> None:
        """Cross-engine routing alignment: both engines name the same pages
        as needing OCR, in the same 0-based convention (anydoc's 1-based
        numbers are re-based at the core's seam: one convention across the
        whole surface). (A blank/contentless page is the documented
        divergence: pdf_oxide says empty/not-OCR, anydoc says NeedsOcr;
        that difference is pinned in the blank test, not here.)"""
        scanned_path = materialize_engine(tmp_path, "pdf_scanned")
        classification = pdf_classify(scanned_path)
        with pytest.raises(NeedsOcrError) as raised:
            to_markdown(scanned_path, backend="anydoc")
        assert raised.value.pages == classification.pages_needing_ocr

        mixed_path = materialize_engine(tmp_path, "pdf_mixed")
        classification = pdf_classify(mixed_path)
        with pytest.raises(NeedsOcrError) as raised:
            to_markdown(mixed_path, backend="anydoc")
        assert raised.value.pages == classification.pages_needing_ocr

    def test_blank_pdf_reads_empty_and_anydoc_flags_ocr(self, tmp_path: Path) -> None:
        """The contentless-page routing case: the pdf_oxide path returns
        empty output (the caller routes: classify says ``empty``, neither
        extract nor OCR); the anydoc backend raises the typed NeedsOcr
        signal (the documented cross-engine divergence, pinned as a fact)."""
        path = materialize_engine(tmp_path, "pdf_blank")
        pages, markdown = pdf_extract(path)
        assert pages == [""]
        assert markdown.strip() == ""
        with pytest.raises(NeedsOcrError) as raised:
            to_markdown(path, backend="anydoc")
        assert raised.value.pages == [0]
        assert raised.value.page_count == 1

    def test_pdf_two_pages_come_back_in_order(self, tmp_path: Path) -> None:
        path = materialize_engine(tmp_path, "pdf_two_page")
        assert pdf_page_count(path) == 2
        pages, markdown = pdf_extract(path)
        assert pages == ["first page line", "second page line"]

    def test_pdf_backend_choice_is_real(self, tmp_path: Path) -> None:
        """Both PDF engines answer; the forced-anydoc spelling must convert
        (the overlap is exactly PDF), and a forced oxide backend on a format
        its lane cannot read must refuse cleanly, never silently fall
        back."""
        path = materialize_engine(tmp_path, "pdf")
        resolved, markdown = to_markdown(path, backend="anydoc")
        assert resolved
        assert markdown.strip()
        with pytest.raises(ValueError):
            to_markdown(materialize_engine(tmp_path, "odt_rich"), backend="oxide")

    def test_tsv_is_supported_when_the_vocabulary_names_it(self, tmp_path: Path) -> None:
        """TSV: the delimiter-separated family's other half. anydoc's csv
        parser is delimiter-separated, so the engine lane's one-line
        vocabulary mapping (``tsv`` → the csv kind) is all that stands
        between here and support. This gate skips with this reason until
        the name resolves, then holds it to the same table contract. The
        resolved name is pinned exactly as csv, the docs/documents.md "always csv,
        never tsv" contract (the mapping resolves to Format.CSV)."""
        path = tmp_path / "engines_units.tsv"
        path.write_bytes(b"unit\tstatus\nT-101\thealthy\nT-102\tneeds review\n")
        try:
            resolved, markdown = to_markdown(str(path), format="tsv")
        except ValueError as exc:
            pytest.skip(
                f"format name 'tsv' not yet in the vocabulary ({exc}); "
                "the engine lane's mapping lands it"
            )
        assert resolved == "csv"
        assert "T-101" in markdown and "healthy" in markdown
        assert any(
            set(line.replace("|", "").replace(" ", "").replace(":", "")) == {"-"}
            for line in markdown.splitlines()
        )


class TestTextMode:
    """to_text: the same content, no markdown syntax."""

    @pytest.mark.parametrize("kind", sorted(ENGINES_CORPUS), ids=lambda kind: kind)
    def test_text_carries_content_without_markdown_syntax(self, tmp_path: Path, kind: str) -> None:
        path = materialize_engine(tmp_path, kind)
        resolved, text = to_text(path)
        assert resolved
        for line in oracle_lines(kind):
            assert align(line) in align(text), f"{kind}: oracle line missing from text: {line!r}"
        assert not check_no_leak(text)
        failures = check_text_clean(text)
        assert not failures, failures


# --- the fuzz lane --------------------------------------------------------------


@pytest.mark.parametrize("seed", SEEDS, ids=lambda seed: f"seed{seed}")
@pytest.mark.parametrize("kind", sorted(GENERATORS), ids=lambda kind: kind)
def test_random_documents_align_in_both_modes(tmp_path: Path, kind: str, seed: int) -> None:
    """The alignment gate over library-written documents: every emitted
    content unit survives both conversions; markdown renders structured
    formats' headings as heading lines and (docx/html) carries link URLs;
    the html lane never leaks head noise; conversion is deterministic."""
    raw, truth = GENERATORS[kind](seed)
    from docgen import FILE_EXTENSIONS

    path = tmp_path / f"generated_{kind}_{seed}{FILE_EXTENSIONS[kind]}"
    path.write_bytes(raw)

    resolved, markdown = to_markdown(str(path))
    assert resolved
    result = check_alignment(truth, markdown)
    assert not result.failures, result.failures
    structure = check_markdown_structure(
        truth, markdown, gate_links=kind in {"docx", "docm", "html"}
    )
    assert not structure, structure
    if kind == "html":
        assert not check_no_leak(markdown)

    _, text = to_text(str(path))
    text_result = check_alignment(truth, text)
    assert not text_result.failures, text_result.failures
    assert not check_text_clean(text)

    if kind == "pdf":
        visual_pages = pdf_page_text(str(path), layout="visual")
        visual_result = check_alignment(truth, "\n".join(visual_pages))
        assert not visual_result.failures, visual_result.failures

    _, again = to_markdown(str(path))
    assert again == markdown, "conversion must be deterministic"


# --- the mutation lane -----------------------------------------------------------


@pytest.mark.parametrize("kind", sorted(ENGINES_CORPUS), ids=lambda kind: kind)
def test_corrupted_documents_fail_typed_or_succeed(tmp_path: Path, kind: str) -> None:
    """Robustness: truncation, byte flips, and splices must end in a typed
    error (ValueError/OSError/NeedsOcrError) or a usable result: never an
    untyped crash. Content is not gated on corrupted input (partial output
    from a damaged file is legitimate); only the failure type is."""
    rng = random.Random(20260909)
    raw = ENGINES_CORPUS[kind]
    for corruption in range(CORRUPTIONS_PER_FIXTURE):
        damaged = _corrupt(rng, raw, corruption)
        path = tmp_path / f"corrupt_{kind}_{corruption}{Path(ENGINES_FILENAMES[kind]).suffix}"
        path.write_bytes(damaged)
        for convert in (to_markdown, to_text):
            try:
                convert(str(path))
            except (ValueError, OSError, NeedsOcrError):
                pass  # the typed refusal is the contract
            except Exception as exc:  # noqa: BLE001 -- the point of the gate
                pytest.fail(f"{kind} corruption {corruption}: untyped {type(exc).__name__}: {exc}")


def _corrupt(rng: random.Random, raw: bytes, corruption: int) -> bytes:
    if corruption == 0:  # truncate at a random interior point
        return raw[: max(1, rng.randrange(1, len(raw)))]
    if corruption == 1:  # flip one random byte
        data = bytearray(raw)
        data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        return bytes(data)
    if corruption == 2:  # splice: head of this document, tail of another
        other = ENGINES_CORPUS["pdf_two_page"]
        return raw[: len(raw) // 2] + other[len(other) // 2 :]
    return raw + b"\x00garbage-tail\x00"  # trailing junk


# --- the API contract ------------------------------------------------------------


class TestApiContract:
    def test_missing_file_raises_oserror(self, tmp_path: Path) -> None:
        with pytest.raises(OSError):
            to_markdown(str(tmp_path / "nope.pdf"))

    def test_garbage_raises_value_error(self, tmp_path: Path) -> None:
        path = tmp_path / "garbage.pdf"
        path.write_bytes(b"not a pdf at all")
        with pytest.raises(ValueError):
            to_markdown(str(path))

    def test_explicit_unknown_format_name_refused(self, tmp_path: Path) -> None:
        path = tmp_path / "engines_report.pdf"
        path.write_bytes(ENGINES_CORPUS["pdf"])
        with pytest.raises(ValueError, match="(?i)format"):
            to_markdown(str(path), format="no-such-format")

    def test_bad_backend_name_refused_before_any_work(self, tmp_path: Path) -> None:
        path = tmp_path / "engines_report.pdf"
        path.write_bytes(ENGINES_CORPUS["pdf"])
        with pytest.raises(ValueError, match="(?i)backend"):
            to_markdown(str(path), backend="turbo")

    def test_io_failures_raise_a_typed_oserror_naming_the_cause(self, tmp_path: Path) -> None:
        """A directory standing where a file belongs, and a path that
        resolves to nothing, are IO failures: OSError (never ValueError,
        never a crash), with the cause named in the message, in both
        modes. The landed shape (the io::Error → errno mapping the
        engine-lane handoff delivered): the errno-matched OSError subclass
        (IsADirectoryError, FileNotFoundError) so a caller's ``except
        FileNotFoundError`` catches, with the errno text carried in the
        message; ``.errno`` itself is None on the mapped subclass (the
        mapping constructs the subclass without the errno attribute: the
        message, not ``.errno``, is where the cause lives)."""
        cases = [
            (str(tmp_path), "Is a directory"),
            (str(tmp_path / "nope.pdf"), "No such file"),
        ]
        for path, cause in cases:
            for convert in (to_markdown, to_text):
                with pytest.raises(OSError, match=cause) as raised:
                    convert(path)
                assert raised.value.errno is None, cause


def test_sniff_exposes_magic_byte_detection(tmp_path: Path) -> None:
    """API contract: sniff(data) names the format from content markers alone
    (the extension-independent signal), None for the signature-less and the
    unrecognized."""
    expectations = {
        "pdf": "pdf",
        "docx_rich": "docx",
        "docm_rich": "docx",  # the alias sniffs as its container (docx), never its extension
        "xlsx": "xlsx",
        "xlsm": "xlsx",  # same container honesty: the macro-enabled workbook sniffs xlsx
        "pptx_rich": "pptx",
        "ppsx_rich": "pptx",  # the slide-show alias sniffs as its container (pptx)
        "odt_rich": "odt",
        "rtf": "rtf",
        "html_rich": "html",
    }
    for kind, expected in expectations.items():
        assert sniff(ENGINES_CORPUS[kind]) == expected, kind
    assert sniff(b"plain text, no markers") is None
    assert sniff(b"plain prose, no markers and no delimiter structure") is None
    # CSV is signature-less by anydoc's own docs, but the engine's sniffer
    # may heuristically name delimiter-separated bytes as csv: either
    # answer is its documented behavior; the contract is that sniff never
    # names a format the bytes are not (pinned by every other row above).


def test_truncated_magic_bytes_sniff_to_none() -> None:
    """A truncated prefix of a magic is not the format: the empty bytes,
    a two-byte ZIP head, a three-byte PDF head, and a JSON fragment all
    sniff to None: never a guess from a partial signature. The whole
    markers those prefixes truncate are the contrast rows: sniff answers
    them, so the None answers are about truncation, not about sniff never
    answering."""
    assert sniff(b"") is None
    for prefix in (b"PK", b"%PD", b'{"he'):
        assert sniff(prefix) is None, prefix
    assert sniff(b"%PDF-") == "pdf"
    assert sniff(b"{\\rtf1") == "rtf"


def test_a_generic_zip_is_not_an_office_document(tmp_path: Path) -> None:
    """The OOXML formats are ZIP packages, but a ZIP package is not
    therefore an OOXML document: a generic zip (one .txt member, no
    [Content_Types].xml) must not be claimed as docx/xlsx/pptx (sniff
    says None) and converting it is a typed ValueError under its own
    extension and under a lying .docx extension (the extension fallback
    engages, then the docx parse refuses cleanly: the fallback path, the
    one no corpus kind exercises because every corpus kind's content is
    marker-named)."""
    path = tmp_path / "plain.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("notes.txt", "just a text file inside a zip\n")
    raw = path.read_bytes()
    assert sniff(raw) is None
    with pytest.raises(ValueError):
        to_markdown(str(path))
    mislabeled = tmp_path / "plain.docx"
    mislabeled.write_bytes(raw)
    with pytest.raises(ValueError):
        to_markdown(str(mislabeled))


# The formats whose EMPTY bytes are themselves a valid empty document, so
# an empty file converts (to empty output) instead of refusing: the two
# text formats with no required structure (measured; every
# other kind refuses: see the empty-file gate below).
_EMPTY_READS_AS_A_DOCUMENT = {"csv", "html"}


@pytest.mark.parametrize("kind", sorted(ENGINES_CORPUS), ids=lambda kind: kind)
def test_an_empty_file_is_a_typed_refusal_or_an_empty_document(tmp_path: Path, kind: str) -> None:
    """A 0-byte file never crashes and never raises OSError: the
    structured formats (pdf/docx/xlsx/pptx/odt/rtf) refuse it with a
    typed ValueError naming the malformed container; csv and html (whose
    empty bytes are a valid empty document) convert to exactly empty
    output (the typed current behavior, pinned as a fact; if the contract
    wants a refusal there too, that is an engine-lane decision and this
    gate is where it lands). Both modes, every corpus kind."""
    path = tmp_path / f"empty_{ENGINES_FILENAMES[kind]}"
    path.write_bytes(b"")
    name = engine_format_name(kind)
    if name in _EMPTY_READS_AS_A_DOCUMENT:
        for convert in (to_markdown, to_text):
            resolved, output = convert(str(path), format=name)
            assert resolved == name
            assert output == ""
    else:
        for convert in (to_markdown, to_text):
            with pytest.raises(ValueError):
                convert(str(path), format=name)


@pytest.mark.parametrize(
    ("backend", "kind"),
    [
        ("oxide", "rtf"),
        ("oxide", "odt_rich"),
        ("oxide", "csv_rich"),
        ("oxide", "html_rich"),
        ("anydoc", "html_rich"),
    ],
    ids=["oxide-rtf", "oxide-odt", "oxide-csv", "oxide-html", "anydoc-html"],
)
def test_a_forced_backend_refuses_a_format_it_cannot_read(
    tmp_path: Path, backend: str, kind: str
) -> None:
    """A forced backend never silently falls back: every (backend, format)
    pair outside the engine's lane refuses with a ValueError naming the
    incompatibility: oxide on the anydoc-lane formats (rtf/odt/csv) and
    on html (the html engine's own lane), anydoc on html. (The odt pair
    is also pinned by test_pdf_backend_choice_is_real; the working
    overlaps (anydoc on pdf, oxide on the OOXML family) by the same
    test, the structure gates, and the forced-oxide alignment matrix.)"""
    path = materialize_engine(tmp_path, kind)
    with pytest.raises(ValueError, match="cannot read"):
        to_markdown(path, backend=backend)


# --- the OOXML alias containers (docm / xlsm / ppsx) ------------------------------
#
# The macro-enabled (docm/xlsm) and slide-show (ppsx) variants are genuine
# aliases: the same OOXML packages as docx/xlsx/pptx with
# [Content_Types].xml's main-document override naming the variant (the
# only difference between the containers: tests/documents.py's
# `_ooxml_alias_container` builds the committed fixtures by exactly that
# rewrite, and docgen.py's `_ooxml_alias` does the same over the writer
# libraries' own output for the fuzz lane). xlsb is not an alias and is
# pinned as refused below; the legacy OLE trio (doc/xls/ppt) stays
# uncovered (no fixture can hand-generate OLE compound files;
# docs/documents.md discloses them).


class TestOoxmlAliasContainers:
    """The alias contract: the conversion is the base format's:
    byte-identical output, the base kind's resolved name, reachable by the
    alias extension (the routing caller's file naming) and the alias name
    (the format= vocabulary) on both anydoc and oxide lanes, plus the xlsb
    disclosure (the name routes the Excel kind; genuine BIFF12 content is
    refused)."""

    @pytest.mark.parametrize(
        ("kind", "base"),
        [("docm_rich", "docx_rich"), ("xlsm", "xlsx"), ("ppsx_rich", "pptx_rich")],
        ids=["docm", "xlsm", "ppsx"],
    )
    def test_the_alias_container_converts_as_its_base_byte_identically(
        self, tmp_path: Path, kind: str, base: str
    ) -> None:
        """The alias's whole contract: same parts, same conversion: both
        modes byte-identical to the base fixture's, and the resolved name
        the container's own (docx/xlsx/pptx), never the alias."""
        alias_path = materialize_engine(tmp_path, kind)
        base_path = materialize_engine(tmp_path, base)
        assert to_markdown(alias_path) == to_markdown(base_path), f"{kind}: output diverged"
        assert to_text(alias_path) == to_text(base_path), f"{kind}: text diverged"
        assert to_markdown(alias_path)[0] == engine_resolved_name(kind)

    def test_the_alias_names_route_their_base_kinds(self, tmp_path: Path) -> None:
        """format="docm"/"xlsm"/"ppsx" are vocabulary spellings of the base
        kinds: the explicit name resolves the base kind and converts
        byte-identically to the sniffed call: a routing instruction, never
        a different conversion (the doctrine the explicit-name matrix holds
        for every kind, held here for the alias spellings specifically)."""
        for kind in ("docm_rich", "xlsm", "ppsx_rich"):
            path = materialize_engine(tmp_path, kind)
            sniffed = to_markdown(path)
            resolved, markdown = to_markdown(path, format=engine_format_name(kind))
            assert resolved == engine_resolved_name(kind)
            assert markdown == sniffed[1], f"{kind}: the alias NAME changed the conversion"

    def test_the_oxide_lane_converts_ppsx_as_pptx(self, tmp_path: Path) -> None:
        """A genuine .ppsx slideshow package converts cleanly on the oxide lane
        as pptx, matching the base pptx fixture byte-identically."""
        ppsx_path = materialize_engine(tmp_path, "ppsx_rich")
        pptx_path = materialize_engine(tmp_path, "pptx_rich")
        resolved, markdown = to_markdown(ppsx_path, backend="oxide")
        assert resolved == "pptx"
        assert (resolved, markdown) == to_markdown(pptx_path, backend="oxide")

    def test_genuine_xlsb_content_is_refused_not_mangled(self, tmp_path: Path) -> None:
        """The xlsb disclosure, pinned: "xlsb" is a name in the format
        vocabulary (it routes the Excel kind: OOXML Excel bytes under
        format="xlsb" convert, vocabulary sugar), but the format itself is
        a different binary container (BIFF12 .bin sheet streams, not
        worksheet XML): a zip carrying the genuine shape is refused with a
        typed ValueError, never silently empty output pretending to be a
        read. The engines do not read xlsb, and this pin holds them to
        saying so."""
        import io

        xlsx = ENGINES_CORPUS["xlsx"]
        source = zipfile.ZipFile(io.BytesIO(xlsx))
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            for item in source.infolist():
                data = source.read(item.filename)
                if item.filename == "[Content_Types].xml":
                    data = data.replace(
                        b"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        b"application/vnd.ms-excel.sheet.binary.macroEnabled.12",
                    )
                if item.filename == "xl/worksheets/sheet1.xml":
                    # the real xlsb carries BIFF12 binary streams here, not XML
                    item.filename = "xl/worksheets/sheet1.bin"
                    data = b"\x86\x00\x00\x01\x00\x00\x00\x01" + b"\x00" * 40
                archive.writestr(item, data)
        path = tmp_path / "engines_binary.xlsb"
        path.write_bytes(out.getvalue())
        with pytest.raises(ValueError, match="(?i)sheet"):
            to_markdown(str(path), format="xlsb")
        # the name itself still routes OOXML Excel bytes (the vocabulary sugar)
        resolved, markdown = to_markdown(data=xlsx, format="xlsb")
        assert resolved == "xlsx"
        assert markdown == to_markdown(data=xlsx)[1]


@pytest.mark.parametrize("kind", sorted(ENGINES_CORPUS), ids=lambda kind: kind)
def test_an_explicitly_named_format_matches_the_sniffed_conversion(
    tmp_path: Path, kind: str
) -> None:
    """format= names the format instead of sniffing it: a routing
    instruction, never a different conversion: for every corpus kind the
    output is byte-identical to the sniffed default's. The resolved name
    is the container's own (engine_resolved_name): the alias kinds' extensions
    (docm/xlsm/ppsx) spell names that route their base kinds, and the
    resolved answer names the container (docx/xlsx/pptx), never the alias:
    the same container-honesty the Excel family's xls/xlsx split carries."""
    path = materialize_engine(tmp_path, kind)
    name = engine_format_name(kind)
    sniffed = to_markdown(path)
    assert sniffed[0] == engine_resolved_name(kind)
    resolved, markdown = to_markdown(path, format=name)
    assert resolved == engine_resolved_name(kind)
    assert markdown == sniffed[1]


def test_pdf_blank_page_routing_aligns_on_the_oxide_probe(tmp_path: Path) -> None:
    """Routing alignment for generated PDFs (fpdf2's blank pages carry an
    empty content stream, unlike the fixed fixtures' no-stream pages: a
    shape anydoc treats differently, pinned by the fixed-fixture lane): the
    pdf_oxide probe's empty-page list must be exactly the generated blank
    pages. The anydoc cross-check stays on the canonical fixtures, where
    the shapes are controlled."""
    from docgen import random_pdf

    checked = 0
    for seed in range(24):
        raw, truth = random_pdf(seed)
        if not truth.blank_pages:
            continue
        path = tmp_path / f"blank_{seed}.pdf"
        path.write_bytes(raw)
        pages, _ = pdf_extract(str(path))
        empty = tuple(index for index, page in enumerate(pages) if not page.strip())
        assert empty == truth.blank_pages, (
            f"seed {seed}: probe empty pages {empty} != {truth.blank_pages}"
        )
        checked += 1
        if checked >= 3:
            return
    pytest.skip("no generated PDF carried a blank page in 24 seeds (raise the seed budget)")


def test_page_range_extraction(tmp_path: Path) -> None:
    """API contract: pages= selects 0-based PDF page indices, deduplicated,
    in document order, byte-identical to the whole document when the range
    is every page; non-PDF formats and the anydoc backend refuse it."""
    path = materialize_engine(tmp_path, "pdf_two_page")
    _, whole = to_markdown(path)
    _, second_only = to_markdown(path, pages=[1])
    assert "second page line" in second_only
    assert "first page line" not in second_only
    _, both = to_markdown(path, pages=[1, 0])
    assert both == whole, "a full range must be byte-identical to pages=None"
    with pytest.raises(ValueError):
        to_markdown(materialize_engine(tmp_path, "docx_rich"), pages=[0])
    with pytest.raises(ValueError):
        to_markdown(path, backend="anydoc", pages=[0])
    with pytest.raises(ValueError):
        to_markdown(path, pages=[17])


def test_page_selection_is_deduped_into_document_order(tmp_path: Path) -> None:
    """pages= is a set of page positions, not a sequence of instructions:
    duplicates collapse ([0, 0] is page 0 once) and the caller's ordering
    is ignored: [1, 0] and [0, 1] both come back as the document's own
    page order, byte-identical to the whole-document conversion, with
    page 0's content first."""
    path = materialize_engine(tmp_path, "pdf_two_page")
    _, whole = to_markdown(path)
    for selection in ([1, 0], [0, 1]):
        _, selected = to_markdown(path, pages=selection)
        assert selected == whole, selection
    _, reversed_call = to_markdown(path, pages=[1, 0])
    assert reversed_call.index("first page line") < reversed_call.index("second page line")
    assert to_markdown(path, pages=[0, 0])[1] == to_markdown(path, pages=[0])[1]


def test_an_empty_or_negative_page_selection_is_a_typed_refusal(tmp_path: Path) -> None:
    """pages=[] names no page (never an empty-output success: pass None
    for the whole document) and a negative index names no page either (the
    0-based contract has no Python-style negative indexing): both are
    typed ValueError refusals. (Out-of-range indices are pinned by
    test_page_range_extraction's [17].)"""
    path = materialize_engine(tmp_path, "pdf_two_page")
    with pytest.raises(ValueError):
        to_markdown(path, pages=[])
    with pytest.raises(ValueError):
        to_markdown(path, pages=[-1])


def test_the_int_and_range_page_spellings_select_the_same_pages(tmp_path: Path) -> None:
    """The three accepted spellings (one int, the explicit list, the
    half-open (start, stop) tuple) select the same pages: 1 and (1, 2)
    both yield exactly page 1 (the tuple's stop is exclusive, Python
    convention), and the full-range tuple (0, 2) is byte-identical to the
    whole document."""
    path = materialize_engine(tmp_path, "pdf_two_page")
    _, whole = to_markdown(path)
    _, page_one = to_markdown(path, pages=[1])
    assert "second page line" in page_one
    assert "first page line" not in page_one
    assert to_markdown(path, pages=1)[1] == page_one
    assert to_markdown(path, pages=(1, 2))[1] == page_one
    assert to_markdown(path, pages=(0, 2))[1] == whole


def test_text_mode_holds_the_same_page_selection_contract(tmp_path: Path) -> None:
    """to_text's pages= carries the same selection semantics as
    to_markdown's, not a markdown-only parameter: one page selects that
    page's text alone, a full range is byte-identical to the
    whole-document text, duplicates dedup away, and the non-PDF and
    anydoc-lane refusals match to_markdown's exactly."""
    path = materialize_engine(tmp_path, "pdf_two_page")
    _, whole = to_text(path)
    _, second_only = to_text(path, pages=[1])
    assert "second page line" in second_only
    assert "first page line" not in second_only
    assert to_text(path, pages=[1, 0])[1] == whole
    assert to_text(path, pages=[0, 0])[1] == to_text(path, pages=[0])[1]
    with pytest.raises(ValueError):
        to_text(materialize_engine(tmp_path, "docx_rich"), pages=[0])
    with pytest.raises(ValueError):
        to_text(path, backend="anydoc", pages=[0])


@pytest.mark.parametrize("kind", sorted(ENGINES_CORPUS), ids=lambda kind: kind)
def test_content_markers_win_over_the_files_extension(tmp_path: Path, kind: str) -> None:
    """A mislabeled file still converts correctly (the native contract's
    promise): with format=None the content markers decide: every corpus
    kind's bytes under a deliberately wrong extension resolve to their
    true format (the extension never wins) and carry the same oracle
    content as the correctly-named file. The extension is only the
    fallback for content no marker names: that path is pinned by the
    generic-zip gate, not by any corpus kind (every kind's content is
    marker-named, csv included: the delimiter heuristic names it). The
    alias kinds resolve to their base names under the wrong extension
    too: the markers name the container (docx/xlsx/pptx), which is the
    true format of the bytes."""
    name = engine_format_name(kind)
    wrong_extension = ".docx" if name == "pdf" else ".pdf"
    path = tmp_path / f"mislabeled_{kind}{wrong_extension}"
    path.write_bytes(ENGINES_CORPUS[kind])
    resolved, markdown = to_markdown(str(path))
    assert resolved == engine_resolved_name(kind), (
        "the extension must not win over the content markers"
    )
    for line in oracle_lines(kind):
        assert align(line) in align(markdown), f"{kind}: oracle line missing: {line!r}"


# --- GIL band and concurrency (the payload-level claims) -------------------------
#
# The heartbeat cells in this section carry ``@pytest.mark.timing`` (the
# measurement lane): they are load-sensitive band measurements over
# generated multi-hundred-KB documents, the same class of cell as
# tests/test_gil_release.py's, and CI's matrix legs deselect the lane
# (`-m "not timing and not sweep"`) with one 3.12 leg running it: the
# marker-split contract ci.yml's comments claim (every lane cell carries
# its marker). The concurrency cells stay in the fast lane: they assert
# byte-identical answers under threads, not gap bands, and are
# load-insensitive.


@pytest.mark.timing
def test_to_markdown_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    tmp_path: Path,
) -> None:
    """The GIL-release claim as a test, the suite's shared methodology: the
    whole read+sniff+convert pass runs under py.detach, so a to_thread wrap
    keeps a 10ms heartbeat alive through a ~470KB document conversion (the
    official pdf_oxide wheel measures GIL-held per call instead: the
    hazard this payload exists to remove)."""
    from test_gil_release import _assert_loop_stays_responsive

    path = tmp_path / "big.pdf"
    path.write_bytes(generate_pdf_big(6000))

    def op() -> None:
        to_markdown(str(path))

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


def test_concurrent_conversions_are_identical(tmp_path: Path) -> None:
    """8 threads, one conversion each over three formats: with the GIL
    released these run natively in parallel (the pdfium hazard this surface
    exists to be safe for); every thread's answer must equal the
    single-threaded answer byte-for-byte."""
    paths = [
        materialize_engine(tmp_path, kind) for kind in ("pdf_two_page", "docx_rich", "html_rich")
    ] * 2  # 6 workers over 3 documents; plus 2 more below for 8
    paths += [materialize_engine(tmp_path, "xlsx"), materialize_engine(tmp_path, "odt_rich")]
    expected = [to_markdown(path) for path in paths]
    results: list[tuple[str, str]] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(len(paths))

    def worker(path: str) -> None:
        try:
            barrier.wait()
            results.append(to_markdown(path))
        except BaseException as exc:  # noqa: BLE001 -- recorded, asserted below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(path,)) for path in paths]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert errors == []
    assert sorted(results) == sorted(expected)


@pytest.mark.timing
def test_to_text_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    tmp_path: Path,
) -> None:
    """The GIL-release claim holds in the TEXT lane too, the same shared
    methodology: the convert+strip pass runs under the same py.detach band
    as to_markdown's (measured: ~77ms wall over the ~470KB
    document, against to_markdown's ~140ms: the strip rides inside the
    released band), so a to_thread wrap keeps the 10ms heartbeat alive in
    both modes."""
    from test_gil_release import _assert_loop_stays_responsive

    path = tmp_path / "big.pdf"
    path.write_bytes(generate_pdf_big(6000))

    def op() -> None:
        to_text(str(path))

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


@pytest.mark.timing
def test_page_geometry_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    tmp_path: Path,
) -> None:
    """The GIL-release claim on the geometry probe (§9 item 12's cell):
    the whole read+resolve+geometry pass runs under py.detach and the
    O(pages) pyclass marshalling lands after the GIL is reacquired, so a
    to_thread wrap keeps the 10ms heartbeat alive through a 500-page
    document — the multi-hundred-page fixture the item asks for, since
    per-entry marshalling is the residue class this surface adds (one
    native pyobject per Some entry)."""
    from test_gil_release import _assert_loop_stays_responsive

    path = tmp_path / "geometry_500.pdf"
    path.write_bytes(generate_pdf_pages(500))
    entries = page_geometry(str(path))
    assert len(entries) == 500
    assert all(entry is not None for entry in entries)

    def op() -> None:
        # 30 sequential passes per sample: the geometry probe is so cheap
        # (a 500-page read is ~4-5ms) that a single pass cannot be judged
        # by the ratio machinery on a loaded runner — an 11ms scheduler
        # stall is 200% of the op's own wall, and the CPU-attribution
        # excuse reads the detached core's burn as loop-thread work (the
        # CI failure this band fixes: blocked 11ms of a 5ms operation,
        # 194%, one sample of three, both on a PR run and on main). A
        # 30-pass batch puts the op in the band the machinery can judge
        # (~130ms), keeps the by-design loop blocking sub-ms per tick,
        # and keeps the teeth: a lost detach blocks ~the batch wall (30x
        # the O(pages) marshalling), convicted at any load.
        for _ in range(30):
            page_geometry(str(path))

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


@pytest.mark.timing
def test_document_structures_probe_sniffs_a_prefix_not_the_whole_blob() -> None:
    """Content probing must inspect only a bounded prefix, off the GIL:
    sniffing the full ``data=`` buffer (e.g. lossy-walking a 128 MiB
    invalid-UTF-8 blob in ``looks_like_html``) would otherwise block the GIL
    for hundreds of milliseconds. Detaching the bounded 64 KiB probe keeps
    the worst event-loop heartbeat gap at the ping floor while the call
    refuses unknown content in the authoritative read."""
    from test_gil_release import _assert_loop_stays_responsive

    blob = b"\xff" * (128 * 1024 * 1024)  # invalid UTF-8, every byte

    def op() -> None:
        try:
            document_structure(data=blob)
        except ValueError:
            pass  # the unknown-format refusal IS the expected answer

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


@pytest.mark.timing
def test_to_text_on_a_big_csv_keeps_the_event_loop_at_heartbeat_granularity(
    tmp_path: Path,
) -> None:
    """The anydoc lane's heartbeat cell: the amplification lane, the one
    the 32 MiB default input ceiling exists for (a many-short-cells csv
    holds a measured ~146x its input in resident memory at the worst case),
    and so the heaviest native pass per input byte. The same shared
    methodology over a generated 2 MiB csv (measured on this
    box: ~0.3s wall, ~190 MiB peak: an order of magnitude over the 10ms
    ping floor so the ratio resolves, while staying memory-sane for a
    measurement cell). The pdf-lane cells above hold the read+convert
    shape; this one holds the lane whose engine materializes row
    structures per cell."""
    from test_gil_release import _assert_loop_stays_responsive

    header = ",".join(f"h{column}" for column in range(16)) + "\n"
    row = ",".join(f"c{column}" for column in range(16)) + "\n"
    unit = (header + row).encode()
    path = tmp_path / "engines_units_big.csv"
    path.write_bytes(unit * (2 * 1024 * 1024 // len(unit)))

    def op() -> None:
        to_text(str(path))

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


def _calibrate_gil_batch_reps(call: Callable[[], object], target_s: float = 0.25) -> int:
    """Size a path-probe batch well above the 10ms asyncio heartbeat floor so a
    clean py.detach call is not mathematically forced over the 30% ratio budget
    on fast runners while a lost detach still blocks the full ~250ms wall."""
    # Warm the OS page cache before measuring per-call time so calibration does
    # not underestimate reps on cold-cache runs.
    call()
    probe_reps = 10
    start = time.perf_counter()
    for _ in range(probe_reps):
        call()
    per_call = max((time.perf_counter() - start) / probe_reps, 1e-4)
    return min(2_000, max(30, int(target_s / per_call)))


@pytest.mark.timing
def test_sniff_path_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    tmp_path: Path,
) -> None:
    """The path-lane GIL-release claim for sniff(path=...): the regular-file
    gate, bounded central-directory region read, and metadata part reads run
    under py.detach, so a batch of path sniffs over a multi-megabyte central
    directory keeps the 10ms heartbeat alive."""
    from test_gil_release import _assert_loop_stays_responsive

    path = tmp_path / "many_entries.docx"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(
            "[Content_Types].xml",
            b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
            b'package/2006/content-types"><Override PartName="/word/document.xml" '
            b'ContentType="application/vnd.openxmlformats-officedocument.'
            b'wordprocessingml.document.main+xml"/></Types>',
        )
        archive.writestr("word/document.xml", b"<w:document/>")
        for index in range(25_000):
            archive.writestr(f"filler/entry_{index:05d}.txt", b"")
    assert sniff(path=path) == "docx"

    reps = _calibrate_gil_batch_reps(lambda: sniff(path=path))

    def op() -> None:
        for _ in range(reps):
            sniff(path=path)

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


@pytest.mark.timing
def test_has_macros_path_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity(
    tmp_path: Path,
) -> None:
    """The path-lane GIL-release claim for has_macros(path=...): the regular-file
    gate, bounded directory walk, and metadata XML inspection run under
    py.detach, so a batch of path inspections keeps the 10ms heartbeat alive."""
    from test_gil_release import _assert_loop_stays_responsive

    path = tmp_path / "many_entries_clean.docx"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(
            "[Content_Types].xml",
            b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
            b'package/2006/content-types"><Override PartName="/word/document.xml" '
            b'ContentType="application/vnd.openxmlformats-officedocument.'
            b'wordprocessingml.document.main+xml"/></Types>',
        )
        archive.writestr("word/document.xml", b"<w:document/>")
        for index in range(25_000):
            archive.writestr(f"filler/entry_{index:05d}.txt", b"")
    assert has_macros(path) is False

    reps = _calibrate_gil_batch_reps(lambda: has_macros(path))

    def op() -> None:
        for _ in range(reps):
            has_macros(path)

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


@pytest.mark.timing
def test_html_links_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The link scan and post-scan URL resolution run in the detached native
    pass, with only the small result payload crossing back onto the GIL."""
    from test_gil_release import _assert_loop_stays_responsive

    page = b'<a href="/report">Report</a>' + b" " * (16 * 1024 * 1024)
    sample = html_links(data=page, base_url="https://example.com/docs/")
    assert sample.links[0].resolved_href == "https://example.com/report"

    reps = _calibrate_gil_batch_reps(
        lambda: html_links(data=page, base_url="https://example.com/docs/")
    )

    def op() -> None:
        for _ in range(reps):
            html_links(data=page, base_url="https://example.com/docs/")

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


@pytest.mark.parametrize("kind", ("pdf_two_page", "docx_rich", "html_rich"), ids=lambda kind: kind)
def test_concurrent_text_conversions_are_identical(tmp_path: Path, kind: str) -> None:
    """8 threads, one to_text each over the same file: with the GIL
    released these run natively in parallel in the text lane exactly as
    in the markdown lane, and every thread's answer must equal the
    single-threaded answer byte-for-byte."""
    path = materialize_engine(tmp_path, kind)
    expected = to_text(path)
    results: list[tuple[str, str]] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(8)

    def worker() -> None:
        try:
            barrier.wait()
            results.append(to_text(path))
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


# --- payload adversarial surface --------------------------------------------------
#
# Binding-layer refusal surface (wrong types -> TypeError, wrong
# values/shapes -> ValueError, environment failures -> OSError, each naming
# the argument it refused), typed-enum identity contract, and aio parity.
# Covers edge cases such as bool page indices (pages=True must not coerce to
# page 1), float indices, str/dict pages=, non-str format=/backend=, and
# lone-surrogate paths.


class TestPayloadAdversarialSurface:
    """The binding layer's refusal surface and the typed surface's
    identity, held to Python's exception convention: type problems are
    TypeErrors, value/shape problems are ValueErrors, environment
    failures are OSErrors; and every message names the argument."""

    def test_pages_booleans_are_rejected_not_laundered_to_indices(self, tmp_path: Path) -> None:
        """pages=True on the pre-fix wheel converted page 1 silently
        (pyo3's i64 extraction accepts bool because isinstance(True, int)
        holds): booleans must be a TypeError naming them, in every
        position they can appear (the scalar, a list item, a tuple item)
        and in both conversion modes (one shared parse_pages spine)."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        for convert in (to_markdown, to_text):
            for bad in (True, False, [True, 0], [1, False], (True, 2), (0, False)):
                with pytest.raises(TypeError, match="(?i)booleans are not page indices"):
                    convert(path, pages=bad)

    def test_pages_floats_are_type_errors_naming_pages(self, tmp_path: Path) -> None:
        """A float index is a type problem (Python's own convention:
        range(1.0) and seq[1.0] raise TypeError), and the refusal must
        name pages= and repr the value: the pre-fix wheel's bare
        "'float' object cannot be interpreted as an integer" (list/tuple
        items) left a four-argument call site guessing which argument
        failed, and 1.0 as a scalar raised ValueError instead."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        for bad in ([1.5], 1.0, (0.5, 2)):
            with pytest.raises(TypeError, match="(?i)pages"):
                to_markdown(path, pages=bad)
        with pytest.raises(TypeError, match=r"pages= indices must be ints, not 1\.5"):
            to_markdown(path, pages=[1.5])

    def test_pages_wrong_container_types_are_type_errors(self, tmp_path: Path) -> None:
        """A str, dict, or set where the int/list/tuple selection belongs
        is a type problem: TypeError naming pages= and repr'ing the value
        (the pre-fix wheel raised ValueError here: the wrong class for a
        type problem, per the convention this class pins)."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        for bad in ("1", {0: 1}, {0, 1}):
            with pytest.raises(TypeError, match="(?i)pages must be an int"):
                to_markdown(path, pages=bad)

    def test_pages_tuple_arity_is_a_value_error(self, tmp_path: Path) -> None:
        """A 1-tuple or 3-tuple is the right type in the wrong shape: the
        tuple lane is exactly the (start, stop) range, and the refusal
        points at the list spelling for an explicit page set."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        for bad in ((1,), (0, 1, 2)):
            with pytest.raises(ValueError, match=r"\(start, stop\)"):
                to_markdown(path, pages=bad)

    def test_pages_backwards_range_selects_no_pages(self, tmp_path: Path) -> None:
        """(2, 1) and (0, 0) are valid types with a value problem: a
        half-open range that selects nothing, refused with the half-open
        convention spelled out in the message."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        for bad in ((2, 1), (0, 0)):
            with pytest.raises(ValueError, match="selects no pages"):
                to_markdown(path, pages=bad)

    def test_pages_too_large_int_is_a_value_error_not_a_type_error(self, tmp_path: Path) -> None:
        """An int too large for the i64 the binding extracts (10**30) is
        type-correct and value-absurd: ValueError, not the TypeError a
        non-int would get: the class distinction the convention draws
        (pinned on both the scalar and the list-item paths)."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        for bad in (10**30, [0, 10**30]):
            with pytest.raises(ValueError, match="(?i)too large"):
                to_markdown(path, pages=bad)

    def test_pages_out_of_bounds_names_the_page_count(self, tmp_path: Path) -> None:
        """Bounds are the core's to referee (only it knows the real page
        count), so the selection reaches the native pass and comes back
        as a ValueError whose message names the count: the routing
        caller's decision input, not just a bare 'bad index'."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        with pytest.raises(ValueError, match=r"out of range for a 2-page document"):
            to_markdown(path, pages=[0, 999999])

    def test_non_string_format_and_backend_are_type_errors_naming_the_argument(
        self,
        tmp_path: Path,
    ) -> None:
        """format=123 / backend=123 on the pre-fix wheel raised pyo3's
        bare "'int' object is not an instance of 'str'": naming neither
        the argument nor the vocabulary; the refusal must name both."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        with pytest.raises(TypeError, match="(?i)format must be a format-name string"):
            to_markdown(path, format=123)
        with pytest.raises(TypeError, match="(?i)backend must be one of"):
            to_markdown(path, backend=123)

    def test_empty_format_and_backend_strings_are_value_errors(self, tmp_path: Path) -> None:
        """The empty string is the right type with a wrong value: an
        unknown format name (the core's vocabulary refusal, passed
        through by the binding) and a backend outside the vocabulary,
        both naming the argument."""
        path = materialize_engine(tmp_path, "pdf_two_page")
        with pytest.raises(ValueError, match="(?i)format"):
            to_markdown(path, format="")
        with pytest.raises(ValueError, match="(?i)backend must be one of"):
            to_markdown(path, backend="")

    def test_sniff_refuses_str_and_answers_none_for_unmarked_bytes(self) -> None:
        """sniff's positional data argument expects bytes: a str is refused by
        shared source validation with a TypeError naming bytes, and empty or
        BOM-only bytes are not errors but None (the content names no format)."""
        with pytest.raises(TypeError, match="bytes"):
            sniff("string")
        assert sniff(b"") is None
        assert sniff(b"\xef\xbb\xbf") is None

    def test_directory_and_missing_paths_raise_oserror(self, tmp_path: Path) -> None:
        """Environment failures are OSErrors on every path-taking entry
        point (the shared parse_path spine): a directory path and a
        missing one, in the convert lane and the PDF-only lane alike. On
        Linux the matched subclass is pinned too: pyo3's io::Error
        mapping raises IsADirectoryError/FileNotFoundError where the
        pre-fix wheel raised a plain OSError with the errno buried in
        the message."""
        import asyncio
        import sys

        from tors_documents import aio as payload_aio
        from tors_documents import has_macros, pdf_link_uris

        for convert in (
            to_markdown,
            to_text,
            pdf_extract,
            pdf_classify,
            pdf_page_count,
            pdf_page_markdown,
            pdf_page_text,
            pdf_link_uris,
            has_macros,
            lambda p: sniff(path=p),
            lambda p: asyncio.run(payload_aio.has_macros(p)),
            lambda p: asyncio.run(payload_aio.sniff(path=p)),
        ):
            with pytest.raises(OSError):
                convert(str(tmp_path))
            with pytest.raises(FileNotFoundError):
                convert(str(tmp_path / "nope.pdf"))

        for call in (to_markdown, has_macros, lambda p: sniff(path=p)):
            with pytest.raises(OSError) as excinfo:
                call(str(tmp_path))
            if sys.platform == "linux":  # EISDIR: the matched OSError subclass (probed)
                assert isinstance(excinfo.value, IsADirectoryError)

    def test_lone_surrogate_path_is_a_value_error_naming_path(self) -> None:
        """A path with a lone surrogate (a filename that escaped a
        POSIX-only tool) cannot become a Rust String: the pre-fix wheel
        surfaced pyo3's bare UnicodeEncodeError: 'utf-8' codec, no
        argument named, reading like an engine conversion bug. The
        refusal must be a ValueError naming path; the parse_path spine
        raises before any file is touched, so no fixture is needed."""
        with pytest.raises(ValueError, match="(?i)path must be valid unicode"):
            to_markdown("no-\udcff-such.pdf")
        with pytest.raises(ValueError, match="(?i)path must be valid unicode"):
            pdf_page_count("no-\udcff-such.pdf")

    def test_needs_ocr_error_is_a_value_error_with_the_engine_attributes(
        self, tmp_path: Path
    ) -> None:
        """NeedsOcrError's whole value is being catchable as a ValueError
        (route-to-OCR without a special except arm) while carrying the
        routing facts: .pages (0-based indices, the same convention as
        pages= and pages_needing_ocr) and .page_count, set on every
        engine-raised instance, with a message that names the pages and
        says what to do with them."""
        assert issubclass(NeedsOcrError, ValueError)
        path = materialize_engine(tmp_path, "pdf_mixed")
        with pytest.raises(NeedsOcrError, match="(?i)need ocr") as raised:
            to_markdown(path, backend="anydoc")
        exc = raised.value
        assert isinstance(exc, ValueError)
        assert exc.pages == [1]  # 0-based: page 0 was the text page
        assert exc.page_count == 2
        assert "0-based" in str(exc)
        assert "1" in str(exc)

    def test_typed_enums_are_their_strings_and_resolved_formats_are_members(
        self,
        tmp_path: Path,
    ) -> None:
        """The str-enum contract: every member is its accepted string, so
        plain-string call sites and enum call sites are the same call; a
        resolved format from to_markdown is a Format member by identity
        (not just equality) while still being a str; and sniff answers
        Format members or None: never a bare string."""
        import tors_documents as payload

        assert payload.Format("docx") is payload.Format.DOCX
        assert payload.Format("docx") == "docx"
        assert payload.Backend.AUTO == "auto"
        assert isinstance(payload.Backend.AUTO, str)
        assert payload.PageKind.TEXT == "text"
        resolved, _ = to_markdown(materialize_engine(tmp_path, "pdf_two_page"))
        assert resolved is payload.Format.PDF
        assert isinstance(resolved, str)
        assert resolved == "pdf"
        assert payload.sniff(ENGINES_CORPUS["pdf"]) is payload.Format.PDF
        assert payload.sniff(b"plain text, no markers") is None

    @pytest.mark.parametrize("enum_name", ["Backend", "Format", "PageKind"])
    def test_documents_enums_are_strenums_whose_str_is_member_value(
        self,
        enum_name: str,
    ) -> None:
        """Backend, Format, and PageKind inherit StrEnum so str() and f-string
        formatting return the member's string value instead of 'EnumName.MEMBER'."""
        import tors_documents as payload

        import tors.documents as shim

        cls = getattr(payload, enum_name)
        assert getattr(shim, enum_name) is cls
        assert issubclass(cls, StrEnum)
        assert issubclass(cls, str)
        members = list(cls)
        assert members
        for member in members:
            assert isinstance(member, str)
            assert str(member) == member.value
            assert f"{member}" == member.value
            assert member == member.value
            assert cls(member.value) is member

    def test_aio_returns_the_typed_surface_and_wraps_every_function(self, tmp_path: Path) -> None:
        """aio parity: the async spellings wrap the typed wrappers, so
        asyncio.run(aio.to_markdown(...)) resolves a Format member too;
        the kwargs forward through the thread hop unchanged: pages=
        selects the same page subset the sync call selects,
        byte-identical (the forwarding pin beyond the path/data/password
        trio the other aio gates cover). The metadata entries (
        ``sniff`` and ``has_macros``) carry awaitable twins as well:
        both take a ``path=`` and open a file, the same input-scaling
        work every wrapped entry pays for, and each twin answers exactly
        what its sync call answers."""
        from tors_documents import Format
        from tors_documents import aio as payload_aio

        from tors.documents import aio as shim_aio

        path = materialize_engine(tmp_path, "pdf_two_page")
        expected_page = to_markdown(path, pages=[1])
        document = materialize_engine(tmp_path, "docx_rich")
        for aio_module in (payload_aio, shim_aio):
            resolved, markdown = asyncio.run(aio_module.to_markdown(path))
            assert resolved is Format.PDF
            assert "first page line" in markdown
            assert asyncio.run(aio_module.to_markdown(path, pages=[1])) == expected_page
            assert "sniff" in aio_module.__all__
            assert "has_macros" in aio_module.__all__
            assert asyncio.run(aio_module.sniff(path=document)) is Format.DOCX
            assert asyncio.run(aio_module.sniff(data=Path(document).read_bytes())) == sniff(
                data=Path(document).read_bytes()
            )
            assert asyncio.run(aio_module.has_macros(document)) is has_macros(document)

    def test_payload_version_matches_the_installed_wheel(self) -> None:
        """tors_documents.__version__ is baked from the crate's
        Cargo.toml at build time (release-please bumps it together with
        pyproject.toml: one release, two wheels): the pin is that the
        baked constant equals the wheel metadata's version, which is
        exactly the lockstep the release process promises."""
        from importlib.metadata import version

        import tors_documents as payload

        assert payload.__version__ == version("tors-documents")


# --- the anydoc input ceiling (max_bytes=) ---------------------------------------


# The csv the ceiling gates feed on: ~118 bytes of real delimiter-separated
# content, crafted inline (no fixture file) so the over/under arithmetic is
# visible in the test itself.
_CEILING_CSV = (
    b"unit,status,region,inspector\n"
    b"T-101,healthy,north,Okoye\n"
    b"T-102,needs review,south,Divsalar\n"
    b"T-103,healthy,east,Marchetti\n"
)


class TestAnydocInputCeiling:
    """The anydoc lane's memory posture as a caller-facing contract: that
    engine amplifies input into resident memory at ~36x on benign
    delimiter shapes and ~146x at the measured worst case (this box: a
    24 MiB many-short-cells csv peaked 3.4 GiB, stable across
    sizes (the old "~36x" figure was a benign long-cell shape), so the
    lane carries a default 32 MiB input ceiling (a crate-side constant,
    pinned in the Rust tests) no 33 MB fixture is built here; at the
    worst-case multiple that default budgets ~4.6 GiB) and max_bytes= is
    the per-call override: a typed refusal naming both sizes, never a
    silent OOM."""

    def test_a_document_over_the_ceiling_is_refused_naming_both_sizes(self) -> None:
        """Over the ceiling is a ValueError naming the engine lane, the
        knob (max_bytes), and both sizes (the document's and the
        ceiling's) at fixture scale (the ~118-byte csv against 64, raw
        byte counts: sub-0.1-MiB figures render as bytes, never the
        rounded-away "0.0 MiB vs 0.0 MiB") in both convert modes, and at
        a scale where the two figures differ (a 1.1 MiB csv against a
        1.0 MiB ceiling), so the message is proved to carry the two real
        numbers, not two constants."""
        for convert in (to_markdown, to_text):
            with pytest.raises(ValueError, match="ceiling") as raised:
                convert(data=_CEILING_CSV, max_bytes=64)
            message = str(raised.value)
            assert "max_bytes" in message
            assert "the document is" in message and "input ceiling is" in message
            assert "118 bytes" in message and "64 bytes" in message
        big = b"unit,status\n" * 100_000  # 1.2 MB: "1.1 MiB" against a "1.0 MiB" ceiling
        with pytest.raises(ValueError, match="ceiling") as raised:
            to_markdown(data=big, max_bytes=1_048_576)
        message = str(raised.value)
        assert "1.1 MiB" in message and "1.0 MiB" in message

    def test_max_bytes_overrides_the_default_ceiling_per_call(self) -> None:
        """The override semantics, pinned without a 33 MB fixture: the
        same 1.2 MB csv sits far under the lane's default ceiling (it
        converts, resolved csv), and max_bytes= pulls the ceiling under it
        (the same call now refuses): a per-call knob, not a global
        reset."""
        from tors_documents import Format

        big = b"unit,status\n" * 100_000
        resolved, markdown = to_markdown(data=big)
        assert resolved is Format.CSV
        assert markdown.strip()
        with pytest.raises(ValueError, match="ceiling"):
            to_markdown(data=big, max_bytes=1_048_576)

    def test_a_document_under_the_ceiling_converts(self) -> None:
        """The ceiling refuses nothing it should not: the same csv with a
        roomy max_bytes converts: resolved csv, content intact."""
        from tors_documents import Format

        resolved, markdown = to_markdown(data=_CEILING_CSV, max_bytes=1_000_000)
        assert resolved is Format.CSV
        assert "T-101" in markdown and "needs review" in markdown

    def test_an_explicit_max_bytes_binds_every_lane_not_just_the_anydoc_one(
        self, tmp_path: Path
    ) -> None:
        """The repinned contract (the input-side hardening's deliberate
        change; the new-contract pins also live in the hardening suite:
        this is the engines suite's own hold on it). Red, captured verbatim
        on this tree before the repin: this test's old pin (max_bytes=1
        over real PDF bytes converts, "the knob simply does not apply to
        that lane") failed as
        ``ValueError: the document is 859 bytes and the input ceiling is
        1 bytes (an explicit max_bytes is binding on every engine lane;
        pdf and HTML included ...)``. Green now pins the new doctrine: an
        explicit max_bytes refuses the PDF on both source lanes (data= and
        path=, the pre-read/pre-copy check) with the input-ceiling
        ValueError naming both sizes, while max_bytes=None keeps the
        default doctrine exactly: the 32 MiB default is the post-read
        check on the anydoc/oxide lanes only, so the same PDF converts
        unmolested without a budget (the lane is unknowable before the
        container sniff, which is exactly why only the explicit budget
        can be pre-read)."""
        from tors_documents import Format

        pdf = ENGINES_CORPUS["pdf_two_page"]
        path = tmp_path / "two.pdf"
        path.write_bytes(pdf)
        for refused in (
            lambda: to_markdown(data=pdf, max_bytes=1),
            lambda: to_markdown(str(path), max_bytes=1),
        ):
            with pytest.raises(ValueError, match="ceiling") as raised:
                refused()
            message = str(raised.value)
            assert "max_bytes" in message, message
            assert "the document is" in message and "input ceiling is" in message, message
            assert "859 bytes" in message and "1 bytes" in message, message
        resolved, markdown = to_markdown(str(path))
        assert resolved is Format.PDF
        assert "first page line" in markdown and "second page line" in markdown

    def test_max_bytes_must_be_a_positive_int(self) -> None:
        """0 and -5 are value problems ("must be positive"); True, "64KB",
        and 1.5 are type problems naming max_bytes=; and True is checked
        first, as a type (a bool launders through an int extraction as 1,
        the same hazard the pages= lane's bool gate pins), so it gets the
        TypeError, never the value refusal. Both convert modes."""
        for convert in (to_markdown, to_text):
            for bad in (0, -5):
                with pytest.raises(ValueError, match="positive"):
                    convert(data=_CEILING_CSV, max_bytes=bad)
            for bad in (True, "64KB", 1.5):
                with pytest.raises(TypeError, match="max_bytes must be an int"):
                    convert(data=_CEILING_CSV, max_bytes=bad)


# --- the inline-recursion bound (the emphasis-strip depth cap) -------------------
#
# The gfm strip's SIGSEGV fix, pinned at the Python layer: the inline
# machinery (link labels, image labels, emphasis) recurses per nesting
# level, so a sufficiently deep `[…](…)` nest overflowed the stack and
# killed the process: the crash shape a subprocess probe exists to catch
# (the pre-fix behavior must never run in the pytest runner). The bound is
# MAX_INLINE_DEPTH=256, Rust-pinned in src/gfm_strip_impl.rs (the exact
# degradation: past 256 the remaining machinery degrades to literal text
# instead of recursing); this is the loose lane pin: the conversion
# survives the input and answers non-empty, in a child, on a bounded
# budget.

_RECURSION_DEPTH = 30_000  # ~120 KB of paragraph text: the nest, fast to build


class TestInlineRecursionBound:
    """The 30,000-deep `[[[…x…]]()…]()` construct through the oxide text
    lane: red (measured on the pre-fix tree) the process SIGSEGVed; green
    it converts, exit 0, non-empty output. The exact degradation shape is
    the Rust unit pins' to hold (don't double-pin brittle exactness here);
    this pin holds the survival contract at the entry-point layer."""

    def test_a_30k_deep_link_label_nest_converts_in_a_subprocess(self, tmp_path: Path) -> None:
        """A docx (python-docx, the dev group's writer: docgen.py's lane)
        whose one paragraph is the nest, converted by `to_text(
        backend="oxide")` in a subprocess: the pre-fix shape is a SIGSEGV
        (a dead child, nonzero exit), so the probe must never run
        in-process. The child prints a bounded summary (resolved name,
        output length: never the ~120 KB output itself); the parent
        asserts exit 0 and the non-empty answer the child reports."""
        import subprocess
        import sys
        import textwrap

        from docx import Document

        document = Document()
        document.add_paragraph("[" * _RECURSION_DEPTH + "x" + "]()" * _RECURSION_DEPTH)
        path = tmp_path / "deep_nest.docx"
        document.save(path)

        code = textwrap.dedent(
            """
            import sys
            from tors_documents import to_text
            resolved, out = to_text(path=sys.argv[1], backend="oxide")
            assert out, "the conversion answered empty"
            print(f"resolved={resolved.value} out_len={len(out)}")
            """
        )
        done = subprocess.run(
            [sys.executable, "-c", code, str(path)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert done.returncode == 0, (
            "the deep-nest probe child died — the pre-fix shape is a "
            f"SIGSEGV in the strip:\n{done.stdout}\n{done.stderr}"
        )
        assert "resolved=docx out_len=" in done.stdout, done.stdout


# --- zip-bomb refusal: the engine-side decompression caps ------------------------
#
# The regression net the PR description claimed but never had: the caps
# fire. Both fixtures are runtime-generated (never committed binaries;
# the encrypted-PDF lane's precedent) under tmp_path, and both stream
# their part content in bounded chunks so the test never holds the
# inflated part in one bytes object. The refusals are asserted, never RSS
# bounds, so the cells cannot flake on memory accounting.

_MIB = 1024 * 1024


def _zip_bomb_docx(path: Path, inflated_mib: int) -> None:
    """A valid docx container whose one word/document.xml declares and
    inflates to `inflated_mib` MiB: the part is a single compressible text
    run (a real zip bomb's shape: hundreds of MiB inside a few hundred
    KiB of stored zip) streamed in 1 MiB chunks, wrapped in enough XML to
    be the part it claims."""
    _zip_bomb_docx_parts(path, [("word/document.xml", inflated_mib)])


def _zip_bomb_docx_parts(path: Path, parts: list[tuple[str, int]]) -> None:
    """A valid docx whose named parts each declare and inflate to their MiB
    count (the same streamed, compressible shape as `_zip_bomb_docx`)."""
    main = parts[0][0]
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType='
        '"application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType='
        '"application/vnd.openxmlformats-officedocument.wordprocessingml.document'
        '.main+xml"/></Types>\n'
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type='
        '"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"'
        f' Target="{main}"/></Relationships>\n'
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", rels)
        for name, inflated_mib in parts:
            with archive.open(name, "w") as part:
                prefix = (
                    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                    b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                    b'<w:body><w:p><w:r><w:t xml:space="preserve">'
                )
                suffix = b"</w:t></w:r></w:p></w:body></w:document>"
                part.write(prefix)
                written = len(prefix)
                target = inflated_mib * _MIB - len(suffix)
                chunk = b"x" * _MIB
                while written < target:
                    part.write(chunk[: min(len(chunk), target - written)])
                    written += min(len(chunk), target - written)
                part.write(suffix)


class TestZipBombRefusals:
    """The decompression caps a zip-bombed OOXML container must hit, each
    pinned as the typed refusal it is (the caps' existence is the pin: an
    RSS bound would flake on memory accounting, so none is asserted).
    Measured on this tree: the anydoc lane refuses a 400 MiB part on its
    declared size at the zip directory, before an inflate; the oxide lane
    refuses a 600 MiB declared part pre-decompression in ~0.03s at ~20 MiB
    RSS (asserted here only as a typed refusal plus a sub-second wall: the
    speed is the pre-decompression proof: an inflated refusal would take
    seconds and gigabytes). The seam enforces both ceilings on both lanes:
    128 MiB for any one part, 512 MiB across all of them."""

    def test_the_anydoc_lane_refuses_a_400_mib_part_bomb(self, tmp_path: Path) -> None:
        """anydoc's engine-side package caps (128 MiB per entry, 512 MiB
        total across entries): a ~400 KiB zip whose word/document.xml
        declares ~400 MiB is refused by `to_markdown` (the docx auto lane
        is anydoc) with the typed ValueError naming the cap and the entry:
        not the lane's input-ceiling message (the zip itself is far
        under the 32 MiB default; the engine-side cap is what fires), the
        discriminator this pin exists to hold."""
        path = tmp_path / "bomb_anydoc.docx"
        _zip_bomb_docx(path, inflated_mib=400)
        assert path.stat().st_size < _MIB, "the fixture lost the bomb shape (stored > 1 MiB)"
        with pytest.raises(ValueError, match="resource limit exceeded") as raised:
            to_markdown(str(path))
        message = str(raised.value)
        assert "max_entry_bytes" in message, message
        assert "word/document.xml" in message, message
        assert "input ceiling" not in message, (
            f"the input ceiling fired where the engine-side cap should have:\n{message}"
        )

    @pytest.mark.timing
    def test_the_oxide_lane_refuses_a_600_mib_declared_part_pre_decompression(
        self, tmp_path: Path
    ) -> None:
        """The seam's per-part ceiling (128 MiB, declared and actual): a
        part declaring 600 MiB is refused on the declared size in the zip
        directory, before a single byte is inflated: pinned as the typed
        refusal naming the part and the ceiling's own number, plus a
        sub-second wall (measured 0.03s on this box; an inflated refusal
        would cost the time and memory this guard exists to avoid, so the
        wall band is the pre-decompression proof that cannot flake)."""
        path = tmp_path / "bomb_oxide.docx"
        _zip_bomb_docx(path, inflated_mib=600)
        assert path.stat().st_size < _MIB, "the fixture lost the bomb shape (stored > 1 MiB)"

        def fire() -> None:
            with pytest.raises(ValueError, match="decompression limit exceeded") as raised:
                to_markdown(str(path), backend="oxide")
            message = str(raised.value)
            assert "word/document.xml" in message, message
            assert "134217728" in message, message  # 128 MiB: the ceiling's own number

        # Load-robust spelling (tests/loop_harness.py): min-of-3
        # pass-on-first-clean over the ~0.03s refusal (a ~66x margin) — one
        # scheduler hit retries, a regressed (inflating) refusal dirties
        # every sample.
        assert_bounded(fire, 2.0, samples=3, label="the oxide-lane zip-bomb refusal")

    def test_the_oxide_lane_refuses_the_total_ceiling_across_parts(
        self, tmp_path: Path
    ) -> None:
        """Thirty-three parts of exactly 16 MiB (528 MiB total): each part sits
        exactly at the ratio heuristic's floor, so it is ratio-exempt and inside
        the 128 MiB per-part ceiling, and only the 512 MiB across-parts ceiling
        can catch the container. It does so on the declared sizes before
        inflating anything, naming that ceiling's own number."""
        path = tmp_path / "bomb_total.docx"
        _zip_bomb_docx_parts(path, [(f"word/part{index}.xml", 16) for index in range(33)])
        assert path.stat().st_size < _MIB, "the fixture lost the bomb shape (stored > 1 MiB)"
        with pytest.raises(ValueError, match="decompression limit exceeded") as raised:
            to_markdown(str(path), backend="oxide")
        message = str(raised.value)
        assert "536870912" in message, message  # 512 MiB: the ceiling's own number
        assert "across all parts" in message, message


# --- JSON-lines is not csv (the sniffer's record-shape guard) ---------------------


class TestJsonLinesIsNotCsv:
    """The delimiter witness alone would claim JSON-lines records as csv
    (their comma counts agree line over line), so the sniffer carries a
    record-shape guard: a line opening with { or [ is a record, not a
    field row. The guard is the sniffer's honesty (sniff never names a
    format the bytes are not) and the convert lane leans on it: unnamed
    JSON-lines is a refusal naming format=, and the explicit name is the
    caller's escape hatch."""

    def test_record_lines_sniff_to_none_while_real_csv_sniffs_csv(self) -> None:
        """{ and [ records sniff to None even though the delimiter witness
        alone would claim them (the comma counts agree); the contrast row
        (real delimiter-separated bytes) still sniffs csv, so the None
        answers are the record-shape guard at work, not sniff refusing
        csv ever."""
        from tors_documents import Format

        assert sniff(b'{"a":1,"b":2}\n{"a":3,"b":4}\n') is None
        assert sniff(b"[1,2]\n[3,4]\n") is None
        assert sniff(b"unit,status\nT-101,healthy\n") is Format.CSV

    def test_unnamed_jsonl_is_refused_naming_format_and_csv_is_the_escape_hatch(self) -> None:
        """The convert lane inherits the guard: JSON-lines bytes with no
        name are a ValueError naming format= (the no-name fix: the call
        must not guess csv from the same witness the guard overruled), in
        both record shapes and both modes; with format="csv" the caller
        owns the decision and it converts: resolved csv is pinned, the
        output shape deliberately is not (the escape hatch is a
        resolution contract, not a rendering promise)."""
        from tors_documents import Format

        for records in (b'{"a":1,"b":2}\n{"a":3,"b":4}\n', b"[1,2]\n[3,4]\n"):
            for convert in (to_markdown, to_text):
                with pytest.raises(ValueError, match="format="):
                    convert(data=records)
            resolved, _markdown = to_markdown(data=records, format="csv")
            assert resolved is Format.CSV


# --- the split-wheel import laziness (the base wheel) -----------------------------


class TestImportLaziness:
    """The split-wheel design's whole point, pinned as the structural
    property: the base wheel (tors) carries only the lazy re-export shim,
    so importing it never loads the engines (tors.documents /
    tors_documents: the anydoc + pdf_oxide stack); they load on first
    touch of the documents attribute. Measured in a fresh interpreter
    (which modules the import touched) and deliberately not in megabytes
    (load-size numbers vary across platforms and flake; the module-touched
    assert is the design invariant)."""

    def test_importing_the_base_wheel_never_touches_the_engines(self) -> None:
        """A fresh interpreter (this venv's own python) imports tors and
        must not carry tors.documents or tors_documents in sys.modules. If
        this regresses (an eager import creeps into the base package)
        every base-wheel consumer pays the engines' load cost on import,
        and the failure reports the subprocess's own stderr (the
        assertion that fired)."""
        import subprocess
        import sys

        code = (
            "import sys; import tors; "
            "assert 'tors.documents' not in sys.modules; "
            "assert 'tors_documents' not in sys.modules; "
            "print('lazy')"
        )
        try:
            done = subprocess.run(
                [sys.executable, "-c", code], check=True, capture_output=True, text=True
            )
        except subprocess.CalledProcessError as exc:
            pytest.fail(f"import tors loaded the engines: {exc.stderr.strip()}")
        assert done.returncode == 0
        assert "lazy" in done.stdout

    def test_the_documents_attribute_is_the_lazy_door_to_the_payload(self) -> None:
        """The ergonomic half of the split-wheel design (what docs/documents.md
        examples' ``tors.documents`` spelling rides on): the base package
        carries a PEP 562 ``__getattr__``, so ``tors.documents`` on an
        imported-but-untouched base package imports the shim (and through
        it the payload) on first touch, and the returned object re-exports
        the payload's surface by identity
        (``tors.documents.to_markdown is tors_documents.to_markdown``).
        The laziness gate still holds before the access (both engine
        modules untouched by the plain import: the same fresh-interpreter
        measurement as the gate above), and any other missing name keeps
        the standard module AttributeError."""
        import subprocess
        import sys

        code = (
            "import sys; import tors; "
            "assert 'tors.documents' not in sys.modules; "
            "assert 'tors_documents' not in sys.modules; "
            "documents = tors.documents; "
            "assert 'tors.documents' in sys.modules; "
            "assert 'tors_documents' in sys.modules; "
            "import tors_documents; "
            "assert documents.to_markdown is tors_documents.to_markdown; "
            "print('lazy-then-loaded')"
        )
        try:
            done = subprocess.run(
                [sys.executable, "-c", code], check=True, capture_output=True, text=True
            )
        except subprocess.CalledProcessError as exc:
            pytest.fail(f"tors.documents lazy access failed: {exc.stderr.strip()}")
        assert done.returncode == 0
        assert "lazy-then-loaded" in done.stdout

        import tors

        with pytest.raises(AttributeError):
            tors.definitely_not_an_attribute  # noqa: B018 -- the access is the point

    def test_the_sync_shim_re_exports_the_whole_payload_surface(self, tmp_path: Path) -> None:
        """The base wheel's tors.documents shim is the payload's public
        surface, never a subset or a re-wrap: ``__all__`` equal name for
        name (``__version__`` included), every name the very same object
        tors_documents exports (an identity re-export: a divergence would
        mean a second implementation hiding behind the door), and one full
        conversion through the shim path end to end, the spelling the
        docs examples use, exercised the way callers spell it."""
        import tors_documents as payload

        import tors.documents as shim

        assert shim.__all__ == payload.__all__
        for name in shim.__all__:
            assert getattr(shim, name) is getattr(payload, name), name
        resolved, markdown = shim.to_markdown(materialize_engine(tmp_path, "pdf_two_page"))
        assert resolved is payload.Format.PDF
        assert "first page line" in markdown and "second page line" in markdown


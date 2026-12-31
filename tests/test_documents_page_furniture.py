"""Behavioural coverage for ``detect_page_furniture``, its frozen native
report types, page lookup, and fail-closed exact stripping across the sync and
async ``tors.documents`` surface.

The file exercises the Python boundary end to end: strict argument validation,
realistic running-header/footer corpora, false-positive rejection pins,
codepoint offsets, strip parity against an independent Python reverse-slice
oracle, identity preservation on untouched pages, a real generated PDF
through ``pdf_page_text``, async parity, an 8-thread shared-report stress
run, and disposable-child peak-RSS and retained-RSS measurements covering
detection plus report conversion.
"""

from __future__ import annotations

import asyncio
import inspect
import re
import subprocess
import sys
import threading
from collections.abc import Iterator, Sequence
from fractions import Fraction

import peak_rss
import pytest

try:
    import tors_documents
except ModuleNotFoundError as exc:  # pragma: no cover - source checkout without payload
    if exc.name == "tors_documents":
        pytest.skip(
            "documents payload not built: install the extra with uv sync --extra documents "
            "--reinstall-package tors-documents",
            allow_module_level=True,
        )
    raise
else:
    import tors_documents.aio as payload_aio

    import tors.documents as documents
    import tors.documents.aio as documents_aio
    from tors.documents import (
        FurnitureLine,
        FurniturePattern,
        PageFurniture,
        detect_page_furniture,
        pdf_page_text,
    )

_UNIQUE_WORDS = (
    "alpha",
    "bravo",
    "charlie",
    "delta",
    "echo",
    "foxtrot",
    "golf",
    "hotel",
    "india",
    "juliet",
    "kilo",
    "lima",
    "mike",
    "november",
    "oscar",
    "papa",
    "quebec",
    "romeo",
)


def _unique_line(prefix: str, index: int) -> str:
    return f"{prefix} {_UNIQUE_WORDS[index % len(_UNIQUE_WORDS)]}"


def _strip_corpus() -> list[str]:
    return [
        "Running Header\nBody alpha\nPage 1\n",
        "Running Header\nBody bravo only\n",
        "Running Header\nBody charlie\nPage 3\n",
        "Body delta\nBody delta detail\nPage 4\n",
        "Body echo only",
        "Body foxtrot\nBody foxtrot detail\nPage 6\n",
    ]


def _band_includes(band: str, line_band: str) -> bool:
    return band == "both" or band == line_band


def _reference_strip(pages: Sequence[str], report: PageFurniture, band: str) -> list[str]:
    """Independent reverse-slice oracle over public codepoint offsets."""
    output = list(pages)
    for page_index, page in enumerate(pages):
        selected = [
            line
            for line in report.lines
            if line.page_index == page_index and _band_includes(band, line.band)
        ]
        if not selected:
            continue
        selected.sort(key=lambda line: (line.start, line.end))
        chunks: list[str] = []
        cursor = len(page)
        for line in reversed(selected):
            if page.startswith("\r\n", line.end):
                removal_end = line.end + 2
            elif page[line.end : line.end + 1] in ("\r", "\n"):
                removal_end = line.end + 1
            else:
                removal_end = line.end
            assert line.start <= removal_end <= cursor
            chunks.append(page[removal_end:cursor])
            cursor = line.start
        chunks.append(page[:cursor])
        chunks.reverse()
        output[page_index] = "".join(chunks)
    return output


def test_surface_is_importable_from_both_wheels_and_async_twins() -> None:
    for module in (documents, tors_documents):
        assert isinstance(module.FurniturePattern, type)
        assert isinstance(module.FurnitureLine, type)
        assert isinstance(module.PageFurniture, type)
        assert callable(module.detect_page_furniture)
    assert documents.FurniturePattern is tors_documents.FurniturePattern
    assert documents.FurnitureLine is tors_documents.FurnitureLine
    assert documents.PageFurniture is tors_documents.PageFurniture
    for aio_module in (documents_aio, payload_aio):
        assert inspect.iscoroutinefunction(aio_module.detect_page_furniture)
    assert detect_page_furniture(pages=_strip_corpus()) == documents.detect_page_furniture(
        _strip_corpus()
    )


def test_running_header_and_folio_expose_all_fields_and_structural_equality() -> None:
    pages = _strip_corpus()
    report = detect_page_furniture(pages)

    assert isinstance(report, PageFurniture)
    assert report.page_count == 6
    assert report.non_empty_page_count == 6
    assert report == detect_page_furniture(pages)
    assert report != detect_page_furniture(pages[:4])

    patterns = report.patterns
    assert report.patterns is not patterns
    assert report.patterns == patterns
    assert [pattern.band for pattern in patterns] == ["header", "footer"]
    header, footer = patterns
    assert isinstance(header, FurniturePattern)
    assert header.slot == 0
    assert header.fingerprint == "exact"
    assert header.template == "running header"
    assert header.sample == "Running Header"
    assert header.pages == [0, 1, 2]
    assert header.coverage == pytest.approx(0.5)
    assert header.parity == "all"
    assert header.evidence == "quorum"
    assert footer.fingerprint == "numeric_template"
    assert footer.template == "page #"
    assert footer.sample == "Page 1"
    assert footer.pages == [0, 2, 3, 5]

    lines = report.lines
    assert all(isinstance(line, FurnitureLine) for line in lines)
    assert [(line.page_index, line.line_index) for line in lines] == sorted(
        (line.page_index, line.line_index) for line in lines
    )
    for line in lines:
        page = pages[line.page_index]
        assert 0 <= line.start < line.end <= len(page)
        assert page[line.start : line.end] in ("Running Header", f"Page {line.page_index + 1}")
        pattern = report.patterns[line.pattern_index]
        assert line.band == pattern.band
        assert line.page_index in pattern.pages

    first_page_lines = report.page_lines(0)
    assert [line.line_index for line in first_page_lines] == [0, 2]
    assert report.page_lines(4) == []
    detached_pattern = detect_page_furniture(pages).patterns[0]
    assert detached_pattern == header


def test_report_types_are_frozen_and_repr_previews_are_bounded() -> None:
    pages = [f"ACME Annual Report 2025\n{_unique_line('Body', index)}\nPage {index + 1}\n"
             for index in range(6)]
    report = detect_page_furniture(pages)
    pattern = report.patterns[0]
    line = report.lines[0]

    rendered_report = repr(report)
    assert rendered_report.count("FurnitureLine(") == 3
    assert "more" in rendered_report
    rendered_pattern = repr(pattern)
    assert "[0, 1, 2, … 3 more]" in rendered_pattern
    assert "FurniturePattern(" in rendered_pattern
    assert repr(line).startswith("FurnitureLine(")

    for obj, fields in (
        (report, ("page_count", "non_empty_page_count", "patterns", "lines")),
        (
            pattern,
            (
                "band",
                "slot",
                "fingerprint",
                "template",
                "sample",
                "pages",
                "coverage",
                "parity",
                "evidence",
            ),
        ),
        (line, ("page_index", "line_index", "band", "start", "end", "pattern_index")),
    ):
        for field in fields:
            getattr(obj, field)
            with pytest.raises(AttributeError):
                setattr(obj, field, None)


def test_multiline_header_and_footer_keep_slots_and_strip_exactly() -> None:
    pages = [
        "ACME Report\nConfidential\nBody alpha\nLegal Notice\nPage 1\n",
        "ACME Report\nConfidential\nBody bravo\nLegal Notice\nPage 2\n",
        "ACME Report\nConfidential\nBody charlie\nLegal Notice\nPage 3\n",
    ]

    report = detect_page_furniture(pages)

    assert {
        (pattern.band, pattern.slot, pattern.template) for pattern in report.patterns
    } == {
        ("header", 0, "acme report"),
        ("header", 1, "confidential"),
        ("footer", 0, "page #"),
        ("footer", 1, "legal notice"),
    }
    assert [line.line_index for line in report.page_lines(0)] == [0, 1, 3, 4]
    assert report.strip(pages) == ["Body alpha\n", "Body bravo\n", "Body charlie\n"]


def test_bates_numbers_detect_through_numeric_template() -> None:
    pages = [
        f"IN THE MATTER OF ACME\n{_unique_line('Body paragraph', index)}\nACME-{index + 1:06}"
        for index in range(4)
    ]
    report = detect_page_furniture(pages)
    assert len(report.patterns) == 2
    footer = next(pattern for pattern in report.patterns if pattern.band == "footer")
    assert footer.fingerprint == "numeric_template"
    assert footer.template == "acme-#"
    assert footer.sample == "ACME-000001"
    assert footer.pages == [0, 1, 2, 3]


def test_concatenated_packets_restart_folio_runs() -> None:
    values = list(range(1, 11)) + list(range(1, 9))
    pages = [
        f"{_unique_line('Packet body', index)}\nPage {value}"
        for index, value in enumerate(values)
    ]
    report = detect_page_furniture(pages)
    assert len(report.patterns) == 1
    footer = report.patterns[0]
    assert footer.template == "page #"
    assert footer.pages == list(range(18))
    assert len(report.lines) == 18


def test_parity_quorum_detects_odd_and_even_running_lines() -> None:
    pages = []
    for index in range(10):
        header = (
            "Running Title" if index in (2, 4, 6, 8) else _unique_line("Opening line", index)
        )
        footer = "Verso Footer" if index % 2 == 1 else _unique_line("Foot line", index)
        pages.append(f"{header}\n{footer}")
    report = detect_page_furniture(pages, min_ratio=0.6)
    assert report == detect_page_furniture(pages, min_ratio=0.6)
    assert len(report.patterns) == 2
    by_template = {pattern.template: pattern for pattern in report.patterns}
    odd = by_template["running title"]
    assert odd.pages == [2, 4, 6, 8]
    assert odd.parity == "odd"
    assert odd.evidence == "quorum"
    even = by_template["verso footer"]
    assert even.pages == [1, 3, 5, 7, 9]
    assert even.parity == "even"
    assert even.evidence == "quorum"


def test_parity_quorum_lane_coverage_floors_at_min_ratio() -> None:
    pages = [
        f"{'Running Title' if index in (2, 4, 6, 8) else _unique_line('Opening line', index)}"
        f"\n{_unique_line('Body', index)}"
        for index in range(10)
    ]
    # The odd lane covers 4 of its 5 pages (0.8): above the 0.60 lane floor
    # the default min_ratio implies, below min_ratio=0.9.
    relaxed = detect_page_furniture(pages)
    odd = next(p for p in relaxed.patterns if p.template == "running title")
    assert (odd.parity, odd.evidence) == ("odd", "quorum")
    assert odd.pages == [2, 4, 6, 8]
    strict = detect_page_furniture(pages, min_ratio=0.9)
    assert [p for p in strict.patterns if p.template == "running title"] == []


def test_run_lane_detects_low_variability_contiguous_header() -> None:
    pages = []
    for index in range(9):
        header = (
            "Chapter Two Running Header"
            if 2 <= index <= 7
            else _unique_line("Front line", index)
        )
        pages.append(f"{header}\n{_unique_line('Body', index)}")
    report = detect_page_furniture(pages, min_ratio=0.8)
    assert len(report.patterns) == 1
    header = report.patterns[0]
    assert header.template == "chapter two running header"
    assert header.pages == [2, 3, 4, 5, 6, 7]
    assert header.evidence == "run"
    assert header.parity == "all"


def test_coverage_is_recomputed_after_peeling_without_reapplying_min_ratio() -> None:
    pages = []
    for index in range(6):
        header = "Chapter Header" if index < 5 else _unique_line("Opening", index)
        pages.append(f"{header}\nConfidential\n{_unique_line('Body', index)}")

    report = detect_page_furniture(
        pages,
        header_lines=2,
        footer_lines=0,
        min_pages=2,
        min_ratio=0.9,
    )

    chapter, confidential = report.patterns
    assert chapter.evidence == "run"
    assert confidential.evidence == "quorum"
    assert confidential.pages == [0, 1, 2, 3, 4]
    assert confidential.coverage == pytest.approx(5 / 6)
    assert confidential.coverage < 0.9


def test_mixed_line_endings_and_non_bmp_codepoint_offsets() -> None:
    pages = [
        "Report 🚀 Title\nIntro alpha\nPage 1\n",
        "Report 🚀 Title\r\nIntro bravo\r\nPage 2\r\n",
        "Report 🚀 Title\rIntro charlie\rPage 3\r",
    ]
    report = detect_page_furniture(pages)
    assert len(report.patterns) == 2
    for page_index, page in enumerate(pages):
        page_lines = report.page_lines(page_index)
        assert [line.line_index for line in page_lines] == [0, 2]
        header_line, footer_line = page_lines
        assert header_line.start == 0
        assert header_line.end == 14
        assert page[header_line.start : header_line.end] == "Report 🚀 Title"
        assert page[footer_line.start : footer_line.end] == f"Page {page_index + 1}"

    for band in ("both", "header", "footer"):
        assert report.strip(pages, band=band) == _reference_strip(pages, report, band)
    assert report.strip(pages, band="both") == [
        "Intro alpha\n",
        "Intro bravo\r\n",
        "Intro charlie\r",
    ]


def test_zero_width_only_page_counts_toward_coverage_denominator() -> None:
    pages = [
        "Running Header\nBody alpha\nPage 1",
        "\ufeff",
        "Running Header\nBody bravo\nPage 3",
        "Running Header\nBody charlie\nPage 4",
    ]

    report = detect_page_furniture(pages)

    assert report.non_empty_page_count == 4
    header = next(pattern for pattern in report.patterns if pattern.band == "header")
    assert header.pages == [0, 2, 3]
    assert header.coverage == pytest.approx(0.75)


def test_zero_width_only_line_blocks_inward_header_peeling() -> None:
    pages = [
        f"\ufeff\nRunning Header\nBody {body}\nPage {index + 1}"
        for index, body in enumerate(("alpha", "bravo", "charlie"))
    ]

    report = detect_page_furniture(pages)

    assert [pattern.band for pattern in report.patterns] == ["footer"]
    assert [line.line_index for line in report.page_lines(0)] == [3]


def test_false_positive_pins_emit_no_patterns() -> None:
    short_one = ["Running Header\nBody\nPage 1"]
    short_two = ["Running Header\nBody 0\nPage 1", "Running Header\nBody 1\nPage 2"]
    mostly_empty = ["Running Header\nPage 1", "", "Running Header\nPage 2"]
    for pages in (short_one, short_two, mostly_empty):
        report = detect_page_furniture(pages)
        assert report.patterns == []
        assert report.lines == []

    financial = [
        f"{_unique_line('Invoice', index)}\n${value}.00"
        for index, value in enumerate(range(101, 105))
    ]
    outlines = [
        f"{value}.1 Outline entry\n{_unique_line('Body', index)}"
        for index, value in enumerate(range(1, 5))
    ]
    headings = [
        f"Chapter {value}\n{_unique_line('Body', index)}"
        for index, value in enumerate(range(1, 5))
    ]
    for pages in (financial, outlines, headings):
        report = detect_page_furniture(pages)
        assert report.patterns == [], pages
        assert report.lines == []

    repeated_body = [
        (
            f"Running Header\n{_unique_line('Section', index)} discussion\n"
            f"Confidential - internal use\n{_unique_line('Details', index)}\nPage {index + 1}"
        )
        for index in range(5)
    ]
    report = detect_page_furniture(repeated_body)
    assert len(report.patterns) == 2
    assert not any(
        "confidential" in pattern.template for pattern in report.patterns
    )
    for page_index in range(5):
        assert [line.line_index for line in report.page_lines(page_index)] == [0, 4]


def test_strip_signature_advertises_both_as_default() -> None:
    report = detect_page_furniture(_strip_corpus())

    signature = inspect.signature(report.strip)
    unbound_signature = inspect.signature(PageFurniture.strip)

    assert signature.parameters["band"].default == "both"
    assert signature.parameters["band"].kind is inspect.Parameter.KEYWORD_ONLY
    assert list(unbound_signature.parameters) == ["self", "pages", "band"]
    assert unbound_signature.parameters["band"].default == "both"


def test_strip_matches_reverse_slice_oracle_and_preserves_untouched_identity() -> None:
    pages = _strip_corpus()
    report = detect_page_furniture(pages)

    for band in ("both", "header", "footer"):
        stripped = report.strip(pages, band=band)
        assert stripped == _reference_strip(pages, report, band)
        for index, original in enumerate(pages):
            if index in (4,) or (
                band == "header" and index >= 3
            ) or (band == "footer" and index in (1, 4)):
                assert stripped[index] is original
            else:
                assert stripped[index] is not original

    assert report.strip(pages) == report.strip(pages, band="both")
    assert report.strip(tuple(pages)) == report.strip(pages)


def test_strip_rejects_band_length_and_changed_page_content() -> None:
    pages = _strip_corpus()
    report = detect_page_furniture(pages)

    for band in ("invalid", "", "BOTH", 1, None):
        with pytest.raises(ValueError, match="band"):
            report.strip(pages, band=band)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="page count mismatch"):
        report.strip(pages[:-1])

    changed_content = list(pages)
    changed_content[0] = "Running HeadXXXX\nBody alpha\nPage 1\n"
    with pytest.raises(ValueError, match="mismatch"):
        report.strip(changed_content, band="header")

    changed_terminator = list(pages)
    changed_terminator[0] = "Running Header\rBody alpha\nPage 1\n"
    with pytest.raises(ValueError, match="terminator"):
        report.strip(changed_terminator, band="header")

    changed_unselected_footer = list(pages)
    changed_unselected_footer[0] = "Running Header\nBody alpha\nPage 999\n"
    assert report.strip(changed_unselected_footer, band="header") == _reference_strip(
        changed_unselected_footer, report, "header"
    )

    shortened = list(pages)
    shortened[0] = "R"
    with pytest.raises(ValueError):
        report.strip(shortened, band="header")

    for bad_pages in ("not pages", b"bytes", bytearray(b"x"), {1: "page"}, (x for x in pages)):
        with pytest.raises(TypeError, match="pages"):
            report.strip(bad_pages)
    with pytest.raises(TypeError, match=r"pages\[1\]"):
        report.strip(["Running Header\n", 1, "x", "y", "z", "q"])
    surrogate = ["\ud800", *pages[1:]]
    with pytest.raises(UnicodeEncodeError):
        report.strip(surrogate)


class _IndexInt:
    def __init__(self, value: int) -> None:
        self._value = value

    def __index__(self) -> int:
        return self._value


class _BoolIndex:
    def __index__(self) -> bool:
        return True


class _FailingIndexLookup:
    @property
    def __index__(self) -> int:
        raise RuntimeError("index lookup failed")


class _AttributeErrorInIndex:
    def __index__(self) -> int:
        raise AttributeError("custom index failure")


class _NonCallableIndex:
    __index__ = 42


class _FailingFloatConversion:
    def __float__(self) -> float:
        raise RuntimeError("float conversion failed")


class _LyingSequence(Sequence[str]):
    def __init__(self, pages: Sequence[str]) -> None:
        self._pages = tuple(pages)
        self.iterated = False

    def __len__(self) -> int:
        return 10**9

    def __getitem__(self, index: int) -> str:
        raise AssertionError("__getitem__ must not be used when __iter__ is defined")

    def __iter__(self) -> Iterator[str]:
        self.iterated = True
        return iter(self._pages)


class _TooManyPages(Sequence[str]):
    def __len__(self) -> int:
        return 10**9

    def __getitem__(self, index: int) -> str:
        raise AssertionError("__getitem__ must not be reached")

    def __iter__(self) -> Iterator[str]:
        for _ in range(200_001):
            yield "Body only"


def test_detect_validation_matrix_rejects_bad_pages_and_options() -> None:
    pages = _strip_corpus()
    for bad_pages in (
        "not pages",
        b"bytes",
        bytearray(b"x"),
        {0: "page"},
        {0, 1},
        (page for page in pages),
        7,
        None,
    ):
        with pytest.raises(TypeError, match="pages"):
            detect_page_furniture(bad_pages)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"pages\[1\]"):
        detect_page_furniture(["Running Header\n", 1])
    with pytest.raises(UnicodeEncodeError):
        detect_page_furniture(["ok", "\ud800", "ok"])

    for option in ("header_lines", "footer_lines"):
        for bad in (True, False, 1.5, "3", None, _BoolIndex()):
            with pytest.raises(TypeError, match=option):
                detect_page_furniture(pages, **{option: bad})
        for bad in (-1, 17, 10**100):
            with pytest.raises(ValueError, match=option):
                detect_page_furniture(pages, **{option: bad})
        disabled_band = detect_page_furniture(pages, **{option: _IndexInt(0)})
        assert disabled_band.patterns
        disabled_name = option.removesuffix("_lines")
        assert all(pattern.band != disabled_name for pattern in disabled_band.patterns)

    for bad in (True, False, 1.5, "2", None, _BoolIndex()):
        with pytest.raises(TypeError, match="min_pages"):
            detect_page_furniture(pages, min_pages=bad)
    for bad in (-1, 0, 1):
        with pytest.raises(ValueError, match="min_pages"):
            detect_page_furniture(pages, min_pages=bad)
    huge_min = detect_page_furniture(pages, min_pages=10**100)
    assert huge_min.patterns == []
    two_page_report = detect_page_furniture(
        [pages[0], "Running Header\nBody bravo\nPage 2\n"], min_pages=2
    )
    assert two_page_report.page_count == 2
    assert len(two_page_report.patterns) == 2
    assert len(two_page_report.lines) == 4
    assert detect_page_furniture(pages, min_pages=_IndexInt(2)) == detect_page_furniture(
        pages, min_pages=2
    )

    for bad in (
        float("nan"),
        float("inf"),
        float("-inf"),
        0.0,
        -0.25,
        1.25,
        10**100,
        Fraction(10**1000, 1),
    ):
        with pytest.raises(ValueError, match="min_ratio"):
            detect_page_furniture(pages, min_ratio=bad)
    for bad in (True, False, "0.5", None):
        with pytest.raises(TypeError, match="min_ratio"):
            detect_page_furniture(pages, min_ratio=bad)
    assert detect_page_furniture(pages, min_ratio=1).patterns == []
    assert detect_page_furniture(pages, min_ratio=1.0) == detect_page_furniture(
        pages, min_ratio=1.0
    )

    disabled = detect_page_furniture(pages, header_lines=0, footer_lines=0)
    assert disabled.patterns == []
    assert disabled.lines == []
    assert disabled.page_count == 6


def test_protocol_conversion_exceptions_propagate() -> None:
    pages = _strip_corpus()
    report = detect_page_furniture(pages)
    with pytest.raises(RuntimeError, match="index lookup failed"):
        detect_page_furniture(pages, min_pages=_FailingIndexLookup())
    with pytest.raises(AttributeError, match="custom index failure"):
        detect_page_furniture(pages, min_pages=_AttributeErrorInIndex())
    with pytest.raises(AttributeError, match="custom index failure"):
        report.page_lines(_AttributeErrorInIndex())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="min_pages"):
        detect_page_furniture(pages, min_pages=_NonCallableIndex())  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="page_index"):
        report.page_lines(_NonCallableIndex())  # type: ignore[arg-type]
    with pytest.raises(RuntimeError, match="float conversion failed"):
        detect_page_furniture(pages, min_ratio=_FailingFloatConversion())


def test_generic_sequence_iteration_and_page_cap() -> None:
    pages = _strip_corpus()
    custom = _LyingSequence(pages)
    report = detect_page_furniture(custom)
    assert custom.iterated is True
    assert report == detect_page_furniture(pages)
    assert report.strip(_LyingSequence(pages)) == report.strip(pages)
    assert report.page_lines(_IndexInt(0)) == report.page_lines(0)

    at_cap = [""] * 200_000
    capped = detect_page_furniture(at_cap)
    assert (capped.page_count, capped.non_empty_page_count) == (200_000, 0)
    assert capped.patterns == []
    stripped_at_cap = capped.strip(at_cap)
    assert len(stripped_at_cap) == 200_000
    assert all(
        stripped is original
        for stripped, original in zip(stripped_at_cap, at_cap, strict=True)
    )

    with pytest.raises(ValueError, match="200,000"):
        detect_page_furniture(_TooManyPages())
    with pytest.raises(ValueError, match="200,000"):
        detect_page_furniture(["x"] * 200_001)
    with pytest.raises(ValueError, match="200,000"):
        report.strip(_TooManyPages())


def test_page_lines_validation_and_boundaries() -> None:
    pages = _strip_corpus()
    report = detect_page_furniture(pages)
    for bad in (True, False, 1.0, "0", None, _BoolIndex()):
        with pytest.raises(TypeError, match="page_index"):
            report.page_lines(bad)  # type: ignore[arg-type]
    for bad in (-1, 6, 10**100):
        with pytest.raises(IndexError, match="page_index"):
            report.page_lines(bad)
    assert report.page_lines(5)
    assert all(line.page_index == 5 for line in report.page_lines(5))


def test_real_multipage_pdf_end_to_end() -> None:
    from fpdf import FPDF

    pdf = FPDF()
    pdf.set_auto_page_break(False)
    pdf.set_font("Helvetica", size=12)
    words = ("alpha", "bravo", "charlie", "delta")
    for index, word in enumerate(words, start=1):
        pdf.add_page()
        pdf.text(20, 20, "ACME Annual Report 2025")
        pdf.text(20, 100, f"Body paragraph {word}")
        pdf.text(20, 270, f"Page {index}")

    pages = pdf_page_text(data=bytes(pdf.output()))
    assert len(pages) == 4

    report = detect_page_furniture(pages)
    assert report.page_count == 4
    assert {pattern.band for pattern in report.patterns} == {"header", "footer"}
    header = next(pattern for pattern in report.patterns if pattern.band == "header")
    assert header.template == "acme annual report 2025"
    assert header.pages == [0, 1, 2, 3]

    stripped = report.strip(pages, band="both")
    for page, word in zip(stripped, words, strict=True):
        assert "ACME Annual Report 2025" not in page
        assert f"Body paragraph {word}" in page
        assert "Page " not in page


def test_sync_and_async_detection_and_threaded_strip_parity() -> None:
    pages = _strip_corpus()
    sync_report = detect_page_furniture(pages)

    async def exercise() -> tuple[PageFurniture, PageFurniture, list[str], list[str]]:
        async_report = await documents_aio.detect_page_furniture(pages)
        payload_report = await payload_aio.detect_page_furniture(pages)
        stripped_default = await asyncio.to_thread(async_report.strip, pages)
        stripped_header = await asyncio.to_thread(async_report.strip, pages, band="header")
        return async_report, payload_report, stripped_default, stripped_header

    async_report, payload_report, stripped_default, stripped_header = asyncio.run(exercise())
    assert async_report == sync_report == payload_report
    assert stripped_default == sync_report.strip(pages)
    assert stripped_header == sync_report.strip(pages, band="header")


def test_eight_thread_concurrent_detection_and_stripping() -> None:
    pages = _strip_corpus()
    shared_report = detect_page_furniture(pages)
    expected_both = shared_report.strip(pages)
    expected_header = shared_report.strip(pages, band="header")
    expected_page_lines = shared_report.page_lines(0)
    distinct_reports = [detect_page_furniture(pages) for _ in range(8)]
    barrier = threading.Barrier(8)
    results: list[tuple[PageFurniture, list[str], list[str], list[FurnitureLine]]] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker(worker_index: int) -> None:
        try:
            barrier.wait()
            for iteration in range(8):
                report = (
                    shared_report
                    if (worker_index + iteration) % 2 == 0
                    else distinct_reports[worker_index]
                )
                fresh = detect_page_furniture(pages)
                stripped_both = report.strip(pages)
                stripped_header = report.strip(pages, band="header")
                page_lines = report.page_lines(0)
                with lock:
                    results.append((fresh, stripped_both, stripped_header, page_lines))
        except BaseException as exc:  # noqa: BLE001 -- recorded and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    assert len(results) == 64
    assert all(
        fresh == shared_report
        and stripped_both == expected_both
        and stripped_header == expected_header
        and page_lines == expected_page_lines
        for fresh, stripped_both, stripped_header, page_lines in results
    )


_FURNITURE_PEAK_RSS_CAP_KB = 300 * 1024
_FURNITURE_PAGE_COUNT = 20_000
_FURNITURE_SLOTS = 16


def _decode_timeout_stream(stream: bytes | str | None) -> str:
    if stream is None:
        return "<unavailable>"
    if isinstance(stream, bytes):
        return stream.decode("utf-8", errors="replace")
    return stream


def _run_memory_child(
    label: str, child: str, *args: str, timeout: float
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            [sys.executable, "-c", child, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        pytest.fail(
            f"{label} exceeded the {timeout:g}s deadline; captured child output:\n"
            f"stdout: {_decode_timeout_stream(exc.stdout)}\n"
            f"stderr: {_decode_timeout_stream(exc.stderr)}"
        )


@pytest.mark.parametrize(
    ("stdout", "stderr", "expected_stdout", "expected_stderr"),
    [
        pytest.param(
            b"partial stdout\n",
            b"partial stderr\n",
            "partial stdout\n",
            "partial stderr\n",
            id="bytes",
        ),
        pytest.param(
            "partial stdout\n",
            "partial stderr\n",
            "partial stdout\n",
            "partial stderr\n",
            id="text",
        ),
        pytest.param(
            b"stdout \xff tail\n",
            b"\xfe stderr\n",
            "stdout \ufffd tail\n",
            "\ufffd stderr\n",
            id="invalid-utf8",
        ),
        pytest.param(None, None, "<unavailable>", "<unavailable>", id="missing"),
    ],
)
def test_memory_child_timeout_diagnostic_preserves_and_decodes_streams(
    monkeypatch: pytest.MonkeyPatch,
    stdout: bytes | str | None,
    stderr: bytes | str | None,
    expected_stdout: str,
    expected_stderr: str,
) -> None:
    def timeout_run(
        *_args: object, **_kwargs: object
    ) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(
            cmd=["python"], timeout=2.5, output=stdout, stderr=stderr
        )

    monkeypatch.setattr(subprocess, "run", timeout_run)

    with pytest.raises(pytest.fail.Exception) as exc_info:
        _run_memory_child("memory measurement", "child", timeout=2.5)

    message = str(exc_info.value)
    assert "memory measurement exceeded the 2.5s deadline" in message
    assert f"stdout: {expected_stdout}" in message
    assert f"stderr: {expected_stderr}" in message


def test_peak_rss_for_detection_and_conversion_stays_under_the_ceiling() -> None:
    """Detection plus Python report conversion over 20,000 pages (640,000
    matched lines) keeps the disposable child's peak RSS under 300 MiB. The
    Linux procfs ``VmHWM`` leg gates the ceiling; off procfs the behavioural
    assertions still run and only the bound skips."""
    child = peak_rss.CHILD_PEAK_KIB + """\
import sys
from tors.documents import detect_page_furniture

page_count = int(sys.argv[1])
slots = int(sys.argv[2])
pages = []
for page_index in range(page_count):
    lines = [f"Header slot {slot} repeated title" for slot in range(slots)]
    lines += [f"Footer slot {slot} page {page_index + 1}" for slot in range(slots)]
    pages.append("\\n".join(lines) + "\\n")
report = detect_page_furniture(pages, header_lines=slots, footer_lines=slots)
assert report.page_count == page_count, report.page_count
assert len(report.patterns) == slots * 2, len(report.patterns)
assert len(report.page_lines(0)) == slots * 2, len(report.page_lines(0))
kib, source = _peak_kib()
print(f"hwm={kib} kB source={source}")
"""
    done = _run_memory_child(
        f"page furniture memory measurement over {_FURNITURE_PAGE_COUNT} pages",
        child,
        str(_FURNITURE_PAGE_COUNT),
        str(_FURNITURE_SLOTS),
        timeout=120,
    )
    assert done.returncode == 0, (
        f"page furniture memory measurement failed (rc={done.returncode}):\n"
        f"{done.stdout}\n{done.stderr}"
    )
    found = re.search(r"hwm=(\d+) kB source=(\w+)", done.stdout)
    assert found, (
        f"the memory measurement did not report its peak RSS:\n"
        f"{done.stdout}\n{done.stderr}"
    )
    peak_rss.skip_unmeasurable_peak(found.group(2))
    peak = int(found.group(1))
    assert peak < _FURNITURE_PEAK_RSS_CAP_KB, (
        f"page furniture detection and conversion over {_FURNITURE_PAGE_COUNT} "
        f"pages ({_FURNITURE_PAGE_COUNT * _FURNITURE_SLOTS * 2} matched lines) "
        f"peaked at {peak} kB, over the {_FURNITURE_PEAK_RSS_CAP_KB} kB ceiling"
    )


_RETAINED_RSS_SLOTS = 16
_RETAINED_RSS_SMALL_PAGES = 16_384
_RETAINED_RSS_LARGE_PAGES = 32_768
_RETAINED_RSS_SMALL_LINES = _RETAINED_RSS_SMALL_PAGES * _RETAINED_RSS_SLOTS * 2
_RETAINED_RSS_LARGE_LINES = _RETAINED_RSS_LARGE_PAGES * _RETAINED_RSS_SLOTS * 2
_RETAINED_RSS_ADDED_LINES = _RETAINED_RSS_LARGE_LINES - _RETAINED_RSS_SMALL_LINES
_RETAINED_RSS_SMALL_CAP_KB = 75 * 1024
_RETAINED_RSS_LARGE_CAP_KB = 140 * 1024
_RETAINED_RSS_INCREMENTAL_CAP_KB = 75 * 1024
_RETAINED_RSS_PEAK_GROWTH_CAP_KB = 200 * 1024
_RETAINED_RSS_REPORT = re.compile(
    r"before_rss=(\d+) after_rss=(\d+) retained=(-?\d+) "
    r"peak_growth=(-?\d+) source=(\w+)"
)

_RETAINED_RSS_CHILD = peak_rss.CHILD_PEAK_KIB + """\
import gc
import sys
from tors.documents import detect_page_furniture

page_count = int(sys.argv[1])
slots = int(sys.argv[2])


def _current_rss_kib():
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except OSError:
        pass
    return 0


headers = [f"Header A{chr(ord('A') + slot)}" for slot in range(slots)]
footers = [f"Footer A{chr(ord('A') + slot)}" for slot in range(slots)]
page = "\\n".join(headers + footers) + "\\n"

warmup = detect_page_furniture([page] * 3, header_lines=slots, footer_lines=slots)
del warmup
gc.collect()

pages = [page] * page_count
before_peak, _ = _peak_kib()
before_rss = _current_rss_kib()
report = detect_page_furniture(pages, header_lines=slots, footer_lines=slots)
assert report.page_count == page_count, report.page_count
assert report.non_empty_page_count == page_count, report.non_empty_page_count
assert len(report.patterns) == slots * 2, len(report.patterns)
assert len(report.page_lines(0)) == slots * 2, len(report.page_lines(0))
last_lines = report.page_lines(page_count - 1)
assert len(last_lines) == slots * 2, len(last_lines)
del pages
gc.collect()
after_peak, source = _peak_kib()
after_rss = _current_rss_kib()
assert report.page_count == page_count
print(
    f"before_rss={before_rss} after_rss={after_rss} "
    f"retained={after_rss - before_rss} peak_growth={after_peak - before_peak} "
    f"source={source}"
)
"""


def test_retained_report_rss_stays_within_packed_envelope_across_line_counts() -> None:
    """Holding the Python report after dropping the input pages retains only
    the packed core report and its bounded pattern leaves: the Linux procfs
    ``VmRSS`` and peak-growth checks separate that storage from per-line
    wrapper mirrors across two matched-line scales. Off procfs the behavioural
    assertions still run and only the bounds skip."""
    measurements: dict[int, tuple[int, int, int, int, str]] = {}
    for page_count in (_RETAINED_RSS_SMALL_PAGES, _RETAINED_RSS_LARGE_PAGES):
        label = f"page furniture retained-RSS measurement over {page_count} pages"
        done = _run_memory_child(
            label,
            _RETAINED_RSS_CHILD,
            str(page_count),
            str(_RETAINED_RSS_SLOTS),
            timeout=120,
        )
        assert done.returncode == 0, (
            f"{label} failed (rc={done.returncode}):\n{done.stdout}\n{done.stderr}"
        )
        found = _RETAINED_RSS_REPORT.search(done.stdout)
        assert found, f"{label} did not report its retained RSS:\n{done.stdout}\n{done.stderr}"
        measurements[page_count] = (
            int(found.group(1)),
            int(found.group(2)),
            int(found.group(3)),
            int(found.group(4)),
            found.group(5),
        )

    for measurement in measurements.values():
        peak_rss.skip_unmeasurable_peak(measurement[4])

    small_before, small_after, small_retained, _, _ = measurements[
        _RETAINED_RSS_SMALL_PAGES
    ]
    large_before, large_after, large_retained, large_peak_growth, _ = measurements[
        _RETAINED_RSS_LARGE_PAGES
    ]
    assert small_before > 0 and small_after > 0, (
        f"retained RSS over {_RETAINED_RSS_SMALL_PAGES} pages read "
        f"before={small_before} kB after={small_after} kB from procfs"
    )
    assert large_before > 0 and large_after > 0, (
        f"retained RSS over {_RETAINED_RSS_LARGE_PAGES} pages read "
        f"before={large_before} kB after={large_after} kB from procfs"
    )
    assert small_retained > 0, (
        f"holding the report over {_RETAINED_RSS_SMALL_PAGES} pages "
        f"({_RETAINED_RSS_SMALL_LINES} matched lines) grew retained RSS by "
        f"{small_retained} kB"
    )
    assert large_retained > 0, (
        f"holding the report over {_RETAINED_RSS_LARGE_PAGES} pages "
        f"({_RETAINED_RSS_LARGE_LINES} matched lines) grew retained RSS by "
        f"{large_retained} kB"
    )
    assert small_retained < _RETAINED_RSS_SMALL_CAP_KB, (
        f"page furniture report over {_RETAINED_RSS_SMALL_PAGES} pages "
        f"({_RETAINED_RSS_SMALL_LINES} matched lines) retained "
        f"{small_retained} kB, over the {_RETAINED_RSS_SMALL_CAP_KB} kB ceiling"
    )
    assert large_retained < _RETAINED_RSS_LARGE_CAP_KB, (
        f"page furniture report over {_RETAINED_RSS_LARGE_PAGES} pages "
        f"({_RETAINED_RSS_LARGE_LINES} matched lines) retained "
        f"{large_retained} kB, over the {_RETAINED_RSS_LARGE_CAP_KB} kB ceiling"
    )
    incremental = large_retained - small_retained
    assert incremental < _RETAINED_RSS_INCREMENTAL_CAP_KB, (
        f"adding {_RETAINED_RSS_ADDED_LINES} matched lines raised retained RSS "
        f"by {incremental} kB, over the "
        f"{_RETAINED_RSS_INCREMENTAL_CAP_KB} kB incremental ceiling"
    )
    assert large_peak_growth < _RETAINED_RSS_PEAK_GROWTH_CAP_KB, (
        f"page furniture detection and conversion over {_RETAINED_RSS_LARGE_PAGES} "
        f"pages ({_RETAINED_RSS_LARGE_LINES} matched lines) grew peak RSS by "
        f"{large_peak_growth} kB, over the "
        f"{_RETAINED_RSS_PEAK_GROWTH_CAP_KB} kB ceiling"
    )

"""The typed-surface consumer scratch: the calls a real integrator spells,
fully annotated. Pyright checks this file statically in strict mode (ci.yml's
lint job) — CI does not execute it — so a stub regression (a wrong annotation,
a lost overload, a broken type import) fails CI instead of the consumer's
build. The example calls mirror the docs' examples; runtime behavior itself is
pinned by the test suite (tests/test_docs_examples.py for the doc literals,
tests/test_pyi_drift.py for stub-vs-runtime signatures, which is also where
default-value drift is caught — a type checker cannot see a default's value)."""

from __future__ import annotations

import asyncio
import tempfile
from collections.abc import Iterator
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, assert_never

import tors
import tors.aio
import tors.documents
import tors.documents.aio
from tors.redactor import Rule as DirectRule

normalized: str = tors.normalize("line one  \n\n\n\nline two\r\n")
assert normalized == "line one\n\nline two"

folded_text: str = tors.strip_accents("café")
assert folded_text == "cafe"

stripped_html: str = tors.strip_html_tags("<p>Hello</p><p>World</p>", tag_separator=" ")
assert stripped_html == "Hello World"

controls_text: str = tors.strip_controls("render\x1b[31mred\x00\x00text", strip_ansi=True)
assert controls_text == "renderred text"
deleted_controls: str = tors.strip_controls("a\x00b", replacement="")
assert deleted_controls == "ab"
nonprintable_controls: str = tors.strip_controls(
    "a\u00a0b", mode="nonprintable", strip_ansi=False, replacement=""
)
assert nonprintable_controls == "ab"


async def scrub_controls_without_blocking_the_loop() -> str:
    return await tors.aio.strip_controls("a\x00b", strip_ansi=False, replacement="")


assert asyncio.run(scrub_controls_without_blocking_the_loop()) == "ab"

storable_text: str = tors.strip_unstorable("a\x00b\nc\td")
assert storable_text == "ab\nc\td"


async def strip_unstorable_without_blocking_the_loop() -> str:
    return await tors.aio.strip_unstorable("a\x00b")


assert asyncio.run(strip_unstorable_without_blocking_the_loop()) == "ab"

spans: list[tuple[int, int]] = tors.chunk_text("cats are cute and cats are fun", 12)
assert spans == [(0, 8), (8, 17), (17, 26), (26, 30)]

# Segmentation spans: codepoint (start, end) pairs, sync and async in lockstep.
# A decomposed accented letter is one cluster, an emoji modifier sequence is
# one more, and the streaming spelling yields the identical sequence.
grapheme_spans: list[tuple[int, int]] = tors.grapheme_bounds("cafe\u0301 \U0001f44d\U0001f3fd")
assert grapheme_spans == [(0, 1), (1, 2), (2, 3), (3, 5), (5, 6), (6, 8)]
grapheme_stream: Iterator[tuple[int, int]] = tors.grapheme_bounds_iter(
    "cafe\u0301 \U0001f44d\U0001f3fd"
)
assert list(grapheme_stream) == grapheme_spans


async def grapheme_bounds_without_blocking_the_loop() -> list[tuple[int, int]]:
    return await tors.aio.grapheme_bounds("cafe\u0301")


assert asyncio.run(grapheme_bounds_without_blocking_the_loop()) == [(0, 1), (1, 2), (2, 3), (3, 5)]

# The word surface's filter=: one closed alias covering the list, iterator,
# count, and both async twins. "all" keeps every segment, so "one two" there
# is three spans (the words and the space between them).
word_filter: tors.WordFilter = "non_whitespace"
filtered_word_bounds: list[tuple[int, int]] = tors.word_bounds("one two", filter=word_filter)
assert filtered_word_bounds == [(0, 3), (4, 7)]
filtered_word_stream: Iterator[tuple[int, int]] = tors.word_bounds_iter(
    "one two", filter="alphanumeric"
)
assert list(filtered_word_stream) == filtered_word_bounds
unfiltered_word_count: int = tors.word_count("one two")
assert unfiltered_word_count == len(tors.word_bounds("one two", filter="all")) == 3
filtered_word_count: int = tors.word_count("one two", filter=word_filter)
assert filtered_word_count == len(filtered_word_bounds) == 2


async def filtered_word_bounds_without_blocking_the_loop() -> list[tuple[int, int]]:
    return await tors.aio.word_bounds("one two", filter=word_filter)


async def filtered_word_count_without_blocking_the_loop() -> int:
    return await tors.aio.word_count("one two", filter=word_filter)


assert asyncio.run(filtered_word_bounds_without_blocking_the_loop()) == filtered_word_bounds
assert asyncio.run(filtered_word_count_without_blocking_the_loop()) == filtered_word_count


def word_filter_spelling(value: tors.WordFilter) -> str:
    """Exhaustive over the alias: a filter spelling added on one side alone
    cannot type-check here."""
    match value:
        case "all":
            return "all"
        case "non_whitespace":
            return "non_whitespace"
        case "alphanumeric":
            return "alphanumeric"
        case _:
            assert_never(value)


assert word_filter_spelling(word_filter) == "non_whitespace"

hierarchy: list[tuple[int, int]] = tors.chunk_hierarchical(
    "# Title\nIntro paragraph here with some words.\n\n"
    "## Section One\nContent for section one goes here and continues a bit further.\n\n"
    "## Section Two\nMore content for section two, also fairly short.",
    80,
    ["\n## ", "\n\n", ". ", " "],
)
assert hierarchy == [(0, 46), (50, 125), (129, 189)]

markdown_source = "# Title\n\nIntro paragraph.\n\n## Notes\n\n- item"
markdown_chunks: list[tors.MarkdownChunk] = tors.chunk_markdown(markdown_source, 80)
assert markdown_chunks
first_markdown_chunk: tors.MarkdownChunk = markdown_chunks[0]
markdown_start: int = first_markdown_chunk["start"]
markdown_end: int = first_markdown_chunk["end"]
markdown_path: tuple[str, ...] = first_markdown_chunk["section_path"]
assert markdown_source[markdown_start:markdown_end] == "# Title\n\nIntro paragraph."
assert markdown_path == ("Title",)


async def _consume_chunk_markdown_aio() -> list[tors.MarkdownChunk]:
    return await tors.aio.chunk_markdown(markdown_source, 80, overlap=4)


assert asyncio.run(_consume_chunk_markdown_aio()) == tors.chunk_markdown(
    markdown_source, 80, overlap=4
)

scrubbed: str = tors.scrub_log_text("postgres://u:pw@h/db")
assert "***" in scrubbed

# Exported presets are valid `rules=` sequences, not merely runtime tuples.
default_log: str = tors.scrub_log_text("plain", tors.LOG_RULES_DEFAULT)
all_log: str = tors.scrub_log_text("plain", tors.LOG_RULES_ALL)
default_log_preset: str = tors.scrub_log_text("plain", "default")
all_log_preset: str = tors.scrub_log_text("plain", "all")
log_preset: tors.LogRulePreset = "all"
all_log_preset_via_alias: str = tors.scrub_log_text("plain", log_preset)
all_log_rules: tuple[tors.LogRuleName, ...] = tors.LOG_RULES_ALL
assert {
    "uri_userinfo_full",
    "bare_bearer",
    "uri_query_creds_bare",
    "auth_headers_extended",
    "uri_userinfo_passwordless",
    "auth_headers_strict",
    "bare_bearer_strict",
    "api_key_headers",
} <= set(all_log_rules)
optin_log_rules: tuple[tors.LogRuleName, ...] = (
    "uri_userinfo_full",
    "bare_bearer",
    "uri_query_creds_bare",
    "auth_headers_extended",
    "uri_userinfo_passwordless",
    "auth_headers_strict",
    "bare_bearer_strict",
    "api_key_headers",
)
assert_together: str = tors.scrub_log_text(
    "connect postgres://worker@db.internal:5432/prod with Bearer status-secret",
    optin_log_rules,
)
assert assert_together == (
    "connect postgres://***@db.internal:5432/prod with Bearer ***"
)

# The published scheme table is a tuple of str the caller can classify with.
header_schemes: tuple[str, ...] = tors.AUTH_HEADER_SCHEMES
assert "Bearer" in header_schemes
assert header_schemes[0] == "AWS4-HMAC-SHA256"
strict_header: str = tors.scrub_log_text(
    "Authorization: opaque_tok\nx-api-key: sk-live-1\nBearer 1234567890",
    ["auth_headers_strict", "api_key_headers", "bare_bearer_strict"],
)
assert strict_header == "Authorization: ***\nx-api-key: ***\nBearer ***"
default_secret: str = tors.scrub_secrets("plain", tors.SECRET_RULES_DEFAULT)
all_secrets: str = tors.scrub_secrets_report("plain", tors.SECRET_RULES_ALL)["text"]

# The input cap and the overflow policy are part of every scrubber's surface, the
# same closed action vocabulary `CompiledRedactor` takes.
limit_action: tors.LimitExceededAction = "redact"
capped_log: str = tors.scrub_log_text(
    "plain",
    max_input_chars=64,
    on_limit_exceeded=limit_action,
    overflow_replacement="[too long]",
)
capped_secrets: str = tors.scrub_secrets("plain", max_input_chars=64)
capped_secrets_report_text: str = tors.scrub_secrets_report("plain", max_input_chars=64)["text"]
capped_pii: str = tors.scrub_pii("plain", max_input_chars=64, on_limit_exceeded="throw")
capped_pii_report_text: str = tors.scrub_pii_report("plain", max_input_chars=64)["text"]


async def scrub_capped_with_exported_preset() -> str:
    return await tors.aio.scrub_log_text(
        "plain", "all", max_input_chars=64, on_limit_exceeded="redact"
    )


async def fold_accents_without_blocking_the_loop() -> str:
    return await tors.aio.strip_accents("café")


async def strip_html_tags_without_blocking_the_loop() -> str:
    return await tors.aio.strip_html_tags("<p>Hello</p><p>World</p>", tag_separator="\n")


assert asyncio.run(strip_html_tags_without_blocking_the_loop()) == "Hello\nWorld"


async def scrub_with_exported_preset() -> str:
    return await tors.aio.scrub_secrets("plain", tors.SECRET_RULES_DEFAULT)


async def scrub_log_text_with_preset() -> str:
    return await tors.aio.scrub_log_text("plain", "all")


valid: bool = tors.json_is_valid('{"a": 1}')
assert valid is True
invalid: bool = tors.json_is_valid("{")
assert invalid is False

decoded: bytes = tors.b64_decode("aGVsbG8=", validate=True)
assert decoded == b"hello"
urlsafe_encoded: str = tors.b64_encode_bytes(b"\xfb\xff\xbf", urlsafe=True, padding=False)
assert urlsafe_encoded == "-_-_"
urlsafe_decoded: bytes = tors.b64_decode("-_-_", urlsafe=True)
assert urlsafe_decoded == b"\xfb\xff\xbf"
unpadded_decoded: bytes = tors.b64_decode("Zg", padding=False)
assert unpadded_decoded == b"f"
strict_bits_decoded: bytes = tors.b64_decode("Zg==", strict_padding_bits=True)
assert strict_bits_decoded == b"f"


async def decodes_url_safe_without_blocking_the_loop() -> bytes:
    return await tors.aio.b64_decode(
        "-_-_", urlsafe=True, padding=False, strict_padding_bits=True
    )


assert asyncio.run(decodes_url_safe_without_blocking_the_loop()) == b"\xfb\xff\xbf"

# decode_auto's two overload shapes: the flag selects str or (str, str), and
# the omitted/false spelling must stay a plain str.
auto_text: str = tors.decode_auto(b"hello")
assert auto_text == "hello"
auto_plain: str = tors.decode_auto("hi".encode("utf-16"), errors="replace", tld=None)
assert auto_plain == "hi"
auto_pair: tuple[str, str] = tors.decode_auto(
    "hi".encode("utf-16"), return_encoding=True
)
assert auto_pair == ("hi", "UTF-16LE")


async def decode_auto_without_blocking_the_loop() -> tuple[str, str]:
    return await tors.aio.decode_auto(b"hello", return_encoding=True)


assert asyncio.run(decode_auto_without_blocking_the_loop()) == ("hello", "UTF-8")

report = tors.scrub_pii_report("email a@b.com")
redacted: dict[str, int] = report["redacted"]
span_type: str = report["spans"][0]["type"]
assert redacted == {"contact_email": 1}
assert span_type == "contact_email"
assert report["skipped"] == {}

value, actions = tors.repair_json_diagnostics(
    '{"count": "12"}',
    schema={"type": "object", "properties": {"count": {"type": "integer"}}},
)
assert value == {"count": 12}
assert actions[0]["action"] == "coerce"
assert actions[0]["from"] == "12"
assert actions[0]["to"] == 12

# The documents stubs (python/tors/documents/*.pyi) ride the same gate:
# the import above keeps pyright resolving them from the consumer side
# (pyrightconfig.json's include names the stub files themselves), and the
# calls exercise the shim's typed surface the way an integrator spells it.
sniffed: tors.documents.Format | None = tors.documents.sniff(b"%PDF-1.4\n")
assert sniffed == "pdf"

# The content-metadata pair on both spellings.
sniffed_markup: tors.documents.Format | None = tors.documents.sniff(
    b"<!DOCTYPE html><html><body>markup</body></html>"
)
assert sniffed_markup == "html"

backend: tors.documents.Backend = tors.documents.Backend.OXIDE
assert backend == "oxide"

# Backend, Format, and PageKind are StrEnums assignable to both StrEnum and str,
# with str() and f-string formatting yielding the member value.
enum_backend: StrEnum = tors.documents.Backend.OXIDE
enum_format: StrEnum = tors.documents.Format.DOCX
enum_page_kind: StrEnum = tors.documents.PageKind.TEXT
str_backend: str = tors.documents.Backend.OXIDE
str_format: str = tors.documents.Format.DOCX
str_page_kind: str = tors.documents.PageKind.TEXT
assert (str(enum_backend), f"{enum_backend}", str_backend) == ("oxide", "oxide", "oxide")
assert (str(enum_format), f"{enum_format}", str_format) == ("docx", "docx", "docx")
assert (str(enum_page_kind), f"{enum_page_kind}", str_page_kind) == ("text", "text", "text")

# Page furniture detection and exact stripping (sync and async): the frozen
# report, pattern, and line types plus the per-page lookup and strip bands.
furniture_pages: list[str] = [
    "ACME Report\nIntro alpha\nPage 1\n",
    "ACME Report\nBody bravo\nPage 2\n",
    "ACME Report\nClosing charlie\nPage 3\n",
]
furniture_report: tors.documents.PageFurniture = tors.documents.detect_page_furniture(
    furniture_pages, header_lines=3, footer_lines=3, min_pages=3, min_ratio=0.5
)
furniture_patterns: list[tors.documents.FurniturePattern] = furniture_report.patterns
furniture_lines: list[tors.documents.FurnitureLine] = furniture_report.lines
furniture_header: tors.documents.FurniturePattern = furniture_patterns[0]
furniture_band: Literal["header", "footer"] = furniture_header.band
furniture_fingerprint: Literal["exact", "numeric_template"] = furniture_header.fingerprint
furniture_slot: int = furniture_header.slot
furniture_template: str = furniture_header.template
furniture_sample: str = furniture_header.sample
furniture_pages_matched: list[int] = furniture_header.pages
furniture_coverage: float = furniture_header.coverage
furniture_parity: Literal["all", "odd", "even"] = furniture_header.parity
furniture_evidence: Literal["quorum", "run"] = furniture_header.evidence
furniture_first_line: tors.documents.FurnitureLine = furniture_report.page_lines(0)[0]
furniture_line_page: int = furniture_first_line.page_index
furniture_line_index: int = furniture_first_line.line_index
furniture_line_band: Literal["header", "footer"] = furniture_first_line.band
furniture_line_start: int = furniture_first_line.start
furniture_line_end: int = furniture_first_line.end
furniture_line_pattern: int = furniture_first_line.pattern_index
furniture_page_count: int = furniture_report.page_count
furniture_non_empty: int = furniture_report.non_empty_page_count
furniture_band_choice: Literal["both", "header", "footer"] = "both"
stripped_furniture: list[str] = furniture_report.strip(furniture_pages, band=furniture_band_choice)
assert (furniture_band, furniture_page_count, furniture_non_empty) == ("header", 3, 3)
assert len(furniture_patterns) == 2 and len(furniture_lines) == 6
assert stripped_furniture[0] == "Intro alpha\n"


async def _consume_furniture_aio() -> tors.documents.PageFurniture:
    return await tors.documents.aio.detect_page_furniture(
        furniture_pages, header_lines=3, footer_lines=3, min_pages=3, min_ratio=0.5
    )


async_furniture: tors.documents.PageFurniture = asyncio.run(_consume_furniture_aio())
assert async_furniture == furniture_report


async def _consume_furniture_strip_aio() -> list[str]:
    return await asyncio.to_thread(async_furniture.strip, furniture_pages, band="header")


assert asyncio.run(_consume_furniture_strip_aio()) == furniture_report.strip(
    furniture_pages, band="header"
)

# The HTML ingestion surface (sync and async): the same integrator spellings
# the docs show, typed through the shim's stubs. The outputs asserted here
# are this page's own, not the docs' literals — those are pinned by
# tests/test_docs_examples.py over the committed engines_page.html fixture.
# html_extract's fused answer is typed as the native HtmlExtractResult
# pyclass, so both field reads are checked.
boilerplate: tuple[str, ...] = tors.documents.HTML_BOILERPLATE_TAGS
assert "nav" in boilerplate and "footer" in boilerplate and "aside" in boilerplate

page = (
    b"<!DOCTYPE html><html><head><title>Quarterly report</title></head>"
    b"<body><nav><a href=\"/\">Home</a></nav>"
    b"<main><h1>Pump overhaul</h1><p>Spec: 42&nbsp;Nm.</p></main>"
    b"<footer><p>legal</p></footer></body></html>"
)

fmt, markdown = tors.documents.to_markdown(data=page, exclude_tags=boilerplate)
assert fmt == "html"
assert "Pump overhaul" in markdown and "Home" not in markdown

plain: str | None = tors.documents.html_title(data=page)
assert plain == "Quarterly report"

extracted: tors.documents.HtmlExtractResult = tors.documents.html_extract(
    data=page, exclude_tags=boilerplate
)
assert extracted.title == plain
assert extracted.markdown == markdown
main_extracted: tors.documents.HtmlExtractResult = tors.documents.html_extract(
    data=page, exclude_tags=boilerplate, main_content=True
)
assert main_extracted.title == plain

# The zero-DOM link surface: the native frozen result and link classes, with
# the typed link attributes and allowed-scheme resolution.
home_page_links: tors.documents.HtmlLinksResult = tors.documents.html_links(
    data=page, base_url="https://example.com/docs/"
)
home_link: tors.documents.HtmlLink = home_page_links.links[0]
home_tag: Literal["a", "area"] = home_link.tag
assert home_tag == "a"
assert home_link.text == "Home"
assert home_link.href == "/"
assert home_link.resolved_href == "https://example.com/"
assert home_link.rel is None and home_link.title is None
assert home_page_links.base_url == "https://example.com/docs/"
assert not home_page_links.entries_truncated
assert not home_page_links.text_truncated

# The macro detector and sniff's path lane: a regular file the surface opens
# through its own stat-first gate, and the in-memory spelling beside it.
with tempfile.TemporaryDirectory() as scratch:
    page_path = Path(scratch) / "page.html"
    _ = page_path.write_bytes(page)
    sniffed_path: tors.documents.Format | None = tors.documents.sniff(path=page_path)
    assert sniffed_path == sniffed_markup
    page_macros: bool = tors.documents.has_macros(page_path)
    assert page_macros is False
    in_memory_macros: bool = tors.documents.has_macros(data=page)
    assert in_memory_macros is False

# The per-page PDF markdown surface (sync and async): one string per page,
# the output `to_markdown` would join with "\n---\n\n". A one-page PDF with
# a single text line is enough to spell the typed shape.
pdf_page = (
    b"%PDF-1.4\n"
    b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
    b"3 0 obj\n<< /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >>"
    b" /MediaBox [0 0 612 792] /Contents 5 0 R >>\nendobj\n"
    b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
    b"5 0 obj\n<< /Length 39 >>\nstream\nBT /F1 12 Tf 50 700 Td (Page one) Tj ET\n"
    b"endstream\nendobj\n"
    b"xref\n0 6\n0000000000 65535 f \n0000000009 00000 n \n0000000058 00000 n \n"
    b"0000000115 00000 n \n0000000241 00000 n \n0000000311 00000 n \n"
    b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n400\n%%EOF\n"
)
page_strings: list[str] = tors.documents.pdf_page_markdown(data=pdf_page)
assert len(page_strings) == 1 and "Page one" in page_strings[0]

# Per-page PDF classification evidence (sync and async): PdfClassification.pages
# returns native PageClassification entries with typed read-only fields.
classification: tors.documents.PdfClassification = tors.documents.pdf_classify(data=pdf_page)
classified_pages: list[tors.documents.PageClassification] = classification.pages
assert len(classified_pages) == classification.page_count == 1
first_classified: tors.documents.PageClassification = classified_pages[0]
classified_idx: int = first_classified.page_index
classified_kind: str = first_classified.kind
classified_reason: Literal[
    "ok",
    "native_text_high_confidence",
    "no_text_layer_present",
    "text_layer_below_threshold",
    "glyph_mapping_missing",
    "encrypted_no_extract_permission",
    "image_table_reconstructed",
    "image_table_no_structure",
    "chart_not_transcribed",
    "ocr_requested_but_unavailable",
    "ocr_low_confidence_fallback",
    "empty",
    "unrecognized",
] = first_classified.reason
classified_chars: int = first_classified.text_char_count
classified_text_area: float = first_classified.text_area_ratio
classified_image_area: float = first_classified.image_area_ratio
classified_invisible: float = first_classified.invisible_text_ratio
classified_garbled: float = first_classified.garbled_ratio
classified_paths: int = first_classified.vector_path_count
assert classified_idx == 0
assert classified_kind == tors.documents.PageKind.TEXT
match classified_reason:
    case (
        "ok"
        | "native_text_high_confidence"
        | "no_text_layer_present"
        | "text_layer_below_threshold"
        | "glyph_mapping_missing"
        | "encrypted_no_extract_permission"
        | "image_table_reconstructed"
        | "image_table_no_structure"
        | "chart_not_transcribed"
        | "ocr_requested_but_unavailable"
        | "ocr_low_confidence_fallback"
        | "empty"
        | "unrecognized"
    ):
        pass
    case _:
        assert_never(classified_reason)
assert classified_chars > 0 and classified_text_area >= 0.0 and classified_image_area == 0.0
assert classified_invisible == 0.0 and classified_garbled == 0.0 and classified_paths >= 0
promoted: tors.documents.PdfClassification = tors.documents.pdf_classify(
    data=pdf_page, treat_invisible_text_as_scanned=True
)
assert promoted.pages == classified_pages
classified_pages_only: tors.documents.PdfClassification = tors.documents.pdf_classify(
    data=pdf_page, pages=0
)
assert classified_pages_only.page_count == classification.page_count
assert classified_pages_only.pages == classified_pages

# Every `pages=` union arm and optional keyword, on the 1-page fixture:
# (0, 1) is a half-open range selecting page 0, so every arm yields the
# same single-page list.
page_by_int: list[str] = tors.documents.pdf_page_markdown(data=pdf_page, pages=0)
page_by_list: list[str] = tors.documents.pdf_page_markdown(data=pdf_page, pages=[0])
page_by_range: list[str] = tors.documents.pdf_page_markdown(data=pdf_page, pages=(0, 1))
page_all_kwargs: list[str] = tors.documents.pdf_page_markdown(
    data=pdf_page,
    password=None,
    backend="oxide",
    max_bytes=len(pdf_page) + 1,
)
page_oxide_enum: list[str] = tors.documents.pdf_page_markdown(
    data=pdf_page, backend=tors.documents.Backend.OXIDE
)
page_none_kwargs: list[str] = tors.documents.pdf_page_markdown(
    data=pdf_page, pages=None, password=None, max_bytes=None
)
assert (
    page_by_int
    == page_by_list
    == page_by_range
    == page_all_kwargs
    == page_oxide_enum
    == page_none_kwargs
    == page_strings
)

# The per-page PDF plain-text surface (sync and async): the standalone form of
# `pdf_extract(...)[0]`, with the same `pages=` union arms.
page_texts: list[str] = tors.documents.pdf_page_text(data=pdf_page)
assert page_texts == tors.documents.pdf_extract(data=pdf_page)[0]
page_text_by_int: list[str] = tors.documents.pdf_page_text(data=pdf_page, pages=0)
page_text_by_list: list[str] = tors.documents.pdf_page_text(data=pdf_page, pages=[0])
page_text_by_range: list[str] = tors.documents.pdf_page_text(data=pdf_page, pages=(0, 1))
page_text_all_kwargs: list[str] = tors.documents.pdf_page_text(
    data=pdf_page,
    password=None,
    backend="oxide",
    max_bytes=len(pdf_page) + 1,
)
page_text_oxide_enum: list[str] = tors.documents.pdf_page_text(
    data=pdf_page, backend=tors.documents.Backend.OXIDE
)
page_text_none_kwargs: list[str] = tors.documents.pdf_page_text(
    data=pdf_page, pages=None, password=None, max_bytes=None
)
assert (
    page_text_by_int
    == page_text_by_list
    == page_text_by_range
    == page_text_all_kwargs
    == page_text_oxide_enum
    == page_text_none_kwargs
    == page_texts
)

# The pre-extraction page ceiling on all three extractors: the 1-page fixture
# fits a budget of 1, so the budgeted answers equal the unbudgeted ones.
extracted_budgeted: tuple[list[str], str] = tors.documents.pdf_extract(
    data=pdf_page, max_pages=1
)
assert extracted_budgeted == tors.documents.pdf_extract(data=pdf_page)
page_markdown_budgeted: list[str] = tors.documents.pdf_page_markdown(
    data=pdf_page, pages=0, max_pages=1
)
assert page_markdown_budgeted == page_strings
page_text_budgeted: list[str] = tors.documents.pdf_page_text(
    data=pdf_page, max_pages=1
)
assert page_text_budgeted == page_texts

# The plain-text reading-order option: `"raw"` is the default and the legacy
# answer, `"visual"` reads the page's detected text flows one at a time, and
# `"paragraphs"` adds canonical paragraph breaks on top of that order.
extracted_raw: tuple[list[str], str] = tors.documents.pdf_extract(
    data=pdf_page, layout="raw"
)
extracted_visual: tuple[list[str], str] = tors.documents.pdf_extract(
    data=pdf_page, layout="visual"
)
assert extracted_raw[1] == extracted_visual[1]
page_text_visual: list[str] = tors.documents.pdf_page_text(data=pdf_page, layout="visual")
assert page_text_visual == extracted_visual[0]
extracted_paragraphs: tuple[list[str], str] = tors.documents.pdf_extract(
    data=pdf_page, layout="paragraphs"
)
assert extracted_paragraphs[1] == extracted_raw[1]
page_text_paragraphs: list[str] = tors.documents.pdf_page_text(
    data=pdf_page, layout="paragraphs"
)
assert page_text_paragraphs == extracted_paragraphs[0]

# The column evidence those reading orders come from, on both types that
# carry it: `PageClassification.columns` and `PageLayout.columns`.
classified_columns: tors.documents.ColumnLayout | None = first_classified.columns
if classified_columns is not None:
    classified_column_count: int = classified_columns.column_count
    classified_gutter: tuple[float, float] | None = classified_columns.gutter
    classified_left_rows: int = classified_columns.left_line_count
    classified_right_rows: int = classified_columns.right_line_count
    classified_overlap: float | None = classified_columns.vertical_overlap_ratio
    classified_crossing: float | None = classified_columns.crossing_ratio
    assert classified_column_count in (1, 2)
    assert classified_left_rows >= 0 and classified_right_rows >= 0
    assert (classified_gutter is None) == (classified_column_count == 1)
    assert (classified_overlap is None) == (classified_column_count == 1)
    assert (classified_crossing is None) == (classified_column_count == 1)
lay_out: list[tors.documents.PageLayout] = tors.documents.page_layout(data=pdf_page)
layout_columns: tors.documents.ColumnLayout | None = lay_out[0].columns
visual_order: list[int] | None = lay_out[0].visual_order
if visual_order is not None:
    assert sorted(visual_order) == list(range(len(lay_out[0].spans)))
assert (layout_columns is None) == (visual_order is None)

# The pre-inspection page ceiling on the page-inspection surfaces and the
# annotation link walk: the one-page fixture fits a budget of 1, so every
# budgeted answer equals its unbudgeted one, sync and async.
classified_budgeted: tors.documents.PdfClassification = tors.documents.pdf_classify(
    data=pdf_page, pages=0, max_pages=1
)
assert classified_budgeted.pages == classified_pages_only.pages
layout_budgeted: list[tors.documents.PageLayout] = tors.documents.page_layout(
    data=pdf_page, pages=0, max_pages=1
)
assert layout_budgeted == lay_out
geometry_budgeted: list[tors.documents.PageGeometry | None] = (
    tors.documents.page_geometry(data=pdf_page, max_pages=1)
)
assert geometry_budgeted == tors.documents.page_geometry(data=pdf_page)
links_budgeted: list[list[str]] = tors.documents.pdf_link_uris(data=pdf_page, max_pages=1)
assert links_budgeted == tors.documents.pdf_link_uris(data=pdf_page)
outlines: list[tors.documents.PdfOutlineItem] = tors.documents.pdf_outlines(data=pdf_page)
outlines_budgeted: list[tors.documents.PdfOutlineItem] = tors.documents.pdf_outlines(
    data=pdf_page, max_pages=1
)
assert outlines_budgeted == outlines
assert all(0 <= item.level for item in outlines)
form_fields: list[tors.documents.PdfFormField] = tors.documents.pdf_form_fields(data=pdf_page)
form_fields_budgeted: list[tors.documents.PdfFormField] = tors.documents.pdf_form_fields(
    data=pdf_page, max_pages=1
)
assert form_fields_budgeted == form_fields
for field in form_fields:
    field_name: str | None = field.name
    field_tooltip: str | None = field.tooltip
    field_options: list[tuple[str, str]] = field.options
    field_widgets: list[tors.documents.PdfFormWidget] = field.widgets
    field_flags: int = field.flags
    field_read_only: bool = field.read_only
    field_required: bool = field.required
    field_page_index: int | None = field.page_index
    field_bbox: tuple[float, float, float, float] | None = field.bbox
    field_value: str | bool | list[str] | None = field.value
    assert field_read_only == (field_flags & 1 != 0)
    assert field_required == (field_flags & 2 != 0)
    assert field_options == [] or len(field_options) >= 1
    assert field_name is None or isinstance(field_name, str)
    assert field_tooltip is None or isinstance(field_tooltip, str)
    assert field_page_index is None or field_page_index >= 0
    assert field_bbox is None or len(field_bbox) == 4
    assert isinstance(field_widgets, list)
    assert isinstance(field_value, (str, bool, list)) or field_value is None
    for widget in field_widgets:
        widget_page: int | None = widget.page_index
        widget_box: tuple[float, float, float, float] | None = widget.bbox
        widget_state: str | None = widget.appearance_state
        widget_on_state: str | None = widget.on_state
        assert widget_page is None or widget_page >= 0
        assert widget_box is None or len(widget_box) == 4
        assert widget_state is None or isinstance(widget_state, str)
        assert widget_on_state is None or isinstance(widget_on_state, str)
    match field.field_type:
        case "text":
            pass
        case "checkbox":
            pass
        case "radio":
            pass
        case "push_button":
            pass
        case "combo_box":
            pass
        case "list_box":
            pass
        case "signature":
            pass
        case "unknown":
            pass
        case _ as unreachable:
            assert_never(unreachable)

# The word-shape evidence: four optional ratios on every page.
classified_fragmented: float | None = first_classified.fragmented_word_ratio
classified_repeated: float | None = first_classified.consecutive_repeat_ratio
classified_mean_length: float | None = first_classified.mean_word_length
classified_run_together: float | None = first_classified.run_together_ratio
assert classified_fragmented is None or 0.0 <= classified_fragmented <= 1.0
assert classified_repeated is None or 0.0 <= classified_repeated <= 1.0
assert classified_run_together is None or 0.0 <= classified_run_together <= 1.0
assert classified_mean_length is None or classified_mean_length >= 0.0

# The reusable handle (sync and async): one open, the cached count and security
# snapshot, and the fifteen engine-backed reads typed through the same stubs.
with tors.documents.PdfDocument.open(data=pdf_page) as handle:
    handle_count: int = handle.page_count
    handle_closed: bool = handle.closed
    handle_security: tors.documents.PdfSecurity = handle.security()
    handle_texts: list[str] = handle.page_text(pages=0, layout="visual", max_pages=1)
    handle_markdown: str = handle.to_markdown(pages=0)
    handle_layout: list[tors.documents.PageLayout] = handle.page_layout(pages=0, max_pages=1)
    handle_geometry: list[tors.documents.PageGeometry | None] = handle.page_geometry(max_pages=1)
    handle_links: list[list[str]] = handle.link_uris(max_pages=1)
    handle_outlines: list[tors.documents.PdfOutlineItem] = handle.outlines(max_pages=1)
    handle_form_fields: list[tors.documents.PdfFormField] = handle.form_fields(max_pages=1)
    handle_images: list[tors.documents.PageImagesData] = handle.page_images(
        pages=0, decode="container"
    )
    assert handle_count == 1 and handle_closed is False
    assert handle_texts == page_text_visual
    assert handle_layout == lay_out
    assert handle_geometry == geometry_budgeted
    assert handle_links == links_budgeted
    assert handle_outlines == outlines_budgeted
    assert handle_form_fields == form_fields_budgeted
    assert len(handle_images) == 1
    assert handle_security.encrypted is False
    assert isinstance(handle_markdown, str)


async def _consume_handle_aio() -> None:
    async with tors.documents.aio.open_pdf(data=pdf_page) as handle:
        count: int = handle.page_count
        security: tors.documents.PdfSecurity = await handle.security()
        texts: list[str] = await handle.page_text(pages=0)
        handle_links: list[list[str]] = await handle.link_uris(max_pages=1)
        handle_outlines: list[tors.documents.PdfOutlineItem] = await handle.outlines(
            max_pages=1
        )
        handle_form_fields: list[tors.documents.PdfFormField] = await handle.form_fields(
            max_pages=1
        )
        images: list[tors.documents.PageImagesData] = await handle.page_images(
            pages=0, decode="container"
        )
        assert count == 1 and texts == page_texts and len(images) == 1
        assert handle_links == links_budgeted
        assert handle_outlines == outlines_budgeted
        assert handle_form_fields == form_fields_budgeted
        assert security.encrypted is False
    assert handle.closed is True


asyncio.run(_consume_handle_aio())

# The structure surface's xlsx cell-text knobs and markers, typed through
# the shim's stubs: the per-cell cap rides the call and the flags narrow
# through the same isinstance one-of. This call's own payload is html, so
# the xlsx branch is the compile-time check.
structure: tors.documents.DocumentStructure = tors.documents.document_structure(
    data=page, max_cell_chars=None
)
structure_payload = structure.payload
if isinstance(structure_payload, tors.documents.XlsxStructure):
    unreadable_parts: list[str] = structure_payload.unreadable_parts
    assert unreadable_parts == []
    assert structure_payload.text_truncated
    assert not structure_payload.number_format_omitted
    tabs: list[tors.documents.XlsxTab] = structure_payload.tabs
    for tab in tabs:
        tab_name: str = tab.name
        tab_kind: str = tab.kind
        assert tab_name and tab_kind in {
            "worksheet",
            "macro",
            "chart",
            "dialog",
            "unreadable",
            "unknown",
        }
    for defined_name in structure_payload.defined_names:
        assert not defined_name.text_truncated
    for sheet in structure_payload.sheets:
        dropped: int = sheet.formulas_dropped
        comments_cut: bool = sheet.comments_truncated
        sheet_damage: str | None = sheet.damage
        assert dropped == 0 and not comments_cut and sheet_damage is None
        for link in sheet.hyperlinks:
            assert not link.text_truncated
        for comment in sheet.comments:
            assert not comment.text_truncated
        for cell in sheet.cells:
            serial: float | None = cell.raw_serial
            format_id: int | None = cell.number_format_id
            format_code: str | None = cell.number_format
            assert serial is None and format_id is None and format_code is None
            assert cell.value_truncated
            assert not cell.formula_truncated
elif isinstance(structure_payload, tors.documents.PptxStructure):
    pptx_payload: tors.documents.PptxStructure = structure_payload
    pptx_slides: list[tors.documents.PptxSlide] = pptx_payload.slides
    assert pptx_slides == [] and not pptx_payload.has_macros
    assert pptx_payload.unreadable_parts == []
    assert not pptx_payload.entries_truncated and not pptx_payload.text_truncated
    for slide in pptx_slides:
        slide_index: int = slide.index
        slide_name: str | None = slide.name
        slide_hidden: bool = slide.hidden
        slide_damage: str | None = slide.damage
        assert slide_index >= 0 and slide_hidden is False and slide_damage is None
        assert slide_name is None or isinstance(slide_name, str)
        for shape in slide.shapes:
            shape_kind: str = shape.kind
            assert shape_kind in {
                "shape",
                "picture",
                "group",
                "table",
                "graphic",
                "connector",
                "ole_object",
            }
            shape_parent: int | None = shape.parent
            assert shape_parent is None or shape_parent < shape.index
            for paragraph in shape.paragraphs:
                paragraph_kind: str = paragraph.kind
                assert paragraph_kind in {"paragraph", "list_item"}
                assert paragraph.list_format in {None, "char", "auto_num", "picture"}
                for run_link in paragraph.links:
                    assert run_link.href is None or isinstance(run_link.href, str)
            if shape.table is not None:
                pptx_table: tors.documents.PptxTable = shape.table
                assert pptx_table.rows >= 0 and pptx_table.cols >= 0
                for pptx_cell in pptx_table.cells:
                    cell_text: str = pptx_cell.text
                    assert pptx_cell.row_span >= 1 and pptx_cell.col_span >= 1
                    assert cell_text == "" or isinstance(cell_text, str)
                    for cell_link in pptx_cell.links:
                        assert cell_link.anchor is None or isinstance(cell_link.anchor, str)
            if shape.image is not None:
                pptx_image: tors.documents.PptxImage = shape.image
                image_ext: str | None = pptx_image.file_ext
                assert image_ext is None or isinstance(image_ext, str)
            if shape.link is not None:
                shape_link: tors.documents.PptxLink = shape.link
                assert shape_link.tooltip is None or isinstance(shape_link.tooltip, str)
        for slide_comment in slide.comments:
            pptx_comment: tors.documents.PptxComment = slide_comment
            assert pptx_comment.author is None or isinstance(pptx_comment.author, str)
        for note in slide.notes:
            note_text: str = note.text
            assert isinstance(note_text, str)
elif isinstance(structure_payload, tors.documents.OdtStructure):
    odt_payload: tors.documents.OdtStructure = structure_payload
    odt_blocks: list[tors.documents.OdfBlock] = odt_payload.blocks
    assert odt_blocks == []
    assert odt_payload.footnotes == []
    assert odt_payload.endnotes == []
    assert odt_payload.comments == []
    assert odt_payload.unreadable_parts == []
    assert not odt_payload.entries_truncated and not odt_payload.text_truncated
    for odf_block in odt_blocks:
        block_kind: str = odf_block.kind
        assert block_kind in {
            "heading",
            "paragraph",
            "list",
            "list_item",
            "table",
            "frame",
            "group",
        }
        block_level: int | None = odf_block.level
        assert block_level is None or block_level >= 0
        assert odf_block.style_name is None or isinstance(odf_block.style_name, str)
        for odf_link in odf_block.links:
            assert odf_link.href is None or isinstance(odf_link.href, str)
            assert odf_link.title is None or isinstance(odf_link.title, str)
        for odf_image in odf_block.images:
            assert odf_image.name is None or isinstance(odf_image.name, str)
        if odf_block.table is not None:
            odf_table: tors.documents.OdfTable = odf_block.table
            assert odf_table.rows >= 0 and odf_table.cols >= 0
            for odf_cell in odf_table.cells:
                odf_cell_text: str = odf_cell.text
                assert len(odf_cell_text) >= 0
                odf_value: bool | float | str | None = odf_cell.value
                assert odf_value is None or isinstance(odf_value, (bool, float, str))
                assert odf_cell.row_span >= 1 and odf_cell.col_span >= 1
elif isinstance(structure_payload, tors.documents.OdsStructure):
    ods_payload: tors.documents.OdsStructure = structure_payload
    ods_sheets: list[tors.documents.OdfTable] = ods_payload.sheets
    assert ods_sheets == []
    assert ods_payload.unreadable_parts == []
    assert not ods_payload.entries_truncated and not ods_payload.text_truncated
    for odf_sheet in ods_sheets:
        assert odf_sheet.header_rows >= 0
        for odf_cell in odf_sheet.cells:
            assert odf_cell.covered is False
            assert odf_cell.formula_truncated is False
elif isinstance(structure_payload, tors.documents.OdpStructure):
    odp_payload: tors.documents.OdpStructure = structure_payload
    odp_slides: list[tors.documents.OdpSlide] = odp_payload.slides
    assert odp_slides == []
    assert odp_payload.unreadable_parts == []
    assert not odp_payload.entries_truncated and not odp_payload.text_truncated
    for odp_slide in odp_slides:
        assert odp_slide.index >= 0
        assert odp_slide.name is None or isinstance(odp_slide.name, str)
        for slide_block in odp_slide.blocks:
            assert slide_block.kind in {
                "heading",
                "paragraph",
                "list",
                "list_item",
                "table",
                "frame",
                "group",
            }
        for note_block in odp_slide.notes:
            assert isinstance(note_block.text, str)
        for comment_block in odp_slide.comments:
            assert isinstance(comment_block.text, str)
elif isinstance(structure_payload, tors.documents.VttStructure):
    vtt_structure_payload: tors.documents.VttStructure = structure_payload
    vtt_structure_cues: list[tors.documents.VttCue] = vtt_structure_payload.cues
    assert vtt_structure_payload.header is None or isinstance(vtt_structure_payload.header, str)
    for transcript_cue in vtt_structure_cues:
        assert isinstance(transcript_cue, tors.documents.VttCue)
        assert transcript_cue.speaker is None or isinstance(transcript_cue.speaker, str)
else:
    assert isinstance(structure_payload, tors.documents.HtmlStructure)

# document_images: sync and async calls, every property, and the closed
# Literal format set.
images_result: tors.documents.DocumentImagesResult = tors.documents.document_images(
    data=page,
    include_bytes=True,
    max_bytes=None,
    max_images=16,
    max_image_bytes=1024,
    max_total_bytes=4096,
)
images_without_bytes: tors.documents.DocumentImagesResult = (
    tors.documents.document_images(
        path=None, data=page, format="html", include_bytes=False
    )
)
images_format: Literal["docx", "xlsx", "pptx", "html"] = images_result.format
images_entries: list[tors.documents.DocumentImage] = images_result.images
images_truncated: bool = images_result.entries_truncated
images_bytes_truncated: bool = images_result.bytes_truncated
images_text_truncated: bool = images_result.text_truncated
images_skipped: int = images_result.skipped_oversized
images_unreadable: list[str] = images_result.unreadable_parts
for image in images_entries:
    image_index: int = image.index
    image_media_type: str = image.media_type
    image_format: str | None = image.format
    image_width: int | None = image.width_px
    image_height: int | None = image.height_px
    image_dpi: int | None = image.dpi
    image_size: int = image.size_bytes
    image_sha256: str = image.sha256
    image_source_path: str | None = image.source_path
    image_location: str | None = image.location
    image_section: int = image.section
    image_section_label: str | None = image.section_label
    image_heading: str | None = image.heading
    image_alt_text: str | None = image.alt_text
    image_caption: str | None = image.caption
    image_data: bytes | None = image.data
    assert image_index >= 0 and image_size >= 0 and image_section >= 0
    assert image_media_type and len(image_sha256) == 64
    assert image_format is None or isinstance(image_format, str)
    assert image_width is None or image_width > 0
    assert image_height is None or image_height > 0
    assert image_dpi is None or image_dpi > 0
    assert image_source_path is None or isinstance(image_source_path, str)
    assert image_location is None or isinstance(image_location, str)
    assert image_section_label is None or isinstance(image_section_label, str)
    assert image_heading is None or isinstance(image_heading, str)
    assert image_alt_text is None or isinstance(image_alt_text, str)
    assert image_caption is None or isinstance(image_caption, str)
    assert image_data is None or isinstance(image_data, bytes)
assert not images_truncated and not images_bytes_truncated and not images_text_truncated
assert images_skipped >= 0 and images_unreadable == []
match images_format:
    case "docx" | "xlsx" | "pptx" | "html":
        pass
    case _:
        assert_never(images_format)
assert images_without_bytes.format == images_format


async def _consume_document_images_aio() -> tors.documents.DocumentImagesResult:
    return await tors.documents.aio.document_images(
        data=page, include_bytes=False, max_images=1
    )


aio_images = asyncio.run(_consume_document_images_aio())
assert aio_images.format == images_format


async def _consume_aio() -> None:
    aio_fmt, aio_markdown = await tors.documents.aio.to_markdown(
        data=page, exclude_tags=boilerplate
    )
    assert aio_fmt == fmt and aio_markdown == markdown

    aio_extracted: tors.documents.HtmlExtractResult = await tors.documents.aio.html_extract(
        data=page, exclude_tags=boilerplate
    )
    assert aio_extracted.title == await tors.documents.aio.html_title(data=page) == plain
    assert aio_extracted == extracted
    aio_main_extracted: tors.documents.HtmlExtractResult = (
        await tors.documents.aio.html_extract(
            data=page, exclude_tags=boilerplate, main_content=True
        )
    )
    assert aio_main_extracted.title == plain

    aio_links: tors.documents.HtmlLinksResult = await tors.documents.aio.html_links(
        data=page, base_url="https://example.com/docs/"
    )
    assert aio_links == home_page_links

    aio_sniffed: tors.documents.Format | None = await tors.documents.aio.sniff(data=page)
    assert aio_sniffed == sniffed_path
    aio_macros: bool = await tors.documents.aio.has_macros(data=page)
    assert aio_macros is False

    aio_page_strings: list[str] = await tors.documents.aio.pdf_page_markdown(data=pdf_page)
    assert aio_page_strings == page_strings

    aio_classification: tors.documents.PdfClassification = await tors.documents.aio.pdf_classify(
        data=pdf_page
    )
    aio_classified_pages: list[tors.documents.PageClassification] = aio_classification.pages
    assert aio_classified_pages == classified_pages

    # The remaining `pages=` arms and optional keywords, mirroring the sync
    # consumer above.
    aio_pages_by_int: list[str] = await tors.documents.aio.pdf_page_markdown(
        data=pdf_page, pages=0
    )
    aio_pages_by_list: list[str] = await tors.documents.aio.pdf_page_markdown(
        data=pdf_page, pages=[0]
    )
    aio_pages_by_range: list[str] = await tors.documents.aio.pdf_page_markdown(
        data=pdf_page,
        pages=(0, 1),
        password=None,
        backend="oxide",
        max_bytes=len(pdf_page) + 1,
    )
    aio_pages_none_kwargs: list[str] = await tors.documents.aio.pdf_page_markdown(
        data=pdf_page,
        pages=None,
        password=None,
        backend=tors.documents.Backend.OXIDE,
        max_bytes=None,
    )
    assert (
        aio_pages_by_int
        == aio_pages_by_list
        == aio_pages_by_range
        == aio_pages_none_kwargs
        == page_strings
    )

    aio_page_texts: list[str] = await tors.documents.aio.pdf_page_text(data=pdf_page)
    assert aio_page_texts == page_texts
    aio_page_text_by_int: list[str] = await tors.documents.aio.pdf_page_text(
        data=pdf_page, pages=0
    )
    aio_page_text_by_list: list[str] = await tors.documents.aio.pdf_page_text(
        data=pdf_page, pages=[0]
    )
    aio_page_text_by_range: list[str] = await tors.documents.aio.pdf_page_text(
        data=pdf_page,
        pages=(0, 1),
        password=None,
        backend="oxide",
        max_bytes=len(pdf_page) + 1,
    )
    aio_page_text_none_kwargs: list[str] = await tors.documents.aio.pdf_page_text(
        data=pdf_page,
        pages=None,
        password=None,
        backend=tors.documents.Backend.OXIDE,
        max_bytes=None,
    )
    assert (
        aio_page_text_by_int
        == aio_page_text_by_list
        == aio_page_text_by_range
        == aio_page_text_none_kwargs
        == page_texts
    )

    # The reading-order option and the invisible-text flag ride the aio twins
    # with the same types as their sync spellings.
    aio_extracted_visual: tuple[list[str], str] = await tors.documents.aio.pdf_extract(
        data=pdf_page, layout="visual"
    )
    assert aio_extracted_visual[1] == extracted_visual[1]
    aio_page_text_visual: list[str] = await tors.documents.aio.pdf_page_text(
        data=pdf_page, layout="visual"
    )
    assert aio_page_text_visual == extracted_visual[0]
    aio_extracted_paragraphs: tuple[list[str], str] = await tors.documents.aio.pdf_extract(
        data=pdf_page, layout="paragraphs"
    )
    assert aio_extracted_paragraphs == extracted_paragraphs
    aio_page_text_paragraphs: list[str] = await tors.documents.aio.pdf_page_text(
        data=pdf_page, layout="paragraphs"
    )
    assert aio_page_text_paragraphs == extracted_paragraphs[0]
    aio_promoted: tors.documents.PdfClassification = await tors.documents.aio.pdf_classify(
        data=pdf_page, treat_invisible_text_as_scanned=True
    )
    aio_promoted_pages: list[tors.documents.PageClassification] = aio_promoted.pages
    assert aio_promoted_pages == classified_pages

    # The `pages=` selection and the `max_pages=` ceiling ride the aio twins
    # with the same types as their sync spellings.
    aio_classified_pages_only: tors.documents.PdfClassification = (
        await tors.documents.aio.pdf_classify(data=pdf_page, pages=0)
    )
    assert aio_classified_pages_only.pages == classified_pages
    aio_extracted_budgeted: tuple[list[str], str] = await tors.documents.aio.pdf_extract(
        data=pdf_page, max_pages=1
    )
    assert aio_extracted_budgeted == extracted_budgeted
    aio_page_markdown_budgeted: list[str] = await tors.documents.aio.pdf_page_markdown(
        data=pdf_page, pages=0, max_pages=1
    )
    assert aio_page_markdown_budgeted == page_strings
    aio_page_text_budgeted: list[str] = await tors.documents.aio.pdf_page_text(
        data=pdf_page, layout="visual", max_pages=1
    )
    assert aio_page_text_budgeted == extracted_visual[0]

    # The page-inspection surfaces and the annotation link walk carry the same
    # ceiling through the aio twins.
    aio_classified_budgeted: tors.documents.PdfClassification = (
        await tors.documents.aio.pdf_classify(data=pdf_page, pages=0, max_pages=1)
    )
    assert aio_classified_budgeted.pages == classified_pages_only.pages
    aio_layout_budgeted: list[tors.documents.PageLayout] = (
        await tors.documents.aio.page_layout(data=pdf_page, pages=0, max_pages=1)
    )
    assert aio_layout_budgeted == lay_out
    aio_geometry_budgeted: list[tors.documents.PageGeometry | None] = (
        await tors.documents.aio.page_geometry(data=pdf_page, max_pages=1)
    )
    assert aio_geometry_budgeted == geometry_budgeted
    aio_links_budgeted: list[list[str]] = await tors.documents.aio.pdf_link_uris(
        data=pdf_page, max_pages=1
    )
    assert aio_links_budgeted == links_budgeted
    aio_outlines_budgeted: list[tors.documents.PdfOutlineItem] = (
        await tors.documents.aio.pdf_outlines(data=pdf_page, max_pages=1)
    )
    assert aio_outlines_budgeted == outlines_budgeted
    aio_form_fields_budgeted: list[tors.documents.PdfFormField] = (
        await tors.documents.aio.pdf_form_fields(data=pdf_page, max_pages=1)
    )
    assert aio_form_fields_budgeted == form_fields_budgeted

asyncio.run(_consume_aio())

# The .msg structure payload: `Format.MSG` resolves and `isinstance` narrows the
# one-of payload to the msg surface, whose addresses and attachments are typed
# classes of their own.
msg_format: tors.documents.Format = tors.documents.Format.MSG
assert msg_format == "msg"
msg_bytes: bytes = (
    Path(__file__).resolve().parent.parent / "fuzz/seeds/documents_msg/structure-message.msg"
).read_bytes()
msg_report: tors.documents.DocumentStructure = tors.documents.document_structure(
    data=msg_bytes, format=msg_format
)
msg_payload: (
    tors.documents.DocxStructure
    | tors.documents.XlsxStructure
    | tors.documents.PptxStructure
    | tors.documents.OdtStructure
    | tors.documents.OdsStructure
    | tors.documents.OdpStructure
    | tors.documents.HtmlStructure
    | tors.documents.MsgStructure
    | tors.documents.VttStructure
) = msg_report.payload
assert isinstance(msg_payload, tors.documents.MsgStructure)
sender: tors.documents.MsgPerson | None = msg_payload.sender
recipient_lists: list[list[tors.documents.MsgPerson]] = [
    msg_payload.to,
    msg_payload.cc,
    msg_payload.bcc,
]
attachment: tors.documents.MsgAttachment
for attachment in msg_payload.attachments:
    attachment_size: int | None = attachment.size_bytes
    assert attachment_size is None or attachment_size >= 0
    assert attachment.method in {"by_value", "embedded_msg", "reference", "ole", "other"}
assert msg_payload.body_format in {"html", "rtf", "plain", "none"}
assert sender is None or sender.address_type is None or isinstance(sender.address_type, str)
for group in recipient_lists:
    assert all(isinstance(person, tors.documents.MsgPerson) for person in group)

# The WebVTT/SRT transcript surface: both wire formats resolve through Format
# and narrow the one-of structure payload to VttStructure/VttCue.
vtt_format: tors.documents.Format = tors.documents.Format.VTT
assert vtt_format == "vtt"
vtt_bytes = (
    b"WEBVTT\nKind: captions\n\nNOTE\nsummary\n\n"
    b"00:00:01.000 --> 00:00:02.000\n<v Alice>Hello</v>\n"
)
assert tors.documents.sniff(data=vtt_bytes) is vtt_format
vtt_report: tors.documents.DocumentStructure = tors.documents.document_structure(
    data=vtt_bytes
)
assert vtt_report.format == "vtt"
vtt_payload = vtt_report.payload
if not isinstance(vtt_payload, tors.documents.VttStructure):
    raise AssertionError("a vtt report must carry a VttStructure payload")
vtt_header: str | None = vtt_payload.header
assert vtt_header == "Kind: captions"
vtt_notes: list[str] = vtt_payload.notes
assert vtt_notes == ["summary"]
vtt_diagnostics: list[str] = vtt_payload.unreadable_parts
assert vtt_diagnostics == []
assert not vtt_payload.entries_truncated and not vtt_payload.text_truncated
vtt_cues: list[tors.documents.VttCue] = vtt_payload.cues
assert len(vtt_cues) == 1
vtt_cue: tors.documents.VttCue = vtt_cues[0]
assert vtt_cue.index == 0 and vtt_cue.cue_id is None
assert vtt_cue.start_ms == 1000 and vtt_cue.end_ms == 2000
vtt_speakers: list[str] = vtt_cue.speakers
assert vtt_speakers == ["Alice"] and vtt_cue.speaker == "Alice"
assert vtt_cue.text == "Hello"
resolved_vtt, vtt_markdown = tors.documents.to_markdown(data=vtt_bytes)
assert resolved_vtt is tors.documents.Format.VTT
assert vtt_markdown == "**Alice:** Hello"
resolved_text_vtt, vtt_plain = tors.documents.to_text(data=vtt_bytes)
assert resolved_text_vtt is tors.documents.Format.VTT and vtt_plain == "Alice: Hello"
srt_format: tors.documents.Format = tors.documents.Format.SRT
assert srt_format == "srt"
srt_bytes = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n"
assert tors.documents.sniff(data=srt_bytes) is srt_format
srt_payload = tors.documents.document_structure(data=srt_bytes).payload
assert isinstance(srt_payload, tors.documents.VttStructure)
assert tors.documents.page_geometry(data=vtt_bytes) == [None]
assert tors.documents.has_macros(data=vtt_bytes) is False


async def _consume_transcript_aio() -> tors.documents.DocumentStructure:
    return await tors.documents.aio.document_structure(data=vtt_bytes)


aio_vtt_report = asyncio.run(_consume_transcript_aio())
assert isinstance(aio_vtt_report.payload, tors.documents.VttStructure)

# The compiled-redaction surface: the direct mapping schema, the typed
# builders that produce it, and every scan method's typed answer. The
# builder output IS the mapping the constructor takes, so an integrator can
# mix literal dicts and builders in one rule sequence.
redactor: tors.CompiledRedactor = tors.CompiledRedactor(
    [
        tors.Rule.prefix(
            "hold_token",
            ["sk-", "pk-", "rk-"],
            min_tail=7,
            tail_charset="token_dot",
            replace=tors.Replace.literal("***"),
        ),
        tors.Rule.context(
            "dob",
            ["dob"],
            [tors.Seg.run({"chars": "0123456789/-"}, min=8, max=10)],
            validator="calendar_date",
            replace=tors.Replace.mask_capture(),
        ),
        tors.Rule.kv("password", ["password"], label="credential"),
        tors.Rule.literals(
            "known_secret",
            ["cg-secret-one", "cg-secret-two"],
            case_insensitive=True,
            left_boundary="token",
            validator="has_digit",
            allow_exact=["public-secret-1"],
            allow_case_insensitive=True,
            label="known",
            priority=1,
            replace=tors.Replace.literal("[known]"),
        ),
        tors.Rule.builtin("pem", "secret:pem_key_truncated", stage=1),
        tors.Rule.segment(
            "fs_path",
            [tors.Seg.literal("/"), tors.Seg.delimited("/", "path_seg")],
            left_boundary={"exclude": {"chars": ":/"}},
            right_boundary="none",
        ),
    ],
    default_replace="[redacted]",
    salt="consumer",
    max_spans=1_000,
)
scrubbed_text: str = redactor.scrub("account=sk-12345678")
assert scrubbed_text == "account=***"
fires: bool = redactor.contains("sk-12345678")
assert fires is True
labels: list[str] = redactor.matched_labels("account=sk-12345678&password=hunter2")
assert labels == ["credential", "hold_token"]
redactor_spans: list[tors.RedactorSpan] = redactor.find_spans("box:id:4111111111111111")
assert redactor_spans == []
raw_spans: list[tors.RedactorSpan] = redactor.find_spans(
    "sk-12345678", resolve_overlaps=False
)
assert len(raw_spans) == 1
redactor_report: tors.RedactorReport = redactor.scrub_report("account=sk-12345678")
assert redactor_report["counts"] == {"hold_token": 1}

# The opt-in log lanes are `log:` builtins: the same span scanners the named
# rules run, staged beside a consumer's own rules.
log_worker: tors.CompiledRedactor = tors.CompiledRedactor(
    [
        tors.Rule.builtin("userinfo_full", "log:uri_userinfo_full"),
        tors.Rule.builtin("bearer", "log:bare_bearer"),
    ]
)
log_worker_text: str = log_worker.scrub(
    "connect postgres://worker@db.internal:5432/prod with Bearer status-secret"
)
assert log_worker_text == (
    "connect postgres://***@db.internal:5432/prod with Bearer ***"
)

# The namespace presets are `builtin` spellings like any rule name: each
# selects a whole family as ONE rule, so it counts once against the 256-rule
# budget and reports every match under the caller's own name.
presets: tors.CompiledRedactor = tors.CompiledRedactor(
    [
        tors.Rule.builtin("log", "log:all"),
        tors.Rule.builtin("secrets", "secret:default"),
        tors.Rule.builtin("pii", "pii:structured"),
    ]
)
presets_text: str = presets.scrub("Bearer status-secret card 4111111111111111")
assert presets_text == "Bearer *** card ***"
presets_report: tors.RedactorReport = presets.scrub_report(
    "Bearer status-secret card 4111111111111111"
)
assert {span["rule"] for span in presets_report["spans"]} == {"log", "pii"}
report_span: tors.RedactorSpan = redactor_report["spans"][0]
assert (report_span["rule"], report_span["label"]) == ("hold_token", "hold_token")
folded_scrub: str = redactor.scrub_folded(
    "sk-123\u200b45678", mode="ascii_printable", max_chars=None
)
assert folded_scrub == "***"
folded_fires: bool = redactor.contains_folded(
    "sk-123\u200b45678", mode="ascii_printable", max_chars=None
)
assert folded_fires is True
folded_labels: list[str] = redactor.matched_labels_folded(
    "sk-123\u200b45678", mode="ascii_printable", fold_fullstop=None, max_chars=None
)
assert folded_labels == ["hold_token"]
di_mode: tors.FoldMode = "nfkc_default_ignorable"
di_folded: tors.FoldedText = tors.fold_with_offsets("sk-\u206312345678\n", mode=di_mode)
assert di_folded.text == "sk-12345678\n"
assert redactor.scrub_folded("sk-\u206312345678", mode=di_mode) == "***"
assert redactor.contains_folded("sk-\u206312345678", mode=di_mode) is True
search_mode: tors.FoldWithOffsetsMode = "compact_alnum"
search_folded: tors.FoldedText = tors.fold_with_offsets(
    "Stra\u00dfe! 12",
    search_mode,
    casefold=True,
    collapse_whitespace=False,
    fold_typographic=False,
)
assert search_folded.text == "strasse12"
search_ends: list[int] | None = search_folded.origin_ends
assert search_ends is None
collapsed_folded: tors.FoldedText = tors.fold_with_offsets(
    "a  b", mode="minimal", collapse_whitespace=True
)
collapsed_ends: list[int] | None = collapsed_folded.origin_ends
assert collapsed_ends == [1, 3, 4]
folded_spans: list[tors.RedactorSpan] = redactor.find_spans_folded(
    "sk-123\u200b45678", mode="ascii_printable", fold_fullstop=None, max_chars=None
)
assert [span["rule"] for span in folded_spans] == ["hold_token"]
folded_span: tors.RedactorSpan = folded_spans[0]
assert "sk-123\u200b45678"[folded_span["start"] : folded_span["end"]] == "sk-123\u200b45678"
unresolved_folded_spans: list[tors.RedactorSpan] = redactor.find_spans_folded(
    "sk-123\u200b45678",
    mode="ascii_printable",
    max_chars=None,
    resolve_overlaps=False,
)
assert len(unresolved_folded_spans) == 1

# The bounded, fail-closed configuration: an input past `max_input_chars`
# scans nothing, so a scrubbed output is the overflow replacement while the
# fire predicate answers closed and the span reports still refuse.
limited_redactor: tors.CompiledRedactor = tors.CompiledRedactor(
    [tors.Rule.prefix("hold_token", ["sk-"], min_tail=4)],
    max_input_chars=12,
    on_limit_exceeded="redact",
    overflow_replacement="[overflow]",
)
assert limited_redactor.scrub("sk-" + "a" * 16) == "[overflow]"
assert limited_redactor.scrub_folded("sk-" + "a" * 16) == "[overflow]"
assert limited_redactor.contains("sk-" + "a" * 16) is True
assert limited_redactor.contains_folded("sk-" + "a" * 16) is True
try:
    limited_redactor.find_spans_folded("sk-" + "a" * 16)
except ValueError as overflow_error:
    assert getattr(overflow_error, "kind", None) == "input_limit_exceeded"
else:
    raise AssertionError("a span report past max_input_chars must refuse")

# Bounded multi-round convergence: `max_rounds` is a keyword int, and a
# non-converging scan raises the same `ValueError` shape every other limit
# does. The URL rule is a rule kind of its own, with host exemptions judged on
# whole URL tokens.
url_redactor: tors.CompiledRedactor = tors.CompiledRedactor(
    [
        tors.Rule.url(
            "link",
            schemes=("http", "https"),
            allow_hosts=("docs.example.com", "*.internal.test"),
            allow_prefixes=("https://public.test/",),
            allow_exact=("https://reviewed.test/",),
            allow_case_insensitive=True,
            label="url",
            priority=2,
            stage=1,
            replace=tors.Replace.literal("[link]"),
        )
    ],
    max_rounds=2,
)
assert url_redactor.scrub("see https://docs.example.com/a now") == (
    "see https://docs.example.com/a now"
)
assert url_redactor.scrub("see https://a.internal.test/x now") == (
    "see https://a.internal.test/x now"
)
assert url_redactor.scrub("see https://secret.test/a now") == "see [link] now"
assert url_redactor.scrub_folded("see https://secret.test/a now", mode="ascii_printable") == (
    "see [link] now"
)
assert url_redactor.contains("see https://secret.test/a now") is True
try:
    tors.CompiledRedactor([tors.Rule.url("link")], max_rounds=0)
except ValueError as refused_rounds:
    assert getattr(refused_rounds, "kind", None) == "refused"
else:
    raise AssertionError("max_rounds=0 must be refused at compile time")


async def _consume_fold_aio() -> str:
    return (await tors.aio.fold_with_offsets("sk-\u206312345678\n", mode=di_mode)).text


assert asyncio.run(_consume_fold_aio()) == "sk-12345678\n"

matcher: tors.CompiledKeyMatcher = tors.CompiledKeyMatcher(
    ["authorization", "session"],
    match_mode="segment",
    separators="._-",
    exact_keys=["api.key"],
    case_insensitive=True,
)
assert matcher.is_sensitive("http.request.header.authorization") is True
assert matcher.matching_key("tokenizer.version") is None
matched_key: str | None = matcher.matching_key("api.key")
assert matched_key == "api.key"
camel_matcher: tors.CompiledKeyMatcher = tors.CompiledKeyMatcher(
    ["api"], split_camel_case=True
)
assert camel_matcher.matching_key("userApiKey") == "api"
camel_only_matcher: tors.CompiledKeyMatcher = tors.CompiledKeyMatcher(
    ["api"], separators="", split_camel_case=True
)
assert camel_only_matcher.is_sensitive("userApiKey") is True
equivalent_matcher: tors.CompiledKeyMatcher = tors.CompiledKeyMatcher(
    ["api_key"], separator_equivalence=True
)
assert equivalent_matcher.matching_key("x-api-key") == "api_key"
composed_matcher: tors.CompiledKeyMatcher = tors.CompiledKeyMatcher(
    ["api_key"], split_camel_case=True, separator_equivalence=True
)
assert composed_matcher.matching_key("xApiKey") == "api_key"

# `case_fold` selects the case-folding alphabet: an alias-typed spelling and
# the literal default both type-check, and the alias is closed at both ends.
case_fold_mode: tors.KeyCaseFold = "unicode"
unicode_matcher: tors.CompiledKeyMatcher = tors.CompiledKeyMatcher(
    ["passwd"], case_fold=case_fold_mode
)
assert unicode_matcher.matching_key("x.pa\u017fswd") == "passwd"
ascii_matcher: tors.CompiledKeyMatcher = tors.CompiledKeyMatcher(["passwd"], case_fold="ascii")
assert ascii_matcher.matching_key("x.pa\u017fswd") is None
assert len(ascii_matcher) == 1
assert repr(ascii_matcher) == "CompiledKeyMatcher(1 keys)"

# The matcher's input cap takes its own closed action vocabulary: `"match"`
# fails closed for `is_sensitive` only, so the alias is one spelling narrower
# than the redactor's `LimitExceededAction`.
key_limit_action: tors.KeyMatcherLimitExceededAction = "match"
capped_matcher: tors.CompiledKeyMatcher = tors.CompiledKeyMatcher(
    ["token"], max_input_chars=64, on_limit_exceeded=key_limit_action
)
assert capped_matcher.is_sensitive("x.token") is True
assert capped_matcher.matching_key("token") == "token"

# The rule vocabulary the builders spell is closed the same way: one alias per
# `Rule.*`/`Seg.*` closed set, so each spelling a caller may pass is a name the
# engine accepts.
anchor_named: tors.RedactorAnchor = "conninfo"
quote_mode_named: tors.RedactorQuoteMode = "libpq_single"
validated: tors.RedactorValidator = "us_npi_luhn"
boundary_named: tors.RedactorBoundaryName = "word"
charset_named: tors.RedactorCharsetName = "path_seg"
typed_rules: list[dict[str, Any]] = [
    tors.Rule.kv(
        "creds",
        ["password", "api_key"],
        key_match="segment",
        anchors=[anchor_named],
        quote_modes=[quote_mode_named],
        case_fold=case_fold_mode,
        split_camel_case=True,
        separator_equivalence=True,
        validator=validated,
        allow_prefixes=["vault:"],
        allow_exact=["public"],
        allow_case_insensitive=True,
    ),
    tors.Rule.prefix(
        "sk",
        ["sk-"],
        min_tail=4,
        tail_charset=charset_named,
        left_boundary=boundary_named,
        allow_prefixes=["sk-pub"],
        allow_case_insensitive=True,
    ),
    tors.Rule.builtin(
        "bearer", "log:bare_bearer", allow_exact=["trusted"], allow_case_insensitive=True
    ),
    tors.Rule.segment(
        "seg",
        [tors.Seg.run(charset_named, min=4)],
        left_boundary=boundary_named,
        right_boundary=boundary_named,
    ),
    tors.Rule.literals(
        "known",
        ["cg-secret-one"],
        case_insensitive=True,
        left_boundary=boundary_named,
        right_boundary="none",
        validator=validated,
        allow_prefixes=["vault:"],
        allow_exact=["public"],
        allow_case_insensitive=True,
    ),
]
typed_redactor: tors.CompiledRedactor = tors.CompiledRedactor(typed_rules)
assert len(typed_redactor) == len(typed_rules)


def case_fold_spelling(value: tors.KeyCaseFold) -> str:
    """Exhaustive over the alias: pyright rejects a spelling the alias does
    not carry, so the algorithm's closed set and the published alias cannot
    drift apart without this consumer failing to check."""
    match value:
        case "ascii":
            return "ascii"
        case "unicode":
            return "unicode"
        case _:
            assert_never(value)


assert case_fold_spelling(case_fold_mode) == "unicode"


def key_limit_action_spelling(value: tors.KeyMatcherLimitExceededAction) -> str:
    """Exhaustive over the matcher's closed action alias, so a spelling added
    on one side alone cannot type-check here."""
    match value:
        case "throw":
            return "throw"
        case "match":
            return "match"
        case _:
            assert_never(value)


assert key_limit_action_spelling(key_limit_action) == "match"

# CompiledPatterns carries the same closed `case_fold` alias and derives its
# repr from the configured options; the original list length survives the
# canonical dedup.
compiled_ascii: tors.CompiledPatterns = tors.CompiledPatterns(
    ["Cat", "catalogue"], case_insensitive=True
)
assert compiled_ascii.find("the CATALOGUE") == [(4, 13, 1)]
assert compiled_ascii.count("Cat catalogue") == 2
assert len(compiled_ascii) == 2
assert repr(compiled_ascii) == "CompiledPatterns(2 patterns, case_insensitive=True)"
compiled_unicode: tors.CompiledPatterns = tors.CompiledPatterns(
    ["Straße"], case_insensitive=True, case_fold=case_fold_mode
)
assert compiled_unicode.find("STRASSE STRAẞE straße") == [(8, 14, 0), (15, 21, 0)]
assert repr(compiled_unicode) == (
    "CompiledPatterns(1 patterns, case_insensitive=True, case_fold='unicode')"
)
assert repr(tors.CompiledPatterns(["a"])) == "CompiledPatterns(1 patterns)"

# `word_boundaries=True` narrows matching to whole words; the repr flag comes
# last in the fixed order, and the option composes with the fold modes.
compiled_words: tors.CompiledPatterns = tors.CompiledPatterns(
    ["budget", "budget workshop"], word_boundaries=True
)
assert compiled_words.find("budget workshopper") == [(0, 6, 0)]
assert compiled_words.count("budget workshopper") == 1
assert list(compiled_words.find_iter("a budget workshop")) == [(2, 17, 1)]
assert compiled_words.replace_many(
    "budget workshopper", {"budget": "B", "budget workshop": "BW"}
) == "B workshopper"
assert compiled_words.replace_all("budget workshopper", "REDACTED") == "REDACTED workshopper"
assert compiled_ascii.replace_all("Cat and catalogue", "[X]") == "[X] and [X]"
assert compiled_words.replace_many_masked(
    "budget workshopper", {"budget": "B", "budget workshop": "BW"}
) == "B***** workshopper"
assert repr(compiled_words) == "CompiledPatterns(2 patterns, word_boundaries=True)"
assert repr(
    tors.CompiledPatterns(["a"], case_insensitive=True, word_boundaries=True)
) == "CompiledPatterns(1 patterns, case_insensitive=True, word_boundaries=True)"
assert repr(
    tors.CompiledPatterns(["a"], case_insensitive=True, case_fold="unicode", word_boundaries=True)
) == (
    "CompiledPatterns(1 patterns, case_insensitive=True, case_fold='unicode', "
    "word_boundaries=True)"
)

# `contains` is the membership question over the same scan, and
# `find_overlapping` reports every occurrence (overlaps included) ascending by
# `(start, end, pattern_index)` — the leftmost-longest `find` reports only the
# non-overlapping subset.
overlapping_patterns: tors.CompiledPatterns = tors.CompiledPatterns(["aa", "aba"])
assert overlapping_patterns.contains("aaba")
assert not overlapping_patterns.contains("nothing here")
overlapping_matches: list[tuple[int, int, int]] = overlapping_patterns.find_overlapping(
    "aaba"
)
assert overlapping_matches == [(0, 2, 0), (1, 4, 1)]
bounded_overlapping_matches: list[tuple[int, int, int]] = (
    overlapping_patterns.find_overlapping("aaba", max_matches=2)
)
assert bounded_overlapping_matches == overlapping_matches
assert (
    overlapping_patterns.find_overlapping("aaba", max_matches=None)
    == overlapping_matches
)
assert overlapping_patterns.find("aaba") == [(0, 2, 0)]
assert compiled_words.contains("a budget workshop")
assert compiled_words.find_overlapping("budget workshopper") == [(0, 6, 0)]

# CompiledRegex is the caller-supplied-pattern handle: spans are Python str
# indices, `start` is a codepoint offset, and replace_all's replacement is
# literal (captures are not exposed).
regex_ticket: tors.CompiledRegex = tors.CompiledRegex(
    r"\b[A-Z]{3}-\d{4}\b", case_insensitive=True
)
assert regex_ticket.pattern == r"\b[A-Z]{3}-\d{4}\b"
assert regex_ticket.is_match("fixed in ABC-1234", start=0) is True
assert regex_ticket.search("see ABC-1234") == (4, 12)
regex_spans: list[tuple[int, int]] = regex_ticket.find_spans(
    "see ABC-1234", start=0, max_matches=100_000
)
assert regex_spans == [(4, 12)]
regex_replaced: str = regex_ticket.replace_all("see ABC-1234", "[ticket]", max_matches=100)
assert regex_replaced == "see [ticket]"

# The implementation module itself, not only the package stub, accepts the
# builder contract's Sequence parameters.
direct_rule = DirectRule.prefix("direct", ("sk-",), allow_prefixes=("safe",))
assert tors.CompiledRedactor([direct_rule]).scrub("sk-12345678") == "***"

# get_close_matches accepts any Iterable[str] (sync and async).
close_from_frozenset: list[str] = tors.get_close_matches(
    "appel", frozenset({"ape", "apple", "peach"})
)
close_from_tuple: list[str] = tors.get_close_matches("appel", ("ape", "apple", "peach"))
close_from_keys: list[str] = tors.get_close_matches(
    "appel", {"ape": 1, "apple": 2, "peach": 3}.keys()
)
close_from_gen: list[str] = tors.get_close_matches(
    "appel", (item for item in ("ape", "apple", "peach"))
)
assert close_from_frozenset == close_from_tuple == close_from_keys == close_from_gen == [
    "apple",
    "ape",
]


async def _consume_close_matches_aio() -> list[str]:
    return await tors.aio.get_close_matches("appel", frozenset({"ape", "apple", "peach"}))


assert asyncio.run(_consume_close_matches_aio()) == ["apple", "ape"]

# Fuzzy token alignment: the sync and async spellings return the same
# TokenAlignment shape, and the TypedDict narrows without a cast, including
# the operations list's Literal kinds and None indexes.
fuzzy_query: list[str] = ["colour", "fox"]
fuzzy_haystack: list[str] = ["the", "quick", "color", "fox"]
alignment: tors.TokenAlignment | None = tors.fuzzy_align_tokens(
    fuzzy_query, fuzzy_haystack, include_ops=True
)
assert alignment is not None
assert (alignment["start"], alignment["end"]) == (2, 4)
assert isinstance(alignment["score"], float)
operations: list[tors.TokenAlignmentOp] | None = alignment["operations"]
assert operations is not None
for operation in operations:
    op_kind: Literal["match", "substitute", "delete", "insert"] = operation["kind"]
    op_query_index: int | None = operation["query_index"]
    op_haystack_index: int | None = operation["haystack_index"]
    op_cost: float = operation["cost"]
    assert op_kind in ("match", "substitute", "delete", "insert")
    assert op_query_index is None or op_query_index >= 0
    assert op_haystack_index is None or op_haystack_index >= 0
    assert 0.0 <= op_cost <= 1.0
no_operations: tors.TokenAlignment | None = tors.fuzzy_align_tokens(
    ("colour", "fox"),
    ("the", "quick", "color", "fox"),
    token_threshold=0.75,
    min_score=0.0,
    deadline_ms=None,
)
assert no_operations is not None
assert no_operations["operations"] is None
assert tors.fuzzy_align_tokens(["hello"], ["zebra"]) is None


async def _consume_fuzzy_align_tokens_aio() -> tors.TokenAlignment | None:
    return await tors.aio.fuzzy_align_tokens(
        fuzzy_query, fuzzy_haystack, token_threshold=0.8, include_ops=True
    )


assert asyncio.run(_consume_fuzzy_align_tokens_aio()) == alignment

# content_hash / JSONValue covariance: typed dicts (including mixed key unions),
# nested lists, and tuples pass Pyright strict without `cast(...)`, and
# RepairAction["from"]/["to"] remain concrete for narrowing AND pass straight
# into content_hash.
ch_d1: dict[str, str] = {"a": "b"}
ch_h1: str = tors.content_hash(ch_d1)
ch_d2: dict[str, list[int]] = {"a": [1, 2]}
ch_h2: str = tors.content_hash(ch_d2)
ch_d3: dict[int, tuple[str, bool]] = {1: ("x", True)}
ch_h3: str = tors.content_hash(ch_d3)
ch_xs: list[str] = ["a", "b"]
ch_h4: str = tors.content_hash(ch_xs)
ch_mixed: dict[str | int, float | None] = {"a": 1.0}
ch_h5: str = tors.content_hash(ch_mixed)
ch_num_mixed: dict[int | float, float | None] = {1: 1.0, 2.5: None}
ch_h6: str = tors.content_hash(ch_num_mixed)
ch_from_action: str = tors.content_hash(actions[0]["from"])
ch_as_alias: tors.JSONValue = ch_d1
assert all(len(h) == 64 for h in (ch_h1, ch_h2, ch_h3, ch_h4, ch_h5, ch_h6, ch_from_action))
assert ch_as_alias == ch_d1

# The content-addressing pair's second canonical form: `spec=` accepts the
# closed `ContentHashSpec` alias (and its literal spellings) while staying a
# plain keyword-only parameter, `canonical_json_jcs` returns the RFC 8785
# text, and both have awaitable twins. The exhaustive match below makes a
# spec spelling added on one side alone a type error here.
content_spec: tors.ContentHashSpec = "jcs"
jcs_text: str = tors.canonical_json_jcs({"b": 1, "a": ["é", None]})
assert jcs_text == '{"a":["é",null],"b":1}'
jcs_digest: str = tors.content_hash({"b": 1, "a": ["é", None]}, spec=content_spec)
python_digest: str = tors.content_hash({"b": 1, "a": ["é", None]}, spec="python")
assert jcs_digest == tors.content_hash({"a": ["é", None], "b": 1}, spec="jcs")
assert len(python_digest) == 64 and python_digest != jcs_digest


async def canonical_json_jcs_without_blocking_the_loop() -> str:
    return await tors.aio.canonical_json_jcs({"b": 1, "a": ["é", None]})


async def content_hash_without_blocking_the_loop() -> str:
    return await tors.aio.content_hash({"b": 1, "a": ["é", None]}, spec=content_spec)


assert asyncio.run(canonical_json_jcs_without_blocking_the_loop()) == jcs_text
assert asyncio.run(content_hash_without_blocking_the_loop()) == jcs_digest


def content_spec_spelling(value: tors.ContentHashSpec) -> str:
    """Exhaustive over the alias: a `spec=` spelling added on one side alone
    cannot type-check here."""
    match value:
        case "python":
            return "python"
        case "jcs":
            return "jcs"
        case _:
            assert_never(value)


assert content_spec_spelling(content_spec) == "jcs"

action_from = actions[0]["from"]
if isinstance(action_from, dict):
    for action_k, action_v in action_from.items():
        _narrowed_pair: tuple[str, tors.JSONValue] = (action_k, action_v)
        assert _narrowed_pair[0] == action_k

# Generic rank_fuse, score_fuse, and IR metrics preserve caller ID types and
# accept typed list/set/frozenset/dict arguments under strict checking.
int_rankings: list[list[int]] = [[1, 2], [2, 3]]
fused_ints: list[tuple[int, float]] = tors.rank_fuse(int_rankings)
str_rankings: list[list[str]] = [["a", "b"], ["b", "c"]]
fused_strs: list[tuple[str, float]] = tors.rank_fuse(str_rankings)
assert fused_ints[0][0] == 2
assert fused_strs[0][0] == "b"

int_scored: list[list[tuple[int, float]]] = [[(1, 0.9), (2, 0.4)], [(2, 0.8), (3, 0.2)]]
score_fused_ints: list[tuple[int, float]] = tors.score_fuse(int_scored)
str_scored: list[list[tuple[str, float]]] = [[("a", 0.9), ("b", 0.4)], [("b", 0.8), ("c", 0.2)]]
score_fused_strs: list[tuple[str, float]] = tors.score_fuse(str_scored)
assert score_fused_ints[0][0] in {1, 2}
assert score_fused_strs[0][0] in {"a", "b"}

ranked_ids: list[int] = [1, 2, 3]
relevant_ids: set[int] = {1, 3}
relevant_frozen: frozenset[int] = frozenset({1, 3})
gains_float: dict[int, float] = {1: 3.0, 3: 1.0}
gains_int: dict[int, int] = {1: 3, 3: 1}
dup_policy: tors.DuplicatePolicy = "preserve_positions"
ndcg_f: float = tors.ndcg_at_k(ranked_ids, relevant_ids, gains=gains_float)
ndcg_i: float = tors.ndcg_at_k(
    ranked_ids, relevant_frozen, k=2, gains=gains_int, duplicates="deduplicate"
)
ndcg_p: float = tors.ndcg_at_k([1, 1, 3], relevant_ids, k=3, duplicates=dup_policy)
recall_v: float = tors.recall_at_k(ranked_ids, relevant_ids, 2)
recall_p: float = tors.recall_at_k([9, 9, 1], relevant_ids, 2, duplicates=dup_policy)
precision_v: float = tors.precision_at_k(ranked_ids, relevant_frozen, 2)
precision_p: float = tors.precision_at_k([1, 1, 3], relevant_frozen, 2, duplicates=dup_policy)
mrr_v: float = tors.mrr(ranked_ids, relevant_ids)
mrr_p: float = tors.mrr([9, 9, 1], relevant_ids, duplicates=dup_policy)
assert 0.0 < ndcg_f <= 1.0
assert 0.0 < ndcg_i <= 1.0
assert 0.0 < ndcg_p <= 1.0
assert recall_v == 0.5
assert recall_p == 0.0
assert precision_v == 0.5
assert precision_p == 0.5
assert mrr_v == 1.0
assert mrr_p == 1.0 / 3.0


async def _consume_fusion_aio() -> tuple[list[tuple[int, float]], list[tuple[str, float]], float]:
    aio_ints: list[tuple[int, float]] = await tors.aio.rank_fuse(int_rankings)
    aio_strs: list[tuple[str, float]] = await tors.aio.score_fuse(str_scored)
    aio_ndcg: float = await tors.aio.ndcg_at_k(ranked_ids, relevant_ids, gains=gains_float)
    aio_ndcg_p: float = await tors.aio.ndcg_at_k(
        [1, 1, 3], relevant_ids, k=3, duplicates=dup_policy
    )
    aio_recall: float = await tors.aio.recall_at_k(ranked_ids, relevant_ids, 2)
    aio_recall_p: float = await tors.aio.recall_at_k(
        [9, 9, 1], relevant_ids, 2, duplicates=dup_policy
    )
    aio_precision: float = await tors.aio.precision_at_k(ranked_ids, relevant_frozen, 2)
    aio_precision_p: float = await tors.aio.precision_at_k(
        [1, 1, 3], relevant_frozen, 2, duplicates=dup_policy
    )
    aio_mrr: float = await tors.aio.mrr(ranked_ids, relevant_ids)
    aio_mrr_p: float = await tors.aio.mrr([9, 9, 1], relevant_ids, duplicates=dup_policy)
    assert aio_recall == recall_v and aio_precision == precision_v and aio_mrr == mrr_v
    assert (
        aio_ndcg_p == ndcg_p
        and aio_recall_p == recall_p
        and aio_precision_p == precision_p
        and aio_mrr_p == mrr_p
    )
    return aio_ints, aio_strs, aio_ndcg


assert asyncio.run(_consume_fusion_aio()) == (fused_ints, score_fused_strs, ndcg_f)

# Representative static-consumer check over re-exported public aliases and
# TypedDicts from `tors._types` (full membership parity across `tors._types`,
# `tors/__init__.py`, and `tors/__init__.pyi` is derived and enforced in
# `tests/test_pyi_drift.py`).
_sample_rule: tors.SecretRuleName = "aws_access_key"
_sample_span: tors.Span = {"type": "contact_email", "start": 0, "end": 7}
_sample_dedup: tors.DedupResult = {"kept": [0], "dropped": [], "groups": [[0]]}
assert (_sample_rule, _sample_span["type"], _sample_dedup["kept"]) == (
    "aws_access_key",
    "contact_email",
    [0],
)

# Suffix truncation (sync and async) across all three boundary modes.
suffix_default: str = tors.truncate_suffix_to_bounds("cats are cute", 9)
suffix_word: str = tors.truncate_suffix_to_bounds("cats are cute", 9, boundary="word")
suffix_sentence: str = tors.truncate_suffix_to_bounds("One. Two. Three.", 12, boundary="sentence")
suffix_grapheme: str = tors.truncate_suffix_to_bounds("cats are cute", 6, boundary="grapheme")
assert (suffix_default, suffix_word, suffix_sentence, suffix_grapheme) == (
    "are cute",
    "are cute",
    "Two. Three.",
    "e cute",
)


async def _consume_truncate_suffix_aio() -> str:
    return await tors.aio.truncate_suffix_to_bounds("cats are cute", 9, boundary="word")


assert asyncio.run(_consume_truncate_suffix_aio()) == "are cute"

# Byte-budget truncation (sync and async): the budget is UTF-8 bytes and the
# optional marker is a real str argument, so the consumer exercises both the
# default grapheme mode and the two semantic modes with a marker.
bytes_default: str = tors.truncate_to_bytes("cats are cute", 12)
bytes_word: str = tors.truncate_to_bytes("cats are cute", 12, boundary="word")
bytes_sentence: str = tors.truncate_to_bytes("One. Two. Three.", 10, boundary="sentence")
bytes_grapheme: str = tors.truncate_to_bytes("中文测试", 5, boundary="grapheme")
bytes_marker: str = tors.truncate_to_bytes("abcdef", 5, ellipsis="…")
assert (bytes_default, bytes_word, bytes_sentence, bytes_grapheme, bytes_marker) == (
    "cats are cut",
    "cats are",
    "One. Two.",
    "中",
    "ab…",
)


async def _consume_truncate_bytes_aio() -> str:
    return await tors.aio.truncate_to_bytes("cats are cute", 12, boundary="word")


assert asyncio.run(_consume_truncate_bytes_aio()) == "cats are"

# Negative literal-rejection pins for closed-set `Literal` aliases. Each call
# must fail with `reportArgumentType` so `reportUnnecessaryTypeIgnoreComment`
# in `pyrightconfig.json` fails CI if any stub widens back to `str`.
if TYPE_CHECKING:
    tors.strip_controls("text", replacement="x")  # pyright: ignore[reportArgumentType]
    tors.strip_controls("text", strip_ansi=1)  # pyright: ignore[reportArgumentType]
    _ = tors.aio.strip_controls("text", replacement="x")  # pyright: ignore[reportArgumentType]
    tors.fold_with_offsets("text", mode="invalid")  # pyright: ignore[reportArgumentType]
    _ = tors.aio.fold_with_offsets("text", mode="invalid")  # pyright: ignore[reportArgumentType]
    tors.truncate_to_bytes("text", 4, boundary="invalid")  # pyright: ignore[reportArgumentType]
    _ = tors.aio.truncate_to_bytes("text", 4, boundary="invalid")  # pyright: ignore[reportArgumentType]
    redactor.scrub_folded("text", mode="invalid")  # pyright: ignore[reportArgumentType]
    redactor.contains_folded("text", mode="invalid")  # pyright: ignore[reportArgumentType]
    redactor.find_spans_folded("text", mode="invalid")  # pyright: ignore[reportArgumentType]

    tors.tf_idf(["text"], stemmer="invalid")  # pyright: ignore[reportArgumentType]
    tors.bm25_rank("q", ["text"], stemmer="invalid")  # pyright: ignore[reportArgumentType]
    tors.apply_pipeline(["text"], stemmer="invalid")  # pyright: ignore[reportArgumentType]

    tors.CompiledKeyMatcher(["api"], match_mode="invalid")  # pyright: ignore[reportArgumentType]
    tors.CompiledKeyMatcher(["api"], case_fold="invalid")  # pyright: ignore[reportArgumentType]
    tors.CompiledPatterns(["api"], case_fold="invalid")  # pyright: ignore[reportArgumentType]
    tors.CompiledRegex("api", size_limit="1")  # pyright: ignore[reportArgumentType]
    tors.Rule.kv("k", ["api"], key_match="invalid")  # pyright: ignore[reportArgumentType]
    tors.Rule.kv("k", ["api"], case_fold="invalid")  # pyright: ignore[reportArgumentType]
    tors.Rule.kv("k", ["api"], anchors=["invalid"])  # pyright: ignore[reportArgumentType]
    tors.Rule.kv("k", ["api"], quote_modes=["invalid"])  # pyright: ignore[reportArgumentType]
    tors.Rule.kv("k", ["api"], validator="invalid")  # pyright: ignore[reportArgumentType]
    tors.Rule.prefix("p", ["sk-"], tail_charset="invalid")  # pyright: ignore[reportArgumentType]
    tors.Rule.prefix("p", ["sk-"], left_boundary="invalid")  # pyright: ignore[reportArgumentType]
    tors.Rule.segment("s", [tors.Seg.literal("a")], right_boundary="invalid")  # pyright: ignore[reportArgumentType]
    tors.Rule.literals("l", ["a"], left_boundary="invalid")  # pyright: ignore[reportArgumentType]
    tors.Rule.literals("l", ["a"], case_insensitive="yes")  # pyright: ignore[reportArgumentType]
    tors.Seg.run("invalid")  # pyright: ignore[reportArgumentType]
    tors.Rule.builtin("b", "log:jwt_tokens", validator="luhn")  # pyright: ignore[reportCallIssue]
    tors.Rule.url("u", validator="luhn")  # pyright: ignore[reportCallIssue]
    tors.CompiledRedactor([], max_rounds="2")  # pyright: ignore[reportArgumentType]
    tors.Rule.kv("k", ["api"], allow_case_insensitive="yes")  # pyright: ignore[reportArgumentType]
    DirectRule.kv("k", ["api"], key_match="invalid")  # pyright: ignore[reportArgumentType]
    DirectRule.kv("k", ["api"], case_fold="invalid")  # pyright: ignore[reportArgumentType]

    tors.mrr([1], {1}, duplicates="invalid")  # pyright: ignore[reportArgumentType]
    tors.recall_at_k([1], {1}, 1, duplicates="invalid")  # pyright: ignore[reportArgumentType]
    tors.precision_at_k([1], {1}, 1, duplicates="invalid")  # pyright: ignore[reportArgumentType]
    tors.ndcg_at_k([1], {1}, duplicates="invalid")  # pyright: ignore[reportArgumentType]

    tors.scrub_secrets("text", rules="invalid")  # pyright: ignore[reportArgumentType]
    tors.scrub_secrets("text", rules=["invalid"])  # pyright: ignore[reportArgumentType]
    tors.scrub_secrets_report("text", rules="invalid")  # pyright: ignore[reportArgumentType]
    tors.scrub_secrets_report("text", rules=["invalid"])  # pyright: ignore[reportArgumentType]

    tors.scrub_log_text("text", rules="invalid")  # pyright: ignore[reportArgumentType]
    tors.scrub_log_text("text", rules=["invalid"])  # pyright: ignore[reportArgumentType]
    _ = tors.aio.scrub_log_text("text", rules="invalid")  # pyright: ignore[reportArgumentType]

    tors.scrub_pii("text", rules=["invalid"])  # pyright: ignore[reportArgumentType]
    tors.scrub_pii_report("text", rules=["invalid"])  # pyright: ignore[reportArgumentType]

    # The overflow action is the same closed pair `CompiledRedactor` takes.
    tors.scrub_log_text("text", on_limit_exceeded="invalid")  # pyright: ignore[reportArgumentType]
    tors.scrub_secrets("text", on_limit_exceeded="invalid")  # pyright: ignore[reportArgumentType]
    tors.scrub_pii("text", on_limit_exceeded="invalid")  # pyright: ignore[reportArgumentType]
    # A report has no overflow answer to configure: the cap is all it takes.
    tors.scrub_pii_report("text", on_limit_exceeded="redact")  # pyright: ignore[reportCallIssue]
    tors.scrub_secrets_report("text", overflow_replacement="***")  # pyright: ignore[reportCallIssue]

    # `layout` is the closed set this release serves: any word outside the
    # three modes is a type error on either surface or lane.
    _ = tors.documents.pdf_extract(data=pdf_page, layout="invalid")  # pyright: ignore[reportArgumentType]
    _ = tors.documents.pdf_page_text(data=pdf_page, layout="invalid")  # pyright: ignore[reportArgumentType]
    _ = tors.documents.aio.pdf_extract(data=pdf_page, layout="invalid")  # pyright: ignore[reportArgumentType]
    _ = tors.documents.aio.pdf_page_text(data=pdf_page, layout="invalid")  # pyright: ignore[reportArgumentType]
    furniture_report.strip(furniture_pages, band="invalid")  # pyright: ignore[reportArgumentType]
    _ = tors.documents.aio.detect_page_furniture(
        furniture_pages, min_pages="3"  # pyright: ignore[reportArgumentType]
    )

    # `html_links` arguments are typed across both lanes: the base URL is a
    # str or None and the two budgets are ints or None.
    _ = tors.documents.html_links(data=page, base_url=123)  # pyright: ignore[reportArgumentType]
    _ = tors.documents.html_links(data=page, max_links="5")  # pyright: ignore[reportArgumentType]
    _ = tors.documents.aio.html_links(data=page, max_bytes="5")  # pyright: ignore[reportArgumentType]

    # `html_extract`'s `main_content=` is a strict bool on both lanes.
    _ = tors.documents.html_extract(data=page, main_content="yes")  # pyright: ignore[reportArgumentType]
    _ = tors.documents.aio.html_extract(data=page, main_content=1)  # pyright: ignore[reportArgumentType]

    # `document_images`' `include_bytes=` is a strict bool and its numeric
    # limits are ints or None on both lanes.
    _ = tors.documents.document_images(data=page, include_bytes="yes")  # pyright: ignore[reportArgumentType]
    _ = tors.documents.document_images(data=page, max_images="5")  # pyright: ignore[reportArgumentType]
    _ = tors.documents.aio.document_images(data=page, max_total_bytes="5")  # pyright: ignore[reportArgumentType]

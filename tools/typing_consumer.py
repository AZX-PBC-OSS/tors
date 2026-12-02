"""The typed-surface consumer scratch: the calls a real integrator spells,
fully annotated. Pyright checks this file in strict mode (ci.yml's lint
job) so a stub regression — a wrong annotation, a lost overload, a broken
type import — fails CI instead of the consumer's build. The example calls
are the docs' own examples, with their real outputs asserted; the runtime
behavior itself is pinned by the test suite (tests/test_docs_examples.py
for the doc literals, tests/test_pyi_drift.py for stub-vs-runtime
signatures, which is also where default-value drift is caught — a type
checker cannot see a default's value)."""

from __future__ import annotations

import asyncio

import tors
import tors.documents
import tors.documents.aio

normalized: str = tors.normalize("line one  \n\n\n\nline two\r\n")
assert normalized == "line one\n\nline two"

spans: list[tuple[int, int]] = tors.chunk_text("cats are cute and cats are fun", 12)
assert spans == [(0, 8), (8, 17), (17, 26), (26, 30)]

hierarchy: list[tuple[int, int]] = tors.chunk_hierarchical(
    "# Title\nIntro paragraph here with some words.\n\n"
    "## Section One\nContent for section one goes here and continues a bit further.\n\n"
    "## Section Two\nMore content for section two, also fairly short.",
    80,
    ["\n## ", "\n\n", ". ", " "],
)
assert hierarchy == [(0, 46), (50, 125), (129, 189)]

scrubbed: str = tors.scrub_log_text("postgres://u:pw@h/db")
assert "***" in scrubbed

valid: bool = tors.json_is_valid('{"a": 1}')
assert valid is True
invalid: bool = tors.json_is_valid("{")
assert invalid is False

decoded: bytes = tors.b64_decode("aGVsbG8=", validate=True)
assert decoded == b"hello"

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

backend: tors.documents.Backend = tors.documents.Backend.OXIDE
assert backend == "oxide"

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

asyncio.run(_consume_aio())

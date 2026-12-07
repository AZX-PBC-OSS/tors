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
import tors.aio
import tors.documents
import tors.documents.aio
from tors.redactor import Rule as DirectRule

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

# Exported presets are valid `rules=` sequences, not merely runtime tuples.
default_log: str = tors.scrub_log_text("plain", tors.LOG_RULES_DEFAULT)
all_log: str = tors.scrub_log_text("plain", tors.LOG_RULES_ALL)
default_secret: str = tors.scrub_secrets("plain", tors.SECRET_RULES_DEFAULT)
all_secrets: str = tors.scrub_secrets_report("plain", tors.SECRET_RULES_ALL)["text"]


async def scrub_with_exported_preset() -> str:
    return await tors.aio.scrub_secrets("plain", tors.SECRET_RULES_DEFAULT)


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
redactor_spans: list[tors.RedactorSpan] = redactor.find_spans("box:id:4111111111111111")
assert redactor_spans == []
raw_spans: list[tors.RedactorSpan] = redactor.find_spans(
    "sk-12345678", resolve_overlaps=False
)
assert len(raw_spans) == 1
redactor_report: tors.RedactorReport = redactor.scrub_report("account=sk-12345678")
assert redactor_report["counts"] == {"hold_token": 1}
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

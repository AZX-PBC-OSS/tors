"""The HTML lane's ``exclude_tags`` and ``html_title`` contract.

What this gate pins:

- the export: ``HTML_BOILERPLATE_TAGS`` on both ``tors.documents`` and
  ``tors_documents``, equal and the very same tuple (the shim re-exports
  the payload's, like every other name it carries).
- the exclusion semantics the callers rely on: an excluded element goes
  with *all* of its nested descendants (the ``em`` inside ``aside``, the
  ``p`` inside ``footer``'s div wrapper), never merely unwrapped, while
  sibling body content survives untouched and no YAML frontmatter is
  emitted for the page's ``<title>``. The baseline conversion is asserted
  for the tags this engine renders by default: a tag it already drops
  proves nothing about the exclusion. The ``path=`` and ``data=``
  spellings, ``to_markdown`` and ``to_text``, all agree.
- the argument contract: names are lowercased and deduplicated (HTML tag
  names are case-insensitive, the engine's selector engine is not), an
  empty sequence is the identity conversion, a bare ``str``/non-sequence/
  non-``str`` entry is a ``TypeError``, a malformed name (a CSS selector
  spelling, an empty string, a non-ASCII name) is a ``ValueError``, a
  sequence that lies about its length is walked (never reserved from its
  claim) and one that keeps yielding is refused at the cap, and a
  non-empty list on a non-HTML format is a ``ValueError`` instead of a
  silently ignored argument.
- the async twins: both ``aio`` modules carry ``exclude_tags`` and
  ``html_title`` through the thread hop with the same answers (and the
  same refusals) as the sync spellings.
- the title scanner: the document's own ``<title>`` text from ``path=``
  and ``data=``; every embedded fake-title context skipped (comments,
  script/style/noscript/textarea raw text, nested template/SVG/MathML, a
  start tag's quoted attribute, and the foreign self-closing/breakout
  contexts); NUL/C0/DEL sanitized to spaces, nested markup
  stripped, entities decoded, whitespace collapsed; empty/control-only
  and missing titles ``None``; ``max_chars`` codepoint truncation and its
  positive-int validation; ``max_bytes`` binding before the read and the
  copy; the shared source-spine refusals (``path``/``data`` exclusivity,
  strict ``bytes``, non-regular files).
- the title scanner's linear-cost ceilings: the escaped-script, plain-text
  tag-closer, deeply nested element, and inert-title shapes each scan under a
  5 CPU-second process CPU ceiling in a disposable child (measured in the
  timing lane with a separate wall-clock hang guard), with the captured title
  and exact input byte count pinned.
- the fused pass: ``html_extract`` answers exactly the pair its two
  constituents answer separately (the scanner's title, the forced-HTML
  conversion's markdown), takes the title from the RAW input before
  ``exclude_tags`` runs (so excluding ``head``/``title`` cannot erase it),
  emits no YAML frontmatter while keeping a body that legitimately opens
  with a ``---`` rule, returns an immutable, structurally comparable
  ``HtmlExtractResult`` with a bounded ``__repr__``, and surfaces the same
  argument refusals (``max_title_chars``, ``exclude_tags``, ``max_bytes``)
  sync and through the async twins.
- the assembled system end to end: one realistic ingestion document
  carrying every trap at once, driven through the base-wheel shim's real
  entry points (``tors.documents`` / ``tors.documents.aio``) in all four
  spellings (sync/async x path/data), with shim-identity re-export,
  cross-function parity, and concurrent (thread + gathered-task)
  byte-identity pinned.
- byte-boundary HTML auto-encoding (``TestHtmlAutoEncoding``): BOM
  sniffing (UTF-8, UTF-16LE, UTF-16BE) and UTF-16 HTML sniffing across
  ``to_markdown``, ``to_text``, ``html_title``, ``html_extract``,
  ``document_structure``, and ``sniff``; bounded 1,024-byte WHATWG
  ``<meta>`` prescan (including tier-2-over-tier-3 precedence and BOM
  override, comment/window exclusions, and WHATWG remapping/replacement
  rules); valid-UTF-8 passthrough and bounded ``chardetng`` fallback;
  binary-input refusal and ``max_bytes`` ceiling precedence.
"""

from __future__ import annotations

import asyncio
import re
import subprocess
import sys
import textwrap
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import ModuleType

import pytest

try:  # the payload wheel (tors[documents])
    import tors_documents
except ModuleNotFoundError as exc:  # pragma: no cover - the source-checkout alternative
    if exc.name == "tors_documents":
        pytest.skip(
            "the documents payload is not installed (pip install tors[documents])",
            allow_module_level=True,
        )
    raise
else:
    from tors_documents import aio as payload_aio
    from tors_documents import html_extract, html_title, to_markdown, to_text

    import tors.documents as documents
    from tors.documents import aio as shim_aio

from documents import ENGINES_CORPUS

# A page with every boilerplate family around one article. Each excluded
# element carries nested markup of its own, so a caller can tell a real
# subtree drop from an unwrapped tag whose descendant text stayed behind.
HTML_PAGE = """<!DOCTYPE html>
<html><head><title>Quarterly report</title>
<style>.nav { display: block; }</style>
<script>window.tracker = "noise";</script>
</head>
<body>
<nav><ul><li><a href="/">Home</a></li><li><a href="/q3">Q3</a></li></ul></nav>
<aside><p>Related: <em>torque specs</em></p></aside>
<main><h1>Pump overhaul</h1><p>The bushing torque spec is 42 Nm; see the
<a href="https://handbook.example.com/torque">field handbook</a>.</p></main>
<footer><div><p>&copy; 2026 &mdash; legal boilerplate</p></div></footer>
<noscript><p>Enable JavaScript to see navigation</p></noscript>
</body></html>
"""

# The text only the excluded subtrees carry (snake_case-free, so a hit is
# the engine leaking an excluded element's content, not a substring of the
# kept article).
BOILERPLATE_TEXT = (
    "Home",
    "Q3",
    "Related:",
    "torque specs",
    "legal boilerplate",
    "window.tracker",
    "Enable JavaScript",
    "display: block",
)

BOILERPLATE = ("nav", "aside", "footer", "script", "style", "noscript")


class LyingLength(Sequence[str]):
    """A ``Sequence`` whose ``__len__`` claims 2**62 entries while
    iteration yields only the real ones: a ``Vec``-typed extraction would
    try to reserve the claim and die by capacity overflow, which no
    ``except Exception`` can catch. The bounded walk never reads
    ``__len__``, so it converts exactly the real items."""

    def __init__(self, items: tuple[str, ...]) -> None:
        self._items = items

    def __len__(self) -> int:
        return 2**62

    def __getitem__(self, index: int) -> str:
        return self._items[index]


class EndlessDuplicates(Sequence[str]):
    """An unbounded sequence whose length must never be consulted."""

    def __init__(self) -> None:
        self.yielded = 0

    def __len__(self) -> int:
        raise AssertionError("exclude_tags must not read __len__")

    def __getitem__(self, index: int) -> str:
        if index >= 257:
            raise AssertionError("exclude_tags walked past the 257th yield")
        self.yielded += 1
        return "NAV" if index % 2 == 0 else "nav"


class TestTheExport:
    def test_html_boilerplate_tags_is_the_same_set_on_both_modules(self) -> None:
        assert documents.HTML_BOILERPLATE_TAGS == BOILERPLATE
        assert tors_documents.HTML_BOILERPLATE_TAGS == BOILERPLATE
        # the shim re-exports the payload's object: one source of truth
        assert documents.HTML_BOILERPLATE_TAGS is tors_documents.HTML_BOILERPLATE_TAGS
        assert "HTML_BOILERPLATE_TAGS" in documents.__all__
        assert "HTML_BOILERPLATE_TAGS" in tors_documents.__all__

    def test_html_title_is_the_same_callable_on_both_modules(self) -> None:
        assert "html_title" in documents.__all__
        assert "html_title" in tors_documents.__all__
        assert documents.html_title is html_title

    def test_html_extract_and_its_result_are_exported_on_both_modules(self) -> None:
        for module in (documents, tors_documents):
            assert "html_extract" in module.__all__
            assert "HtmlExtractResult" in module.__all__
        assert documents.html_extract is html_extract
        assert documents.HtmlExtractResult is tors_documents.HtmlExtractResult
        # the family-module gate the stubs suite applies to every pyclass
        assert documents.HtmlExtractResult.__module__ == "_tors_documents"


class TestExclusion:
    def test_excluded_elements_drop_their_whole_subtree_and_keep_siblings(self) -> None:
        """Review Focus #1: the element and every nested descendant go (the
        ``em`` inside ``aside``, the ``p`` inside ``footer``'s div), the
        sibling article survives, and the page's ``<title>`` never becomes
        YAML frontmatter. The baseline conversion is asserted first for the
        tags this engine renders by default (``aside``/``footer``): those
        are the ones an exclusion has to be proven against, a tag the
        engine already drops proving nothing."""
        default_markdown = to_markdown(data=HTML_PAGE.encode(), format="html")[1]
        assert "torque specs" in default_markdown
        assert "legal boilerplate" in default_markdown

        resolved, markdown = to_markdown(
            data=HTML_PAGE.encode(), format="html", exclude_tags=documents.HTML_BOILERPLATE_TAGS
        )

        assert resolved is documents.Format.HTML
        for leaked in BOILERPLATE_TEXT:
            assert leaked not in markdown, f"an excluded subtree leaked: {leaked!r}"
        assert "# Pump overhaul" in markdown
        assert "The bushing torque spec is 42 Nm" in markdown
        assert "[field handbook](https://handbook.example.com/torque)" in markdown
        assert not markdown.startswith("---")
        assert "title:" not in markdown

    def test_the_path_spelling_converts_identically(self, tmp_path: Path) -> None:
        page = tmp_path / "report.html"
        page.write_text(HTML_PAGE, encoding="utf-8")

        by_path = to_markdown(page, exclude_tags=documents.HTML_BOILERPLATE_TAGS)
        by_data = to_markdown(
            data=HTML_PAGE.encode(), format="html", exclude_tags=documents.HTML_BOILERPLATE_TAGS
        )

        assert by_path == by_data
        assert "legal boilerplate" not in by_path[1]

    def test_to_text_excludes_the_same_subtrees(self) -> None:
        resolved, text = to_text(
            data=HTML_PAGE.encode(), format="html", exclude_tags=documents.HTML_BOILERPLATE_TAGS
        )

        assert resolved is documents.Format.HTML
        for leaked in BOILERPLATE_TEXT:
            assert leaked not in text, f"an excluded subtree leaked into the text: {leaked!r}"
        assert "Pump overhaul" in text

    def test_an_empty_exclusion_is_the_identity_conversion(self) -> None:
        whole = to_markdown(data=HTML_PAGE.encode(), format="html")
        nothing_excluded = to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=[])

        assert nothing_excluded == whole
        assert "torque specs" in whole[1]
        assert "legal boilerplate" in whole[1]

    def test_uppercase_tag_names_are_normalized_for_selector_matching(self) -> None:
        """HTML source tags are case-insensitive; the selector engine is not,
        so uppercase-only inputs must select what their lowercase form selects.
        No already-lowercase entry is present to mask a missing normalization."""
        lowercased = to_markdown(
            data=HTML_PAGE.encode(), format="html", exclude_tags=["ASIDE", "Aside"]
        )
        already_lower = to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=["aside"])

        assert lowercased == already_lower
        assert "torque specs" not in lowercased[1]

    def test_custom_elements_and_mixed_case_source_tags_are_excluded(self) -> None:
        """The allow-list deliberately admits custom elements, and lowering
        the selector must still match HTML's case-insensitive source tags."""
        html = (
            b"<html><body><ASIDE>uppercase noise</ASIDE>"
            b"<my-widget><span>custom noise</span></my-widget>"
            b"<p>kept article</p></body></html>"
        )

        baseline = to_markdown(data=html, format="html")[1]
        assert "uppercase noise" in baseline
        assert "custom noise" in baseline

        _resolved, markdown = to_markdown(
            data=html, format="html", exclude_tags=["aside", "MY-WIDGET"]
        )

        assert "uppercase noise" not in markdown
        assert "custom noise" not in markdown
        assert "kept article" in markdown

    @pytest.mark.parametrize("tag", ["html", "body"], ids=["document-root", "body-root"])
    def test_excluding_a_root_returns_empty_content_instead_of_an_engine_error(
        self, tag: str
    ) -> None:
        """A valid exclusion can cover the whole tree; that is an empty
        conversion, not the lane's missing-content failure."""
        resolved, markdown = to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=[tag])

        assert resolved is documents.Format.HTML
        assert markdown == ""

    def test_inline_and_table_subtrees_are_excluded_without_damaging_siblings(self) -> None:
        """Exclusion is not only a top-level block operation: the engine's
        inline and table walks must honour it at their specialized seams."""
        html = (
            b"<html><body><p>before <a href='/noise'>link noise</a> after</p>"
            b"<table><tr><td><aside>table noise</aside></td><td>kept cell</td></tr></table>"
            b"</body></html>"
        )

        baseline = to_markdown(data=html, format="html")[1]
        assert "link noise" in baseline
        assert "table noise" in baseline

        _resolved, markdown = to_markdown(data=html, format="html", exclude_tags=["a", "aside"])

        assert "link noise" not in markdown
        assert "table noise" not in markdown
        assert "before" in markdown and "after" in markdown
        assert "kept cell" in markdown

    @pytest.mark.parametrize(
        ("tag", "open_prefix", "payload"),
        [
            pytest.param("script", "<script>", 'var secret = "S3CR3T";', id="script"),
            pytest.param("style", "<style>", ".S3CR3T{color:red}", id="style"),
            pytest.param(
                "script",
                "<math><mtext><script>",
                "var S3CR3T=1;",
                id="math-mtext-script",
            ),
            pytest.param(
                "style",
                "<math><mtext><style>",
                ".S3CR3T{color:red}",
                id="math-mtext-style",
            ),
            pytest.param(
                "script",
                '<math><annotation-xml encoding="text/html"><script>',
                "var S3CR3T=1;",
                id="math-annotation-xml-script",
            ),
            pytest.param(
                "style",
                '<math><annotation-xml encoding="text/html"><style>',
                ".S3CR3T{color:red}",
                id="math-annotation-xml-style",
            ),
            pytest.param(
                "script",
                "<svg><foreignObject><script>",
                "var S3CR3T=1;",
                id="svg-foreignobject-script",
            ),
            pytest.param(
                "style",
                "<svg><foreignObject><style>",
                ".S3CR3T{color:red}",
                id="svg-foreignobject-style",
            ),
        ],
    )
    def test_unclosed_script_and_style_do_not_leak_across_html_lanes(
        self, tag: str, open_prefix: str, payload: str
    ) -> None:
        """Under HTML5 raw-text rules an unterminated ``<script>`` or
        ``<style>`` (including inside MathML/SVG HTML integration points) runs
        to EOF; its raw source must not leak into ``to_markdown``, ``to_text``,
        ``html_extract``, or ``document_structure`` whether or not
        ``exclude_tags=`` is passed."""
        html = (
            "<html><head><title>Report</title></head><body>"
            f"<p>before</p>{open_prefix}{payload}<p>after</p></body></html>"
        ).encode()

        md = to_markdown(data=html, format="html")[1]
        txt = to_text(data=html, format="html")[1]
        extracted = html_extract(data=html, exclude_tags=(tag,))
        structure = tors_documents.document_structure(data=html, format="html").payload

        assert "before" in md
        assert "S3CR3T" not in md
        assert "S3CR3T" not in txt
        assert extracted.title == "Report"
        assert "S3CR3T" not in extracted.markdown
        assert all("S3CR3T" not in (node.text or "") for node in structure.nodes)

    @pytest.mark.parametrize(
        "html",
        [
            pytest.param(
                b"<html><body><!-- <script> --><p>kept</p></body></html>",
                id="inside-comment",
            ),
            pytest.param(
                b'<html><body><p title="<script>">kept</p></body></html>',
                id="inside-attribute",
            ),
            pytest.param(
                b"<html><body><textarea><script></textarea><p>kept</p></body></html>",
                id="inside-textarea",
            ),
        ],
    )
    def test_script_tokens_in_non_markup_contexts_do_not_truncate_body(self, html: bytes) -> None:
        """Literal ``<script>`` text inside comments, quoted attributes, or
        RCDATA elements must not trigger raw-text EOF closure."""
        assert "kept" in to_markdown(data=html, format="html")[1]

    @pytest.mark.parametrize("shift", [0, 1, 2, 3, 5, 8, 9, 11])
    def test_an_unterminated_raw_text_block_closes_across_feed_offsets(self, shift: int) -> None:
        """The raw-text EOF closer feeds the tokenizer in 8 KiB slices, so an
        open tag landing anywhere around a slice boundary must still leave the
        document closed at EOF: the payload never reaches the output, while
        the body before it survives."""
        feed = 8 * 1024
        padding = "x" * (feed - len("<script>") - shift)
        html = (
            "<html><head><title>Report</title></head><body><p>before</p>"
            f"{padding}<script>var secret = 'S3CR3T';<p>after</p></body></html>"
        ).encode()

        md = to_markdown(data=html, format="html")[1]
        assert "before" in md
        assert "S3CR3T" not in md
        assert "after" not in md, "the unterminated script must run to EOF"
        extracted = html_extract(data=html)
        assert extracted.title == "Report"
        assert "S3CR3T" not in extracted.markdown

    def test_deeply_nested_html_sets_entries_truncated_on_document_structure(self) -> None:
        """When DOM nesting exceeds the HTML traversal depth ceiling,
        ``document_structure`` must report ``entries_truncated=True`` instead
        of silently dropping deep content."""
        depth = 1100
        html = (
            "<html><body><p>SHALLOW</p>"
            + "<div>" * depth
            + "<h1>DEEPMARK</h1>"
            + "</div>" * depth
            + "</body></html>"
        ).encode()

        report = tors_documents.document_structure(data=html, format="html").payload
        texts = [node.text for node in report.nodes if node.text]
        assert any("DEEPMARK" in text for text in texts) or report.entries_truncated is True


class TestArgumentContract:
    @pytest.mark.parametrize(
        "tags",
        [
            pytest.param("nav", id="bare-str"),
            pytest.param(5, id="int"),
            pytest.param({"nav": True}, id="mapping"),
            pytest.param({"nav", "footer"}, id="set"),
            pytest.param((tag for tag in ["nav"]), id="generator"),
            pytest.param(["nav", 1], id="non-str-entry"),
            pytest.param(["nav", b"nav"], id="bytes-entry"),
            pytest.param([None], id="none-entry"),
        ],
    )
    def test_wrong_types_are_type_errors(self, tags: object) -> None:
        """The house boundary convention: a wrong Python type is a
        ``TypeError`` (a bare ``str`` would otherwise validate its own
        characters one by one)."""
        with pytest.raises(TypeError, match="exclude_tags"):
            to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=tags)

    @pytest.mark.parametrize(
        "tag",
        [
            pytest.param("", id="empty"),
            pytest.param("nav a", id="descendant-combinator"),
            pytest.param("div > p", id="child-combinator"),
            pytest.param("h2 + p", id="adjacent-combinator"),
            pytest.param(".menu", id="class"),
            pytest.param("#ad", id="id"),
            pytest.param("a[href]", id="attribute"),
            pytest.param("li:first-child", id="pseudo-class"),
            pytest.param("nàv", id="non-ascii"),
            pytest.param("1nav", id="leading-digit"),
            pytest.param("-nav", id="leading-hyphen"),
            pytest.param(" nav", id="leading-space"),
        ],
    )
    def test_invalid_tag_names_are_value_errors(self, tag: str) -> None:
        """The engine silently skips a selector it cannot parse, which
        would pass the very content the caller asked to drop: the boundary
        validates instead, so a CSS spelling is a loud ``ValueError``."""
        with pytest.raises(ValueError, match="exclude_tags"):
            to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=[tag])

    def test_a_lying_length_is_walked_not_reserved(self) -> None:
        """The walk iterates the argument and never reads ``__len__``, so a
        sequence claiming 2**62 items converts exactly its real ones
        instead of dying on an impossible reservation."""
        lying = LyingLength(("nav", "footer"))

        assert to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=lying) == (
            to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=["nav", "footer"])
        )

    def test_a_sequence_past_the_cap_is_refused(self) -> None:
        """The cap counts yielded items (duplicates included), which is what
        bounds a sequence whose ``__len__`` lies low or is absent."""
        with pytest.raises(ValueError, match="too many"):
            to_markdown(
                data=HTML_PAGE.encode(),
                format="html",
                exclude_tags=["nav"] * 300,
            )

    def test_the_cap_accepts_256_duplicates_and_refuses_the_257th_yield(self) -> None:
        """The exact boundary is before dedupe: 256 copies of one name are
        valid work, while one more yielded item is the unbounded-walk refusal."""
        expected = to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=["aside"])

        assert (
            to_markdown(
                data=HTML_PAGE.encode(), format="html", exclude_tags=["ASIDE", "aside"] * 128
            )
            == expected
        )
        assert "torque specs" not in expected[1]
        with pytest.raises(ValueError, match="too many"):
            to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=["aside"] * 257)

    def test_an_endless_sequence_stops_at_the_cap_without_reading_len(self) -> None:
        """A finite list cannot prove the unbounded-sequence backstop: this
        iterator never ends and its ``__len__`` is poisonous."""
        endless = EndlessDuplicates()

        with pytest.raises(ValueError, match="too many"):
            to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=endless)

        assert endless.yielded == 257

    def test_a_lone_surrogate_is_a_value_error(self) -> None:
        with pytest.raises(ValueError, match="exclude_tags"):
            to_markdown(data=HTML_PAGE.encode(), format="html", exclude_tags=["nav\ud800"])

    @pytest.mark.parametrize("convert", [to_markdown, to_text], ids=["to_markdown", "to_text"])
    @pytest.mark.parametrize(
        ("data", "format"),
        [
            pytest.param(b"unit,status\nT-101,healthy\n", "csv", id="csv"),
            pytest.param(b"{\\rtf1\\ansi \\fs24 pump}", "rtf", id="rtf"),
        ],
    )
    def test_non_html_formats_refuse_a_non_empty_exclusion(
        self, convert: Callable[..., object], data: bytes, format: str
    ) -> None:
        """Review Focus #4: only the HTML lane has an element tree, so the
        exclusion on any other format is refused, naming the argument and
        the resolved format, never silently ignored. Both conversion
        spellings share the refusal (one spine, one check)."""
        with pytest.raises(ValueError, match="exclude_tags") as caught:
            convert(data=data, format=format, exclude_tags=["nav"])
        assert format in str(caught.value)

    @pytest.mark.parametrize("convert", [to_markdown, to_text], ids=["to_markdown", "to_text"])
    @pytest.mark.parametrize("kind", ["pdf", "docx", "xlsx", "xls"])
    def test_real_binary_formats_refuse_after_content_resolution(
        self, convert: Callable[..., object], kind: str
    ) -> None:
        """Real bytes resolve by content and refuse before their engines run.
        The legacy OLE workbook also pins the content-resolved ``xls`` name,
        not the Excel kind's default ``xlsx`` spelling."""
        data = (
            (Path(__file__).resolve().parent / "legacy_corpus" / "book3.xls").read_bytes()
            if kind == "xls"
            else ENGINES_CORPUS[kind]
        )
        with pytest.raises(ValueError, match="exclude_tags") as caught:
            convert(data=data, exclude_tags=["nav"])
        assert f'not "{kind}"' in str(caught.value)

    def test_an_empty_exclusion_is_accepted_on_every_format(self) -> None:
        """An empty list asks for nothing, so it is the identity everywhere:
        no format refuses it."""
        resolved, markdown = to_markdown(
            data=b"unit,status\nT-101,healthy\n", format="csv", exclude_tags=[]
        )

        assert resolved is documents.Format.CSV
        assert "T-101" in markdown

    def test_tag_validation_precedes_the_read(self, tmp_path: Path) -> None:
        """The names are validated under the GIL, before the detached read:
        a malformed list on a path that does not exist answers the tag
        refusal, not the file error (nothing was read for a call that could
        never run)."""
        with pytest.raises(ValueError, match="exclude_tags"):
            to_markdown(tmp_path / "absent.html", exclude_tags=["nav a"])

    def test_the_format_refusal_follows_resolution_not_the_read(self, tmp_path: Path) -> None:
        """The non-HTML refusal is a statement about the resolved document,
        so it runs after the read and format resolution, inside the detached
        pass: a valid exclusion list on a missing file is still the file
        error."""
        with pytest.raises(FileNotFoundError):
            to_markdown(tmp_path / "absent.html", exclude_tags=["nav"])


class TestAsyncTwins:
    @pytest.mark.parametrize("aio_module", [payload_aio, shim_aio], ids=["payload", "shim"])
    def test_both_aio_modules_carry_exclude_tags(self, aio_module: ModuleType) -> None:
        expected = to_markdown(
            data=HTML_PAGE.encode(), format="html", exclude_tags=documents.HTML_BOILERPLATE_TAGS
        )
        text = to_text(
            data=HTML_PAGE.encode(), format="html", exclude_tags=documents.HTML_BOILERPLATE_TAGS
        )

        assert (
            asyncio.run(
                aio_module.to_markdown(
                    data=HTML_PAGE.encode(),
                    format="html",
                    exclude_tags=documents.HTML_BOILERPLATE_TAGS,
                )
            )
            == expected
        )
        assert (
            asyncio.run(
                aio_module.to_text(
                    data=HTML_PAGE.encode(),
                    format="html",
                    exclude_tags=documents.HTML_BOILERPLATE_TAGS,
                )
            )
            == text
        )

    def test_the_async_spelling_surfaces_the_same_refusals(self) -> None:
        """The argument contract is the native validator's, so the thread
        hop cannot swallow it: a malformed name is still a ``ValueError``."""
        with pytest.raises(ValueError, match="exclude_tags"):
            asyncio.run(
                payload_aio.to_markdown(
                    data=HTML_PAGE.encode(), format="html", exclude_tags=["nav a"]
                )
            )


# The title-scanning gate's fixtures. TITLE_PAGE is a whole document whose
# head carries the real title (entities and all) ahead of a body; the traps
# below each spell a fake `<title>` in a context that is not the document's
# title element, always in front of the real one.
TITLE_PAGE = (
    "<!DOCTYPE html><html><head>"
    "<title>Quarterly report &amp; appendices &#x2014; caf&eacute;</title>"
    "</head><body><h1>Pump overhaul</h1></body></html>"
)
TITLE_PAGE_TITLE = "Quarterly report & appendices — café"

FAKE_TITLE_TRAPS = {
    "comment": "<!-- <title>fake</title> -->",
    "script": '<script>var s = "<title>fake</title>";</script>',
    # An inner </script> in double-escaped script data changes the
    # tokenizer state; it does not close the script element.
    "script-double-escaped": ("<script><!--<script></script><title>fake</title>--></script>"),
    "style": "<style>/* <title>fake</title> */</style>",
    "noscript": "<noscript><title>fake</title></noscript>",
    "template": "<template><title>fake</title></template>",
    "nested-template": (
        "<template><template><title>fake</title></template><title>fake</title></template>"
    ),
    "svg": "<svg><title>Logo</title></svg>",
    "nested-svg": "<svg><svg><title>Logo</title></svg><title>Logo</title></svg>",
    # MathML is foreign content too: `<math><title>` is MathML's own element,
    # not the document's title.
    "math": "<math><title>math</title></math>",
    # Foreign content honours a self-closing `<title/>`, so it must not open
    # HTML RCDATA that would swallow the template's end tag.
    "template-svg-self-closing-title": "<template><svg><title/></svg></template>",
    # A breakout tag (`br`, `p`, …) closes foreign content and is
    # reprocessed as HTML, so the document title after it is real even
    # though the SVG was never closed.
    "svg-breakout-start-tag": "<svg><br>",
    "svg-breakout-end-tag": "<svg></p>",
    # CDATA is text in foreign content: an SVG spelling inside it cannot
    # add depth and hide the document title that follows the real SVG.
    "svg-cdata": "<svg><![CDATA[><svg>]]></svg>",
    # CDATA remains text when the SVG is nested inside a template too;
    # its markup spellings cannot close the template or expose a title.
    "template-svg-cdata": (
        "<template><svg><![CDATA[></template><title>fake</title>]]></svg></template>"
    ),
    # Foreign content honours this self-closing spelling even though HTML
    # template content ignores it; it must not add unclosed template depth.
    "template-svg-self-closing-template": (
        "<template><svg><template/><title>fake</title></svg></template>"
    ),
    # With no whitespace before />, the slash is part of the unquoted value,
    # not a self-closing flag; the SVG title remains foreign content.
    "svg-unquoted-value-slash": "<svg x=y/><title>Logo</title></svg>",
    "attribute": '<div data-x="<title>fake</title>"></div>',
    "textarea": "<textarea><title>fake</title></textarea>",
    # HTML closes a comment on --!> as well as -->; treating the former as
    # unterminated hides the document title that follows it.
    "comment-end-bang": "<!-- <title>fake</title> --!>",
    # HTML raw text inside a template is still raw text: markup spelled by
    # a script string can neither close nor open a template element.
    "template-script-close": (
        '<template><script>var s = "</template><title>fake</title>";</script></template>'
    ),
    "template-script-open": '<template><script>var s = "<template>";</script></template>',
    # Quotes only open quoted values in HTML's before-attribute-value state.
    # In an attribute name or an unquoted value they are parse-error text,
    # so the following > still closes the tag and exposes the real title.
    "attribute-name-quote": '<div ">',
    "before-attribute-name-equals": '<div =">',
    "unquoted-attribute-quote": '<div x=a">',
    "end-tag-name-equals": '</div=">',
    # A non-letter after </ starts a bogus comment, whose first > closes
    # it; the quote after = does not open an attribute value.
    "bogus-end-tag": '</ =x=">',
    # A bogus comment ends at its first >; quotes have no special meaning.
    "bogus-comment-quoted-gt": '<!bogus ">',
    # So does a malformed DOCTYPE once it enters its bogus state.
    "doctype-malformed-quote": '<!DOCTYPE ">',
}


_HTML_TITLE_CPU_CHILD = r"""
import sys, time
from tors_documents import html_title

kind = sys.argv[1]
n = int(sys.argv[2])
if kind == "escaped-script":
    page = b"<script><!--" + b"<x" * n + b"--></script><title>Real</title>"
elif kind == "tag-closers":
    page = b">" * n + b"<title>Real</title>"
elif kind == "nested-elements":
    page = b"<div>" * n + b"</div>" * n + b"<title>Real</title>"
    assert len(page) < 2 * 1024 * 1024
elif kind == "inert-titles":
    page = (
        b"<template>" + b"<span>" * n + b"<title>fake</title>" * n
        + b"</span>" * n + b"</template><title>Real</title>"
    )
    assert len(page) < 4 * 1024 * 1024
else:
    raise SystemExit(f"unknown kind {kind}")
# Process CPU time excludes ambient runner contention and still counts
# any worker-thread CPU, so the ceiling judges computational cost. A
# single draw suffices for this 5 CPU-second absolute ceiling: a breach
# spans hundreds of scheduler ticks even on a coarse process clock.
t0 = time.process_time()
title = html_title(data=page)
cpu = time.process_time() - t0
assert title == "Real"
print(f"cpu={cpu:.3f}s input_bytes={len(page)}")
"""


def _assert_html_title_cpu_ceiling(kind: str, n: int, expected_input_bytes: int) -> None:
    """Run one ``html_title`` linear-cost shape in a disposable child and
    assert its process CPU cost stays under the 5 CPU-second ceiling.

    The 30s subprocess timeout is a wall-clock hang guard, not a performance
    assertion: the child measures its own CPU cost, and on timeout the
    captured stdout and stderr accompany a neutral diagnosis."""
    timeout = 30.0
    try:
        done = subprocess.run(
            [sys.executable, "-c", textwrap.dedent(_HTML_TITLE_CPU_CHILD), kind, str(n)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else exc.stdout or ""
        )
        stderr = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else exc.stderr or ""
        )
        pytest.fail(
            f"{kind} child did not finish within the {timeout:g}s wall-clock hang "
            f"guard (a hang, a severe complexity regression, or a heavily loaded "
            f"runner):\n"
            f"stdout:\n{stdout}\nstderr:\n{stderr}"
        )

    assert done.returncode == 0, (
        f"{kind} child failed (rc={done.returncode}):\n"
        f"stdout:\n{done.stdout}\nstderr:\n{done.stderr}"
    )
    found = re.fullmatch(r"cpu=(\d+(?:\.\d+)?)s input_bytes=(\d+)", done.stdout.strip())
    assert found, (
        f"{kind} child did not produce the expected CPU time and input byte report:\n"
        f"stdout:\n{done.stdout}\nstderr:\n{done.stderr}"
    )
    input_bytes = int(found.group(2))
    assert input_bytes == expected_input_bytes, (
        f"{kind} child reported {input_bytes} input bytes, expected "
        f"{expected_input_bytes}:\nstdout:\n{done.stdout}\nstderr:\n{done.stderr}"
    )
    assert float(found.group(1)) < 5.0, (
        f"{kind} html_title took {found.group(1)} CPU seconds on n={n}, exceeding the "
        f"5 CPU-second linear-cost ceiling:\nstdout:\n{done.stdout}\nstderr:\n{done.stderr}"
    )


class TestHtmlTitle:
    def test_the_title_comes_from_both_the_path_and_data_spellings(self, tmp_path: Path) -> None:
        page = tmp_path / "report.html"
        page.write_text(TITLE_PAGE, encoding="utf-8")

        assert documents.html_title(page) == TITLE_PAGE_TITLE
        assert documents.html_title(data=TITLE_PAGE.encode()) == TITLE_PAGE_TITLE
        assert html_title(data=TITLE_PAGE.encode()) == TITLE_PAGE_TITLE

    @pytest.mark.parametrize("trap", list(FAKE_TITLE_TRAPS.values()), ids=list(FAKE_TITLE_TRAPS))
    def test_an_embedded_fake_title_never_wins(self, trap: str) -> None:
        """Review Focus #2: a `<title>` spelling inside a comment, a raw-text
        element, an inert/foreign subtree (nested included), or a start tag's
        quoted attribute is never an element, so the document's own title
        wins."""
        page = f"<!DOCTYPE html><html><head>{trap}<title>Real</title></head><body></body></html>"
        assert documents.html_title(data=page.encode()) == "Real"

    def test_a_title_inside_an_unterminated_comment_is_not_a_title(self) -> None:
        assert documents.html_title(data=b"<!-- <title>fake</title>") is None

    def test_plaintext_has_no_end_tag(self) -> None:
        assert documents.html_title(data=b"<plaintext></plaintext><title>fake</title>") is None

    def test_a_template_end_tag_inside_foreign_content_breaks_out(self) -> None:
        """A ``</template>`` in foreign content closes its HTML template
        ancestor (the parser pops through the open SVG), so the document's
        title is the HTML title that follows, ahead of the trailing one."""
        page = (
            "<template><svg><script></template><title>foreign-close</title>"
            "</script></svg></template><title>Late</title>"
        )

        assert documents.html_title(data=page.encode()) == "foreign-close"

    def test_html_rules_apply_under_a_foreign_integration_point(self) -> None:
        """The control for the self-closing rule: inside ``foreignObject``
        the content is HTML again, so ``<script/>`` is an open HTML script
        whose text runs to EOF and leaves no title."""
        page = (
            "<template><svg><foreignObject><script/></foreignObject></svg>"
            "</template><title>Real</title>"
        )

        assert documents.html_title(data=page.encode()) is None

    @pytest.mark.parametrize("foreign_name", ["mglyph", "malignmark"])
    def test_mathml_text_integration_exceptions_use_foreign_rules(self, foreign_name: str) -> None:
        """``mglyph``/``malignmark`` are the MathML text integration
        point's foreign-content exceptions. Their self-closing title closes
        instead of opening HTML RCDATA, so the later document title wins."""
        page = (f"<math><mtext><{foreign_name}><title/></mtext></math><title>Real</title>").encode()

        assert documents.html_title(data=page) == "Real"
        assert documents.html_extract(data=page).title == "Real"

    def test_mathml_exceptions_do_not_apply_beneath_an_html_element(self) -> None:
        """The exception belongs to a DIRECT child of the MathML text
        integration point. Below an HTML ``span``, ``mglyph`` is HTML too:
        its title's slash is ignored and RCDATA runs to EOF — that
        unterminated title element is the document's first one, and its
        text (tags stripped) reaches the real title's spelling."""
        page = b"<math><mtext><span><mglyph><title/></span></mtext></math><title>Real</title>"

        assert documents.html_title(data=page) == "Real"
        assert documents.html_extract(data=page).title == "Real"

    @pytest.mark.parametrize(
        ("page", "expected"),
        [
            pytest.param(
                b"<select><title>fake</title></select><title>Real</title>",
                "fake",
                id="select-title-is-an-element",
            ),
            pytest.param(
                b"<select><title/></select><title>Real</title>",
                "Real",
                id="select-self-closing-title-is-rcdata-to-eof",
            ),
            pytest.param(
                b"<frameset><title>fake</title></frameset>",
                None,
                id="frameset-ignored-title",
            ),
        ],
    )
    def test_html_insertion_modes_decide_whether_a_title_token_is_an_element(
        self, page: bytes, expected: str | None
    ) -> None:
        """A frameset document's insertion mode drops title tokens whole —
        they must not become document titles merely because their spelling
        looks like markup outside a raw-text or foreign subtree. html5ever
        parses a select's children with the ordinary in-body rules, so its
        title token is an element like any other and, being first, IS the title."""
        assert documents.html_title(data=page) == expected
        assert documents.html_extract(data=page).title == expected

    @pytest.mark.parametrize(
        ("page", "expected"),
        [
            pytest.param(
                b"<select><style></select><title>Real</title>",
                None,
                id="select-raw-text-spelling-swallows-the-rest",
            ),
            pytest.param(
                b"<select><div><title>fake</title></div></select><title>Real</title>",
                "fake",
                id="select-ordinary-element-stays-open",
            ),
            pytest.param(
                b"<select><script>x</script><title>fake</title></select><title>Real</title>",
                "fake",
                id="select-keeps-script-raw-text",
            ),
            pytest.param(
                b"<select><input><title>fake</title></select><title>Real</title>",
                "fake",
                id="select-an-input-is-void-and-the-title-follows",
            ),
            pytest.param(
                b"<select><textarea></textarea><title>fake</title></select><title>Real</title>",
                "fake",
                id="select-a-textarea-keeps-its-own-raw-text",
            ),
            pytest.param(
                b"<select><select><title>fake</title></select><title>Real</title>",
                "fake",
                id="select-a-nested-select-is-an-ordinary-element",
            ),
        ],
    )
    def test_a_select_parses_its_children_with_the_ordinary_in_body_rules(
        self, page: bytes, expected: str | None
    ) -> None:
        """html5ever parses a select's children with the ordinary "in body"
        rules (it has no "in select" insertion mode): a raw-text spelling
        swallows the rest of the document, and every other element stays
        open, so a title inside the select is the document's title."""
        assert documents.html_title(data=page) == expected
        assert documents.html_extract(data=page).title == expected

    @pytest.mark.parametrize(
        ("page", "expected"),
        [
            pytest.param(
                b"<frameset></frameset><title>Real</title>",
                None,
                id="frameset-is-a-frameset-document-past-its-end-tag",
            ),
            pytest.param(
                b"<div><frameset><title>fake</title></frameset></div><title>Real</title>",
                None,
                id="frameset-is-a-frameset-document-after-an-element",
            ),
            pytest.param(
                b"<p>x</p><frameset><title>fake</title></frameset>",
                "fake",
                id="body-text-keeps-the-frameset-token-ignored",
            ),
            pytest.param(
                b"<pre><frameset><title>fake</title></frameset>",
                "fake",
                id="pre-keeps-the-frameset-token-ignored",
            ),
            pytest.param(
                b"<img src=x><frameset><title>fake</title></frameset>",
                "fake",
                id="an-image-keeps-the-frameset-token-ignored",
            ),
            pytest.param(
                b"<area><frameset><title>fake</title></frameset>",
                "fake",
                id="a-void-element-keeps-the-frameset-token-ignored",
            ),
            pytest.param(
                b"<image><frameset><title>fake</title></frameset>",
                "fake",
                id="the-image-alias-is-an-image",
            ),
            pytest.param(
                b"<svg>x</svg><frameset><title>fake</title></frameset>",
                "fake",
                id="foreign-text-keeps-the-frameset-token-ignored",
            ),
            pytest.param(
                b"<input><frameset><title>fake</title></frameset>",
                "fake",
                id="html-input-clears-frameset-ok",
            ),
            pytest.param(
                b"<head><input type=hidden></head><frameset><title>fake</title></frameset>",
                None,
                id="a-hidden-input-keeps-frameset-ok",
            ),
            pytest.param(
                b"<template></template><frameset><title>fake</title></frameset>",
                None,
                id="a-template-does-not-clear-frameset-ok",
            ),
            pytest.param(
                b"<svg><input></input></svg><frameset><title>fake</title></frameset>",
                None,
                id="foreign-input-does-not-clear-frameset-ok",
            ),
        ],
    )
    def test_a_frameset_document_holds_no_title(self, page: bytes, expected: str | None) -> None:
        """A ``frameset`` the parser accepts makes a document that can
        hold no title element at all; body content or ``pre``/``listing``
        keeps the parser's ``frameset-ok`` flag false instead, so the
        token is ignored and a title inside it is an ordinary element."""
        assert documents.html_title(data=page) == expected
        assert documents.html_extract(data=page).title == expected

    def test_an_explicit_body_start_tag_prevents_a_later_frameset_document(self) -> None:
        """The parser's "after head" rule for an explicit ``body`` start
        tag clears ``frameset-ok``, so the later frameset token is ignored
        and its HTML title remains real."""
        page = (
            b"<html><head></head><body><script>x</script></body></html>"
            b"<frameset><title>Real</title></frameset>"
        )

        assert documents.html_title(data=page) == "Real"
        assert documents.html_extract(data=page).title == "Real"

    def test_raw_text_characters_do_not_clear_frameset_ok(self) -> None:
        """A raw-text element's characters are inserted in the parser's
        "text" mode, which leaves ``frameset-ok`` set: only its start tag
        can block a frameset, and ``script`` is not in that class. The
        implicit body the parser inserts here still allows the frameset."""
        page = b"<html><head></head><script>x</script><frameset><title>fake</title></frameset>"

        assert documents.html_title(data=page) is None
        assert documents.html_extract(data=page).title is None

    def test_a_foreign_template_end_tag_does_not_close_the_html_template(self) -> None:
        """A non-self-closing ``template`` in SVG is a foreign element;
        its end tag closes that element, not the HTML template ancestor."""
        page = (
            "<template><svg><template></template><title>fake</title>"
            "</svg></template><title>Real</title>"
        )

        assert documents.html_title(data=page.encode()) == "Real"

    def test_a_foreign_title_end_tag_does_not_close_an_outer_svg_title(self) -> None:
        """MathML has no SVG-style ``title`` integration point. Its
        foreign title's end tag must not close an outer SVG title frame;
        the following HTML-integration-point script therefore stays raw."""
        page = "<svg><title><math><title></title></math><script/></title></svg><title>Real</title>"

        assert documents.html_title(data=page.encode()) is None

    def test_an_html_template_is_an_end_tag_barrier_inside_foreign_content(self) -> None:
        """An HTML template opened under an SVG integration point is still
        a special-element barrier: an outer ``</svg>`` cannot jump over it
        and expose the template's fake title as document content."""
        page = (
            "<svg><foreignObject><template></svg><title>fake</title>"
            "</template></foreignObject></svg><title>Real</title>"
        )

        assert documents.html_title(data=page.encode()) == "Real"

    def test_a_select_title_token_inside_foreign_content_is_an_element(self) -> None:
        """html5ever parses a select's children with the ordinary in-body
        rules, so its title token is an element; the ``</svg>`` end tag above
        it cannot change that."""
        page = (
            b"<svg><foreignObject><select></svg><title>fake</title>"
            b"</select></foreignObject></svg><title>Real</title>"
        )

        assert documents.html_title(data=page) == "fake"
        assert documents.html_extract(data=page).title == "fake"

    def test_the_first_title_wins_and_an_unclosed_title_runs_to_eof(self) -> None:
        assert documents.html_title(data=b"<title>First</title><title>Second</title>") == "First"
        assert documents.html_title(data=b"<title>Open") == "Open"

    def test_an_unterminated_nested_tag_is_dropped_at_eof(self) -> None:
        assert documents.html_title(data=b"<title>before <b") == "before"

    def test_implicit_head_and_case_insensitive_title_tags(self) -> None:
        assert documents.html_title(data=b"<TITLE>Real</TITLE>") == "Real"

    def test_vertical_tab_is_not_an_html_tag_name_boundary(self) -> None:
        """HTML whitespace excludes VT: it belongs to the tag name, so this
        lookalike is not a title element and cannot hide the real title."""
        page = b"<title\x0b>fake</title><title>Real</title>"

        assert documents.html_title(data=page) == "Real"
        assert documents.html_extract(data=page).title == "Real"

    def test_raw_cr_and_crlf_are_whitespace(self) -> None:
        assert documents.html_title(data=b"<title>a\rb\r\nc</title>") == "a b c"

    def test_the_output_is_sanitized_for_a_database_column(self) -> None:
        """Review Focus #3: nested markup stripped, entities decoded once,
        C0/DEL controls replaced with spaces, and Unicode whitespace
        collapsed and trimmed. A raw NUL never arrives as one — a title's
        RCDATA turns it into U+FFFD, so no NUL survives and the replacement
        character (a storable character) is kept."""
        page = "<title>  Q3 \x00<b>Results</b>  \x01\x7f\r\n &amp;  caf&eacute;  </title>"

        title = documents.html_title(data=page.encode())

        assert title == "Q3 \ufffdResults & café"
        assert "\x00" not in title
        # a numeric reference to a control character decodes to CR, which the
        # sanitization (running after the entity decode) turns into a space
        assert documents.html_title(data=b"<title>a&#13;b</title>") == "a b"
        # a non-breaking space is Unicode whitespace: collapsed, not kept
        assert documents.html_title(data=b"<title>a&nbsp;b</title>") == "a b"

    @pytest.mark.parametrize(
        ("page", "expected"),
        [
            pytest.param(
                b"<title>before &lt;b&gt;literal&lt;/b&gt; after</title>",
                "before <b>literal</b> after",
                id="encoded-inline-markup",
            ),
            pytest.param(
                b"<title>&lt;not a tag&gt;</title>",
                "<not a tag>",
                id="encoded-tag-shaped-text",
            ),
        ],
    )
    def test_character_references_decode_to_text_not_markup(
        self, page: bytes, expected: str
    ) -> None:
        """Only literal RCDATA markup is stripped. An entity-encoded ``<``
        is character data, not license to delete the text around it after
        decoding."""
        assert documents.html_title(data=page) == expected
        assert documents.html_extract(data=page).title == expected

    @pytest.mark.parametrize(
        ("page", "expected"),
        [
            pytest.param(
                b'<head><input type="&#104;idden"></head><frameset><title>fake</title></frameset>',
                None,
                id="hidden-input-keeps-frameset-eligibility",
            ),
            pytest.param(
                b'<math><annotation-xml encoding="&#116;ext/html">'
                b"<title>fake</title></annotation-xml></math><title>Real</title>",
                "fake",
                id="annotation-xml-becomes-an-html-integration-point",
            ),
        ],
    )
    def test_tree_construction_attributes_decode_character_references(
        self, page: bytes, expected: str | None
    ) -> None:
        """Preserving raw title RCDATA must not disable references in
        attributes: the parser uses decoded ``input.type`` for frameset
        eligibility and ``annotation-xml.encoding`` for HTML integration."""
        assert documents.html_title(data=page) == expected
        assert documents.html_extract(data=page).title == expected

    def test_html_integration_point_titles_and_a_quoted_doctype_gt_win(self) -> None:
        """A MathML/SVG integration point's ``<title>`` is an HTML title
        element in the document tree (so, being first, it wins over a later
        top-level title), and a DOCTYPE token ends at its first ``>`` even
        inside a quoted public identifier."""
        integration_point = (
            b"<svg><foreignObject><title>fake</title></foreignObject></svg><title>Real</title>"
        )
        assert documents.html_title(data=integration_point) == "fake"
        mathml_point = b"<math><mtext><title>fake</title></mtext></math><title>Real</title>"
        assert documents.html_title(data=mathml_point) == "fake"
        # MathML's annotation-xml is an HTML integration point when its
        # encoding says so.
        annotation_xml = (
            b"<math><mtext><annotation-xml encoding=text/html>"
            b"<title>fake</title></annotation-xml></mtext></math>"
            b"<title>Real</title>"
        )
        assert documents.html_title(data=annotation_xml) == "fake"
        doctype_quote = b'<!DOCTYPE html PUBLIC "><title>fake</title>">'
        assert documents.html_title(data=doctype_quote) == "fake"

    def test_a_multi_megabyte_unclosed_title_stays_bounded(self) -> None:
        """An adversarial multi-megabyte unclosed title is linear and
        bounded: only the title's own text is accumulated (never the rest
        of the document), and the codepoint budget truncates it."""
        page = b"<title>" + b"more text " * 200_000

        assert documents.html_title(data=page, max_chars=4) == "more"

    def test_deeply_nested_elements_extract_title_linearly(self) -> None:
        """Deeply nested ordinary HTML elements must not trigger quadratic
        DOM tree-builder scans before the document title."""
        page = (b"<div>" * 100_000) + b"<title>Deep Title</title>"

        assert documents.html_title(data=page) == "Deep Title"

    @pytest.mark.parametrize("pad_len", [4096, 8192, 16384])
    def test_a_zwnbsp_is_title_text_at_any_feed_offset(self, pad_len: int) -> None:
        """The feed is chunked, but the tokenizer's BOM discard is a
        stream-once rule that has already run at the door: a U+FEFF inside a
        title is kept whether it lands on a chunk boundary or beside one."""
        for shift in (0, 1, -1):
            pad = "x" * (pad_len + shift)
            page = f"<title>{pad}\ufefftail</title>".encode()
            assert documents.html_title(data=page) == f"{pad}\ufefftail", shift

    def test_a_zwnbsp_at_a_feed_head_still_clears_frameset_ok(self) -> None:
        """A U+FEFF is a non-whitespace body character token, so it clears
        ``frameset-ok`` and the frameset that follows it opens no frameset
        document. Every pre-capture feed ends at a ``>``, so this one sits at
        a feed head however the chunk size is chosen."""
        page = "<x>\ufeff<frameset><title>fake</title></frameset>".encode()

        assert documents.html_title(data=page) == "fake"
        assert documents.html_extract(data=page).title == "fake"

    @pytest.mark.parametrize(
        "document",
        [
            b"<title></title>",
            b"<title/>",
            b"<title>   </title>",
            b"<html><body>no title here</body></html>",
            b"",
        ],
        ids=["empty", "self-closing", "whitespace", "no-title", "empty-input"],
    )
    def test_a_title_less_document_is_none_not_an_error(self, document: bytes) -> None:
        assert documents.html_title(data=document) is None

    def test_a_nul_becomes_a_replacement_character_not_an_empty_title(self) -> None:
        """A title's RCDATA turns a NUL into U+FFFD, a real (storable)
        character, so the title is not empty."""
        assert documents.html_title(data=b"<title>\x00\x01</title>") == "\ufffd"

    def test_max_chars_truncates_at_codepoints_never_mid_character(self) -> None:
        html = b"<title>Quarterly Results</title>"
        assert documents.html_title(data=html, max_chars=9) == "Quarterly"
        # a cut that would land on a space drops it
        assert documents.html_title(data=html, max_chars=10) == "Quarterly"
        assert documents.html_title(data=html, max_chars=99) == "Quarterly Results"
        multibyte = "<title>日本語のテキスト</title>".encode()
        assert documents.html_title(data=multibyte, max_chars=3) == "日本語"
        # Markup stripping and entity decoding precede the codepoint budget.
        assert (
            documents.html_title(data=b"<title>Q3 <b>Results</b></title>", max_chars=10)
            == "Q3 Results"
        )
        assert documents.html_title(data=b"<title>&amp;x</title>", max_chars=1) == "&"

    @pytest.mark.parametrize(
        ("bad", "error"),
        [
            (0, ValueError),
            (-1, ValueError),
            (2**70, ValueError),
            (True, TypeError),
            (1.5, TypeError),
            ("5", TypeError),
        ],
        ids=["zero", "negative", "too-large", "bool", "float", "str"],
    )
    def test_max_chars_must_be_a_positive_int(self, bad: object, error: type[Exception]) -> None:
        with pytest.raises(error, match="max_chars"):
            documents.html_title(data=b"<title>Real</title>", max_chars=bad)

    def test_max_bytes_binds_before_the_read_and_before_the_copy(self, tmp_path: Path) -> None:
        page = tmp_path / "report.html"
        page.write_bytes(TITLE_PAGE.encode())
        budget = len(TITLE_PAGE.encode())

        assert documents.html_title(page, max_bytes=budget) == TITLE_PAGE_TITLE
        for call in (
            lambda: documents.html_title(page, max_bytes=budget - 1),
            lambda: documents.html_title(data=TITLE_PAGE.encode(), max_bytes=budget - 1),
        ):
            with pytest.raises(ValueError, match="max_bytes"):
                call()

    def test_max_chars_is_validated_before_anything_is_read(self, tmp_path: Path) -> None:
        """The argument contract runs under the GIL, before the detached pass:
        a bad budget on an absent path answers its own refusal, not the file
        error (nothing was read for a call that could never run)."""
        with pytest.raises(ValueError, match="max_chars"):
            documents.html_title(tmp_path / "absent.html", max_chars=0)

    def test_path_and_data_are_exclusive_and_data_is_strict_bytes(self, tmp_path: Path) -> None:
        page = tmp_path / "report.html"
        page.write_text(TITLE_PAGE, encoding="utf-8")

        with pytest.raises(ValueError, match="either path or data"):
            documents.html_title(page, data=TITLE_PAGE.encode())
        with pytest.raises(TypeError, match="missing required argument"):
            documents.html_title()
        for not_bytes in (bytearray(b"<title>x</title>"), "<title>x</title>", 5):
            with pytest.raises(TypeError, match="data must be bytes"):
                documents.html_title(data=not_bytes)

    def test_a_non_regular_path_is_refused_before_the_read(self) -> None:
        with pytest.raises(ValueError, match="path must name a regular file"):
            documents.html_title("/dev/null")

    def test_cpu_ceiling_timeout_diagnostic_decodes_child_output(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def timeout_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(
                cmd=["python"],
                timeout=30.0,
                output=b"partial stdout\n",
                stderr=b"stderr \xff tail\n",
            )

        monkeypatch.setattr(subprocess, "run", timeout_run)

        with pytest.raises(pytest.fail.Exception) as caught:
            _assert_html_title_cpu_ceiling("tag-closers", 1, 20)

        message = str(caught.value)
        assert "30s wall-clock hang guard" in message
        assert "a hang, a severe complexity regression, or a heavily loaded runner" in message
        assert "stdout:\npartial stdout\n" in message
        assert "stderr:\nstderr \ufffd tail\n" in message

    def test_cpu_ceiling_requires_an_exact_child_report(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def noisy_run(*_args: object, **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                args=["python"],
                returncode=0,
                stdout="native diagnostic\ncpu=0.010s input_bytes=20\n",
                stderr="",
            )

        monkeypatch.setattr(subprocess, "run", noisy_run)

        with pytest.raises(
            AssertionError, match="did not produce the expected CPU time and input byte report"
        ):
            _assert_html_title_cpu_ceiling("tag-closers", 1, 20)

    @pytest.mark.timing
    def test_escaped_script_tag_candidates_do_not_rescan_the_remaining_input(self) -> None:
        """Every ``<x`` in escaped script data is a non-match, not license
        to rescan the rest of the script for a tag-name boundary."""
        _assert_html_title_cpu_ceiling("escaped-script", 500_000, 1_000_043)

    @pytest.mark.timing
    def test_plain_text_tag_closers_stay_under_the_cpu_ceiling(self) -> None:
        """The raw-RCDATA feed boundary must keep ordinary text with
        millions of ``>`` characters inside the 5 CPU-second linear-cost
        ceiling."""
        _assert_html_title_cpu_ceiling("tag-closers", 4_000_000, 4_000_019)

    @pytest.mark.timing
    def test_deeply_nested_elements_stay_under_the_cpu_ceiling(self) -> None:
        """The zero-DOM ``html5ever`` tokenizer sink scans deeply nested
        ordinary elements in strictly linear time (no DOM tree construction or
        open-element stack scan). The process CPU ceiling trips on any
        regression back to quadratic depth scaling."""
        _assert_html_title_cpu_ceiling("nested-elements", 25_000, 275_019)

    @pytest.mark.timing
    def test_inert_title_classification_does_not_walk_deep_ancestry(self) -> None:
        """``<template>`` membership is tracked in O(1) on the tokenizer sink's
        context stack rather than walking deep element ancestry on every
        ``<title>`` token."""
        _assert_html_title_cpu_ceiling("inert-titles", 100_000, 3_200_040)

    def test_a_path_read_under_no_budget_is_bounded_by_the_html_lane_ceiling(
        self, tmp_path: Path
    ) -> None:
        """The docstring's documented read bound: under ``max_bytes=None`` a
        ``path=`` call reads under the HTML lane's 32 MiB default ceiling
        (the phase-2 provisional refusal), while the same bytes handed as
        ``data=`` are scanned: the caller already holds them and the scan is
        linear, so no read ceiling applies."""
        page = tmp_path / "huge.html"
        page.write_bytes(b"<title>Real</title>" + b"<p>filler</p>" * 3_000_000)
        assert page.stat().st_size > 32 * 1024 * 1024

        with pytest.raises(ValueError, match="default read ceiling"):
            documents.html_title(page)
        assert documents.html_title(data=page.read_bytes()) == "Real"


class TestHtmlTitleAsyncTwins:
    @pytest.mark.parametrize("aio_module", [payload_aio, shim_aio], ids=["payload", "shim"])
    def test_both_aio_modules_carry_html_title(
        self, aio_module: ModuleType, tmp_path: Path
    ) -> None:
        page = tmp_path / "report.html"
        page.write_text(TITLE_PAGE, encoding="utf-8")

        assert asyncio.run(aio_module.html_title(data=TITLE_PAGE.encode())) == TITLE_PAGE_TITLE
        assert asyncio.run(aio_module.html_title(page, max_chars=9)) == "Quarterly"

    def test_the_async_spelling_surfaces_the_same_refusals(self) -> None:
        with pytest.raises(ValueError, match="max_chars"):
            asyncio.run(payload_aio.html_title(data=b"<title>Real</title>", max_chars=0))


class TestHtmlExtract:
    """Review Focus #5's gate: the fused pass is exactly its two
    constituents (the raw-HTML title scan, the forced-HTML conversion with
    ``exclude_tags``) answered from one read, with the ordering invariant
    that makes the title survive an exclusion of the head it lives in."""

    def test_one_read_answers_with_the_two_constituents_own_answers(self, tmp_path: Path) -> None:
        page = tmp_path / "report.html"
        page.write_text(HTML_PAGE, encoding="utf-8")

        result = documents.html_extract(page, exclude_tags=documents.HTML_BOILERPLATE_TAGS)

        assert isinstance(result, tors_documents.HtmlExtractResult)
        # parity: the standalone scanner's title, the conversion pair's
        # forced-HTML markdown
        assert result.title == documents.html_title(page) == "Quarterly report"
        assert (
            result.markdown
            == to_markdown(page, format="html", exclude_tags=documents.HTML_BOILERPLATE_TAGS)[1]
        )
        assert "Pump overhaul" in result.markdown
        for noise in BOILERPLATE_TEXT:
            assert noise not in result.markdown, noise
        # the data= spelling is the same call
        assert (
            documents.html_extract(
                data=page.read_bytes(), exclude_tags=documents.HTML_BOILERPLATE_TAGS
            )
            == result
        )

    def test_the_title_is_the_context_aware_scan_the_standalone_lane_makes(self) -> None:
        """``.title`` is the same scan ``html_title`` runs, so the foreign and
        HTML context transitions answer identically through both lanes."""
        for page in (
            b"<math><title>math</title></math><title>Real</title>",
            b"<template><svg><title/></svg></template><title>Real</title>",
            b"<svg><br><title>Real</title>",
        ):
            assert (
                documents.html_extract(data=page).title == documents.html_title(data=page) == "Real"
            )

    def test_the_title_survives_excluding_the_head_it_lives_in(self) -> None:
        """The ordering invariant: ``.title`` is scanned from the RAW HTML
        before ``exclude_tags`` runs. Excluding ``head`` and ``title`` drops
        the whole head from ``.markdown``, so a title read after the
        exclusion would be ``None``."""
        excluded = (*documents.HTML_BOILERPLATE_TAGS, "head", "title")

        result = documents.html_extract(data=HTML_PAGE.encode(), exclude_tags=excluded)

        assert result.title == "Quarterly report"
        assert "Quarterly report" not in result.markdown

    def test_no_yaml_frontmatter_and_a_body_rule_is_kept(self) -> None:
        """Zero YAML frontmatter is emitted for the page's ``<title>``
        (``extract_metadata: false``), while a body whose first element
        renders as a ``---`` rule keeps that rule: the leading ``---`` is
        the body's own markdown, not frontmatter to strip."""
        page = b"<html><head><title>T</title></head><body><hr><p>Body text</p></body></html>"

        result = documents.html_extract(data=page)

        assert result.title == "T"
        assert result.markdown.startswith("---"), result.markdown
        assert "title:" not in result.markdown
        assert "Body text" in result.markdown

    def test_the_result_is_frozen_structurally_equal_with_a_bounded_repr(self) -> None:
        one = documents.html_extract(data=HTML_PAGE.encode())
        two = documents.html_extract(data=HTML_PAGE.encode())

        assert one == two
        assert one != documents.html_extract(data=b"<html><body><p>other</p></body></html>")
        assert one != object()
        assert one.title == "Quarterly report"
        for field in ("title", "markdown"):
            with pytest.raises(AttributeError):
                setattr(one, field, "x")
        assert repr(one).startswith("HtmlExtractResult(title=")
        assert "Quarterly report" in repr(one)
        # a document-sized markdown is previewed, never serialized
        large = documents.html_extract(
            data=b"<html><body>" + b"<p>filler</p>" * 10_000 + b"</body></html>"
        )
        assert len(repr(large)) < 1_000, len(repr(large))

    def test_equality_compares_each_field_independently(self) -> None:
        left = documents.html_extract(data=b"<title>left</title><p>same</p>")
        other_title = documents.html_extract(data=b"<title>right</title><p>same</p>")
        other_markdown = documents.html_extract(data=b"<title>left</title><p>different</p>")

        assert left.markdown == other_title.markdown
        assert left != other_title
        assert left.title == other_markdown.title
        assert left != other_markdown

    def test_repr_bounds_a_document_sized_title_too(self) -> None:
        title = "T" * 100_000
        result = documents.html_extract(
            data=f"<html><head><title>{title}</title></head><body></body></html>".encode()
        )

        rendered = repr(result)

        assert result.title == title
        assert len(rendered) < 1_000, len(rendered)
        assert "more bytes" in rendered

    def test_max_title_chars_bounds_the_title_and_never_the_body(self) -> None:
        result = documents.html_extract(data=HTML_PAGE.encode(), max_title_chars=9)

        assert result.title == "Quarterly"
        assert "Pump overhaul" in result.markdown

    @pytest.mark.parametrize(
        ("bad", "error"),
        [
            (0, ValueError),
            (-1, ValueError),
            (2**70, ValueError),
            (True, TypeError),
            (1.5, TypeError),
            ("5", TypeError),
        ],
        ids=["zero", "negative", "too-large", "bool", "float", "str"],
    )
    def test_max_title_chars_must_be_a_positive_int(
        self, bad: object, error: type[Exception]
    ) -> None:
        with pytest.raises(error, match="max_title_chars"):
            documents.html_extract(data=HTML_PAGE.encode(), max_title_chars=bad)

    def test_max_title_chars_is_validated_before_anything_is_read(self, tmp_path: Path) -> None:
        """The argument contract runs under the GIL, before the detached
        pass: a bad budget on an absent path answers its own refusal."""
        with pytest.raises(ValueError, match="max_title_chars"):
            documents.html_extract(tmp_path / "absent.html", max_title_chars=0)

    def test_max_bytes_binds_before_the_read_and_before_the_copy(self, tmp_path: Path) -> None:
        page = tmp_path / "report.html"
        page.write_bytes(HTML_PAGE.encode())
        budget = len(HTML_PAGE.encode())

        assert documents.html_extract(page, max_bytes=budget).title == "Quarterly report"
        for call in (
            lambda: documents.html_extract(page, max_bytes=budget - 1),
            lambda: documents.html_extract(data=HTML_PAGE.encode(), max_bytes=budget - 1),
        ):
            with pytest.raises(ValueError, match="max_bytes"):
                call()

    def test_a_data_call_over_the_default_ceiling_refuses_before_the_scan(self) -> None:
        """The conversion lane's 32 MiB default ceiling applies to the fused
        pass on both lanes: bytes ``html_title(data=...)`` would scan (no
        conversion, so no lane ceiling) are refused here, before the title
        scan or the conversion and without copying the caller's bytes."""
        big = (
            b"<html><head><title>Real</title></head><body>"
            + b"<p>filler</p>" * 3_000_000
            + b"</body></html>"
        )
        assert len(big) > 32 * 1024 * 1024

        with pytest.raises(ValueError, match="ceiling"):
            documents.html_extract(data=big)
        assert documents.html_title(data=big) == "Real"

    def test_the_argument_contract_is_the_shared_source_spine(self, tmp_path: Path) -> None:
        page = tmp_path / "report.html"
        page.write_text(HTML_PAGE, encoding="utf-8")

        with pytest.raises(ValueError, match="either path or data"):
            documents.html_extract(page, data=HTML_PAGE.encode())
        with pytest.raises(TypeError, match="missing required argument"):
            documents.html_extract()
        for not_bytes in (bytearray(b"<title>x</title>"), "<title>x</title>", 5):
            with pytest.raises(TypeError, match="data must be bytes"):
                documents.html_extract(data=not_bytes)
        with pytest.raises(ValueError, match="path must name a regular file"):
            documents.html_extract("/dev/null")
        # exclude_tags is the same validated sequence as the conversion pair
        with pytest.raises(TypeError, match="exclude_tags"):
            documents.html_extract(data=HTML_PAGE.encode(), exclude_tags="nav")
        with pytest.raises(ValueError, match="exclude_tags"):
            documents.html_extract(data=HTML_PAGE.encode(), exclude_tags=["nav a"])


class TestHtmlExtractAsyncTwins:
    @pytest.mark.parametrize("aio_module", [payload_aio, shim_aio], ids=["payload", "shim"])
    def test_both_aio_modules_carry_html_extract(
        self, aio_module: ModuleType, tmp_path: Path
    ) -> None:
        page = tmp_path / "report.html"
        page.write_text(HTML_PAGE, encoding="utf-8")
        excluded = documents.HTML_BOILERPLATE_TAGS
        sync_result = documents.html_extract(page, exclude_tags=excluded)

        async_result = asyncio.run(aio_module.html_extract(page, exclude_tags=excluded))

        assert isinstance(async_result, tors_documents.HtmlExtractResult)
        assert async_result == sync_result
        assert (
            asyncio.run(aio_module.html_extract(data=HTML_PAGE.encode(), max_title_chars=9)).title
            == "Quarterly"
        )

    def test_the_async_spelling_surfaces_the_same_refusals(self) -> None:
        with pytest.raises(ValueError, match="max_title_chars"):
            asyncio.run(payload_aio.html_extract(data=HTML_PAGE.encode(), max_title_chars=0))
        with pytest.raises(ValueError, match="exclude_tags"):
            asyncio.run(payload_aio.html_extract(data=HTML_PAGE.encode(), exclude_tags=["nav a"]))


# The assembled-ingestion document: one realistic page carrying every trap
# the HTML surface defends against at once — boilerplate nav/footer/aside
# chrome (the inline SVG logo rides the nav, the shape real pages have),
# fake `<title>`s in every skipped context (comment, script, style, svg,
# template) ahead of the real one, a raw C0 control in the title (the
# sanitizer turns it into a collapsed space), a no-break space in the
# body, and a body whose first element renders as a `---` rule (the
# not-frontmatter trap).
E2E_PAGE = """<!DOCTYPE html>
<html><head><title>Quarterly&#9;report &amp; appendices \x01 caf&eacute;</title>
<script>var trap = "<title>fake</title>";</script>
<style>/* <title>fake</title> */</style>
</head>
<body>
<!-- <title>fake</title> -->
<nav><svg><title>Logo</title></svg><ul><li><a href="/">Home</a></li>\
<li><a href="/q3">Q3</a></li></ul></nav>
<aside><p>Related: <em>torque specs</em></p></aside>
<main><hr><h1>Pump overhaul</h1><p>The bushing torque spec is 42&nbsp;Nm.</p></main>
<footer><div><p>&copy; 2026 &mdash; legal boilerplate</p></div></footer>
<template><title>fake</title></template>
</body></html>
"""

E2E_TITLE = "Quarterly report & appendices café"
E2E_MARKDOWN = "---\n\n# Pump overhaul\n\nThe bushing torque spec is 42 Nm.\n"


class TestAssembledIngestionEndToEnd:
    """The assembled system, proven through the base-wheel shim's real
    production entry points (`tors.documents` / `tors.documents.aio` —
    never the payload's own names, never a mock): one realistic page, all
    sync and async spellings, path and data=, agreeing with each other and
    with the cross-function parity law, under concurrent execution."""

    @pytest.fixture
    def page_path(self, tmp_path: Path) -> Path:
        path = tmp_path / "quarterly.html"
        path.write_text(E2E_PAGE, encoding="utf-8")
        return path

    def test_the_shim_reexports_the_payloads_very_own_names(self) -> None:
        """Identity, not equality: the shim re-exports the payload's
        objects, so a call through `tors.documents` IS a call through
        `tors_documents` — one implementation, two spellings."""
        assert documents.html_extract is tors_documents.html_extract
        assert documents.html_title is tors_documents.html_title
        assert documents.HTML_BOILERPLATE_TAGS is tors_documents.HTML_BOILERPLATE_TAGS
        assert shim_aio.html_extract is payload_aio.html_extract
        assert shim_aio.html_title is payload_aio.html_title

    def test_every_spelling_answers_the_same_extract(self, page_path: Path) -> None:
        """Sync and async, path and data=, the shim and the payload: all
        four spellings of the fused pass answer one structurally-equal
        result, with the boilerplate gone and the body's `---` kept."""
        expected = documents.html_extract(page_path, exclude_tags=documents.HTML_BOILERPLATE_TAGS)

        from_data = documents.html_extract(
            data=E2E_PAGE.encode(), exclude_tags=documents.HTML_BOILERPLATE_TAGS
        )
        through_aio = asyncio.run(
            shim_aio.html_extract(page_path, exclude_tags=documents.HTML_BOILERPLATE_TAGS)
        )
        through_aio_data = asyncio.run(
            shim_aio.html_extract(
                data=E2E_PAGE.encode(), exclude_tags=documents.HTML_BOILERPLATE_TAGS
            )
        )

        assert expected.title == E2E_TITLE
        assert expected.markdown == E2E_MARKDOWN
        assert expected.markdown.startswith("---")  # the body's own rule, kept
        assert from_data == through_aio == through_aio_data == expected

    def test_the_title_extraction_is_safe_on_this_document(self, page_path: Path) -> None:
        """The standalone scanner and the fused pass agree on the title:
        the real one, entity-decoded, control chars collapsed — every fake
        `<title>` trap left in a skipped context loses."""
        assert documents.html_title(page_path) == E2E_TITLE
        assert documents.html_title(data=E2E_PAGE.encode()) == E2E_TITLE
        assert asyncio.run(shim_aio.html_title(data=E2E_PAGE.encode())) == E2E_TITLE
        assert asyncio.run(shim_aio.html_title(page_path)) == E2E_TITLE

    def test_cross_function_parity_holds_through_the_shim(self, page_path: Path) -> None:
        """html_extract is its two constituents from one read: the same
        title html_title scans and the same markdown the conversion pair's
        forced-HTML lane renders, exclusion included — both spellings."""
        fused = documents.html_extract(page_path, exclude_tags=documents.HTML_BOILERPLATE_TAGS)

        assert fused.title == documents.html_title(page_path)
        assert (
            fused.markdown
            == documents.to_markdown(
                page_path, format="html", exclude_tags=documents.HTML_BOILERPLATE_TAGS
            )[1]
        )
        aio_md = asyncio.run(
            shim_aio.to_markdown(
                data=E2E_PAGE.encode(), format="html", exclude_tags=documents.HTML_BOILERPLATE_TAGS
            )
        )
        aio_fused = asyncio.run(
            shim_aio.html_extract(
                data=E2E_PAGE.encode(), exclude_tags=documents.HTML_BOILERPLATE_TAGS
            )
        )
        assert aio_fused.markdown == aio_md[1]
        assert isinstance(aio_md[0], tors_documents.Format)
        assert aio_md[0] == tors_documents.Format.HTML

    def test_concurrent_calls_stay_byte_identical(self, page_path: Path) -> None:
        """The GIL-free pass under real concurrency: eight sync threads
        through the shim and eight gathered async tasks through the shim's
        aio module all answer the very same result — no torn reads, no
        cross-call bleed between the concurrent native passes."""
        expected = documents.html_extract(page_path, exclude_tags=documents.HTML_BOILERPLATE_TAGS)

        def sync_call() -> object:
            return documents.html_extract(page_path, exclude_tags=documents.HTML_BOILERPLATE_TAGS)

        async def gather_eight() -> list[object]:
            return await asyncio.gather(
                *(
                    shim_aio.html_extract(page_path, exclude_tags=documents.HTML_BOILERPLATE_TAGS)
                    for _ in range(8)
                )
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            from_threads = list(pool.map(lambda _: sync_call(), range(8)))

        from_tasks = asyncio.run(gather_eight())

        assert from_threads == [expected] * 8
        assert from_tasks == [expected] * 8


PIPELINE_PAGE = """<!DOCTYPE html>
<html><head>
<title>Harbor Ferry Schedule</title>
<base href="https://ferry.example/schedule/">
<link rel="stylesheet" href="/site.css">
</head><body>
<header><nav><a href="/">Home</a><a href="/routes" rel="nofollow">Routes</a></nav></header>
<main><article>
<h1>Harbor Ferry Schedule</h1>
<p>The first crossing leaves at six in the morning from the north pier.</p>
<p>Return ferries run every hour until the last boat at nine in the evening.</p>
<p><a href="tickets" title="Buy tickets">Buy tickets</a></p>
</article></main>
<map name="pier"><area href="https://map.example/north" alt="North pier"></map>
<footer><a href="/privacy">Privacy</a></footer>
<script>var tracker = "<a href='/fake'>fake</a>";</script>
</body></html>
"""

PIPELINE_TITLE = "Harbor Ferry Schedule"
PIPELINE_FULL_MARKDOWN = (
    "# Harbor Ferry Schedule\n\n"
    "The first crossing leaves at six in the morning from the north pier.\n\n"
    "Return ferries run every hour until the last boat at nine in the evening.\n\n"
    '[Buy tickets](tickets "Buy tickets")\n\n'
    "[Privacy](/privacy)\n"
)
PIPELINE_MAIN_MARKDOWN = (
    "The first crossing leaves at six in the morning from the north pier.\n\n"
    "Return ferries run every hour until the last boat at nine in the evening.\n\n"
    '[Buy tickets](tickets "Buy tickets")\n'
)
PIPELINE_LINKS = [
    ("a", "Home", "/", "https://ferry.example/", None, None),
    ("a", "Routes", "/routes", "https://ferry.example/routes", "nofollow", None),
    (
        "a",
        "Buy tickets",
        "tickets",
        "https://ferry.example/schedule/tickets",
        None,
        "Buy tickets",
    ),
    (
        "area",
        "North pier",
        "https://map.example/north",
        "https://map.example/north",
        None,
        None,
    ),
    ("a", "Privacy", "/privacy", "https://ferry.example/privacy", None, None),
]


class TestAssembledHtmlPipelineEndToEnd:
    """The assembled HTML pipeline through the real public shim entry points:
    ``html_title``, ``html_extract(main_content=False/True)``, and
    ``html_links`` over sync/async and path/data, with concurrent threads
    producing byte-identical answers."""

    @pytest.fixture
    def page_path(self, tmp_path: Path) -> Path:
        path = tmp_path / "schedule.html"
        path.write_text(PIPELINE_PAGE, encoding="utf-8")
        return path

    def test_title_and_extract_match_across_path_data_and_aio(self, page_path: Path) -> None:
        data = PIPELINE_PAGE.encode()
        expected_full = documents.html_extract(page_path, main_content=False)
        expected_main = documents.html_extract(page_path, main_content=True)

        assert documents.html_title(page_path) == PIPELINE_TITLE
        assert documents.html_title(data=data) == PIPELINE_TITLE
        assert expected_full.title == PIPELINE_TITLE
        assert expected_full.markdown == PIPELINE_FULL_MARKDOWN
        assert expected_main.title == PIPELINE_TITLE
        assert expected_main.markdown == PIPELINE_MAIN_MARKDOWN
        assert "[Privacy](/privacy)" in expected_full.markdown
        assert "Privacy" not in expected_main.markdown

        assert documents.html_extract(data=data, main_content=False) == expected_full
        assert documents.html_extract(data=data, main_content=True) == expected_main
        assert asyncio.run(shim_aio.html_title(page_path)) == PIPELINE_TITLE
        assert asyncio.run(shim_aio.html_title(data=data)) == PIPELINE_TITLE
        assert asyncio.run(shim_aio.html_extract(page_path, main_content=False)) == expected_full
        assert asyncio.run(shim_aio.html_extract(data=data, main_content=False)) == expected_full
        assert asyncio.run(shim_aio.html_extract(page_path, main_content=True)) == expected_main
        assert asyncio.run(shim_aio.html_extract(data=data, main_content=True)) == expected_main

    def test_html_links_match_across_path_data_and_aio(self, page_path: Path) -> None:
        data = PIPELINE_PAGE.encode()
        expected = documents.html_links(page_path)

        assert expected.base_url == "https://ferry.example/schedule/"
        assert [
            (link.tag, link.text, link.href, link.resolved_href, link.rel, link.title)
            for link in expected.links
        ] == PIPELINE_LINKS
        assert not expected.entries_truncated
        assert not expected.text_truncated
        assert documents.html_links(data=data) == expected
        assert asyncio.run(shim_aio.html_links(page_path)) == expected
        assert asyncio.run(shim_aio.html_links(data=data)) == expected

    def test_concurrent_assembled_calls_are_byte_identical(self, page_path: Path) -> None:
        data = PIPELINE_PAGE.encode()
        expected = (
            documents.html_title(page_path),
            documents.html_extract(page_path, main_content=False),
            documents.html_extract(page_path, main_content=True),
            documents.html_links(page_path),
        )

        def sync_pipeline(use_data: bool) -> tuple[object, object, object, object]:
            if use_data:
                return (
                    documents.html_title(data=data),
                    documents.html_extract(data=data, main_content=False),
                    documents.html_extract(data=data, main_content=True),
                    documents.html_links(data=data),
                )
            return (
                documents.html_title(page_path),
                documents.html_extract(page_path, main_content=False),
                documents.html_extract(page_path, main_content=True),
                documents.html_links(page_path),
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            from_threads = list(
                pool.map(sync_pipeline, [index % 2 == 1 for index in range(8)])
            )

        async def async_pipeline(use_data: bool) -> tuple[object, object, object, object]:
            if use_data:
                title, full, main, links = await asyncio.gather(
                    shim_aio.html_title(data=data),
                    shim_aio.html_extract(data=data, main_content=False),
                    shim_aio.html_extract(data=data, main_content=True),
                    shim_aio.html_links(data=data),
                )
            else:
                title, full, main, links = await asyncio.gather(
                    shim_aio.html_title(page_path),
                    shim_aio.html_extract(page_path, main_content=False),
                    shim_aio.html_extract(page_path, main_content=True),
                    shim_aio.html_links(page_path),
                )
            return (title, full, main, links)

        async def gather_eight() -> list[tuple[object, object, object, object]]:
            return list(
                await asyncio.gather(
                    *(async_pipeline(index % 2 == 1) for index in range(8))
                )
            )

        from_tasks = asyncio.run(gather_eight())

        assert from_threads == [expected] * 8
        assert from_tasks == [expected] * 8


class TestHtmlAutoEncoding:
    """Byte-boundary HTML auto-encoding across ``to_markdown``, ``to_text``,
    ``html_title``, ``html_extract``, ``document_structure``, and ``sniff``."""

    @pytest.mark.parametrize(
        "codec",
        [
            pytest.param("utf-8-sig", id="utf8-bom"),
            pytest.param("utf-16-le", id="utf16le-bom"),
            pytest.param("utf-16-be", id="utf16be-bom"),
        ],
    )
    def test_bom_encoded_html_sniffs_routes_and_decodes_across_all_surfaces(
        self, codec: str, tmp_path: Path
    ) -> None:
        page = (
            "<!DOCTYPE html><html><head><title>Café 日本語</title></head>"
            "<body><h1>Résumé</h1><p>Naïve façade</p></body></html>"
        )
        bom = {"utf-8-sig": b"", "utf-16-le": b"\xff\xfe", "utf-16-be": b"\xfe\xff"}[codec]
        raw = bom + page.encode(codec)

        assert documents.sniff(raw) is documents.Format.HTML

        # Extensionless and mislabeled `.txt` paths both route to HTML via BOM sniffing.
        extensionless = tmp_path / "download"
        mislabeled = tmp_path / "page.txt"
        extensionless.write_bytes(raw)
        mislabeled.write_bytes(raw)

        for call_fmt, md in (
            documents.to_markdown(data=raw),
            documents.to_markdown(extensionless),
            documents.to_markdown(mislabeled),
        ):
            assert call_fmt is documents.Format.HTML
            assert "Résumé" in md
            assert "Naïve façade" in md
            assert "\ufeff" not in md

        txt_fmt, text = documents.to_text(mislabeled)
        assert txt_fmt is documents.Format.HTML
        assert "Naïve façade" in text

        assert documents.html_title(data=raw) == "Café 日本語"
        extracted = documents.html_extract(data=raw)
        assert extracted.title == "Café 日本語"
        assert "Naïve façade" in extracted.markdown

        report = documents.document_structure(data=raw)
        assert report.format == "html"
        assert isinstance(report.payload, tors_documents.HtmlStructure)
        assert any("Résumé" in (node.text or "") for node in report.payload.nodes)

    @pytest.mark.parametrize(
        ("bom", "codec"),
        [
            pytest.param(b"\xff\xfe", "utf-16-le", id="utf16le"),
            pytest.param(b"\xfe\xff", "utf-16-be", id="utf16be"),
        ],
    )
    def test_utf16_xhtml_prologue_sniffs_and_fragments_stay_unsniffed(
        self, bom: bytes, codec: str
    ) -> None:
        xhtml = (
            '<?xml version="1.0" encoding="UTF-16"?>\n'
            "<!DOCTYPE html><html><body><p>Café</p></body></html>"
        )
        assert documents.sniff(bom + xhtml.encode(codec)) is documents.Format.HTML
        # The no-fragment rule holds for UTF-16 just as it does for UTF-8.
        assert documents.sniff(bom + "<div>fragment</div>".encode(codec)) is None

    def test_bom_overrides_conflicting_meta_charset(self) -> None:
        html = (
            "<!DOCTYPE html><html><head>"
            '<meta charset="windows-1252">'
            "<title>Café</title></head><body><p>Café</p></body></html>"
        )
        raw = html.encode("utf-8-sig")

        assert documents.html_title(data=raw) == "Café"
        extracted = documents.html_extract(data=raw)
        assert extracted.title == "Café"
        assert "Café" in extracted.markdown

    @pytest.mark.parametrize(
        ("meta_tag", "codec", "title_text", "body_text", "expected_title", "expected_body"),
        [
            pytest.param(
                '<meta charset="windows-1252">',
                "cp1252",
                "Café €",
                "Naïve façade €",
                "Café €",
                "Naïve façade €",
                id="double-quoted-windows-1252",
            ),
            pytest.param(
                "<meta charset='shift_jis'>",
                "shift_jis",
                "日本語タイトル",
                "シフトJISの本文です。",
                "日本語タイトル",
                "シフトJISの本文です。",
                id="single-quoted-shift-jis",
            ),
            pytest.param(
                '<meta http-equiv="Content-Type" content="text/html; charset=gbk">',
                "gbk",
                "简体中文标题",
                "简体中文正文内容。",
                "简体中文标题",
                "简体中文正文内容。",
                id="http-equiv-content-type-gbk",
            ),
            pytest.param(
                "<meta charset=euc-kr>",
                "euc-kr",
                "한국어 제목",
                "한국어 본문 내용입니다.",
                "한국어 제목",
                "한국어 본문 내용입니다.",
                id="unquoted-euc-kr",
            ),
            pytest.param(
                '<meta charset="windows-1252">',
                "utf-8",
                "Café",
                "Café",
                "CafÃ©",
                "CafÃ©",
                id="meta-outranks-valid-utf8",
            ),
            pytest.param(
                '<meta charset="windows-1252">',
                "utf-8-sig",
                "Café",
                "Café",
                "Café",
                "Café",
                id="utf8-bom-overrides-mislabeled-meta",
            ),
        ],
    )
    def test_meta_charset_prescan_decodes_across_all_html_surfaces(
        self,
        meta_tag: str,
        codec: str,
        title_text: str,
        body_text: str,
        expected_title: str,
        expected_body: str,
    ) -> None:
        html = (
            f"<!DOCTYPE html><html><head>{meta_tag}<title>{title_text}</title></head>"
            f"<body><h1>{title_text}</h1><p>{body_text}</p></body></html>"
        )
        raw = html.encode(codec)

        fmt, md = documents.to_markdown(data=raw)
        assert fmt is documents.Format.HTML
        assert expected_body in md

        txt_fmt, text = documents.to_text(data=raw)
        assert txt_fmt is documents.Format.HTML
        assert expected_body in text

        assert documents.html_title(data=raw) == expected_title

        extracted = documents.html_extract(data=raw)
        assert extracted.title == expected_title
        assert expected_body in extracted.markdown

        report = documents.document_structure(data=raw)
        assert report.format == "html"
        assert isinstance(report.payload, tors_documents.HtmlStructure)
        assert any(expected_body in (node.text or "") for node in report.payload.nodes)

    def test_commented_and_late_meta_declarations_are_ignored(self) -> None:
        commented = (
            '<!--><!---><!-- <meta charset="shift_jis"> -->'
            "<html><head><title>Café</title></head><body><p>Café</p></body></html>"
        ).encode()
        assert documents.html_title(data=commented) == "Café"
        assert "Café" in documents.html_extract(data=commented).markdown

        # A <meta charset> placed past byte 1,024 is outside the WHATWG prescan window.
        padding = " " * 1040
        late_meta = (
            f"<html><head>{padding}"
            '<meta charset="windows-1252">'
            "<title>Café</title></head><body><p>Café</p></body></html>"
        ).encode()
        assert documents.html_title(data=late_meta) == "Café"
        assert "Café" in documents.html_extract(data=late_meta).markdown

    def test_whatwg_meta_quirks_utf16_x_user_defined_and_replacement(self) -> None:
        # WHATWG §13.2.3.2: <meta charset="utf-16"> on ASCII-compatible UTF-8 bytes -> UTF-8.
        utf16_meta = (
            '<html><head><meta charset="utf-16"><title>Café</title></head>'
            "<body><p>Café</p></body></html>"
        ).encode()
        ext_utf16 = documents.html_extract(data=utf16_meta)
        assert ext_utf16.title == "Café"
        assert "Café" in ext_utf16.markdown

        # WHATWG §13.2.3.2: <meta charset="x-user-defined"> -> Windows-1252.
        x_user_defined = (
            b'<html><head><meta charset="x-user-defined">'
            b"<title>Caf\xe9 \x80</title></head>"
            b"<body><p>Caf\xe9 \x80</p></body></html>"
        )
        ext_xud = documents.html_extract(data=x_user_defined)
        assert ext_xud.title == "Café €"
        assert "Café €" in ext_xud.markdown

        # REPLACEMENT encodings (e.g. hz-gb-2312) are ignored rather than blanking text.
        replacement = (
            b'<html><head><meta charset="hz-gb-2312"><title>Readable Title</title></head>'
            b"<body><p>Readable body text</p></body></html>"
        )
        ext_repl = documents.html_extract(data=replacement)
        assert ext_repl.title == "Readable Title"
        assert "Readable body text" in ext_repl.markdown

    def test_unlabeled_non_utf8_and_padded_head_fall_back_to_chardetng(self) -> None:
        win1252 = (
            b"<!DOCTYPE html><html><head><title>Caf\xe9</title></head>"
            b"<body><p>Na\xefve fa\xe7ade</p></body></html>"
        )
        ext_win = documents.html_extract(data=win1252)
        assert ext_win.title == "Café"
        assert "Naïve façade" in ext_win.markdown
        assert documents.html_title(data=win1252) == "Café"

        # Non-ASCII Shift_JIS starting after >64 KiB of ASCII <style> padding.
        japanese = "日本語の文章と漢字かな交じり文のテストです。"
        padded_sjis = (
            b"<!DOCTYPE html><html><head><style>"
            + (b" " * (70 * 1024))
            + b"</style><title>"
            + japanese.encode("shift_jis")
            + b"</title></head><body><p>"
            + japanese.encode("shift_jis")
            + b"</p></body></html>"
        )
        ext_sjis = documents.html_extract(data=padded_sjis)
        assert ext_sjis.title == japanese
        assert japanese in ext_sjis.markdown
        assert documents.html_title(data=padded_sjis) == japanese

    @pytest.mark.parametrize(
        ("head", "codec", "bom", "title_word", "body_word"),
        [
            pytest.param(
                "", "utf-16-le", b"\xff\xfe", "Résumé 日本語 ", "Naïve 本文", id="utf16le-bom"
            ),
            pytest.param(
                "", "utf-16-be", b"\xfe\xff", "Résumé 日本語 ", "Naïve 本文", id="utf16be-bom"
            ),
            pytest.param(
                '<meta charset="windows-1252">',
                "cp1252",
                b"",
                "Résumé façade ",
                "Naïve façade",
                id="windows-1252-meta",
            ),
            pytest.param(
                "<meta charset='shift_jis'>",
                "shift_jis",
                b"",
                "日本語タイトル ",
                "日本語の本文",
                id="shift-jis-meta",
            ),
        ],
    )
    def test_a_long_title_on_a_large_transcoded_document_is_complete(
        self, head: str, codec: str, bom: bytes, title_word: str, body_word: str
    ) -> None:
        """``html_title`` scans a transcoded document as it decodes it: the
        whole title comes back even when the title alone refills the bounded
        decode buffer many times, and a body carrying the same text does not
        shorten it."""
        title = (title_word * 4_000).strip()
        body = body_word * 20_000
        page = (
            f"<html><head>{head}<title>{title}</title></head>"
            f"<body><p>{body}</p></body></html>"
        )
        raw = bom + page.encode(codec)
        assert len(raw) > 256 * 1024, "the fixture must exceed many decode slices"

        assert documents.html_title(data=raw) == title
        extracted = documents.html_extract(data=raw)
        assert extracted.title == title
        assert body_word in extracted.markdown

    def test_an_early_title_on_a_large_transcoded_document_is_still_the_first_one(self) -> None:
        """A title that closes in the head is the answer even when a second
        title and a body of the same legacy encoding follow: the scan stops at
        the first closed element instead of decoding on."""
        title = "Report Q3"
        body = "Café " * 40_000
        page = (
            '<html><head><meta charset="windows-1252">'
            f"<title>{title}</title></head>"
            f"<body><p>{body}</p><title>decoy</title></body></html>"
        )
        raw = page.encode("cp1252")
        assert len(raw) > 128 * 1024

        assert documents.html_title(data=raw) == title
        assert documents.html_extract(data=raw).title == title

    def test_valid_utf8_and_esc_bytes_stay_utf8_while_explicit_utf8_is_lossy(self) -> None:
        valid_utf8 = (
            "<!DOCTYPE html><html><head><title>Café 日本語</title></head>"
            "<body><p>Before \x1b$B after</p></body></html>"
        ).encode()
        ext = documents.html_extract(data=valid_utf8)
        assert ext.title == "Café 日本語"
        assert "Before \x1b$B after" in ext.markdown

        # Explicit UTF-8 BOM or <meta charset=utf-8> pins UTF-8 lossy decoding.
        assert documents.html_title(data=b"\xef\xbb\xbf<title>caf\xe9</title>") == "caf\ufffd"
        assert (
            documents.html_title(data=b"<meta charset=utf-8><title>caf\xe9</title>") == "caf\ufffd"
        )

    def test_binary_refusal_and_max_bytes_ceiling_enforcement(self) -> None:
        docx_bytes = ENGINES_CORPUS["docx"]
        with pytest.raises(ValueError, match="binary data"):
            documents.to_markdown(data=docx_bytes, format="html")
        with pytest.raises(ValueError, match="binary data"):
            documents.html_extract(data=docx_bytes)
        with pytest.raises(ValueError, match="binary data"):
            documents.document_structure(data=docx_bytes, format="html")

        # When binary input also exceeds max_bytes, the ceiling error takes
        # precedence over the binary-input refusal across every HTML surface.
        for call in (
            lambda: documents.to_markdown(data=docx_bytes, format="html", max_bytes=16),
            lambda: documents.to_text(data=docx_bytes, format="html", max_bytes=16),
            lambda: documents.html_title(data=docx_bytes, max_bytes=16),
            lambda: documents.html_extract(data=docx_bytes, max_bytes=16),
            lambda: documents.document_structure(data=docx_bytes, format="html", max_bytes=16),
        ):
            with pytest.raises(ValueError, match="max_bytes"):
                call()

        sjis_page = (
            b"<!DOCTYPE html><html><head><meta charset='shift_jis'>"
            b"<title>" + "日本語".encode("shift_jis") + b"</title></head>"
            b"<body><p>" + "本文テキスト".encode("shift_jis") + b"</p></body></html>"
        )
        for call in (
            lambda: documents.to_markdown(data=sjis_page, format="html", max_bytes=16),
            lambda: documents.to_text(data=sjis_page, format="html", max_bytes=16),
            lambda: documents.html_title(data=sjis_page, max_bytes=16),
            lambda: documents.html_extract(data=sjis_page, max_bytes=16),
            lambda: documents.document_structure(data=sjis_page, format="html", max_bytes=16),
        ):
            with pytest.raises(ValueError, match="max_bytes"):
                call()

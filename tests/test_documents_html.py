"""The HTML lane's ``exclude_tags`` contract: validated subtree exclusion on
the conversion pair, plus the canonical ``HTML_BOILERPLATE_TAGS`` set.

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
- the async twins: both ``aio`` modules carry ``exclude_tags`` through the
  thread hop with the same answers (and the same refusals) as the sync
  spellings.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from pathlib import Path
from types import ModuleType

import pytest

try:  # the payload wheel (tors[documents])
    import tors_documents
    from tors_documents import aio as payload_aio
    from tors_documents import to_markdown, to_text

    import tors.documents as documents
    from tors.documents import aio as shim_aio
except ImportError:  # pragma: no cover - the source-checkout alternative
    pytest.skip(
        "the documents payload is not installed (pip install tors[documents])",
        allow_module_level=True,
    )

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
        already_lower = to_markdown(
            data=HTML_PAGE.encode(), format="html", exclude_tags=["aside"]
        )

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
        resolved, markdown = to_markdown(
            data=HTML_PAGE.encode(), format="html", exclude_tags=[tag]
        )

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

        _resolved, markdown = to_markdown(
            data=html, format="html", exclude_tags=["a", "aside"]
        )

        assert "link noise" not in markdown
        assert "table noise" not in markdown
        assert "before" in markdown and "after" in markdown
        assert "kept cell" in markdown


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
            to_markdown(
                data=HTML_PAGE.encode(), format="html", exclude_tags=["aside"] * 257
            )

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

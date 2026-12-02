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
  script/style/noscript/textarea raw text, nested template/SVG, a start tag's
  quoted attribute); NUL/C0/DEL sanitized to spaces, nested markup
  stripped, entities decoded, whitespace collapsed; empty/control-only
  and missing titles ``None``; ``max_chars`` codepoint truncation and its
  positive-int validation; ``max_bytes`` binding before the read and the
  copy; the shared source-spine refusals (``path``/``data`` exclusivity,
  strict ``bytes``, non-regular files).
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
    from tors_documents import html_title, to_markdown, to_text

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

    def test_html_title_is_the_same_callable_on_both_modules(self) -> None:
        assert "html_title" in documents.__all__
        assert "html_title" in tors_documents.__all__
        assert documents.html_title is html_title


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
    "script-double-escaped": (
        "<script><!--<script></script><title>fake</title>--></script>"
    ),
    "style": "<style>/* <title>fake</title> */</style>",
    "noscript": "<noscript><title>fake</title></noscript>",
    "template": "<template><title>fake</title></template>",
    "nested-template": (
        "<template><template><title>fake</title></template>"
        "<title>fake</title></template>"
    ),
    "svg": "<svg><title>Logo</title></svg>",
    "nested-svg": "<svg><svg><title>Logo</title></svg><title>Logo</title></svg>",
    # CDATA is text in foreign content: an SVG spelling inside it cannot
    # add depth and hide the document title that follows the real SVG.
    "svg-cdata": "<svg><![CDATA[><svg>]]></svg>",
    # With no whitespace before />, the slash is part of the unquoted value,
    # not a self-closing flag; the SVG title remains foreign content.
    "svg-unquoted-value-slash": '<svg x=y/><title>Logo</title></svg>',
    "attribute": '<div data-x="<title>fake</title>"></div>',
    "textarea": "<textarea><title>fake</title></textarea>",
    # HTML closes a comment on --!> as well as -->; treating the former as
    # unterminated hides the document title that follows it.
    "comment-end-bang": "<!-- <title>fake</title> --!>",
    # HTML raw text inside a template is still raw text: markup spelled by
    # a script string can neither close nor open a template element.
    "template-script-close": (
        '<template><script>var s = "</template><title>fake</title>";'
        "</script></template>"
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
    # So does a malformed DOCTYPE once it enters its bogus state. A valid
    # public identifier is the opposite arm: its quoted > is genuinely text.
    "doctype-malformed-quote": '<!DOCTYPE ">',
    "doctype-quoted-public-id": '<!DOCTYPE html PUBLIC "><title>fake</title>">',
}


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

    def test_the_first_title_wins_and_an_unclosed_title_runs_to_eof(self) -> None:
        assert documents.html_title(data=b"<title>First</title><title>Second</title>") == "First"
        assert documents.html_title(data=b"<title>Open") == "Open"

    def test_an_unterminated_nested_tag_is_dropped_at_eof(self) -> None:
        assert documents.html_title(data=b"<title>before <b") == "before"

    def test_implicit_head_and_case_insensitive_title_tags(self) -> None:
        assert documents.html_title(data=b"<TITLE>Real</TITLE>") == "Real"

    def test_raw_cr_and_crlf_are_whitespace(self) -> None:
        assert documents.html_title(data=b"<title>a\rb\r\nc</title>") == "a b c"

    def test_the_output_is_sanitized_for_a_database_column(self) -> None:
        """Review Focus #3: nested markup stripped, entities decoded, raw NUL
        and C0/DEL controls replaced with spaces (a NUL never survives), and
        Unicode whitespace collapsed and trimmed."""
        page = "<title>  Q3 \x00<b>Results</b>  \x01\x7f\r\n &amp;  caf&eacute;  </title>"

        title = documents.html_title(data=page.encode())

        assert title == "Q3 Results & café"
        assert "\x00" not in title
        # a numeric reference to a control character decodes to CR, which the
        # sanitization (running after the entity decode) turns into a space
        assert documents.html_title(data=b"<title>a&#13;b</title>") == "a b"
        # a non-breaking space is Unicode whitespace: collapsed, not kept
        assert documents.html_title(data=b"<title>a&nbsp;b</title>") == "a b"

    @pytest.mark.parametrize(
        "document",
        [
            b"<title></title>",
            b"<title/>",
            b"<title>   </title>",
            b"<title>\x00\x01</title>",
            b"<html><body>no title here</body></html>",
            b"",
        ],
        ids=["empty", "self-closing", "whitespace", "controls-only", "no-title", "empty-input"],
    )
    def test_a_title_less_document_is_none_not_an_error(self, document: bytes) -> None:
        assert documents.html_title(data=document) is None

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
    def test_max_chars_must_be_a_positive_int(
        self, bad: object, error: type[Exception]
    ) -> None:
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

    def test_path_and_data_are_exclusive_and_data_is_strict_bytes(
        self, tmp_path: Path
    ) -> None:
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

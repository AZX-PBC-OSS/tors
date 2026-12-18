"""The ``html_extract(..., main_content=True)`` surface across sync/async,
path/data, strict-bool validation, fixture extraction, refusals, and the
pre-legible ``exclude_tags`` filter."""

from __future__ import annotations

import asyncio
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

    import tors.documents as documents
    from tors.documents import aio as shim_aio

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "html_main_content"
NO_CONTENT = "html main-content extraction found no readable content"


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


class TestMainContentFixtures:
    def test_english_news_strips_navigation_aside_and_footer(self) -> None:
        result = documents.html_extract(
            data=fixture("english_news.html"), main_content=True
        )

        assert result.title == "Harbor Bridge Reopens After Winter Repairs"
        assert "reopened to traffic early Monday morning" in result.markdown
        assert "four hundred steel expansion joints" in result.markdown
        for chrome in (
            "Subscribe",
            "Trending",
            "Council meets Thursday",
            "Copyright 2026",
            "window.analytics",
        ):
            assert chrome not in result.markdown

    def test_english_blog_strips_sidebar_and_footer(self) -> None:
        result = documents.html_extract(data=fixture("english_blog.html"), main_content=True)

        assert result.title == "Notes on Slow Kitchen Ferments"
        assert "small jar of salted cabbage" in result.markdown
        for chrome in ("Archive", "Categories", "Written slowly", "Contact"):
            assert chrome not in result.markdown

    def test_chinese_and_japanese_articles_keep_their_prose(self) -> None:
        zh = documents.html_extract(data=fixture("chinese_article.html"), main_content=True)
        assert zh.title == "城市图书馆延长夜间开放时间"
        assert "市图书馆本周宣布" in zh.markdown
        assert "，" in zh.markdown
        assert "热门阅读" not in zh.markdown

        ja = documents.html_extract(data=fixture("japanese_article.html"), main_content=True)
        assert ja.title == "駅前広場の再整備が完了しました"
        assert "新しい歩行者空間" in ja.markdown
        assert "関連記事" not in ja.markdown

    def test_technical_docs_keep_gfm_tables_and_rust_code_fences(self) -> None:
        result = documents.html_extract(data=fixture("technical_gfm.html"), main_content=True)

        assert result.title == "Bounded Retry Queues in Rust"
        lines = result.markdown.splitlines()
        assert any(
            line.startswith("|") and "Policy" in line and "Fairness" in line for line in lines
        )
        assert any(
            line.startswith("|")
            and "--" in line
            and all(ch in "|-: " for ch in line)
            for line in lines
        )
        assert "```rust" in result.markdown
        assert "pub fn push" in result.markdown
        assert "Changelog" not in result.markdown

    def test_short_nonempty_page_succeeds(self) -> None:
        result = documents.html_extract(data=fixture("short_page.html"), main_content=True)

        assert result.title == "Short notice"
        assert "Hello world." in result.markdown

    def test_link_index_page_follows_the_readability_heuristic(self) -> None:
        result = documents.html_extract(data=fixture("link_index.html"), main_content=True)

        assert result.title == "Directory of Local Pages"
        assert "[First entry](/one)" in result.markdown
        assert "[Fifth entry](/five)" in result.markdown


class TestMainContentRefusals:
    @pytest.mark.parametrize(
        "html",
        [
            b"",
            b"<html><head><title>Empty</title></head><body></body></html>",
            b'<html><body><img src="photo.jpg" alt="Article image"></body></html>',
            b"<html><body><script>var secret = 1;</script></body></html>",
            b"<html><body><footer><p>Footer boilerplate only</p></footer></body></html>",
        ],
        ids=["empty", "empty-body", "image-only", "script-only", "chrome-only"],
    )
    def test_no_readable_content_raises_the_exact_value_error(self, html: bytes) -> None:
        with pytest.raises(
            ValueError, match="^html main-content extraction found no readable content$"
        ):
            documents.html_extract(data=html, main_content=True)

    def test_async_surface_raises_the_same_refusal(self) -> None:
        with pytest.raises(ValueError, match=NO_CONTENT):
            asyncio.run(
                payload_aio.html_extract(data=b"<html><body></body></html>", main_content=True)
            )


class TestMainContentExcludeFilter:
    def test_excluding_h1_removes_it_before_legible(self) -> None:
        result = documents.html_extract(
            data=fixture("english_news.html"), exclude_tags=["h1"], main_content=True
        )

        assert result.title == "Harbor Bridge Reopens After Winter Repairs"
        assert "Harbor Bridge Reopens" not in result.markdown
        assert "reopened to traffic early Monday morning" in result.markdown

    def test_excluding_aside_table_and_head_apply_before_legible(self) -> None:
        news = documents.html_extract(
            data=fixture("english_news.html"),
            exclude_tags=["H1", "ASIDE"],
            main_content=True,
        )
        assert "Trending" not in news.markdown
        assert "Harbor Bridge Reopens" not in news.markdown

        tech = documents.html_extract(
            data=fixture("technical_gfm.html"), exclude_tags=["table"], main_content=True
        )
        assert "Peak memory" not in tech.markdown
        assert "pub fn push" in tech.markdown

        head_page = (
            b"<html><head><title>Head Only Title</title></head><body><article>"
            b"<h1>Body Heading</h1><p>The body carries enough readable prose to be selected."
            b"</p><p>A second paragraph keeps the candidate clear.</p></article></body></html>"
        )
        head = documents.html_extract(
            data=head_page, exclude_tags=["head", "title"], main_content=True
        )
        assert head.title == "Head Only Title"
        assert "Head Only Title" not in head.markdown
        assert "Body Heading" in head.markdown

    def test_excluding_body_returns_raw_title_and_empty_markdown(self) -> None:
        result = documents.html_extract(
            data=fixture("english_news.html"), exclude_tags=["body"], main_content=True
        )

        assert result.title == "Harbor Bridge Reopens After Winter Repairs"
        assert result.markdown == ""

    def test_originally_empty_or_image_only_retained_markup_still_refuses(self) -> None:
        with pytest.raises(ValueError, match=NO_CONTENT):
            documents.html_extract(
                data=b"<html><head><title>Empty</title></head><body></body></html>",
                exclude_tags=["body"],
                main_content=True,
            )
        with pytest.raises(ValueError, match=NO_CONTENT):
            documents.html_extract(
                data=(
                    b"<html><body><p>Only readable text</p>"
                    b'<img src="photo.jpg" alt="photo"></body></html>'
                ),
                exclude_tags=["p"],
                main_content=True,
            )
        with pytest.raises(ValueError, match=NO_CONTENT):
            documents.html_extract(
                data=b"<html><body><script>var secret = 1;</script></body></html>",
                exclude_tags=["script"],
                main_content=True,
            )

    def test_filter_handles_comments_raw_text_and_malformed_markup(self) -> None:
        page = (
            b"<html><body><p>keep before</p>"
            b'<script>var s = "<aside>hidden</aside>";</script>'
            b"<p>keep after</p></body></html>"
        )
        result = documents.html_extract(
            data=page, exclude_tags=["aside"], main_content=True
        )
        assert "keep before" in result.markdown
        assert "keep after" in result.markdown

        script_only = documents.html_extract(
            data=page, exclude_tags=["script"], main_content=True
        )
        assert "var s" not in script_only.markdown
        assert "keep after" in script_only.markdown

        malformed = documents.html_extract(
            data=b"<html><body><p>drop one<p>drop two<div>keep sibling</div></body></html>",
            exclude_tags=["p"],
            main_content=True,
        )
        assert "drop one" not in malformed.markdown
        assert "keep sibling" in malformed.markdown

    def test_filter_preserves_escaped_html_text_without_reinterpreting_markup(self) -> None:
        page = (
            b"<html><body><nav><a href='/'>Home</a></nav><article>"
            b"<h1>HTML Guide</h1>"
            b"<p>Wrap text with <code>&lt;div&gt;</code> and close with "
            b"<code>&lt;/div&gt;</code>.</p>"
            b"<p>Raw examples: &lt;script&gt;alert(1)&lt;/script&gt; and "
            b"&lt;h2&gt;Sub&lt;/h2&gt;.</p>"
            b"<p>Double escaped: &amp;lt;span&amp;gt;.</p>"
            b'<p title="a&quot;&gt;&lt;h2&gt;ATTR_INJECTED&lt;/h2&gt;&lt;p x=&quot;b">'
            b'See <a href="https://example.com/item?x=1&amp;copy;" '
            b'title="a&quot;b&lt;c">reference link</a> for details.</p>'
            b"</article></body></html>"
        )
        result = documents.html_extract(data=page, exclude_tags=["nav"], main_content=True)
        assert "<div>" in result.markdown
        assert "</div>" in result.markdown
        assert "<script>alert(1)</script>" in result.markdown
        assert "<h2>Sub</h2>" in result.markdown
        assert "&lt;span&gt;" in result.markdown
        assert "ATTR_INJECTED" not in result.markdown
        assert "https://example.com/item?x=1&amp;copy;" in result.markdown
        assert "\u00a9" not in result.markdown
        assert '"a\\"b<c"' in result.markdown

        many_divs = (
            b"<html><body><nav>Home</nav><article>"
            b"<p>Lead paragraph with readable prose so article selection succeeds.</p>"
            b"<p>" + b"&lt;div&gt;" * 300 + b"</p>"
            b"<p>Second paragraph with readable prose to keep the article candidate strong.</p>"
            b"</article></body></html>"
        )
        many_result = documents.html_extract(
            data=many_divs, exclude_tags=["nav"], main_content=True
        )
        assert "<div><div>" in many_result.markdown

    def test_filter_ignores_self_closing_slash_on_non_void_html_elements(self) -> None:
        page = (
            b"<html><body><article><h1>Title</h1>"
            b"<p>Readable paragraph one with enough words for article scoring.</p>"
            b"<script/>alert('SCRIPT_BODY_LEAK')</script>"
            b"<style/>.css_leak { color: red; }</style>"
            b"<nav/><p>NAV_DROP_MARKER with enough words</p></nav>"
            b'<img src="x.png" alt="DROP_IMG"/>'
            b"<svg/>"
            b"<p>Readable paragraph two with enough words for article scoring.</p>"
            b"</article></body></html>"
        )
        result = documents.html_extract(
            data=page,
            exclude_tags=["script", "style", "nav", "img", "svg"],
            main_content=True,
        )
        assert "SCRIPT_BODY_LEAK" not in result.markdown
        assert ".css_leak" not in result.markdown
        assert "NAV_DROP_MARKER" not in result.markdown
        assert "DROP_IMG" not in result.markdown
        assert "Readable paragraph one" in result.markdown
        assert "Readable paragraph two" in result.markdown

    @pytest.mark.parametrize(
        ("tags", "html", "expected_title"),
        [
            (
                ["figure"],
                (
                    b"<html><head><title>Figure Only</title></head><body>"
                    b'<figure><img src="a.png" alt="a"></figure></body></html>'
                ),
                "Figure Only",
            ),
            (
                ["img"],
                (
                    b"<html><head><title>Image Only</title></head><body>"
                    b'<img src="a.png" alt="a"></body></html>'
                ),
                "Image Only",
            ),
            (
                ["svg"],
                (
                    b"<html><head><title>Icon Only</title></head><body>"
                    b"<svg><rect/></svg></body></html>"
                ),
                "Icon Only",
            ),
        ],
        ids=["figure-img", "img", "svg"],
    )
    def test_excluding_media_only_body_returns_raw_title_and_empty_markdown(
        self, tags: list[str], html: bytes, expected_title: str
    ) -> None:
        result = documents.html_extract(data=html, exclude_tags=tags, main_content=True)
        assert result.title == expected_title
        assert result.markdown == ""


class TestMainContentArgumentContract:
    @pytest.mark.parametrize(
        "bad",
        [None, 1, "true", [], 1.0],
        ids=["none", "int", "str", "list", "float"],
    )
    def test_main_content_is_a_strict_bool(self, bad: object) -> None:
        with pytest.raises(TypeError, match="main_content"):
            documents.html_extract(data=b"<p>x</p>", main_content=bad)

    def test_existing_argument_validation_precedes_main_content(self) -> None:
        with pytest.raises(ValueError, match="max_title_chars"):
            documents.html_extract(
                data=b"<p>x</p>", max_title_chars=0, main_content=None
            )
        with pytest.raises(TypeError, match="exclude_tags"):
            documents.html_extract(
                data=b"<p>x</p>", exclude_tags="nav", main_content=None
            )
        with pytest.raises(TypeError, match="missing required argument"):
            documents.html_extract(main_content=None)

    def test_main_content_false_keeps_the_default_output(self) -> None:
        page = fixture("short_page.html")
        default = documents.html_extract(data=page)
        explicit = documents.html_extract(data=page, main_content=False)

        assert default.title == explicit.title == "Short notice"
        assert default.markdown == explicit.markdown == "Hello world.\n"

    def test_max_title_chars_still_bounds_only_the_title(self) -> None:
        result = documents.html_extract(
            data=fixture("english_news.html"), max_title_chars=5, main_content=True
        )

        assert result.title == "Harbo"
        assert "reopened to traffic" in result.markdown


@pytest.mark.timing
def test_main_content_in_a_thread_keeps_the_event_loop_at_heartbeat_granularity() -> None:
    """The main-content filter, preflight, and article extraction run in the
    detached native pass, so a to_thread wrap keeps a 10ms heartbeat alive
    through a document-scale page."""
    from test_gil_release import _assert_loop_stays_responsive

    paragraph = (
        "<p>The harbor ferry leaves the north pier every hour and returns with "
        "the evening tide, carrying commuters and cargo across the bay.</p>"
    )
    page = (
        "<html><head><title>Harbor Ferry Schedule</title></head><body><article>"
        "<h1>Harbor Ferry Schedule</h1>"
        + paragraph * 12_000
        + "</article></body></html>"
    ).encode()

    def op() -> None:
        for _ in range(3):
            result = documents.html_extract(data=page, main_content=True)
            assert result.title == "Harbor Ferry Schedule"
            assert "harbor ferry leaves" in result.markdown

    asyncio.run(_assert_loop_stays_responsive(lambda: asyncio.to_thread(op)))


class TestMainContentSyncAsyncParity:
    @pytest.mark.parametrize(
        "aio_module",
        [payload_aio, shim_aio],
        ids=["payload", "shim"],
    )
    def test_all_four_spellings_match(
        self, aio_module: ModuleType, tmp_path: Path
    ) -> None:
        page = FIXTURES / "english_news.html"
        payload = page.read_bytes()
        from_path = documents.html_extract(
            page,
            exclude_tags=documents.HTML_BOILERPLATE_TAGS,
            main_content=True,
        )
        from_data = documents.html_extract(
            data=payload,
            exclude_tags=documents.HTML_BOILERPLATE_TAGS,
            main_content=True,
        )
        aio_path = asyncio.run(
            aio_module.html_extract(
                page,
                exclude_tags=documents.HTML_BOILERPLATE_TAGS,
                main_content=True,
            )
        )
        aio_data = asyncio.run(
            aio_module.html_extract(
                data=payload,
                exclude_tags=documents.HTML_BOILERPLATE_TAGS,
                main_content=True,
            )
        )

        assert isinstance(from_path, tors_documents.HtmlExtractResult)
        assert from_path == from_data == aio_path == aio_data

        copied = tmp_path / "news.html"
        copied.write_bytes(payload)
        assert documents.html_extract(copied, main_content=True) == documents.html_extract(
            data=payload, main_content=True
        )

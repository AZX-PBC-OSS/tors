"""The zero-DOM ``html_links`` surface: element scope, document order,
attribute decoding, base URL and scheme resolution, fail-closed truncation,
argument validation, frozen result objects, and sync/async parity."""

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
    from tors_documents import (
        HtmlLink,
        HtmlLinksResult,
        html_extract,
        html_links,
        html_title,
    )
    from tors_documents import aio as payload_aio

    import tors.documents as documents
    from tors.documents import aio as shim_aio

PAGE = (
    "<!DOCTYPE html><html><head><title>Report</title>"
    "<link rel=\"stylesheet\" href=\"/style.css\">"
    "<base href=\"https://example.com/base/\"></head><body>"
    "<a href=\"/one\" rel=\"nofollow\" title=\"First\"> One &amp;  Two </a>"
    "<area href=\"/map\" alt=\" Map \">"
    "<a href=\"/one\">dup</a>"
    "<a name=\"anchor\">no href</a>"
    "<a href=\"\">empty</a>"
    "<area href=\"/noalt\">"
    "</body></html>"
)


class TestTheExport:
    def test_html_links_and_its_classes_are_exported_on_both_modules(self) -> None:
        for module in (documents, tors_documents):
            assert "html_links" in module.__all__
            assert "HtmlLink" in module.__all__
            assert "HtmlLinksResult" in module.__all__
        assert documents.html_links is html_links
        assert documents.HtmlLink is tors_documents.HtmlLink
        assert documents.HtmlLinksResult is tors_documents.HtmlLinksResult
        assert documents.HtmlLink.__module__ == "_tors_documents"
        assert documents.HtmlLinksResult.__module__ == "_tors_documents"


class TestExtraction:
    def test_links_emit_a_and_area_in_document_order_with_duplicates(self) -> None:
        result = html_links(data=PAGE.encode())

        assert isinstance(result, HtmlLinksResult)
        assert result.base_url == "https://example.com/base/"
        assert not result.entries_truncated
        assert not result.text_truncated
        assert len(result.links) == 5

        first = result.links[0]
        assert isinstance(first, HtmlLink)
        assert first.tag == "a"
        assert first.text == "One & Two"
        assert first.href == "/one"
        assert first.resolved_href == "https://example.com/one"
        assert first.rel == "nofollow"
        assert first.title == "First"

        area = result.links[1]
        assert area.tag == "area"
        assert area.text == "Map"
        assert area.href == "/map"
        assert area.resolved_href == "https://example.com/map"
        assert area.rel is None and area.title is None

        assert result.links[2].href == "/one"
        assert result.links[2].text == "dup"
        assert result.links[3].href == ""
        assert result.links[3].text == "empty"
        assert result.links[3].resolved_href == "https://example.com/base/"
        assert result.links[4].tag == "area"
        assert result.links[4].text == ""
        assert result.links[4].resolved_href == "https://example.com/noalt"

    def test_entities_decode_once_in_both_attributes_and_text(self) -> None:
        result = html_links(
            data=(
                b"<a href=\"/x?a=1&amp;b=2&reg=3\" rel=\"\" title=\"\">A&amp;amp;B</a>"
                b"<a href=\"/y?copy=&copy=1&amp;z=2\">second</a>"
            )
        )

        first = result.links[0]
        assert first.href == "/x?a=1&b=2&reg=3"
        assert first.text == "A&amp;B"
        assert first.rel == ""
        assert first.title == ""
        second = result.links[1]
        assert second.href == "/y?copy=&copy=1&z=2"
        assert second.rel is None
        assert second.title is None

    def test_nested_anchors_and_areas_inside_anchors_keep_document_order(self) -> None:
        result = html_links(
            data=(
                b"<a href=\"/outer\">one<a href=\"/inner\">two</a>three</a>"
                b"<area href=\"/after\" alt=\"after\">"
                b"<a href=\"/x\">four<area href=\"/mid\" alt=\"mid\">five</a>"
            )
        )

        pairs = [(link.tag, link.text, link.href) for link in result.links]
        assert pairs == [
            ("a", "one", "/outer"),
            ("a", "two", "/inner"),
            ("area", "after", "/after"),
            ("a", "fourfive", "/x"),
            ("area", "mid", "/mid"),
        ]

        scoped = html_links(
            data=b"<a href='/outer'>one<table><a href='/inner'>two</a>three</table>four</a>"
        )
        assert [(link.href, link.text) for link in scoped.links] == [
            ("/outer", "onetwothree"),
            ("/inner", "two"),
        ]

    def test_an_anchor_without_href_still_closes_an_open_anchor(self) -> None:
        outer = html_links(data=b"<a>outer<a href=\"/inner\">inner</a></a>")
        assert [(link.text, link.href) for link in outer.links] == [("inner", "/inner")]

        closed = html_links(data=b"<a href=\"/x\">a<a>nohref</a>b</a>")
        assert [(link.text, link.href) for link in closed.links] == [("a", "/x")]

    def test_select_anchors_and_integration_points_follow_live_html_rules(self) -> None:
        select = html_links(
            data=(
                b"<select><option><a href=\"/opt\">Opt</a></option></select>"
                b"<select><div><a href=\"/in\">in</a></div></select>"
            )
        )
        assert [(link.text, link.href) for link in select.links] == [
            ("Opt", "/opt"),
            ("in", "/in"),
        ]

        for page in (
            b"<svg><foreignObject><a href=\"/in\">in</a></foreignObject></svg>",
            b"<svg><desc><a href=\"/in\">in</a></desc></svg>",
            b"<svg><title><a href=\"/in\">in</a></title></svg>",
            b"<math><mtext><a href=\"/in\">in</a></mtext></math>",
            b"<math><mi><a href=\"/in\">in</a></mi></math>",
            b"<math><annotation-xml encoding=\"text/html\">"
            b"<a href=\"/in\">in</a></annotation-xml></math>",
            b"<svg><p><a href=\"/in\">in</a>",
            b"<svg><foreignObject><div><svg><rect></div><a href=\"/in\">in</a>",
        ):
            result = html_links(data=page)
            assert [(link.text, link.href) for link in result.links] == [("in", "/in")], page

    def test_open_element_stack_ceiling_refuses_deep_unclosed_floods(self) -> None:
        exact = b"<div>" * 4_095 + b'<a href="/ok">ok</a>'
        result = html_links(data=exact)
        assert [(link.href, link.text) for link in result.links] == [("/ok", "ok")]

        with pytest.raises(ValueError, match="open element stack"):
            html_links(data=b"<div>" * 4_097)

        with pytest.raises(ValueError, match="open element stack"):
            html_links(data=b"<a href=x><object>" * 2_049)

    @pytest.mark.parametrize(
        "page",
        [
            pytest.param(
                b"<!-- <a href=\"/fake\">fake</a> --><a href=\"/real\">real</a>",
                id="comment",
            ),
            pytest.param(
                b"<script>var s = '<a href=\"/fake\">fake</a>';</script><a href=\"/real\">real</a>",
                id="script",
            ),
            pytest.param(
                b"<style>/* <a href=\"/fake\">fake</a> */</style><a href=\"/real\">real</a>",
                id="style",
            ),
            pytest.param(
                b"<textarea><a href=\"/fake\">fake</a></textarea><a href=\"/real\">real</a>",
                id="textarea",
            ),
            pytest.param(
                b"<noscript><a href=\"/fake\">fake</a></noscript><a href=\"/real\">real</a>",
                id="noscript",
            ),
            pytest.param(
                b"<template><a href=\"/fake\">fake</a><base href=\"https://fake.example/\"></template>"
                b"<base href=\"https://real.example/\"><a href=\"/real\">real</a>",
                id="template",
            ),
            pytest.param(
                b"<svg><g><a href=\"/fake\">fake</a></g></svg><a href=\"/real\">real</a>",
                id="svg-foreign",
            ),
            pytest.param(
                b"<math><mrow><a href=\"/fake\">fake</a></mrow></math><a href=\"/real\">real</a>",
                id="math-foreign",
            ),
            pytest.param(b"<plaintext><a href=\"/fake\">fake</a>", id="plaintext"),
        ],
    )
    def test_excluded_contexts_never_emit_links(self, page: bytes) -> None:
        result = html_links(data=page)
        if page.startswith(b"<plaintext>"):
            assert result.links == []
        else:
            assert [(link.text, link.href) for link in result.links] == [("real", "/real")]

    def test_anchor_text_excludes_script_style_template_and_foreign_content(self) -> None:
        result = html_links(
            data=(
                b"<a href=\"/x\">one<script>two</script><style>three</style>"
                b"<template>four</template><svg>five</svg><math>six</math>seven</a>"
            )
        )
        assert result.links[0].text == "oneseven"

    def test_anchor_text_normalizes_controls_whitespace_and_nul(self) -> None:
        result = html_links(data=b"<a href=x>a\x00b\tc\x7fd\r\ne</a>")
        assert result.links[0].text == "a\ufffdb c d e"

        area = html_links(data=b"<area href=x alt=\"  A\tB\x7fC  \">")
        assert area.links[0].text == "A B C"

    def test_base_url_precedence_and_late_base_resolution(self) -> None:
        late = html_links(
            data=b"<a href=\"rel\">x</a><base href=\"https://late.example/dir/\">",
            base_url="https://fallback.example/a/b",
        )
        assert late.base_url == "https://late.example/dir/"
        assert late.links[0].resolved_href == "https://late.example/dir/rel"

        relative = html_links(
            data=b"<base href=\"../sub/\"><a href=\"d\">x</a>",
            base_url="https://caller.example/a/b",
        )
        assert relative.base_url == "https://caller.example/sub/"
        assert relative.links[0].resolved_href == "https://caller.example/sub/d"

        first_wins = html_links(
            data=(
                b"<base target=\"_blank\"><base href=\"https://first.example/\">"
                b"<base href=\"https://second.example/\"><a href=\"x\">x</a>"
            )
        )
        assert first_wins.base_url == "https://first.example/"
        assert first_wins.links[0].resolved_href == "https://first.example/x"

        for bad in (b"http://[bad", b"javascript:alert(1)", b"ftp://bad.example/"):
            html = (
                b"<base href=\"" + bad + b"\"><base href=\"https://second.example/\">"
                b"<a href=\"c\">x</a>"
            )
            result = html_links(data=html, base_url="https://caller.example/a/b")
            assert result.base_url == "https://caller.example/a/b", bad
            assert result.links[0].resolved_href == "https://caller.example/a/c", bad

        for page in (
            b"<base href=\"relative/\"><a href=\"x\">x</a>",
            b"<base href=\"mailto:a@example.com\"><a href=\"x\">x</a>",
            b"<base href=\"http://[bad\"><a href=\"x\">x</a>",
        ):
            result = html_links(data=page)
            assert result.base_url is None
            assert result.links[0].href == "x"
            assert result.links[0].resolved_href is None

        caller_only = html_links(data=b"<a href=\"x\">x</a>", base_url="https://caller.example")
        assert caller_only.base_url == "https://caller.example/"
        assert caller_only.links[0].resolved_href == "https://caller.example/x"

    def test_resolved_href_allows_http_https_mailto_and_tel_only(self) -> None:
        hrefs = [
            "https://other.example/x",
            "/relative",
            "mailto:user@example.com",
            "tel:+15551234",
            "javascript:alert(1)",
            "data:text/html,hi",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
            "blob:https://base.example/abc",
            "http://[bad",
            "//cdn.example/x",
            "#frag",
        ]
        html = "".join(f'<a href="{href}">x</a>' for href in hrefs)
        result = html_links(data=html.encode(), base_url="https://base.example/dir/page")

        assert [link.resolved_href for link in result.links] == [
            "https://other.example/x",
            "https://base.example/relative",
            "mailto:user@example.com",
            "tel:+15551234",
            None,
            None,
            None,
            None,
            None,
            None,
            "https://cdn.example/x",
            "https://base.example/dir/page#frag",
        ]
        assert [link.href for link in result.links] == hrefs

        no_base = html_links(
            data=(
                b"<a href=\"https://ok.example/x\">x</a>"
                b"<a href=\"mailto:a@example.com\">x</a>"
                b"<a href=\"/rel\">x</a>"
                b"<a href=\"#frag\">x</a>"
            )
        )
        assert [link.resolved_href for link in no_base.links] == [
            "https://ok.example/x",
            "mailto:a@example.com",
            None,
            None,
        ]

    def test_truncated_metadata_and_bases_fail_closed(self) -> None:
        field_cap = 32_768
        long_href = "https://example.com/" + "a" * field_cap
        result = html_links(data=f'<a href="{long_href}">x</a>'.encode())
        link = result.links[0]
        assert len(link.href) == field_cap
        assert link.href.startswith("https://example.com/")
        assert link.resolved_href is None
        assert result.text_truncated
        assert not result.entries_truncated

        long_rel = "r" * (field_cap + 1)
        long_title = "t" * (field_cap + 1)
        capped = html_links(
            data=f'<a href="/ok" rel="{long_rel}" title="{long_title}">x</a>'.encode()
        )
        assert len(capped.links[0].rel or "") == field_cap
        assert len(capped.links[0].title or "") == field_cap
        assert capped.text_truncated
        assert not capped.entries_truncated

        long_base = "https://doc.example/" + "b" * 33_000
        page = (
            f'<base href="{long_base}"><base href="https://second.example/">'
            f'<a href="x">x</a>'
        ).encode()
        fallback = html_links(data=page, base_url="https://fallback.example/dir/")
        assert fallback.text_truncated
        assert fallback.base_url == "https://fallback.example/dir/"
        assert fallback.links[0].resolved_href == "https://fallback.example/dir/x"
        no_fallback = html_links(data=page)
        assert no_fallback.text_truncated
        assert no_fallback.base_url is None
        assert no_fallback.links[0].resolved_href is None

        # A resolved URL that grows past the field cap becomes None while the
        # raw href stays intact.
        base = "https://example.com/" + "b" * (field_cap - len("https://example.com/") - 1) + "/"
        assert len(base) == field_cap
        overflow = html_links(data=b'<a href="x">x</a>', base_url=base)
        assert overflow.base_url == base
        assert overflow.links[0].href == "x"
        assert overflow.links[0].resolved_href is None
        assert overflow.text_truncated
        assert not overflow.entries_truncated

    def test_max_links_exact_boundaries_and_cap_above_hard_cap(self) -> None:
        two = b"<a href=\"/a\">one</a><a href=\"/b\">two</a>"
        exact = html_links(data=two, max_links=2)
        assert len(exact.links) == 2
        assert not exact.entries_truncated

        over = html_links(data=two + b"<a href=\"/c\">three</a>", max_links=2)
        assert len(over.links) == 2
        assert over.entries_truncated
        assert not over.text_truncated

        late_base = html_links(
            data=(
                b"<a href=\"a\">1</a><a href=\"b\">2</a><a href=\"c\">3</a>"
                b"<base href=\"https://late.example/dir/\">"
            ),
            max_links=2,
        )
        assert [link.resolved_href for link in late_base.links] == [
            "https://late.example/dir/a",
            "https://late.example/dir/b",
        ]
        assert late_base.entries_truncated
        assert late_base.base_url == "https://late.example/dir/"

        accepted = html_links(data=b"<a href=x>x</a>", max_links=10_000_000)
        assert len(accepted.links) == 1
        assert not accepted.entries_truncated

    def test_large_document_across_feed_boundaries_keeps_the_link(self) -> None:
        pad = "x" * (8 * 1024 - 10)
        page = (
            f"{pad}<a href=\"/p?x=1&amp;y=2\">café &reg; &amp;amp; ok</a>"
            f"<base href=\"https://ex.example/dir/\">"
        ).encode()
        result = html_links(data=page)
        assert len(result.links) == 1
        link = result.links[0]
        assert link.text == "café ® &amp; ok"
        assert link.href == "/p?x=1&y=2"
        assert link.resolved_href == "https://ex.example/p?x=1&y=2"
        assert result.base_url == "https://ex.example/dir/"


class TestArgumentContract:
    @pytest.mark.parametrize(
        "bad",
        [
            "example.com/a",
            "/root/",
            "",
            "ftp://example.com/",
            "javascript:alert(1)",
            "mailto:a@example.com",
        ],
    )
    def test_base_url_rejects_malformed_relative_and_non_http_values(self, bad: str) -> None:
        with pytest.raises(ValueError, match="base_url"):
            html_links(data=PAGE.encode(), base_url=bad)

    @pytest.mark.parametrize("bad", [123, b"https://example.com/", object()])
    def test_base_url_rejects_wrong_types(self, bad: object) -> None:
        with pytest.raises(TypeError, match="base_url"):
            html_links(data=PAGE.encode(), base_url=bad)  # type: ignore[arg-type]

    def test_base_url_is_validated_before_any_file_read(self, tmp_path: Path) -> None:
        absent = tmp_path / "absent.html"
        with pytest.raises(ValueError, match="base_url"):
            html_links(absent, base_url="not-a-url")
        with pytest.raises(TypeError, match="base_url"):
            html_links(absent, base_url=123)  # type: ignore[arg-type]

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
    def test_max_links_must_be_a_positive_int(self, bad: object, error: type[Exception]) -> None:
        with pytest.raises(error, match="max_links"):
            html_links(data=PAGE.encode(), max_links=bad)  # type: ignore[arg-type]

    def test_max_links_is_validated_before_any_file_read(self, tmp_path: Path) -> None:
        absent = tmp_path / "absent.html"
        with pytest.raises(ValueError, match="max_links"):
            html_links(absent, max_links=0)
        with pytest.raises(TypeError, match="max_links"):
            html_links(absent, max_links=True)

    @pytest.mark.parametrize(
        ("bad", "error"),
        [
            (0, ValueError),
            (-1, ValueError),
            (True, TypeError),
            (1.5, TypeError),
            ("5", TypeError),
        ],
        ids=["zero", "negative", "bool", "float", "str"],
    )
    def test_max_bytes_must_be_a_positive_int(self, bad: object, error: type[Exception]) -> None:
        with pytest.raises(error, match="max_bytes"):
            html_links(data=PAGE.encode(), max_bytes=bad)  # type: ignore[arg-type]

    def test_max_bytes_binds_before_the_read_and_before_the_scan(self, tmp_path: Path) -> None:
        page = tmp_path / "report.html"
        page.write_bytes(PAGE.encode())
        budget = len(PAGE.encode())

        assert len(html_links(page, max_bytes=budget).links) == 5
        for call in (
            lambda: html_links(page, max_bytes=budget - 1),
            lambda: html_links(data=PAGE.encode(), max_bytes=budget - 1),
        ):
            with pytest.raises(ValueError, match="max_bytes"):
                call()

        with pytest.raises(ValueError, match="max_bytes"):
            html_links(tmp_path / "absent.html", max_bytes=0)

    def test_data_call_with_no_budget_matches_html_title_as_supplied(self) -> None:
        big = (
            b"<html><head><title>T</title></head><body><a href=\"/x\">link</a>"
            + b"a" * (33 * 1024 * 1024)
            + b"</body></html>"
        )
        assert len(big) > 32 * 1024 * 1024

        result = html_links(data=big)

        assert [(link.href, link.text) for link in result.links] == [("/x", "link")]
        assert html_title(data=big) == "T"
        with pytest.raises(ValueError, match="ceiling"):
            html_extract(data=big)

    def test_the_source_spine_and_strict_bytes_contract(self, tmp_path: Path) -> None:
        page = tmp_path / "report.html"
        page.write_text(PAGE, encoding="utf-8")

        with pytest.raises(ValueError, match="either path or data"):
            html_links(page, data=PAGE.encode())
        with pytest.raises(TypeError, match="missing required argument"):
            html_links()
        for not_bytes in (bytearray(b"<a href=x>x</a>"), "<a href=x>x</a>", 5):
            with pytest.raises(TypeError, match="data must be bytes"):
                html_links(data=not_bytes)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="path must name a regular file"):
            html_links("/dev/null")
        with pytest.raises(ValueError, match="(?i)null"):
            html_links("feed\x00name.html")


class TestResultObjects:
    def test_links_are_frozen_structurally_equal_and_bounded_in_repr(self) -> None:
        one = html_links(data=PAGE.encode())
        two = html_links(data=PAGE.encode())

        assert one == two
        assert one != html_links(data=b"<a href=\"/other\">x</a>")
        assert one != object()

        first = one.links[0]
        assert first == one.links[0]
        assert first != one.links[1]
        for obj, fields in (
            (first, ("tag", "text", "href", "resolved_href", "rel", "title")),
            (one, ("links", "base_url", "entries_truncated", "text_truncated")),
        ):
            for field in fields:
                with pytest.raises(AttributeError):
                    setattr(obj, field, "x")

        materialized = one.links
        materialized.clear()
        assert len(one.links) == 5

        assert repr(first).startswith('HtmlLink(tag="a", text=')
        assert repr(one).startswith("HtmlLinksResult(links=[")
        assert len(repr(one)) < 2_000

    def test_repr_previews_at_most_four_links_and_long_strings(self) -> None:
        many = html_links(
            data=b"".join(
                f'<a href="/{index}" rel="{index}" title="{index}">link {index}</a>'.encode()
                for index in range(6)
            )
        )
        rendered = repr(many)
        assert rendered.count("HtmlLink(") == 4
        assert "2 more" in rendered

        long_text = "T" * 100_000
        long_href = "/" + "h" * 100_000
        long = html_links(
            data=f'<a href="{long_href}">{long_text}</a>'.encode(),
            base_url="https://example.com/" + "b" * 50_000,
        )
        rendered_long = repr(long)
        assert len(rendered_long) < 4_000
        assert "more bytes" in rendered_long
        assert len(long.links[0].text) == 100_000
        assert len(long.links[0].href) == 32_768
        assert long.links[0].resolved_href is None
        assert long.text_truncated


class TestAsyncTwins:
    @pytest.mark.parametrize("aio_module", [payload_aio, shim_aio], ids=["payload", "shim"])
    def test_both_aio_modules_carry_html_links_sync_and_async_parity(
        self, aio_module: ModuleType, tmp_path: Path
    ) -> None:
        page = tmp_path / "report.html"
        page.write_bytes(PAGE.encode())
        sync_path = html_links(page, base_url="https://caller.example/dir/")
        sync_data = html_links(
            data=PAGE.encode(), base_url="https://caller.example/dir/", max_links=3
        )

        async_path = asyncio.run(
            aio_module.html_links(page, base_url="https://caller.example/dir/")
        )
        async_data = asyncio.run(
            aio_module.html_links(
                data=PAGE.encode(), base_url="https://caller.example/dir/", max_links=3
            )
        )

        assert isinstance(async_path, HtmlLinksResult)
        assert async_path == sync_path
        assert async_data == sync_data
        assert len(async_data.links) == 3
        assert async_data.entries_truncated

    def test_the_async_spelling_surfaces_the_same_refusals(self) -> None:
        with pytest.raises(ValueError, match="base_url"):
            asyncio.run(payload_aio.html_links(data=PAGE.encode(), base_url="not-a-url"))
        with pytest.raises(TypeError, match="max_links"):
            asyncio.run(payload_aio.html_links(data=PAGE.encode(), max_links=True))
        with pytest.raises(ValueError, match="max_bytes"):
            asyncio.run(payload_aio.html_links(data=PAGE.encode(), max_bytes=1))
        with pytest.raises(ValueError, match="either path or data"):
            asyncio.run(payload_aio.html_links("a.html", data=PAGE.encode()))

"""Contract gate for ``tors.strip_html_tags``: plain-text extraction from HTML
in one fixed three-stage pipeline.

Stage 1 deletes tags, comments, declarations, and the subtrees of
``drop_elements``, optionally joining the surviving text spans with
``tag_separator``. Stage 2 runs ``html_unescape``'s pass over the surviving
text only, so an entity-encoded tag is never reparsed as markup and a decimal
reference inside a dropped element or an attribute can never raise. Stage 3
optionally collapses every run of CPython whitespace to one ASCII space,
without trimming.

The function is not a sanitizer. The tests pin the pipeline order explicitly:
``"&lt;script&gt;"`` becomes the literal text ``"<script>"`` in the output, and
callers must never hand that output to a browser as HTML.
"""

from __future__ import annotations

import sys
from itertools import pairwise

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors

_REF_LIMIT = 640


class _SequenceWithoutLen:
    """A real ``Sequence`` by the CPython protocol (``__getitem__``) whose
    ``__len__`` is a trap: the binding must iterate it, never size it."""

    def __init__(self, items: list[str]) -> None:
        self._items = items

    def __getitem__(self, index: int) -> str:
        return self._items[index]

    def __len__(self) -> int:
        raise AssertionError("drop_elements walk read __len__")


class TestMarkupStripping:
    def test_inline_tags_are_deleted_without_inserting_separators(self) -> None:
        assert tors.strip_html_tags("<b>Hel</b>lo") == "Hello"
        assert tors.strip_html_tags("<div>a</div><div>b</div>") == "ab"
        assert tors.strip_html_tags("a<br>b") == "ab"
        assert tors.strip_html_tags("<a href='x'>link</a>") == "link"

    def test_a_quoted_attribute_value_cannot_close_the_tag_early(self) -> None:
        assert tors.strip_html_tags('<a title=">">x</a>') == "x"
        assert tors.strip_html_tags("<a title='a > b'>x</a>") == "x"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("a<!-- c -->b", "ab"),
            ("<!-->a", "a"),
            ("<!--->a", "a"),
            ("<!---->a", "a"),
            ("a<!-- x --!>b", "ab"),
            # `<!--!>` and `<!---!>` are comment text, not abrupt closes, so
            # the comment runs to EOF.
            ("<!--!>a", ""),
            ("<!---!>a", ""),
        ],
    )
    def test_comments_and_their_abrupt_close_guards(self, text: str, expected: str) -> None:
        assert tors.strip_html_tags(text) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("<!DOCTYPE html>a", "a"),
            ('<?xml version="1.0"?>a', "a"),
            ("<!foo", ""),
            ("</>a", "a"),
            # `</` not followed by a tag name is literal text.
            ("</ x>a", "</ x>a"),
        ],
    )
    def test_declarations_and_bogus_markup(self, text: str, expected: str) -> None:
        assert tors.strip_html_tags(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "plain text",
            "x < y and 2 > 1",
            "a <b",
            'a <b title="x',
            "AT&T",
            "x <\u03c0 and y > 0",
            "<\u017fcript>body</\u017fcript>",
        ],
    )
    def test_literal_angle_brackets_and_unterminated_tails_survive(self, text: str) -> None:
        assert tors.strip_html_tags(text) == text

    def test_script_data_states_find_the_real_end_tag(self) -> None:
        assert tors.strip_html_tags("<script>var x = 1;</script>after") == "after"
        assert tors.strip_html_tags("<script>x</SCRIPT>y") == "y"
        # A browser has no JS awareness: `</script>` inside a string closes.
        assert (
            tors.strip_html_tags("<script>var s='</script>';</script>after") == "';after"
        )
        # The double-escaped state: the inner close only returns to escaped.
        assert (
            tors.strip_html_tags("<script><!--<script></script>--></script>after")
            == "after"
        )
        # `/>` is ignored for a non-void element.
        assert tors.strip_html_tags("<script/>still text</script>after") == "after"
        # `<!-->` and `<!--->` leave the escaped state immediately, so the
        # following `<script>` is text and the document continues.
        assert tors.strip_html_tags("<script><!--><script></script>after") == "after"
        assert (
            tors.strip_html_tags("<script><!---><script></script>after") == "after"
        )

    def test_raw_text_bodies_are_non_nesting(self) -> None:
        assert (
            tors.strip_html_tags("<style>a{content:'</style>'}b</style>after")
            == "'}bafter"
        )
        assert tors.strip_html_tags("<style>p > a { color: red }</style>ok") == "ok"
        # A raw-text element that is not dropped is deleted as a tag and its
        # body stays in data mode.
        assert tors.strip_html_tags("<title>a<b>c</title>d") == "acd"
        assert tors.strip_html_tags("<textarea>x</textarea>y") == "xy"
        assert (
            tors.strip_html_tags("<plaintext><b>x</b>", drop_elements=["plaintext"]) == ""
        )

    def test_dropped_containers_nest_and_skip_opaque_inner_bodies(self) -> None:
        assert tors.strip_html_tags("<template><b>x</b></template>after") == "after"
        assert (
            tors.strip_html_tags("<template><template>x</template>y</template>after")
            == "after"
        )
        assert (
            tors.strip_html_tags(
                "<template><script>var t='</template>';</script></template>after"
            )
            == "after"
        )
        assert (
            tors.strip_html_tags("<template><!-- </template> --></template>after")
            == "after"
        )
        assert (
            tors.strip_html_tags(
                "a<my-widget><b>x</b></my-widget>b", drop_elements=["my-widget"]
            )
            == "ab"
        )
        # An unterminated container fails closed to EOF.
        assert tors.strip_html_tags("<template>x") == ""

    def test_foreign_elements_honour_self_closing_and_cdata(self) -> None:
        assert tors.strip_html_tags("<svg><circle/></svg>after") == "after"
        assert tors.strip_html_tags("<svg/>after") == "after"
        assert tors.strip_html_tags("<svg><![CDATA[</svg>]]></svg>after") == "after"
        assert tors.strip_html_tags('<svg><path d=">"/></svg>after') == "after"
        assert (
            tors.strip_html_tags("<math><mi>x</mi></math>after", drop_elements=["math"])
            == "after"
        )

    def test_self_closing_slashes_follow_the_element_and_attribute_state(self) -> None:
        # In an unquoted value the slash is value text, not a self-closing
        # marker; whitespace before it lets the foreign element self-close.
        assert tors.strip_html_tags("<svg x=y/>after") == ""
        assert tors.strip_html_tags("<svg x=y />after") == "after"
        # Outside foreign content the slash is ignored for non-void elements.
        assert tors.strip_html_tags("<div/>after", drop_elements=["div"]) == ""
        assert tors.strip_html_tags("<style/>body</style>after") == "after"

    @pytest.mark.parametrize("element", ["script", "style", "template"])
    def test_an_end_tag_with_a_longer_name_does_not_close_the_drop_scanner(
        self, element: str
    ) -> None:
        text = f"<{element}>body</{element}x>more</{element}>after"
        assert tors.strip_html_tags(text) == "after"


class TestDropElements:
    def test_none_selects_the_five_defaults(self) -> None:
        for element in ("script", "style", "noscript", "svg", "template"):
            assert (
                tors.strip_html_tags(f"<{element}>dropped</{element}>kept")
                == "kept"
            )
            # The omitted argument and an explicit None are the same default.
            assert (
                tors.strip_html_tags(
                    f"<{element}>dropped</{element}>kept", drop_elements=None
                )
                == "kept"
            )

    def test_an_empty_sequence_disables_body_dropping(self) -> None:
        for empty in ((), []):
            assert (
                tors.strip_html_tags("<script>x</script>y", drop_elements=empty) == "xy"
            )

    def test_a_non_empty_sequence_replaces_the_defaults(self) -> None:
        text = "<div>a</div><script>b</script>"
        assert tors.strip_html_tags(text, drop_elements=["div"]) == "b"
        assert tors.strip_html_tags(text, drop_elements=["script"]) == "a"

    def test_names_are_ascii_case_insensitive(self) -> None:
        assert (
            tors.strip_html_tags("<SCRIPT>x</SCRIPT>y", drop_elements=["SCRIPT"]) == "y"
        )

    @pytest.mark.parametrize(
        "name",
        [
            "area",
            "base",
            "br",
            "col",
            "embed",
            "hr",
            "img",
            "input",
            "link",
            "meta",
            "param",
            "source",
            "track",
            "wbr",
        ],
    )
    def test_a_void_element_never_swallows_following_text(self, name: str) -> None:
        assert tors.strip_html_tags(f"a<{name}>b", drop_elements=[name]) == "ab"
        assert (
            tors.strip_html_tags(f"a<{name.upper()} x=1>b", drop_elements=[name])
            == "ab"
        )

    @pytest.mark.parametrize(
        "name",
        [
            "style",
            "noscript",
            "xmp",
            "iframe",
            "noembed",
            "noframes",
            "title",
            "textarea",
        ],
    )
    def test_raw_text_elements_drop_without_nesting(self, name: str) -> None:
        assert (
            tors.strip_html_tags(f"a<{name}>b</{name}>c", drop_elements=[name]) == "ac"
        )
        assert (
            tors.strip_html_tags(
                f"a<{name}><{name}>b</{name}>c", drop_elements=[name]
            )
            == "ac"
        )

    def test_custom_element_names_are_accepted(self) -> None:
        assert (
            tors.strip_html_tags(
                "<my-widget><p>x</p></my-widget>y", drop_elements=["my-widget"]
            )
            == "y"
        )

    def test_the_walk_never_reads_len(self) -> None:
        items = _SequenceWithoutLen(["script", "style"])
        assert (
            tors.strip_html_tags(
                "<script>x</script><style>y</style>z", drop_elements=items
            )
            == "z"
        )

    def test_a_lying_len_is_ignored(self) -> None:
        class LyingLen(_SequenceWithoutLen):
            def __len__(self) -> int:
                return 2**62

        assert (
            tors.strip_html_tags(
                "<script>x</script>z", drop_elements=LyingLen(["script"])
            )
            == "z"
        )

    def test_the_cap_accepts_256_and_refuses_257(self) -> None:
        assert (
            tors.strip_html_tags("<script>x</script>y", drop_elements=["script"] * 256)
            == "y"
        )
        with pytest.raises(ValueError):
            tors.strip_html_tags("x", drop_elements=["div"] * 257)

    def test_an_unbounded_sequence_is_stopped_at_the_cap(self) -> None:
        class EndlessSequence:
            def __getitem__(self, index: int) -> str:
                return "div"

        with pytest.raises(ValueError, match="too many items"):
            tors.strip_html_tags("x", drop_elements=EndlessSequence())

    @pytest.mark.parametrize(
        "bad",
        ["script", b"script", bytearray(b"script")],
        ids=["str", "bytes", "bytearray"],
    )
    def test_bare_string_shapes_are_type_errors(self, bad: object) -> None:
        with pytest.raises(TypeError):
            tors.strip_html_tags("x", drop_elements=bad)

    @pytest.mark.parametrize(
        "bad",
        [5, {"div"}, {"div": 1}, iter(["div"])],
        ids=["int", "set", "dict", "iterator"],
    )
    def test_non_sequences_are_type_errors(self, bad: object) -> None:
        with pytest.raises(TypeError):
            tors.strip_html_tags("x", drop_elements=bad)

    def test_non_str_entries_are_type_errors(self) -> None:
        with pytest.raises(TypeError):
            tors.strip_html_tags("x", drop_elements=["div", 1])

    @pytest.mark.parametrize(
        "bad",
        ["", "1div", "di v", ".cls", "div>", "a[href]", "d\u00efv"],
        ids=lambda value: value or "empty",
    )
    def test_malformed_names_are_value_errors(self, bad: str) -> None:
        with pytest.raises(ValueError):
            tors.strip_html_tags("x", drop_elements=[bad])

    def test_a_lone_surrogate_name_is_a_value_error(self) -> None:
        with pytest.raises(ValueError):
            tors.strip_html_tags("x", drop_elements=["scr\ud800ipt"])

    def test_validation_happens_before_any_scanning(self) -> None:
        with pytest.raises(ValueError):
            tors.strip_html_tags("no markup at all", drop_elements=["bad name"])


class TestPipelineStages:
    def test_unescape_runs_once_over_the_surviving_text(self) -> None:
        assert tors.strip_html_tags("<b>&amp;</b>") == "&"
        assert tors.strip_html_tags("<b>&amp;amp;</b>") == "&amp;"
        # The scan runs before the decode: encoded markup survives as text.
        assert tors.strip_html_tags("&lt;script&gt;") == "<script>"
        assert tors.strip_html_tags("<b>&#233;</b>") == "\u00e9"

    def test_unescape_false_skips_the_entity_pass(self) -> None:
        assert tors.strip_html_tags("<b>&amp;</b>", unescape=False) == "&amp;"

    def test_unescape_false_skips_the_integer_limit_lookup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse() -> None:
            raise AssertionError("sys.get_int_max_str_digits must not be read")

        monkeypatch.setattr(sys, "get_int_max_str_digits", refuse)
        assert tors.strip_html_tags("a&amp;b", unescape=False) == "a&amp;b"
        with pytest.raises(AssertionError):
            tors.strip_html_tags("a&amp;b")

    def test_collapse_has_no_implicit_trim(self) -> None:
        assert (
            tors.strip_html_tags(" a  b\t\n", collapse_whitespace=True) == " a b "
        )
        assert (
            tors.strip_html_tags("<p>a</p>   <p>b</p>", collapse_whitespace=True)
            == "a b"
        )
        assert (
            tors.strip_html_tags("a&nbsp; b", collapse_whitespace=True) == "a b"
        )
        # Off by default: the whitespace stays as written.
        assert tors.strip_html_tags("a  b\t") == "a  b\t"

    def test_the_collapse_is_stage_three_so_unescaped_spaces_collapse(self) -> None:
        assert (
            tors.strip_html_tags("a&nbsp;&nbsp;b", collapse_whitespace=True) == "a b"
        )
        assert (
            tors.strip_html_tags(
                "a&nbsp;&nbsp;b", unescape=False, collapse_whitespace=True
            )
            == "a&nbsp;&nbsp;b"
        )

    def test_a_dropped_reference_never_reaches_unescape(self) -> None:
        limit = sys.get_int_max_str_digits() or 4300
        huge = "&#" + "9" * (limit + 1) + ";"
        assert tors.strip_html_tags(f"<script>{huge}</script>ok") == "ok"
        assert tors.strip_html_tags(f'<a title="{huge}">ok</a>') == "ok"

    def test_a_surviving_over_limit_reference_raises_like_html_unescape(self) -> None:
        original = sys.get_int_max_str_digits()
        sys.set_int_max_str_digits(_REF_LIMIT)
        try:
            text = "&#" + "9" * (_REF_LIMIT + 1) + ";"
            with pytest.raises(ValueError) as strip_error:
                tors.strip_html_tags(text)
            with pytest.raises(ValueError) as unescape_error:
                tors.html_unescape(text)
            assert str(strip_error.value) == str(unescape_error.value)
        finally:
            sys.set_int_max_str_digits(original)


class TestTagSeparator:
    """``tag_separator`` joins surviving text spans across deletions.

    Stage 1 inserts the separator once between two non-empty surviving spans
    that one or more deleted markup spans separate: never leading, never
    trailing, and a run of adjacent deletions coalescing into one separator.
    Inline boundaries separate too, so ``"<b>Hel</b>lo"`` is ``"Hel lo"``.
    """

    def test_the_default_inserts_nothing(self) -> None:
        assert tors.strip_html_tags("<b>Hel</b>lo") == "Hello"
        assert tors.strip_html_tags("<b>Hel</b>lo", tag_separator="") == "Hello"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("<p>Hello</p><p>World</p>", "Hello World"),
            ("<div>Hello</div>", "Hello"),
            ("a<br><br>b", "a b"),
            ("before<script>x()</script>after", "before after"),
            ("<script>x()</script>after", "after"),
            ("<p>Hello</p>", "Hello"),
            ("<p>Hello</p><p></p><p>World</p>", "Hello World"),
            ("<b></b>", ""),
            ("<!-- comment -->", ""),
            ("a <b", "a <b"),
            ("a<b>c<d", "a c<d"),
            ("a<b>c<", "a c<"),
            ("a<b>c<!--", "a c"),
            ("<b>Hel</b>lo", "Hel lo"),
            # The separator sits between two non-empty surviving spans, so
            # trailing source whitespace is a span of its own.
            ("a<b></b> ", "a  "),
        ],
        ids=[
            "block-elements",
            "single-block",
            "adjacent-void-tags",
            "dropped-subtree",
            "leading-dropped-subtree",
            "trailing-tag",
            "empty-span-between-deletions",
            "empty-element",
            "comment-only",
            "unterminated-tail",
            "unterminated-tail-after-deletion",
            "literal-angle-after-deletion",
            "unterminated-comment-after-deletion",
            "inline-boundary",
            "trailing-source-span",
        ],
    )
    def test_a_space_joins_surviving_spans(self, text: str, expected: str) -> None:
        assert tors.strip_html_tags(text, tag_separator=" ") == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("a<b>c</b>d", "a c d"),
            ("a<!--x-->b", "a b"),
            ("a<!DOCTYPE html>b", "a b"),
            ('a<?xml version="1.0"?>b', "a b"),
            ("a</>b", "a b"),
            ("a<template>x</template>b", "a b"),
            ("a<svg><circle/></svg>b", "a b"),
        ],
        ids=[
            "tags",
            "comment",
            "declaration",
            "bogus-comment",
            "bare-end-tag",
            "dropped-subtree",
            "foreign-subtree",
        ],
    )
    def test_every_deletion_class_separates(self, text: str, expected: str) -> None:
        assert tors.strip_html_tags(text, tag_separator=" ") == expected

    def test_the_separator_composes_with_custom_drop_elements(self) -> None:
        text = "before<div>drop</div>after<script>keep</script>"
        assert (
            tors.strip_html_tags(text, drop_elements=["div"], tag_separator=" ")
            == "before after keep"
        )

    def test_a_newline_stays_verbatim_until_the_collapse_stage(self) -> None:
        assert (
            tors.strip_html_tags("<p>Hello</p><p>World</p>", tag_separator="\n")
            == "Hello\nWorld"
        )
        assert (
            tors.strip_html_tags(
                "<p>Hello</p><p>World</p>",
                tag_separator="\n",
                collapse_whitespace=True,
            )
            == "Hello World"
        )

    def test_source_whitespace_is_not_trimmed(self) -> None:
        assert tors.strip_html_tags(" a<b>b", tag_separator=" ") == " a b"
        assert tors.strip_html_tags("a<b></b> ", tag_separator=" ") == "a  "
        assert tors.strip_html_tags("a<b> b", tag_separator=" ") == "a  b"
        assert (
            tors.strip_html_tags("a<b></b> ", tag_separator=" ", collapse_whitespace=True)
            == "a "
        )

    def test_the_separator_rides_stage_one_before_the_entity_pass(self) -> None:
        assert tors.strip_html_tags("a&amp;<b>b</b>", tag_separator=" ") == "a& b"
        assert (
            tors.strip_html_tags("a&amp;<b>b</b>", tag_separator=" ", unescape=False)
            == "a&amp; b"
        )

    def test_multibyte_spans_join_cleanly(self) -> None:
        assert (
            tors.strip_html_tags("<p>caf\u00e9</p><p>\u4e16\u754c</p>", tag_separator=" ")
            == "caf\u00e9 \u4e16\u754c"
        )

    def test_unchanged_text_still_returns_the_argument_object(self) -> None:
        for text in ("plain prose", "x < y", "a <b", "", "   "):
            assert tors.strip_html_tags(text, tag_separator=" ") is text

    def test_a_separated_output_is_a_fresh_string(self) -> None:
        text = "<b>Hel</b>lo"
        out = tors.strip_html_tags(text, tag_separator=" ")
        assert out == "Hel lo"
        assert out is not text

    @pytest.mark.parametrize("bad", [None, 1, b" ", [" "]], ids=["none", "int", "bytes", "list"])
    def test_non_str_separators_are_type_errors(self, bad: object) -> None:
        with pytest.raises(TypeError):
            tors.strip_html_tags("x", tag_separator=bad)

    def test_a_lone_surrogate_separator_is_a_unicode_error(self) -> None:
        with pytest.raises(UnicodeEncodeError):
            tors.strip_html_tags("x", tag_separator="\ud800")

    @pytest.mark.parametrize("bad", ["\t", "  ", "\n\n", "\r\n", "|"])
    def test_unsupported_separators_are_value_errors_with_a_fixed_message(
        self, bad: str
    ) -> None:
        with pytest.raises(ValueError) as error:
            tors.strip_html_tags("x", tag_separator=bad)
        assert str(error.value) == (
            "strip_html_tags() tag_separator must be one of ('', ' ', '\\n')"
        ), "the message is fixed, stable, and never echoes the rejected value"

    @pytest.mark.parametrize(
        "bad_separator",
        [None, 1, b" ", "\ud800", "bad"],
        ids=["none", "int", "bytes", "surrogate", "unsupported"],
    )
    def test_drop_elements_errors_precede_separator_errors(
        self, bad_separator: object
    ) -> None:
        with pytest.raises(ValueError, match="drop_elements") as error:
            tors.strip_html_tags(
                "x", drop_elements=["bad name"], tag_separator=bad_separator
            )
        assert type(error.value) is ValueError

    def test_the_separator_is_validated_before_the_entity_limit_lookup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def refuse() -> None:
            raise AssertionError("sys.get_int_max_str_digits must not be read")

        monkeypatch.setattr(sys, "get_int_max_str_digits", refuse)
        with pytest.raises(ValueError, match="tag_separator"):
            tors.strip_html_tags("x", tag_separator="bad")


class TestIdentityAndSurrogates:
    @pytest.mark.parametrize(
        ("text", "kwargs"),
        [
            ("plain prose", {}),
            ("x < y", {}),
            ("a <b", {}),
            ("AT&T", {}),
            ("a b", {"collapse_whitespace": True}),
            ("a  b", {"collapse_whitespace": False}),
        ],
    )
    def test_unchanged_output_returns_the_argument_object(
        self, text: str, kwargs: dict[str, object]
    ) -> None:
        assert tors.strip_html_tags(text, **kwargs) is text

    def test_changed_output_is_a_fresh_string(self) -> None:
        text = "<b>Hello</b>"
        out = tors.strip_html_tags(text)
        assert out == "Hello"
        assert out is not text

    def test_a_surrogate_bearing_input_never_returns_the_argument_object(self) -> None:
        text = "a\ud800b"
        out = tors.strip_html_tags(text)
        assert out == "a\ufffdb"
        assert out is not text
        out.encode("utf-8")

    def test_the_empty_string_borrows(self) -> None:
        empty = ""
        assert tors.strip_html_tags(empty) is empty


_HTML_ALPHABET = st.text(
    alphabet=st.sampled_from(
        list("<>/!-\"'= abcdscripttemplatevgl")
    ),
    max_size=40,
)

# The same shapes without space or newline characters, so any separator in the
# output is an inserted one.
_SEPARATOR_FREE_HTML_ALPHABET = st.text(
    alphabet=st.sampled_from(list("<>/!-\"'=abcdscripttemplatevgl")),
    max_size=40,
)


def _is_subsequence(needle: str, haystack: str) -> bool:
    hay = iter(haystack)
    return all(ch in hay for ch in needle)


class TestProperties:
    @given(text=_HTML_ALPHABET)
    @settings(max_examples=80, deadline=None)
    def test_byte_identical_output_returns_the_input_object(self, text: str) -> None:
        out = tors.strip_html_tags(text)
        assert (out is text) == (out == text)

    @given(text=_HTML_ALPHABET)
    @settings(max_examples=80, deadline=None)
    def test_deletion_never_grows_the_text_without_unescape(self, text: str) -> None:
        leading = text.split("<", 1)[0]
        base = tors.strip_html_tags(text, unescape=False, collapse_whitespace=False)
        for separator in ("", " ", "\n"):
            out = tors.strip_html_tags(
                text, unescape=False, collapse_whitespace=False, tag_separator=separator
            )
            assert len(out) <= len(text), f"separator={separator!r}"
            if separator == "":
                assert out == base
                assert _is_subsequence(out, text)
            assert out.startswith(leading), f"separator={separator!r}"

    @pytest.mark.parametrize("separator", [" ", "\n"], ids=["space", "newline"])
    @given(text=_SEPARATOR_FREE_HTML_ALPHABET)
    @settings(max_examples=80, deadline=None)
    def test_an_inserted_separator_is_single_and_never_at_the_edges(
        self, separator: str, text: str
    ) -> None:
        out = tors.strip_html_tags(text, unescape=False, tag_separator=separator)
        base = tors.strip_html_tags(text, unescape=False)
        assert not out.startswith(separator)
        assert not out.endswith(separator)
        assert (separator * 2) not in out
        # Every separator in the output is an inserted one, so deleting
        # them recovers the no-separator spelling exactly.
        assert out.replace(separator, "") == base

    @given(text=_HTML_ALPHABET)
    @settings(max_examples=80, deadline=None)
    def test_the_output_is_always_valid_utf8(self, text: str) -> None:
        tors.strip_html_tags(text).encode("utf-8")

    @given(text=_HTML_ALPHABET)
    @settings(max_examples=80, deadline=None)
    def test_collapsed_output_holds_no_whitespace_run(self, text: str) -> None:
        out = tors.strip_html_tags(text, unescape=False, collapse_whitespace=True)
        for previous, current in pairwise(out):
            assert not (previous.isspace() and current.isspace())
        assert all(char == " " or not char.isspace() for char in out)

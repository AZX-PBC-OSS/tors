"""Contract gate for ``tors.truncate_to_bytes``: a prefix cut to at most
``max_bytes`` UTF-8 bytes, with a caller-supplied marker appended verbatim.

The byte budget is the whole point of this surface, so the gate pins it
against the codepoint siblings rather than ``len``: a text whose codepoint
count fits can still be truncated (three CJK codepoints are nine bytes), and
the identity fast path is ``utf8_byte_len(text) <= max_bytes``.

What this gate covers:

- the cap: the result's UTF-8 encoding never exceeds ``max_bytes``, and the
  kept prefix is a byte-exact prefix of the input ending on a grapheme-cluster
  boundary (hypothesis over cluster-rich text, all three boundary modes and
  several markers);
- identity: a text that already fits comes back as the original object
  (``is``, not just ``==``), even when the marker is non-empty or longer than
  the budget;
- marker arithmetic: the prefix budget is ``max_bytes`` minus the marker's
  UTF-8 byte length, a marker longer than the budget yields ``""``, one of exactly the budget is
  returned on its own, and the marker is appended byte for byte;
- mode semantics: ``"word"`` and ``"sentence"`` trim trailing whitespace,
  ``"grapheme"`` (the default) is positional and does not;
- cluster safety: combining accents, Thai SARA AM, ZWJ emoji sequences,
  regional-indicator flags, and CRLF stay whole in the kept prefix;
- the ASCII grapheme shortcut: on ASCII input the answer equals the naive
  largest-byte cut with the one CRLF rule applied;
- the argument contract: negative ``max_bytes`` and an unknown boundary raise
  ``ValueError``; a lone surrogate in ``text`` or ``ellipsis`` is refused with
  ``UnicodeEncodeError``.
"""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tors import grapheme_count, truncate_to_bounds, truncate_to_bytes
from truncate_corpus import TEXT as _TEXT
from truncate_corpus import Boundary, draw_biased_budget
from truncate_corpus import is_cluster_boundary as _is_cluster_boundary

_ELLIPSIS = st.sampled_from(("", "\u2026", "...", "!"))

_ASCII = st.text(alphabet=st.characters(min_codepoint=0x09, max_codepoint=0x7E), max_size=200)


@st.composite
def _text_and_byte_budget(draw: st.DrawFn) -> tuple[str, int]:
    """Pair drawn text with a ``max_bytes`` budget biased to
    ``[1, utf8_byte_len(text) - 1]`` so most draws truncate, while still
    covering zero, exact-length, and over-budget identity draws."""
    text = draw(_TEXT)
    return text, draw_biased_budget(draw, len(text.encode("utf-8")))


def _kept_prefix(got: str, text: str, ellipsis: str) -> str:
    """The prefix the implementation kept, given a result it produced."""
    assert got != text
    if ellipsis:
        assert got.endswith(ellipsis)
        return got[: len(got) - len(ellipsis)]
    return got


class TestByteCap:
    @pytest.mark.parametrize("boundary", ["word", "sentence", "grapheme"])
    @given(pair=_text_and_byte_budget(), ellipsis=_ELLIPSIS)
    @settings(max_examples=250)
    def test_never_exceeds_max_bytes_and_keeps_a_whole_cluster_prefix(
        self,
        pair: tuple[str, int],
        ellipsis: str,
        boundary: Boundary,
    ) -> None:
        text, max_bytes = pair
        got = truncate_to_bytes(text, max_bytes, boundary, ellipsis)
        assert len(got.encode("utf-8")) <= max_bytes
        if len(text.encode("utf-8")) <= max_bytes:
            assert got is text
            return
        if len(ellipsis.encode("utf-8")) > max_bytes:
            assert got == ""
            return
        kept = _kept_prefix(got, text, ellipsis)
        assert text.startswith(kept)
        assert _is_cluster_boundary(text, len(kept))
        if kept:
            assert grapheme_count(kept) + grapheme_count(text[len(kept) :]) == grapheme_count(text)

    @given(text=_TEXT, ellipsis=_ELLIPSIS)
    @settings(max_examples=150)
    def test_identity_returns_the_argument_object(self, text: str, ellipsis: str) -> None:
        total = len(text.encode("utf-8"))
        for boundary in ("word", "sentence", "grapheme"):
            assert truncate_to_bytes(text, total, boundary, ellipsis) is text
            assert truncate_to_bytes(text, total + 50, boundary, ellipsis) is text


class TestMarkerArithmetic:
    def test_the_prefix_budget_is_max_bytes_minus_the_marker(self) -> None:
        assert truncate_to_bytes("abcdef", 5, ellipsis="\u2026") == "ab\u2026"
        assert truncate_to_bytes("abcdef", 5, ellipsis=".") == "abcd."

    def test_a_marker_longer_than_the_budget_yields_empty(self) -> None:
        assert truncate_to_bytes("abcdef", 2, ellipsis="...") == ""
        assert truncate_to_bytes("abcdef", 0, ellipsis="\u2026") == ""

    def test_a_marker_equal_to_the_budget_is_the_whole_answer(self) -> None:
        assert truncate_to_bytes("abcdef", 3, ellipsis="...") == "..."
        assert truncate_to_bytes("abcdef", 3, ellipsis="\u2026") == "\u2026"

    def test_identity_wins_over_an_oversized_marker(self) -> None:
        text = "abc"
        assert truncate_to_bytes(text, 3, ellipsis="\u2026\u2026") == text
        assert truncate_to_bytes(text, 3, ellipsis="\u2026\u2026") is text

    def test_the_marker_is_appended_verbatim_not_normalized(self) -> None:
        # The marker is appended byte for byte without normalization or
        # re-segmentation: a bare ZWJ or combining mark can join the final kept
        # cluster. Cluster safety covers the cut in the original text, not
        # cluster formation across that join.
        assert truncate_to_bytes("abcdef", 4, ellipsis="\u200d") == "a\u200d"
        assert truncate_to_bytes("abcdef", 5, ellipsis="\u0301") == "abc\u0301"


class TestByteNotCodepoint:
    def test_a_fitting_codepoint_count_does_not_mean_a_fitting_byte_count(self) -> None:
        text = "\u4e2d\u6587"
        assert len(text) == 2
        assert len(text.encode("utf-8")) == 6
        assert truncate_to_bytes(text, 6) is text
        assert truncate_to_bytes(text, 5) == "\u4e2d"
        assert truncate_to_bytes(text, 2) == ""


class TestModeSemantics:
    def test_default_boundary_is_grapheme(self) -> None:
        text = "\u4e2d\u6587\u6d4b\u8bd5"
        assert truncate_to_bytes(text, 5) == truncate_to_bytes(text, 5, "grapheme")
        assert truncate_to_bytes("abc   def", 5) == "abc  "
        assert truncate_to_bytes("abc   def", 5, boundary="word") == "abc"
        assert truncate_to_bytes("abc   def", 5, boundary="sentence") == "abc"

    def test_word_and_sentence_trim_but_grapheme_keeps_whitespace(self) -> None:
        assert truncate_to_bytes("abc   def", 5, "grapheme") == "abc  "
        assert truncate_to_bytes("abc   def", 5, "word") == "abc"
        assert truncate_to_bytes("cats are cute", 12, "word") == "cats are"
        assert truncate_to_bytes("One. Two. Three.", 10, "sentence") == "One. Two."

    def test_word_and_sentence_fall_back_to_a_cluster_safe_hard_cut(self) -> None:
        text = "Supercalifragilisticexpialidocious"
        assert truncate_to_bytes(text, 5, "word") == "Super"
        assert truncate_to_bytes(text, 5, "sentence") == "Super"


class TestClusterSafety:
    def test_thai_sara_am_is_never_split_from_its_base(self) -> None:
        text = "0" + chr(0x0E33)
        assert len(text.encode("utf-8")) == 4
        assert truncate_to_bytes(text, 3, "grapheme") == ""
        assert truncate_to_bytes(text, 4, "grapheme") == text

    def test_combining_accent_backs_off_rather_than_splitting(self) -> None:
        text = "ab" + chr(0x0301) + "cd"
        assert truncate_to_bytes(text, 2, "grapheme") == "a"
        assert truncate_to_bytes(text, 4, "grapheme") == "ab" + chr(0x0301)

    def test_zwj_emoji_sequence_is_never_partially_included(self) -> None:
        woman, zwj, microscope = chr(0x1F469), chr(0x200D), chr(0x1F52C)
        text = f"hi {woman}{zwj}{microscope} there"
        for max_bytes in range(len(text.encode("utf-8")) + 1):
            got = truncate_to_bytes(text, max_bytes, "grapheme")
            assert len(got.encode("utf-8")) <= max_bytes
            assert (zwj in got) == ((woman in got) and (microscope in got)), (max_bytes, got)

    def test_regional_indicator_flag_pair_is_never_split(self) -> None:
        text = "a\U0001f1fa\U0001f1f8b"
        for max_bytes in range(len(text.encode("utf-8")) + 1):
            got = truncate_to_bytes(text, max_bytes, "grapheme")
            assert len(got.encode("utf-8")) <= max_bytes
            assert ("\U0001f1fa" in got) == ("\U0001f1f8" in got), (max_bytes, got)

    def test_crlf_is_one_cluster_on_the_ascii_fast_path(self) -> None:
        assert truncate_to_bytes("a\r\nb", 2) == "a"
        assert truncate_to_bytes("a\r\nb", 3) == "a\r\n"

    def test_a_combining_mark_at_the_budget_edge_is_not_cut_from_its_base(self) -> None:
        # The ASCII shortcut must read the byte at the budget, not just the
        # prefix before it: this combining mark starts there and joins the
        # preceding "a" into one cluster.
        assert truncate_to_bytes("a\u0301b", 1, "grapheme") == ""
        assert truncate_to_bytes("a\u0301b", 3, "grapheme") == "a\u0301"


class TestUnicodeSiblingParity:
    @pytest.mark.parametrize("boundary", ["word", "sentence", "grapheme"])
    @given(pair=_text_and_byte_budget(), ellipsis=_ELLIPSIS)
    @settings(max_examples=150)
    def test_byte_budget_matches_codepoint_sibling_at_last_fitting_cluster(
        self, pair: tuple[str, int], ellipsis: str, boundary: Boundary
    ) -> None:
        text, max_bytes = pair
        text_bytes = len(text.encode("utf-8"))
        marker_bytes = len(ellipsis.encode("utf-8"))
        if text_bytes <= max_bytes:
            expected = text
        elif marker_bytes > max_bytes:
            expected = ""
        else:
            budget = max_bytes - marker_bytes
            last_fitting = 0
            for cut in range(1, len(text)):
                if len(text[:cut].encode("utf-8")) > budget:
                    break
                if _is_cluster_boundary(text, cut):
                    last_fitting = cut
            expected = truncate_to_bounds(text, last_fitting, boundary) + ellipsis

        assert truncate_to_bytes(text, max_bytes, boundary, ellipsis) == expected


class TestAsciiSiblingParity:
    @pytest.mark.parametrize("boundary", ["word", "sentence", "grapheme"])
    @given(text=_ASCII, max_bytes=st.integers(min_value=0, max_value=220))
    @settings(max_examples=200)
    def test_ascii_codepoint_and_byte_budgets_agree(
        self, text: str, max_bytes: int, boundary: Boundary
    ) -> None:
        # On ASCII a byte is a codepoint and every byte position except the
        # LF of a CRLF is a cluster boundary, so the byte-budget spelling must
        # answer exactly its codepoint sibling.
        assert truncate_to_bytes(text, max_bytes, boundary, "") == truncate_to_bounds(
            text, max_bytes, boundary
        )


class TestAsciiGraphemeCut:
    def _naive(self, text: str, budget: int) -> str:
        if budget >= len(text):
            return text
        cut = budget
        if cut > 0 and text[cut - 1] == "\r" and text[cut] == "\n":
            cut -= 1
        return text[:cut]

    @given(text=_ASCII, max_bytes=st.integers(min_value=0, max_value=220), ellipsis=_ELLIPSIS)
    @settings(max_examples=250)
    def test_ascii_matches_the_largest_cluster_safe_byte_cut(
        self, text: str, max_bytes: int, ellipsis: str
    ) -> None:
        total = len(text)
        marker_bytes = len(ellipsis.encode("utf-8"))
        if total <= max_bytes:
            expected = text
        elif marker_bytes > max_bytes:
            expected = ""
        else:
            expected = self._naive(text, max_bytes - marker_bytes) + ellipsis
        assert truncate_to_bytes(text, max_bytes, "grapheme", ellipsis) == expected


class TestArgumentContract:
    def test_negative_max_bytes_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="max_bytes"):
            truncate_to_bytes("x", -1)

    def test_unrecognized_boundary_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="boundary"):
            truncate_to_bytes("x", 1, "paragraph")  # type: ignore[arg-type]

    def test_lone_surrogate_in_text_is_refused(self) -> None:
        with pytest.raises(UnicodeEncodeError):
            truncate_to_bytes("\ud800abc", 2)

    def test_lone_surrogate_in_the_marker_is_refused_even_on_the_identity_path(self) -> None:
        with pytest.raises(UnicodeEncodeError):
            truncate_to_bytes("abc", 100, ellipsis="\ud800")

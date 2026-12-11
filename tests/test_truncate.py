"""Contract gate for ``tors.truncate_to_bounds`` and
``tors.truncate_suffix_to_bounds``: cut at the last (prefix) or earliest
(suffix) word/sentence/grapheme boundary within ``max_chars`` rather than
mid-word, mid-sentence, or mid-grapheme-cluster. The one invariant every
property below exists to pin: the result never exceeds ``max_chars`` codepoints
and never splits an extended grapheme cluster, whichever boundary mode or
fallback path produced it.
"""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tors import grapheme_count, truncate_suffix_to_bounds, truncate_to_bounds

_GENERAL_ALPHABET = st.characters(
    whitelist_categories=("L", "N", "Zs", "P", "Mn", "Mc", "Cf", "So"),
    max_codepoint=0x2FFFF,
)

# Explicit multi-codepoint cluster atoms mixed with general Unicode text so
# property draws routinely contain regional-indicator flag pairs, ZWJ emoji
# sequences, combining accents, Thai SARA AM, GB9b Prepend pairs, and CRLF
# alongside ordinary words and punctuation.
_CLUSTER_ATOMS = st.sampled_from(
    (
        "e\u0301",
        "a\u0301\u0327",
        "0\u0e33",
        "\u0600\u00a0",
        "\U0001f1fa\U0001f1f8",
        "\U0001f1ef\U0001f1f5",
        "\U0001f469\u200d\U0001f52c",
        "\U0001f468\u200d\U0001f469\u200d\U0001f467",
        "\r\n",
        " ",
        ". ",
    )
)

_CLUSTER_MIXED_TEXT = st.lists(
    st.one_of(
        _CLUSTER_ATOMS,
        _CLUSTER_ATOMS,
        st.text(alphabet=_GENERAL_ALPHABET, min_size=1, max_size=4),
    ),
    max_size=40,
).map("".join)

_UNICODE_TEXT = st.text(alphabet=_GENERAL_ALPHABET, max_size=300)

_TEXT = st.one_of(_CLUSTER_MIXED_TEXT, _CLUSTER_MIXED_TEXT, _UNICODE_TEXT)


@st.composite
def _text_and_budget(draw: st.DrawFn) -> tuple[str, int]:
    """Pair drawn text with a ``max_chars`` budget strongly biased to
    ``[0, len(text)]`` so most draws actually truncate — frequently strictly
    inside multi-codepoint clusters — while still covering zero, exact-length,
    and over-budget identity draws."""
    text = draw(_TEXT)
    n = len(text)
    if n >= 2 and draw(st.integers(min_value=0, max_value=3)) != 0:
        max_chars = draw(st.integers(min_value=1, max_value=n - 1))
    else:
        max_chars = draw(st.integers(min_value=0, max_value=n + 20))
    return text, max_chars


def _is_cluster_boundary(text: str, cut: int) -> bool:
    return (
        cut == 0
        or cut == len(text)
        or grapheme_count(text[: cut + 1]) > grapheme_count(text[:cut])
    )


class TestNeverExceedsBudget:
    @given(pair=_text_and_budget())
    @settings(max_examples=300)
    def test_word_boundary_never_exceeds_max_chars(self, pair: tuple[str, int]) -> None:
        text, max_chars = pair
        got = truncate_to_bounds(text, max_chars, "word")
        assert len(got) <= max_chars
        assert text.startswith(got)
        assert _is_cluster_boundary(text, len(got))
        if got:
            assert grapheme_count(got) + grapheme_count(text[len(got) :]) == grapheme_count(text)

    @given(pair=_text_and_budget())
    @settings(max_examples=300)
    def test_sentence_boundary_never_exceeds_max_chars(self, pair: tuple[str, int]) -> None:
        text, max_chars = pair
        got = truncate_to_bounds(text, max_chars, "sentence")
        assert len(got) <= max_chars
        assert text.startswith(got)
        assert _is_cluster_boundary(text, len(got))
        if got:
            assert grapheme_count(got) + grapheme_count(text[len(got) :]) == grapheme_count(text)

    @given(pair=_text_and_budget())
    @settings(max_examples=300)
    def test_grapheme_boundary_never_exceeds_max_chars(self, pair: tuple[str, int]) -> None:
        text, max_chars = pair
        got = truncate_to_bounds(text, max_chars, "grapheme")
        assert len(got) <= max_chars
        assert text.startswith(got)
        assert _is_cluster_boundary(text, len(got))
        if got:
            assert grapheme_count(got) + grapheme_count(text[len(got) :]) == grapheme_count(text)

    @given(text=_TEXT)
    @settings(max_examples=200)
    def test_identity_return_when_no_truncation_happens(self, text: str) -> None:
        # is-identity, not just equality: the zero-cost Cow::Borrowed path.
        for boundary in ("word", "sentence", "grapheme"):
            assert truncate_to_bounds(text, len(text), boundary) is text
            assert truncate_to_bounds(text, len(text) + 50, boundary) is text


class TestWordBoundary:
    def test_cuts_after_the_last_full_word_and_trims_the_dangling_space(self) -> None:
        assert truncate_to_bounds("cats are cute", 9) == "cats are"
        assert truncate_to_bounds("cats are cute", 13) == "cats are cute"

    def test_no_op_when_text_already_fits(self) -> None:
        assert truncate_to_bounds("short", 100) == "short"

    def test_falls_back_to_a_hard_cut_when_no_word_boundary_fits(self) -> None:
        text = "Supercalifragilisticexpialidocious"
        got = truncate_to_bounds(text, 10)
        assert got == text[:10]
        assert len(got) == 10

    def test_max_chars_zero_is_empty_string(self) -> None:
        assert truncate_to_bounds("hello", 0) == ""

    def test_empty_text_is_identity(self) -> None:
        text = ""
        assert truncate_to_bounds(text, 5) is text

    def test_default_boundary_is_word(self) -> None:
        assert truncate_to_bounds("cats are cute", 9) == truncate_to_bounds(
            "cats are cute", 9, "word"
        )


class TestSentenceBoundary:
    def test_cuts_at_the_last_full_sentence(self) -> None:
        text = "One. Two. Three."
        assert truncate_to_bounds(text, 10, "sentence") == "One. Two."

    def test_falls_back_to_a_hard_cut_when_no_sentence_boundary_fits(self) -> None:
        got = truncate_to_bounds("One. Two. Three.", 8, "sentence")
        assert len(got) <= 8


class TestGraphemeBoundary:
    def test_positional_hard_cut_without_word_snap_or_whitespace_trim(self) -> None:
        assert truncate_to_bounds("cats are cute", 6, "grapheme") == "cats a"
        assert truncate_to_bounds("abc   def", 5, "grapheme") == "abc  "
        assert truncate_to_bounds("hello", 0, "grapheme") == ""

    def test_never_splits_combining_marks_zwj_emoji_or_flags(self) -> None:
        assert truncate_to_bounds("ab\u0301cd", 2, "grapheme") == "a"
        assert truncate_to_bounds("ab\u0301cd", 3, "grapheme") == "ab\u0301"
        assert truncate_to_bounds("0\u0e33x", 1, "grapheme") == ""
        assert truncate_to_bounds("0\u0e33x", 2, "grapheme") == "0\u0e33"
        woman, zwj, microscope = "\U0001f469", "\u200d", "\U0001f52c"
        text = f"hi {woman}{zwj}{microscope} there"
        for max_chars in range(len(text) + 1):
            got = truncate_to_bounds(text, max_chars, "grapheme")
            assert len(got) <= max_chars
            assert (zwj in got) == ((woman in got) and (microscope in got)), (max_chars, got)
        flag = "a\U0001f1fa\U0001f1f8b"
        for max_chars in range(len(flag) + 1):
            got = truncate_to_bounds(flag, max_chars, "grapheme")
            assert len(got) <= max_chars
            assert ("\U0001f1fa" in got) == ("\U0001f1f8" in got), (max_chars, got)


class TestGraphemeSafety:
    """A word/sentence boundary is not automatically a grapheme-cluster
    boundary: ``word_bounds`` can score a combining mark as its own
    word-segment even though it renders as one unit with the preceding
    base character. Without cluster-safety, ``truncate_to_bounds("0" +
    chr(0x0E33), 1, "word")`` would silently drop the combining mark and
    return ``"0"``; these pin that case and the sibling cluster classes
    that could also be split."""

    def test_thai_sara_am_is_never_split_from_its_base(self) -> None:
        # U+0E33 combines with the preceding base into one grapheme
        # cluster; budget 1 can't fit the 2-codepoint cluster at all, so
        # the cluster-safe answer is empty, not a mangled lone "0".
        text = "0" + chr(0x0E33)
        assert truncate_to_bounds(text, 1, "word") == ""
        assert truncate_to_bounds(text, 2, "word") == text

    def test_combining_accent_hard_cut_backs_off_rather_than_splitting(self) -> None:
        # "ab" + combining acute accent + "cd": "b" + the accent is one
        # cluster spanning codepoints 1-3, so a budget of 2 must back off
        # to "a" rather than emitting "b" without its accent.
        text = "ab" + chr(0x0301) + "cd"
        assert truncate_to_bounds(text, 2, "word") == "a"
        assert truncate_to_bounds(text, 3, "word") == "ab" + chr(0x0301)

    def test_zwj_emoji_sequence_is_never_partially_included(self) -> None:
        # woman + ZWJ + microscope is one grapheme cluster; it must appear
        # whole or not at all in the result, at every budget.
        woman, zwj, microscope = chr(0x1F469), chr(0x200D), chr(0x1F52C)
        text = f"hi {woman}{zwj}{microscope} there"
        for max_chars in range(len(text) + 1):
            got = truncate_to_bounds(text, max_chars, "word")
            has_zwj = zwj in got
            has_woman = woman in got
            has_scope = microscope in got
            assert has_zwj == (has_woman and has_scope), (max_chars, got)

    def test_regional_indicator_flag_pair_is_never_split(self) -> None:
        text = "a\U0001f1fa\U0001f1f8b"
        for max_chars in range(len(text) + 1):
            got = truncate_to_bounds(text, max_chars, "word")
            assert ("\U0001f1fa" in got) == ("\U0001f1f8" in got), (max_chars, got)

    def test_the_trailing_whitespace_trim_never_splits_a_prepend_cluster(self) -> None:
        """U+0600 is a Prepend (GB9b: Prepend x All), so U+0600 + U+00A0 is
        ONE grapheme cluster, and the cut at ``max_chars=2`` lands exactly
        on that cluster's end. The trailing-whitespace trim must remove
        whole whitespace clusters only: a codepoint-by-codepoint
        ``str.trim_end`` takes the no-break space (White_Space=yes) and
        leaves the Prepend half dangling: the never-mid-cluster promise
        broken by the trim, on a result the cut itself had already made
        whole. The cluster is not entirely whitespace (U+0600 is not), so
        it survives whole at the budget that fits it."""
        text = "\u0600\u00a0bbbb"
        assert truncate_to_bounds(text, 2, "word") == "\u0600\u00a0"
        assert truncate_to_bounds(text, 2, "sentence") == "\u0600\u00a0"

    def test_the_trim_still_removes_pure_whitespace_clusters(self) -> None:
        """The cluster-safe trim is still a trim: a dangling separator
        space is one cluster entirely of whitespace, and it goes; word
        and sentence mode alike, the documented reason the trim exists."""
        assert truncate_to_bounds("cats are cute", 9, "word") == "cats are"
        assert truncate_to_bounds("One. Two. Three.", 10, "sentence") == "One. Two."

    @pytest.mark.parametrize("boundary", ["word", "sentence", "grapheme"])
    def test_every_result_is_a_concatenation_of_whole_leading_clusters(
        self, boundary: str
    ) -> None:
        """The module doc's invariant, stated as the result's shape: every
        answer is some whole-number prefix of the input's grapheme
        clusters: the cut lands on a cluster boundary AND the trim only
        ever removes complete trailing clusters. The battery spells each
        input's cluster structure explicitly (no grapheme segmenter on the
        Python side to lean on), one cluster class per entry: the GB9b
        Prepend pair, the Thai SARA AM combining sequence, a combining
        accent, a regional-indicator flag pair, a ZWJ emoji chain."""
        battery = [
            ("\u0600\u00a0bbbb", ["\u0600\u00a0", "b", "b", "b", "b"]),
            ("0\u0e33abc", ["0\u0e33", "a", "b", "c"]),
            ("a\u0301b c", ["a\u0301", "b", " ", "c"]),
            ("\U0001f1fa\U0001f1f8x", ["\U0001f1fa\U0001f1f8", "x"]),
            ("\U0001f469\u200d\U0001f52cz", ["\U0001f469\u200d\U0001f52c", "z"]),
        ]
        for text, clusters in battery:
            for max_chars in range(len(text) + 1):
                got = truncate_to_bounds(text, max_chars, boundary)
                whole_prefixes = {
                    "".join(clusters[:k]) for k in range(len(clusters) + 1)
                }
                assert got in whole_prefixes, (boundary, max_chars, got)


class TestArgumentContract:
    def test_negative_max_chars_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="max_chars"):
            truncate_to_bounds("x", -1)

    def test_unrecognized_boundary_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="boundary"):
            truncate_to_bounds("x", 1, "paragraph")  # type: ignore[arg-type]


class TestSuffixProperties:
    @given(
        pair=_text_and_budget(),
        boundary=st.sampled_from(["word", "sentence", "grapheme"]),
    )
    @settings(max_examples=300)
    def test_suffix_universal_invariants(self, pair: tuple[str, int], boundary: str) -> None:
        text, max_chars = pair
        got = truncate_suffix_to_bounds(text, max_chars, boundary)  # type: ignore[arg-type]
        assert len(got) <= max_chars
        assert text.endswith(got)
        assert (got is text) == (len(text) <= max_chars)
        cut = len(text) - len(got)
        assert _is_cluster_boundary(text, cut)
        if got:
            prefix = text[:cut]
            assert grapheme_count(prefix) + grapheme_count(got) == grapheme_count(text)


class TestSuffixWordBoundary:
    def test_identity_and_zero_budget(self) -> None:
        empty = ""
        assert truncate_suffix_to_bounds(empty, 0) is empty
        assert truncate_suffix_to_bounds(empty, 5) is empty
        short = "short"
        assert truncate_suffix_to_bounds(short, len(short)) is short
        assert truncate_suffix_to_bounds(short, len(short) + 50) is short
        assert truncate_suffix_to_bounds("hello", 0) == ""

    def test_word_boundary_cuts_and_default_mode(self) -> None:
        assert truncate_suffix_to_bounds("cats are cute", 3) == "ute"
        assert truncate_suffix_to_bounds("cats are cute", 4) == "cute"
        assert truncate_suffix_to_bounds("cats are cute", 5) == "cute"
        assert truncate_suffix_to_bounds("cats are cute", 9) == "are cute"
        assert truncate_suffix_to_bounds("cats are cute", 9) == truncate_suffix_to_bounds(
            "cats are cute", 9, "word"
        )
        assert truncate_suffix_to_bounds("hello, world!", 5) == "!"
        assert truncate_suffix_to_bounds("don't stop", 8) == "stop"

    def test_trailing_newline_after_oversized_word_falls_back_to_hard_cut(self) -> None:
        assert truncate_suffix_to_bounds("Supercalifragilistic\n", 10) == "agilistic\n"

    def test_all_whitespace_trims_to_empty_in_word_mode(self) -> None:
        assert truncate_suffix_to_bounds("     ", 3, "word") == ""
        assert truncate_suffix_to_bounds("     ", 3, "sentence") == ""

    def test_crlf_is_never_split_in_word_or_grapheme_mode(self) -> None:
        assert truncate_suffix_to_bounds("a\r\n", 1, "grapheme") == ""
        assert truncate_suffix_to_bounds("a\r\n", 2, "grapheme") == "\r\n"
        assert truncate_suffix_to_bounds("a\r\nb", 2, "grapheme") == "b"
        assert truncate_suffix_to_bounds("a\r\nb", 2, "word") == "b"
        assert truncate_suffix_to_bounds("foo\r\n", 1, "word") == ""
        assert truncate_suffix_to_bounds("foo\r\n", 3, "word") == "o\r\n"

    def test_cjk_and_katakana(self) -> None:
        assert truncate_suffix_to_bounds("中文测试", 2, "word") == "测试"
        assert truncate_suffix_to_bounds("カタカナ テスト", 4, "word") == "テスト"


class TestSuffixSentenceAndGraphemeBoundary:
    def test_sentence_mode_cuts_whole_trailing_sentences(self) -> None:
        text = "One. Two. Three."
        assert truncate_suffix_to_bounds(text, 12, "sentence") == "Two. Three."
        assert truncate_suffix_to_bounds(text, 10, "sentence") == "Three."
        assert truncate_suffix_to_bounds(text, 5, "sentence") == "hree."
        assert truncate_suffix_to_bounds("hello", 0, "sentence") == ""

    def test_grapheme_mode_preserves_whitespace_and_clusters(self) -> None:
        assert truncate_suffix_to_bounds("cats are cute", 6, "grapheme") == "e cute"
        assert truncate_suffix_to_bounds("     ", 3, "grapheme") == "   "
        assert truncate_suffix_to_bounds("hello", 0, "grapheme") == ""
        assert truncate_suffix_to_bounds("ab\u0301cd", 3, "grapheme") == "cd"
        assert truncate_suffix_to_bounds("ab\u0301cd", 4, "grapheme") == "b\u0301cd"
        assert truncate_suffix_to_bounds("0\u0e33x", 2, "grapheme") == "x"


class TestSuffixGraphemeSafety:
    def test_leading_trim_never_splits_space_plus_combining_mark_or_prepend(self) -> None:
        assert truncate_suffix_to_bounds("a \u0301hi", 4, "word") == " \u0301hi"
        assert truncate_suffix_to_bounds("x\u0600\u00a0", 2, "word") == "\u0600\u00a0"

    def test_combining_accent_and_thai_sara_am(self) -> None:
        assert truncate_suffix_to_bounds("ab\u0301cd", 3, "word") == "cd"
        assert truncate_suffix_to_bounds("ab\u0301cd", 4, "word") == "b\u0301cd"
        assert truncate_suffix_to_bounds("0\u0e33x", 2, "word") == "x"

    def test_regional_indicators_flag_and_odd_vs_even_runs(self) -> None:
        us = "\U0001f1fa\U0001f1f8"
        assert truncate_suffix_to_bounds(us, 1, "word") == ""
        assert truncate_suffix_to_bounds(us, 1, "grapheme") == ""
        odd_ri = "\U0001f1fa" * 101
        even_ri = "\U0001f1fa" * 102
        assert truncate_suffix_to_bounds(odd_ri, 2, "word") == "\U0001f1fa"
        assert truncate_suffix_to_bounds(odd_ri, 2, "grapheme") == "\U0001f1fa"
        assert truncate_suffix_to_bounds(even_ri, 2, "word") == "\U0001f1fa\U0001f1fa"
        assert truncate_suffix_to_bounds(even_ri, 2, "grapheme") == "\U0001f1fa\U0001f1fa"

    def test_zwj_emoji_sequence_never_split(self) -> None:
        zwj = "a \U0001f469\u200d\U0001f52c"
        assert truncate_suffix_to_bounds(zwj, 2, "word") == ""
        assert truncate_suffix_to_bounds(zwj, 2, "grapheme") == ""
        assert truncate_suffix_to_bounds(zwj, 3, "word") == "\U0001f469\u200d\U0001f52c"
        assert truncate_suffix_to_bounds(zwj, 3, "grapheme") == "\U0001f469\u200d\U0001f52c"

    @pytest.mark.parametrize("boundary", ["word", "sentence", "grapheme"])
    def test_every_result_is_a_concatenation_of_whole_trailing_clusters(
        self, boundary: str
    ) -> None:
        battery = [
            ("x\u0600\u00a0bbbb", ["x", "\u0600\u00a0", "b", "b", "b", "b"]),
            ("0\u0e33abc", ["0\u0e33", "a", "b", "c"]),
            ("a \u0301hi", ["a", " \u0301", "h", "i"]),
            ("x\U0001f1fa\U0001f1f8", ["x", "\U0001f1fa\U0001f1f8"]),
            ("a \U0001f469\u200d\U0001f52c", ["a", " ", "\U0001f469\u200d\U0001f52c"]),
        ]
        for text, clusters in battery:
            whole_suffixes = {"".join(clusters[k:]) for k in range(len(clusters) + 1)}
            for max_chars in range(len(text) + 1):
                got = truncate_suffix_to_bounds(text, max_chars, boundary)  # type: ignore[arg-type]
                assert got in whole_suffixes, (boundary, max_chars, got)


class TestSuffixArgumentContract:
    def test_negative_max_chars_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="max_chars"):
            truncate_suffix_to_bounds("x", -1)

    def test_unrecognized_boundary_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="boundary"):
            truncate_suffix_to_bounds("x", 1, "paragraph")  # type: ignore[arg-type]

    def test_lone_surrogate_is_refused(self) -> None:
        with pytest.raises(UnicodeEncodeError):
            truncate_suffix_to_bounds("\ud800abc", 2)

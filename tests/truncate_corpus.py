"""Shared Hypothesis cluster corpus and boundary helper for truncation tests."""

from __future__ import annotations

from typing import Literal

from hypothesis import strategies as st

from tors import grapheme_count

type Boundary = Literal["word", "sentence", "grapheme"]

GENERAL_ALPHABET = st.characters(
    whitelist_categories=("L", "N", "Zs", "P", "Mn", "Mc", "Cf", "So"),
    max_codepoint=0x2FFFF,
)

# Explicit multi-codepoint cluster atoms mixed with general Unicode text so
# property draws routinely contain regional-indicator flag pairs, ZWJ emoji
# sequences, combining accents, Thai SARA AM, GB9b Prepend pairs, and CRLF
# alongside ordinary words and punctuation.
CLUSTER_ATOMS = st.sampled_from(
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

CLUSTER_MIXED_TEXT = st.lists(
    st.one_of(
        CLUSTER_ATOMS,
        CLUSTER_ATOMS,
        st.text(alphabet=GENERAL_ALPHABET, min_size=1, max_size=4),
    ),
    max_size=40,
).map("".join)

UNICODE_TEXT = st.text(alphabet=GENERAL_ALPHABET, max_size=300)

TEXT = st.one_of(CLUSTER_MIXED_TEXT, CLUSTER_MIXED_TEXT, UNICODE_TEXT)


def draw_biased_budget(draw: st.DrawFn, total: int) -> int:
    """Draw a budget strongly biased to ``[1, total - 1]`` so most draws
    truncate, while still covering zero, exact-length, and over-budget draws."""
    if total >= 2 and draw(st.integers(min_value=0, max_value=3)) != 0:
        return draw(st.integers(min_value=1, max_value=total - 1))
    return draw(st.integers(min_value=0, max_value=total + 20))


def is_cluster_boundary(text: str, cut: int) -> bool:
    """Return whether codepoint offset ``cut`` sits on a grapheme-cluster boundary."""
    return (
        cut == 0
        or cut == len(text)
        or grapheme_count(text[: cut + 1]) > grapheme_count(text[:cut])
    )

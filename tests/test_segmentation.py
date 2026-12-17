"""Contract gate for the segmentation surface: ``tors.grapheme_count``,
``tors.grapheme_bounds``/``tors.grapheme_bounds_iter``, and
``tors.word_bounds``/``tors.word_bounds_iter``: UAX #29 extended-grapheme
cluster counting and spans, and word-boundary segmentation, the capability
the stdlib lacks (the gap is the point: ``unicodedata`` exposes the
properties but no segmenter, and every pure-Python grapheme/word segmenter
is either a third-party dependency or a slow charclass walk).

No stdlib oracle exists, so the pins are of a different shape than the parity
gates: a hand-derived table of expected values for the tricky cases, each
derived from the Unicode segmentation rules (Unicode Standard Annex #29,
"Unicode Text Segmentation"; grapheme-cluster rules GB1-GB999, word-boundary
rules WB1-WB999; the crate backing this surface, unicode-segmentation 1.14.0,
implements them over Unicode 18.0.0 tables, and every rule cited below has
been stable across Unicode 11-18), plus structural properties over
hypothesis-generated text that must hold for any conforming segmenter:
monotonic strictly-increasing bounds, covering [0, len], a byte-exact
round-trip (joining the sliced segments reproduces the input), and
additivity (grapheme clusters never span a word boundary, so the per-segment
grapheme counts sum to the whole-string count, the cross-function
invariant).

The list marshalling behind every span list here is the shared
``slice_to_list`` helper, pinned at the end of the file: the GC state of the
returned list and its tuples, exact values across contiguous, gapped, and
zero-width spans, and the guarantee that a concurrent collector never observes
a half-filled list.

The API contract decisions pinned here (from the spec):
- offsets, never string lists: ``word_bounds`` and ``grapheme_bounds``
  return ``(start, end)`` pairs in Python str index units (codepoints), so
  ``text[start:end]`` is the segment (marshalling thousands of small
  PyStrings under the GIL would eat the win, and byte offsets would make
  Python slicing wrong on non-ASCII).
- ``grapheme_count`` counts extended grapheme clusters (``is_extended=true``
  in the crate, the only spelling anyone means by "grapheme" post-Unicode 11),
  and ``grapheme_bounds`` returns exactly those clusters as spans.
- ``word_bounds``, ``word_bounds_iter``, and ``word_count`` take a
  keyword-only ``filter`` (``"all"``, ``"non_whitespace"``,
  ``"alphanumeric"``): one UAX #29 segmentation, three selections of it, and
  offsets that always index the original text (the filtered modes leave gaps
  where a segment was dropped).
"""

from __future__ import annotations

import gc
import operator
import threading

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from tors import (
    CompiledRegex,
    grapheme_bounds,
    grapheme_bounds_iter,
    grapheme_count,
    word_bounds,
    word_bounds_iter,
    word_count,
)

# Built from codepoints (pure-ASCII source, per the suite's convention).
_CRLF = "\r\n"
_ZWJ = chr(0x200D)
_VS16 = chr(0xFE0F)
_COMBINING_ACUTE = chr(0x0301)
_KEYCAP = chr(0x20E3)
_WOMAN = chr(0x1F469)
_MICROSCOPE = chr(0x1F52C)
_MAN = chr(0x1F468)
_GIRL = chr(0x1F467)
_BOY = chr(0x1F466)
_THUMBS_UP = chr(0x1F44D)
_SKIN_TONE_3 = chr(0x1F3FD)
_RI_U = chr(0x1F1FA)
_RI_S = chr(0x1F1F8)
_RI_G = chr(0x1F1EC)
_RI_B = chr(0x1F1E7)
_L_JAMO = chr(0x1100)  # hangul choseong kiyeok (L)
_V_JAMO = chr(0x1161)  # hangul jungseong A (V)
_T_JAMO = chr(0x11A8)  # hangul jongseong kiyeok (T)
_SYL_GA = chr(0xAC00)  # hangul syllable ga (lv)
_SYL_GAK = chr(0xAC01)  # hangul syllable gak (lvt)
_SUN = chr(0x2600)
_KA = chr(0x0915)  # devanagari ka (Consonant)
_VIRAMA = chr(0x094D)  # devanagari virama (InCB=Linker)
_SSA = chr(0x0937)  # devanagari ssa (Consonant)
_DEVANAGARI_AA = chr(0x093E)  # devanagari vowel sign aa (SpacingMark)
_ARABIC_NUMBER_SIGN = chr(0x0600)  # Prepend

# (text, expected grapheme count, expected word_bounds): every row's values
# derived from the cited UAX #29 rules before running them against the crate.
_CASES: list[tuple[str, int, list[tuple[int, int]]]] = [
    # --- simple text (GB999 / WB5-WB999) ---
    ("", 0, []),
    ("a", 1, [(0, 1)]),
    ("plain text", 10, [(0, 5), (5, 6), (6, 10)]),
    # --- combining-mark chains: one cluster per base (GB9: x Extend) ---
    ("e" + _COMBINING_ACUTE, 1, [(0, 2)]),  # WB4: the Extend joins its base's word
    ("e" + _COMBINING_ACUTE * 3, 1, [(0, 4)]),
    # --- CRLF is one grapheme (GB3: CR x LF) and one word segment (WB3) ---
    (_CRLF, 1, [(0, 2)]),
    ("a" + _CRLF + "b", 3, [(0, 1), (1, 3), (3, 4)]),
    ("\r\r", 2, [(0, 1), (1, 2)]),  # GB4/GB5: CR breaks before and after CR
    # --- regional-indicator flags pair up (GB12/GB13; WB15/WB16, the RI pair
    # rules, numbered WB13c/WB13d before the renumbering) ---
    (_RI_U + _RI_S, 1, [(0, 2)]),  # the US flag is one cluster and one word
    (_RI_U + _RI_S + _RI_G + _RI_B, 2, [(0, 2), (2, 4)]),  # two flags
    (_RI_U + _RI_S + _RI_U, 2, [(0, 2), (2, 3)]),  # a pair, then an odd one out
    (_RI_U, 1, [(0, 1)]),  # a lone RI is its own cluster
    # --- ZWJ emoji sequences (GB11: ExtPict x ZWJ x ExtPict; WB3c) ---
    (_WOMAN + _ZWJ + _MICROSCOPE, 1, [(0, 3)]),  # woman-scientist: one cluster, one word
    (_MAN + _ZWJ + _WOMAN + _ZWJ + _GIRL + _ZWJ + _BOY, 1, [(0, 7)]),  # family
    # The grapheme/word asymmetry on ZWJ: GB11 requires ExtPict on both
    # sides, so 'a' ZWJ 'b' is two clusters (GB9 keeps the ZWJ with 'a';
    # GB999 breaks before 'b'), but WB4 collapses the ZWJ into its base
    # (X (Extend | Format | ZWJ)* -> X) and WB5 then joins the letters, so
    # it is one word segment.
    ("a" + _ZWJ + "b", 2, [(0, 3)]),
    # an emoji sequence followed by a flag is two clusters (GB999 between them)
    (_WOMAN + _ZWJ + _MICROSCOPE + _RI_U + _RI_S, 2, [(0, 3), (3, 5)]),
    # --- emoji modifiers and variation selectors are Extend (GB9) ---
    (_THUMBS_UP + _SKIN_TONE_3, 1, [(0, 2)]),  # GB9: emoji modifiers are Extend
    (_SUN + _VS16, 1, [(0, 2)]),  # VS16 is Extend
    ("1" + _VS16 + _KEYCAP, 1, [(0, 3)]),  # the keycap sequence: two Extends
    # --- Hangul jamo (GB6: L x V; GB7: (LV|V) x T; GB8: (LVT|T) x T: a join,
    # the trailing T is part of the syllable term L*(V+|lv V*|lvt)T* in
    # UAX #29 Table 1c) ---
    (_SYL_GA, 1, [(0, 1)]),  # precomposed lv syllable
    (_SYL_GAK, 1, [(0, 1)]),  # precomposed lvt syllable
    (_L_JAMO + _V_JAMO, 1, [(0, 2)]),  # GB6: L x V
    (_L_JAMO + _V_JAMO + _T_JAMO, 1, [(0, 3)]),  # GB6 then GB7: (LV|V) x T
    (_SYL_GA + _T_JAMO, 1, [(0, 2)]),  # GB7: LV x T
    (_SYL_GAK + _T_JAMO, 1, [(0, 2)]),  # GB8: (LVT | T) x T; the T joins
    (_L_JAMO + _V_JAMO + _L_JAMO + _V_JAMO, 2, [(0, 4)]),  # graphemes: V x L
    # breaks (no GB rule joins them); words: every jamo and syllable is
    # ALetter (Table 3: Alphabetic minus Hiragana/Katakana scripts), so WB5
    # joins the whole run into one word.
    (_SYL_GA + _SYL_GAK, 2, [(0, 2)]),  # two clusters (lv x lvt breaks), one
    # word (ALetter x ALetter, WB5)
    # --- classic word-boundary shapes (WB5-WB999) ---
    ("Hello, world!", 13, [(0, 5), (5, 6), (6, 7), (7, 12), (12, 13)]),
    ("Hello,world", 11, [(0, 5), (5, 6), (6, 11)]),  # no space: comma still splits
    ("can't", 5, [(0, 5)]),  # WB6/WB7: AHLetter x MidNumLetQ x AHLetter
    ("Don't stop", 10, [(0, 5), (5, 6), (6, 10)]),
    ("3.14", 4, [(0, 4)]),  # WB11/WB12: Numeric x (MidNum|MidNumLetQ) x Numeric
    ("abc123", 6, [(0, 6)]),  # WB9/WB10: letters and digits join
    ("New York", 8, [(0, 3), (3, 4), (4, 8)]),
    # Hiragana has no joining rule (only Katakana does, WB13)...
    ("\u3053\u3093\u306b\u3061\u306f", 5, [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)]),
    # ...so each kana is its own word segment, while Katakana joins:
    ("\u30c6\u30b9\u30c8", 3, [(0, 3)]),
    # --- the SARA AM edge: a grapheme cluster that spans a word boundary ---
    # U+0E33 is General_Category=Other_Letter but GraphemeBreakProperty lists
    # it as SpacingMark (GB9a: joins '0' into one cluster), while
    # WordBreakProperty gives it no entry (ALetter excludes Complex_Context
    # scripts), so WB999 splits it from '0'. One cluster, two word segments:
    # the one shape where the two segmenters disagree, found by the
    # structural property and confirmed against the normative data files.
    ("0" + chr(0x0E33), 1, [(0, 1), (1, 2)]),
]

# (text, expected extended grapheme cluster spans): every row's spans are
# derived from the UAX #29 grapheme-cluster rules cited before running them
# against the crate, in Python str index units (``text[start:end]`` is the
# cluster). Not derived from ``grapheme_count``: a row that disagrees with the
# crate on either the clustering or the offsets fails here.
_GRAPHEME_CASES: list[tuple[str, list[tuple[int, int]]]] = [
    # --- GB1/GB2: the text boundaries; empty text has no clusters ---
    ("", []),
    # --- GB999: any x any, the default break between ordinary characters ---
    ("a", [(0, 1)]),
    ("abc", [(0, 1), (1, 2), (2, 3)]),
    (
        "plain text",
        [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 8), (8, 9), (9, 10)],
    ),
    # --- GB3: CR x LF, the one mandatory two-codepoint cluster ---
    (_CRLF, [(0, 2)]),
    ("a" + _CRLF + "b", [(0, 1), (1, 3), (3, 4)]),
    # --- GB4/GB5: (Control | CR | LF) breaks on both sides, so CR does not
    # join a following CR, and a control breaks away from its neighbours ---
    ("\r\r", [(0, 1), (1, 2)]),
    ("\r\r\n", [(0, 1), (1, 3)]),
    ("a\x00b", [(0, 1), (1, 2), (2, 3)]),
    # --- GB6: L x (L | V | LV | LVT) ---
    (_L_JAMO + _L_JAMO, [(0, 2)]),
    (_L_JAMO + _V_JAMO, [(0, 2)]),
    (_L_JAMO + _SYL_GA, [(0, 2)]),
    # --- GB7: (LV | V) x (V | T) ---
    (_SYL_GA + _V_JAMO, [(0, 2)]),
    (_SYL_GA + _T_JAMO, [(0, 2)]),
    # --- GB8: (LVT | T) x T ---
    (_SYL_GAK + _T_JAMO, [(0, 2)]),
    # no rule joins a syllable to a following L, so GB999 breaks there
    (_SYL_GA + _L_JAMO, [(0, 1), (1, 2)]),
    # --- GB9: x (Extend | ZWJ) ---
    ("e" + _COMBINING_ACUTE, [(0, 2)]),
    ("e" + _COMBINING_ACUTE * 3, [(0, 4)]),
    (_THUMBS_UP + _SKIN_TONE_3, [(0, 2)]),
    (_SUN + _VS16, [(0, 2)]),
    ("1" + _VS16 + _KEYCAP, [(0, 3)]),
    # --- GB9a: x SpacingMark ---
    (_KA + _DEVANAGARI_AA, [(0, 2)]),
    # --- GB9b: Prepend x ---
    (_ARABIC_NUMBER_SIGN + "a", [(0, 2)]),
    # --- GB9c: Consonant [Extend Linker]* Linker [Extend Linker]* x Consonant
    # (the Unicode 15.1 Indic conjunct rule, present in the crate's tables) ---
    (_KA + _VIRAMA + _SSA, [(0, 3)]),
    # without the linker the two consonants are separate clusters (GB999)
    (_KA + _SSA, [(0, 1), (1, 2)]),
    # --- GB11: ExtPict Extend* ZWJ x ExtPict ---
    (_WOMAN + _ZWJ + _MICROSCOPE, [(0, 3)]),
    (_MAN + _ZWJ + _WOMAN + _ZWJ + _GIRL + _ZWJ + _BOY, [(0, 7)]),
    # GB11 needs ExtPict on both sides of the ZWJ, so between ordinary letters
    # GB9 keeps the ZWJ with its base and GB999 breaks before the next one
    ("a" + _ZWJ + "b", [(0, 2), (2, 3)]),
    # --- GB12/GB13: Regional_Indicator pairs, then the odd one out ---
    (_RI_U + _RI_S, [(0, 2)]),
    (_RI_U + _RI_S + _RI_G + _RI_B, [(0, 2), (2, 4)]),
    (_RI_U + _RI_S + _RI_U, [(0, 2), (2, 3)]),
    (_RI_U, [(0, 1)]),
    # --- astral clusters: the spans count codepoints, not UTF-8 bytes, so an
    # emoji occupies one index and the following letter starts at 1 ---
    (_THUMBS_UP + "a", [(0, 1), (1, 2)]),
    ("a" + _THUMBS_UP + "b", [(0, 1), (1, 2), (2, 3)]),
    # --- NFD: a combining chain stays one cluster with its base ---
    ("cafe" + _COMBINING_ACUTE, [(0, 1), (1, 2), (2, 3), (3, 5)]),
]

_GRAPHEME_CASE_IDS = [
    f"{t[:12]!a}" if len(t) <= 12 else f"{t[:6]!a}...{len(t)}" for t, _ in _GRAPHEME_CASES
]


class TestHandDerivedTable:
    @pytest.mark.parametrize(
        ("text", "graphemes", "bounds"),
        _CASES,
        ids=[f"{t[:12]!a}" if len(t) <= 12 else f"{t[:6]!a}...{len(t)}" for t, _, _ in _CASES],
    )
    def test_matches_the_uax29_derived_table(
        self, text: str, graphemes: int, bounds: list[tuple[int, int]]
    ) -> None:
        """Every hand-derived row: the grapheme count and the full word-bounds
        list (Python str indices; ``text[a:b]`` is the segment) must equal
        what the UAX #29 rules in the module docstring produce for that input.
        Derived from the rules, not from the implementation: if the crate
        disagrees with a row, either the derivation or the crate is wrong, and
        this test is where that becomes visible instead of silent."""
        assert grapheme_count(text) == graphemes, f"graphemes for {text!a}"
        assert word_bounds(text) == bounds, f"word_bounds for {text!a}"


class TestStructuralProperties:
    # The complete measured set of characters where a grapheme cluster can
    # span a word boundary in UAX #29: three families, all for the same
    # structural reason (the two segmenters' property files disagree about
    # the character's class):
    #
    # - the GB9b prepend class (GraphemeBreakProperty.txt Prepend: the mark
    #   joins the following character into one cluster) whose WordBreak class
    #   is Format/Other and splits anyway: the Arabic prepended number/sign
    #   marks (U+0600..U+0605, U+06DD, U+0890/U+0891, U+08E2), Syriac
    #   abbreviation mark (U+070F), Kaithi number signs (U+110BD/U+110CD),
    #   and the Kawi sign repha (U+11F02);
    # - the Other_Letter spacing marks the two property files classify
    #   differently (SARA AM: U+0E33/U+0EB3 are SpacingMark to graphemes,
    #   GB9a joins them to the preceding cluster, but no WordBreak entry,
    #   so WB999 splits them: '0' + SARA AM is one cluster and two word
    #   segments);
    # - the Indic signs that are Prepend to graphemes but letters to words
    #   (Sharada jihvamuliya/upadhmaniya U+111C2/U+111C3, Malayalam dot reph
    #   U+0D4E, Dives Akuru U+1193F/U+11941, Soyombo U+11A84..U+11A89,
    #   Masaram Gondi repha U+11D46, and U+113D1, assigned in the crate's
    #   Unicode 18 tables).
    #
    # derived, not guessed: swept every non-surrogate codepoint with the two
    # probes '<cp>:' and 'a<cp>:b' against the shipped crate (29 violators,
    # the list below), including U+0D4E, which is not part of the SARA AM
    # pair. Every UAX #29-conforming segmenter has these edges; a crate
    # bump that changes the set must update this pin knowingly.
    _CLUSTER_SPANNING_WORDS = tuple(
        chr(cp)
        for cp in (
            0x0600,
            0x0601,
            0x0602,
            0x0603,
            0x0604,
            0x0605,
            0x06DD,
            0x070F,
            0x0890,
            0x0891,
            0x08E2,
            0x0D4E,
            0x0E33,
            0x0EB3,
            0x110BD,
            0x110CD,
            0x111C2,
            0x111C3,
            0x113D1,
            0x1193F,
            0x11941,
            0x11A84,
            0x11A85,
            0x11A86,
            0x11A87,
            0x11A88,
            0x11A89,
            0x11D46,
            0x11F02,
        )
    )

    @given(st.text(alphabet=st.characters(exclude_categories=("Cn", "Cs")), max_size=48))
    @settings(max_examples=400)
    def test_word_bounds_are_monotonic_covering_and_round_trip(self, text: str) -> None:
        """The structural promise any conforming segmenter makes: bounds are
        strictly increasing (each segment non-empty, none overlapping), they
        cover exactly [0, len(text)] (first starts at 0, last ends at the
        end, adjacent bounds touch), and joining the sliced segments
        reproduces the input byte-for-byte, the round-trip that makes the
        offsets API trustworthy (``text[a:b]`` really is the segment)."""
        bounds = word_bounds(text)
        assert all(a < b for a, b in bounds)
        assert all(bounds[i][1] == bounds[i + 1][0] for i in range(len(bounds) - 1))
        if text:
            assert bounds[0][0] == 0
            assert bounds[-1][1] == len(text)
        assert "".join(text[a:b] for a, b in bounds) == text

    @given(st.text(alphabet=st.characters(exclude_categories=("Cn", "Cs")), max_size=48))
    @settings(max_examples=400)
    def test_splitting_into_word_segments_never_loses_grapheme_clusters(self, text: str) -> None:
        """Unconditional weak form: summing the grapheme counts of the word
        segments is always >= the whole string's count (a cluster that spans
        a segment boundary (a cluster-spanning character, see
        ``_CLUSTER_SPANNING_WORDS``) is counted in both
        segments, never in neither)."""
        assert sum(grapheme_count(text[a:b]) for a, b in word_bounds(text)) >= grapheme_count(text)
        assert grapheme_count(text) <= len(text)
        if text:
            assert grapheme_count(text) >= 1

    @given(
        st.text(
            alphabet=st.characters(
                exclude_categories=("Cn", "Cs"),
                exclude_characters=_CLUSTER_SPANNING_WORDS,
            ),
            max_size=48,
        )
    )
    @settings(max_examples=400)
    def test_grapheme_count_is_additive_over_word_segments(self, text: str) -> None:
        """The strong cross-function invariant, scoped where it is true: for
        text free of the cluster-spanning set (see
        ``_CLUSTER_SPANNING_WORDS``, the complete measured set: the GB9b
        Prepend marks, the SARA AM spacing marks, and the Indic
        Prepend-to-grapheme/letter-to-words signs), a grapheme cluster never
        spans a word boundary, so the grapheme counts of the word segments
        sum exactly to the whole string's count, and each word segment
        therefore contains at least one grapheme. The scoping is a measured
        UAX #29 property, not a dodge: the excluded set is exactly the
        codepoints where the normative property files make the two
        segmenters disagree, derived by sweeping every codepoint against the
        shipped crate, including U+0D4E, which is not part of the SARA AM
        pair."""
        assert grapheme_count(text) == sum(grapheme_count(text[a:b]) for a, b in word_bounds(text))
        assert grapheme_count(text) >= len(word_bounds(text))


class TestGraphemeBounds:
    """The list API over UAX #29 extended grapheme clusters: the rule-cited
    table, then the structural promises any conforming segmenter makes over
    arbitrary text (monotonic, contiguous, covering ``[0, len]``,
    codepoint-exact round-trip), the ``grapheme_count`` parity (one span per
    cluster), and the marshalled return shape."""

    @pytest.mark.parametrize(
        ("text", "bounds"),
        _GRAPHEME_CASES,
        ids=_GRAPHEME_CASE_IDS,
    )
    def test_matches_the_uax29_derived_table(
        self, text: str, bounds: list[tuple[int, int]]
    ) -> None:
        """Every hand-derived row: the full span list must equal what the
        cited UAX #29 rules produce for that input, and its length must equal
        the row's cluster count. Derived from the rules, not from the
        implementation: a crate or binding regression on either the clustering
        or the codepoint offsets fails here instead of shipping silently."""
        assert grapheme_bounds(text) == bounds, f"grapheme_bounds for {text!a}"
        assert len(bounds) == grapheme_count(text), f"graphemes for {text!a}"

    def test_the_return_is_a_plain_list_of_int_pairs(self) -> None:
        """The typed surface promises ``list[tuple[int, int]]``: a real
        ``list`` (sliceable, mutable, indexable) holding 2-tuples of ints, not
        some iterator or native sequence type a caller would have to know
        about."""
        bounds = grapheme_bounds("a" + _CRLF + _THUMBS_UP)
        assert isinstance(bounds, list)
        assert all(isinstance(span, tuple) and len(span) == 2 for span in bounds)
        assert all(isinstance(index, int) for span in bounds for index in span)
        assert all(not gc.is_tracked(span) for span in bounds)

    @given(st.text(alphabet=st.characters(exclude_categories=("Cn", "Cs")), max_size=48))
    @settings(max_examples=400)
    def test_bounds_are_contiguous_covering_and_round_trip(self, text: str) -> None:
        """The structural invariants for grapheme spans: every span is
        non-empty, adjacent spans touch, the spans cover ``[0, len(text))``,
        joining ``text[start:end]`` reproduces ``text``, and each sliced span
        is a single extended grapheme cluster."""
        bounds = grapheme_bounds(text)
        assert all(start < end for start, end in bounds)
        assert all(bounds[i][1] == bounds[i + 1][0] for i in range(len(bounds) - 1))
        if text:
            assert bounds[0][0] == 0
            assert bounds[-1][1] == len(text)
        assert "".join(text[start:end] for start, end in bounds) == text
        assert all(grapheme_count(text[start:end]) == 1 for start, end in bounds)

    @given(st.text(alphabet=st.characters(exclude_categories=("Cn", "Cs")), max_size=48))
    @settings(max_examples=400)
    def test_len_equals_grapheme_count(self, text: str) -> None:
        """The cross-function invariant between the two spellings of the same
        segmentation: one span per cluster, so the list's length and the
        allocation-free counter answer the same number for any text."""
        assert len(grapheme_bounds(text)) == grapheme_count(text)


class TestGraphemeBoundsIter:
    """The streaming spelling of ``grapheme_bounds``: the same ``(start,
    end)`` sequence as the list API, so whole-file segmentation can skip the
    list's O(clusters) GIL-held tuple marshalling (clusters are denser than
    word segments, so this is the segmentation family's largest list shape).

    Correctness is pinned against the list API itself, which the rule-cited
    table above proves against the UAX #29 rules: the strongest available
    oracle given no stdlib segmenter exists."""

    @pytest.mark.parametrize(
        ("text", "bounds"),
        _GRAPHEME_CASES,
        ids=_GRAPHEME_CASE_IDS,
    )
    def test_yields_the_list_apis_exact_sequence_on_every_tricky_row(
        self, text: str, bounds: list[tuple[int, int]]
    ) -> None:
        assert list(grapheme_bounds_iter(text)) == grapheme_bounds(text) == bounds

    def test_the_iterator_protocol_shapes(self) -> None:
        it = grapheme_bounds_iter("a" + _CRLF + "b")
        assert iter(it) is it  # an iterator: iter() hands back the same object
        assert next(it) == (0, 1)
        # Mid-iteration resumption: the remainder is exactly the list API's
        # remainder.
        assert list(it) == grapheme_bounds("a" + _CRLF + "b")[1:]
        with pytest.raises(StopIteration):
            next(it)  # exhaustion is stable, not one-shot

    def test_length_hint_tracks_partial_consumption(self) -> None:
        """``operator.length_hint()`` (what ``list()``/``tuple()`` preallocation
        and the interpreter's own optimizations consult) is the remaining count:
        the full count at construction, decremented by each ``next()``, zero at
        exhaustion."""
        expected = grapheme_bounds("a" + _CRLF + _THUMBS_UP)
        it = grapheme_bounds_iter("a" + _CRLF + _THUMBS_UP)
        assert operator.length_hint(it) == len(expected)
        for consumed, _ in enumerate(expected, start=1):
            next(it)
            assert operator.length_hint(it) == len(expected) - consumed
        assert operator.length_hint(it) == 0
        with pytest.raises(StopIteration):
            next(it)
        assert operator.length_hint(it) == 0  # stable at exhaustion

    def test_iterator_class_is_not_a_public_module_export(self) -> None:
        """The constructor returns the iterator, but its implementation class
        stays unregistered just like the word and sentence iterator classes."""
        import tors
        import tors._tors as native

        assert not hasattr(tors, "GraphemeBoundsIter")
        assert not hasattr(native, "GraphemeBoundsIter")

    def test_empty_text_yields_nothing(self) -> None:
        assert list(grapheme_bounds_iter("")) == []

    def test_corpus_shaped_text_parities_with_the_list_api(self) -> None:
        # A prose-shaped slab (the corpus unit the GIL/wall cells measure),
        # non-ASCII included: the streaming and list spellings must agree on
        # realistic sizes, not just table rows.
        slab = ("caf\u00e9 na\u00efve quarter\u0301 sample. " * 400) + "\n\n"
        assert list(grapheme_bounds_iter(slab)) == grapheme_bounds(slab)

    @given(st.text(alphabet=st.characters(exclude_categories=("Cn", "Cs")), max_size=48))
    @settings(max_examples=400)
    def test_sequence_parity_over_arbitrary_text(self, text: str) -> None:
        assert list(grapheme_bounds_iter(text)) == grapheme_bounds(text)


# Every segmentation spelling without its own class-level argument tests shares
# the pyo3 strict UTF-8 boundary: a non-str argument raises TypeError and a
# lone surrogate raises UnicodeEncodeError. `word_bounds_iter` pins the same
# contract inside TestWordBoundsIter, so it is not repeated here.
_STR_IN_FUNCTIONS = {
    "grapheme_bounds": grapheme_bounds,
    "grapheme_bounds_iter": grapheme_bounds_iter,
    "grapheme_count": grapheme_count,
    "word_bounds": word_bounds,
    "word_count": word_count,
}


class TestArgumentContract:
    @pytest.mark.parametrize("fn_name", sorted(_STR_IN_FUNCTIONS))
    @pytest.mark.parametrize(
        "not_str",
        [b"abc", bytearray(b"abc"), memoryview(b"abc"), 123, None],
        ids=["bytes", "bytearray", "memoryview", "int", "none"],
    )
    def test_non_str_arguments_raise_type_error(self, fn_name: str, not_str: object) -> None:
        fn = _STR_IN_FUNCTIONS[fn_name]
        with pytest.raises(TypeError):
            # The wrong argument type is the behaviour under test.
            fn(not_str)  # type: ignore[arg-type]

    @pytest.mark.parametrize("fn_name", sorted(_STR_IN_FUNCTIONS))
    def test_lone_surrogates_are_refused_at_the_argument_boundary(self, fn_name: str) -> None:
        """Same pyo3 ``&str`` boundary as every str-in function (pinned for
        ``finalize`` in tests/test_finalize.py)."""
        fn = _STR_IN_FUNCTIONS[fn_name]
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            # The lone surrogate is the behaviour under test.
            fn("ok\ud800ok")  # type: ignore[arg-type]


class TestWordBoundsIter:
    """The streaming spelling of ``word_bounds``: a lazy iterator yielding
    the same ``(start, end)`` sequence without materializing the list of
    Python tuples. The segmentation runs under one detached pass when the
    iterator is constructed, and each ``__next__`` holds the GIL only for one
    tuple (µs-scale; the band is pinned in tests/test_gil_release.py).

    Correctness is pinned against the list API itself: same bounds sequence
    over every UAX #29 tricky row, arbitrary hypothesis text, and the corpus
    shapes, which is the strongest available oracle given no stdlib
    segmenter exists."""

    @pytest.mark.parametrize(
        ("text", "graphemes", "bounds"),
        _CASES,
        ids=[f"case{i}" for i in range(len(_CASES))],
    )
    def test_yields_the_list_apis_exact_sequence_on_every_tricky_row(
        self, text: str, graphemes: int, bounds: list[tuple[int, int]]
    ) -> None:
        assert list(word_bounds_iter(text)) == word_bounds(text) == bounds

    def test_the_iterator_protocol_shapes(self) -> None:
        it = word_bounds_iter("Hello, world!")
        assert iter(it) is it  # an iterator: iter() hands back the same object
        assert next(it) == (0, 5)
        # Mid-iteration resumption: the remainder is exactly the list API's
        # remainder.
        assert list(it) == word_bounds("Hello, world!")[1:]
        with pytest.raises(StopIteration):
            next(it)  # exhaustion is stable, not one-shot

    def test_length_hint_tracks_partial_consumption(self) -> None:
        """``__length_hint__`` (what ``list()``/``tuple()`` preallocation and
        the interpreter's own optimizations consult) is the remaining count:
        the full count at construction, decremented by each ``next()``, zero
        at exhaustion, never the original length after consumption."""
        expected = word_bounds("Hello, world!")
        it = word_bounds_iter("Hello, world!")
        assert it.__length_hint__() == len(expected)
        for consumed, _ in enumerate(expected, start=1):
            next(it)
            assert it.__length_hint__() == len(expected) - consumed
        assert it.__length_hint__() == 0
        with pytest.raises(StopIteration):
            next(it)
        assert it.__length_hint__() == 0  # stable at exhaustion

    def test_empty_text_yields_nothing(self) -> None:
        assert list(word_bounds_iter("")) == []

    def test_corpus_shaped_text_parities_with_the_list_api(self) -> None:
        # A prose-shaped slab (the corpus unit the GIL/wall cells measure),
        # non-ASCII included: the streaming and list spellings must agree on
        # realistic sizes, not just table rows.
        slab = ("caf\u00e9 na\u00efve quarter\u0301 sample. " * 400) + "\n\n"
        assert list(word_bounds_iter(slab)) == word_bounds(slab)

    @given(st.text(alphabet=st.characters(exclude_categories=("Cn", "Cs")), max_size=48))
    @settings(max_examples=400)
    def test_sequence_parity_over_arbitrary_text(self, text: str) -> None:
        assert list(word_bounds_iter(text)) == word_bounds(text)

    @pytest.mark.parametrize(
        "not_str",
        [b"abc", bytearray(b"abc"), memoryview(b"abc"), 123, None],
        ids=["bytes", "bytearray", "memoryview", "int", "none"],
    )
    def test_non_str_arguments_raise_type_error(self, not_str: object) -> None:
        with pytest.raises(TypeError):
            word_bounds_iter(not_str)  # type: ignore[arg-type]

    def test_lone_surrogates_are_refused_at_the_argument_boundary(self) -> None:
        """Same pyo3 ``&str`` boundary as every str-in function (pinned for
        ``finalize`` in tests/test_finalize.py)."""
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            word_bounds_iter("ok\ud800ok")  # type: ignore[arg-type]


class TestWordCount:
    """The count spelling of the word contract: ``word_count(t) ==
    len(word_bounds(t))``, the same UAX #29 word segmentation under the same
    argument boundary, with none of the list API's O(segments) marshalling:
    the whole cluster walk runs detached and the return is one int (the
    ``grapheme_count`` no-marshalling shape; its GIL band is the ping floor,
    the grapheme_count cells' band, measured in tests/test_gil_release.py).

    The oracle is ``word_bounds`` itself, the strongest available
    differential given no stdlib segmenter exists (the list API's own
    correctness is proven against the hand-derived UAX #29 table above):
    count parity over every tricky row, arbitrary hypothesis text, and the
    corpus shapes, plus the degenerates and the argument contract (mirrored
    through ``TestArgumentContract``'s shared parametrizations, which
    ``word_count`` joins)."""

    @pytest.mark.parametrize(
        ("text", "graphemes", "bounds"),
        _CASES,
        ids=[f"{t[:12]!a}" if len(t) <= 12 else f"{t[:6]!a}...{len(t)}" for t, _, _ in _CASES],
    )
    def test_count_equals_the_list_length_on_every_tricky_row(
        self, text: str, graphemes: int, bounds: list[tuple[int, int]]
    ) -> None:
        """Every hand-derived UAX #29 row: the count spelling must agree with
        the table's pinned bounds length; the tricky shapes (CRLF, RI pairs,
        ZWJ sequences, the SARA AM cluster-spanning split, the trailing
        punctuation rows) are exactly where a count fast path could diverge
        from the segmentation the list API pins."""
        assert word_count(text) == len(bounds), f"word_count for {text!a}"
        assert word_count(text) == len(word_bounds(text)), f"word_count for {text!a}"

    @given(st.text(alphabet=st.characters(exclude_categories=("Cn", "Cs")), max_size=48))
    @settings(max_examples=400)
    def test_count_equals_the_list_length_over_arbitrary_text(self, text: str) -> None:
        """The arbitrary-Unicode differential over the module's existing text
        strategy (any codepoint class, mixed widths, combining marks
        anywhere): the count equals the list API's length for every generated
        text."""
        assert word_count(text) == len(word_bounds(text))

    def test_the_degenerates(self) -> None:
        """The fixed degenerate anchors: empty is 0; ``"Hello, world!"`` is
        five segments (the two words plus the comma, space, and bang,
        ``word_bounds``'s own pinned row); whitespace-only is one segment
        (WB3d joins the WSegSpace run, so only WB1/WB2 bound the text; the count
        spelling must not silently re-scope "word" to "non-whitespace
        run")."""
        assert word_count("") == 0
        assert word_count("Hello, world!") == 5
        assert word_count("   ") == 1

    def test_corpus_shaped_text_parities_with_the_list_api(self) -> None:
        # A prose-shaped slab (the corpus unit the GIL/wall cells measure),
        # non-ASCII included: the count and list spellings must agree on
        # realistic sizes, not just table rows.
        slab = ("caf\u00e9 na\u00efve quarter\u0301 sample. " * 400) + "\n\n"
        assert word_count(slab) == len(word_bounds(slab))


# The three filter modes, in the order the alias advertises them.
_WORD_FILTERS = ("all", "non_whitespace", "alphanumeric")

# Arbitrary text for the filter properties: every codepoint class, so the
# segmentation's own rules decide where each mode's selection falls.
_WORD_TEXT = st.text(alphabet=st.characters(exclude_categories=("Cn", "Cs")), max_size=48)

# (text, spans kept by "all", by "non_whitespace", by "alphanumeric"), every
# row derived from the UAX #29 rules cited in the module docstring and the
# three selections the filter names: "all" is the full partition (WB999 breaks
# between any two characters except where the WB3-WB16 joining rules apply, so
# punctuation runs split while letter/numeric runs and WSegSpace runs stay
# whole), "non_whitespace" drops every segment whose codepoints are all Unicode
# White_Space, and "alphanumeric" keeps the crate's unicode_words selection
# (any segment carrying an Alphabetic or Number codepoint, verbatim otherwise).
_FILTER_CASES: list[
    tuple[str, list[tuple[int, int]], list[tuple[int, int]], list[tuple[int, int]]]
] = [
    # --- empty and whitespace-only: no real word exists, so both filtered
    # modes are empty while "all" keeps the segment the rules produce ---
    ("", [], [], []),
    ("   ", [(0, 3)], [], []),
    # Every codepoint here is White_Space, but the WSegSpace class (WB3d, the
    # only joining rule for spaces) covers just U+3000 of them: the VT/FF/NEL
    # triple is Newline (WB3a/WB3b break on both sides) and NBSP is Other, so
    # WB999 breaks around every one of them and "all" is seven
    # one-to-two-codepoint segments while both filtered modes are empty.
    (
        "\t\r\n\x0b\x0c\u0085\u00a0\u3000",
        [(0, 1), (1, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 8)],
        [],
        [],
    ),
    # --- the canonical prose row: five segments, four real words, two words ---
    (
        "Hello, world!",
        [(0, 5), (5, 6), (6, 7), (7, 12), (12, 13)],
        [(0, 5), (5, 6), (7, 12), (12, 13)],
        [(0, 5), (7, 12)],
    ),
    # --- WB6/WB7 (AHLetter x MidNumLetQ x AHLetter) and WB11/WB12 (Numeric x
    # (MidNum | MidNumLetQ) x Numeric): the infix keeps the run one word, and
    # unicode_words keeps it whole because it carries letters/digits ---
    ("don't", [(0, 5)], [(0, 5)], [(0, 5)]),
    ("3.14", [(0, 4)], [(0, 4)], [(0, 4)]),
    ("1,000", [(0, 5)], [(0, 5)], [(0, 5)]),
    # --- underscore is ExtendNumLet, not a separator: it joins the letters
    # (WB13a/WB13b), so "foo_bar" is one word that unicode_words keeps, while
    # a bare underscore run carries no Alphabetic or Number codepoint ---
    ("foo_bar", [(0, 7)], [(0, 7)], [(0, 7)]),
    ("_", [(0, 1)], [(0, 1)], []),
    ("___", [(0, 3)], [(0, 3)], []),
    # --- a hyphen is not a WB joiner, so "well-known" is three segments and
    # the alphanumeric mode reports the two words without the hyphen; a
    # currency sign is Other too, so only its digits are an alphanumeric word ---
    ("well-known", [(0, 4), (4, 5), (5, 10)], [(0, 4), (4, 5), (5, 10)], [(0, 4), (5, 10)]),
    ("$100", [(0, 1), (1, 4)], [(0, 1), (1, 4)], [(1, 4)]),
    (
        "... - \u2014",
        [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7)],
        [(0, 1), (1, 2), (2, 3), (4, 5), (6, 7)],
        [],
    ),
    # --- WB4 keeps a combining mark with its base, so "e" + ACUTE is one word
    # (alphanumeric included, through the base letter), a mark with no base is
    # its own non-whitespace segment that no alphabetic run claims, and a mark
    # anchored to a space rides inside that whitespace segment: the space
    # segment survives "non_whitespace" because the mark is not White_Space,
    # and no mode reports the space alone ---
    ("e" + _COMBINING_ACUTE, [(0, 2)], [(0, 2)], [(0, 2)]),
    (_COMBINING_ACUTE, [(0, 1)], [(0, 1)], []),
    (" " + _COMBINING_ACUTE, [(0, 2)], [(0, 2)], []),
    # --- Other_Alphabetic marks are Alphabetic without being letters, so they
    # are alphanumeric words here and not to Python's str.isalnum() ---
    ("\u0345", [(0, 1)], [(0, 1)], [(0, 1)]),
    ("\u05b0", [(0, 1)], [(0, 1)], [(0, 1)]),
    ("\u093e", [(0, 1)], [(0, 1)], [(0, 1)]),
    (" \u0345", [(0, 2)], [(0, 2)], [(0, 2)]),
    # --- emoji sequences are one segment each (WB3c keeps the ZWJ sequence,
    # WB15/WB16 pair the regional indicators) and carry no Alphabetic or
    # Number codepoint, so they are real words but not alphanumeric words.
    # A keycap sequence contains a digit, so it is; U+24C2 CIRCLED LATIN
    # CAPITAL LETTER M has emoji presentation but is Alphabetic (and ALetter)
    # in Unicode 18.0.0, so it is a word in both senses.
    (_WOMAN + _ZWJ + _MICROSCOPE, [(0, 3)], [(0, 3)], []),
    (_RI_U + _RI_S, [(0, 2)], [(0, 2)], []),
    ("1" + _VS16 + _KEYCAP, [(0, 3)], [(0, 3)], [(0, 3)]),
    ("\u24c2", [(0, 1)], [(0, 1)], [(0, 1)]),
    # --- Number covers Nd, Nl, and No, so all five numerals are alphanumeric
    # words while the four WSegSpace gaps are not ---
    (
        "\u00b2 \u00bd \u2163 \u2463 \u0663",
        [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 7), (7, 8), (8, 9)],
        [(0, 1), (2, 3), (4, 5), (6, 7), (8, 9)],
        [(0, 1), (2, 3), (4, 5), (6, 7), (8, 9)],
    ),
    # --- CJK ideographs, Hiragana, Katakana, and Hangul are letters, so the
    # alphanumeric mode keeps every one of them; U+3164 HANGUL FILLER is
    # Alphabetic (and ALetter), so it joins the preceding syllable, and
    # Katakana joins through WB13 while Hiragana (no joining rule) splits per
    # codepoint ---
    (
        "\u6f22\u5b57 \u304b\u306a \u30ab\u30ca \ud55c\uae00\u3164",
        [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5), (5, 6), (6, 8), (8, 9), (9, 12)],
        [(0, 1), (1, 2), (3, 4), (4, 5), (6, 8), (9, 12)],
        [(0, 1), (1, 2), (3, 4), (4, 5), (6, 8), (9, 12)],
    ),
    # --- the ASCII information separators are not White_Space, so
    # "non_whitespace" keeps all four while Python's str.isspace() would drop
    # them; WB999 breaks between them, so each is its own segment ---
    ("\x1c\x1d\x1e\x1f", [(0, 1), (1, 2), (2, 3), (3, 4)], [(0, 1), (1, 2), (2, 3), (3, 4)], []),
    # --- ZWSP, BOM, and the soft hyphen are not White_Space: each is a
    # non-whitespace segment of its own and none is alphanumeric ---
    ("\u200b", [(0, 1)], [(0, 1)], []),
    ("\ufeff", [(0, 1)], [(0, 1)], []),
    ("\u00ad", [(0, 1)], [(0, 1)], []),
    # --- UCD 18.0.0 pins: Alphabetic scalars that the UCD 16.0.0 tables of the
    # MSRV toolchain would refuse (see segmentation_impl's Rust pin) ---
    ("\u0558", [(0, 1)], [(0, 1)], [(0, 1)]),
    ("\u088f", [(0, 1)], [(0, 1)], [(0, 1)]),
    # --- mixed offsets: the emoji is one codepoint-resolved segment, the
    # double-space runs are single WSegSpace segments, and the alphanumeric
    # mode keeps exactly the three word-shaped spans with their original
    # offsets ---
    (
        "\U0001f469\u200d\U0001f52c  --  caf\u00e9 \u00b2 \u200b foo_bar",
        [
            (0, 3),
            (3, 5),
            (5, 6),
            (6, 7),
            (7, 9),
            (9, 13),
            (13, 14),
            (14, 15),
            (15, 16),
            (16, 17),
            (17, 18),
            (18, 25),
        ],
        [(0, 3), (5, 6), (6, 7), (9, 13), (14, 15), (16, 17), (18, 25)],
        [(9, 13), (14, 15), (18, 25)],
    ),
]

_FILTER_CASE_IDS = [
    f"{text[:12]!a}" if len(text) <= 12 else f"{text[:6]!a}...{len(text)}"
    for text, _, _, _ in _FILTER_CASES
]

# The sync entry points that take `filter=`, by Python name for parametrize ids.
_FILTER_FUNCTIONS = {
    "word_bounds": word_bounds,
    "word_bounds_iter": word_bounds_iter,
    "word_count": word_count,
}


def _is_white_space(char: str) -> bool:
    """The Unicode ``White_Space`` property, the predicate Rust's
    ``char::is_whitespace`` answers: Python's ``str.isspace`` minus the four
    ASCII information separators (``U+001C..=U+001F``), which CPython counts
    as space and Unicode does not."""
    return char.isspace() and char not in "\x1c\x1d\x1e\x1f"


class TestWordFilterSemantics:
    @pytest.mark.parametrize(
        ("text", "spans", "non_whitespace", "alphanumeric"),
        _FILTER_CASES,
        ids=_FILTER_CASE_IDS,
    )
    def test_each_filter_selects_its_documented_spans(
        self,
        text: str,
        spans: list[tuple[int, int]],
        non_whitespace: list[tuple[int, int]],
        alphanumeric: list[tuple[int, int]],
    ) -> None:
        """Every hand-derived row: the three selections and the count spelling
        must agree with the UAX #29 rules plus the mode's rule above, at the
        original text's offsets. Derived from the rules rather than from the
        implementation, so a crate or table change that moves a selection
        becomes visible here instead of shipping silently."""
        expected = {
            "all": spans,
            "non_whitespace": non_whitespace,
            "alphanumeric": alphanumeric,
        }
        for mode, kept in expected.items():
            assert word_bounds(text, filter=mode) == kept, f"{mode} spans for {text!a}"
            assert word_count(text, filter=mode) == len(kept), f"{mode} count for {text!a}"
            assert list(word_bounds_iter(text, filter=mode)) == kept, f"{mode} stream for {text!a}"

    def test_the_default_is_the_all_filter(self) -> None:
        text = "Hello, world!"
        assert word_bounds(text, filter="all") == word_bounds(text)
        assert word_count(text, filter="all") == word_count(text)
        assert list(word_bounds_iter(text, filter="all")) == list(word_bounds_iter(text))

    def test_every_kept_span_slices_the_mode_its_rule_promises(self) -> None:
        """The spans are the selection, not just a count: ``non_whitespace``
        equals the ``White_Space`` complement of the full partition, its
        ``alphanumeric`` subset keeps exactly the four word-shaped slices
        derived from the rules (``str.isalnum`` is not the oracle: it denies
        the Other_Alphabetic marks this mode keeps), and the dropped segments
        are the ones their mode's rule refuses. The ZWSP after "cat" is not a
        WB4 joiner (its Word_Break class is Other), so it splits into its own
        segment, and the bare underscore is ExtendNumLet without a letter of
        its own, so neither is an alphanumeric word."""
        text = "  \u00b2 cat\u200b _ 3.14 \u05b0 \U0001f469\u200d\U0001f52c \x1c"
        all_spans = word_bounds(text)
        non_whitespace = word_bounds(text, filter="non_whitespace")
        alphanumeric = word_bounds(text, filter="alphanumeric")
        assert non_whitespace == [
            span for span in all_spans if any(not _is_white_space(c) for c in text[slice(*span)])
        ]
        assert all(span in non_whitespace for span in alphanumeric)
        assert [text[a:b] for a, b in alphanumeric] == ["\u00b2", "cat", "3.14", " \u05b0"]


class TestWordFilterProperties:
    """The filter contract's structural invariants over arbitrary text: the
    three spellings of each filter agree, the selections nest, the filtered
    spans stay ordered and in range, and ``non_whitespace`` is exactly the
    ``White_Space`` complement of the full partition."""

    @given(_WORD_TEXT)
    @settings(max_examples=300)
    def test_the_list_iterator_and_count_spellings_agree_for_every_filter(
        self, text: str
    ) -> None:
        for mode in _WORD_FILTERS:
            spans = word_bounds(text, filter=mode)
            assert word_count(text, filter=mode) == len(spans)
            assert list(word_bounds_iter(text, filter=mode)) == spans

    @given(_WORD_TEXT)
    @settings(max_examples=300)
    def test_omitting_the_filter_is_all_for_every_spelling(self, text: str) -> None:
        assert word_bounds(text) == word_bounds(text, filter="all")
        assert word_count(text) == word_count(text, filter="all")
        assert list(word_bounds_iter(text)) == list(word_bounds_iter(text, filter="all"))

    @given(_WORD_TEXT)
    @settings(max_examples=300)
    def test_the_filtered_modes_are_ordered_subsequences_of_all(self, text: str) -> None:
        """``alphanumeric`` is contained in ``non_whitespace``, which is
        contained in ``all``, at the same offsets and in the same order: a
        filtered span can never be re-based onto trimmed content."""
        everything = word_bounds(text)
        non_whitespace = word_bounds(text, filter="non_whitespace")
        alphanumeric = word_bounds(text, filter="alphanumeric")
        positions = {span: index for index, span in enumerate(everything)}
        assert [positions[span] for span in non_whitespace] == sorted(
            positions[span] for span in non_whitespace
        )
        assert all(span in positions for span in non_whitespace)
        non_whitespace_positions = {positions[span] for span in non_whitespace}
        assert all(positions[span] in non_whitespace_positions for span in alphanumeric)

    @given(_WORD_TEXT)
    @settings(max_examples=300)
    def test_filtered_spans_are_non_empty_monotonic_and_in_range(self, text: str) -> None:
        """Every mode's spans are non-empty, strictly increasing, mutually
        non-overlapping, and inside ``[0, len(text))``; ``all`` also covers
        the whole text contiguously, while the filtered modes may leave
        gaps."""
        for mode in _WORD_FILTERS:
            spans = word_bounds(text, filter=mode)
            assert all(0 <= start < end <= len(text) for start, end in spans)
            assert all(spans[i][1] <= spans[i + 1][0] for i in range(len(spans) - 1))
        everything = word_bounds(text)
        assert "".join(text[start:end] for start, end in everything) == text

    @given(_WORD_TEXT)
    @settings(max_examples=300)
    def test_non_whitespace_is_exactly_the_white_space_complement(self, text: str) -> None:
        """The rule is the Unicode ``White_Space`` property, not Python's
        ``str.isspace``: a segment survives exactly when one of its codepoints
        is not White_Space, so the four ASCII information separators (space to
        CPython, not to Unicode) survive, and a whitespace segment carrying a
        combining mark survives through the mark."""
        kept = [
            span
            for span in word_bounds(text)
            if any(not _is_white_space(char) for char in text[slice(*span)])
        ]
        assert word_bounds(text, filter="non_whitespace") == kept


class TestWordFilterArgumentContract:
    """``filter=`` is keyword-only and fail-closed: a non-``str`` is a
    ``TypeError``, a lone surrogate is the pyo3 strict-UTF-8
    ``UnicodeEncodeError``, and an unknown name is a ``ValueError`` naming the
    accepted set. ``text`` is checked before ``filter``, so a caller passing
    both a surrogate text and an unknown filter sees the text error on all
    three sync entry points."""

    @pytest.mark.parametrize("fn_name", sorted(_FILTER_FUNCTIONS))
    @pytest.mark.parametrize(
        "not_str",
        [None, 1, True, b"all", bytearray(b"all")],
        ids=["none", "int", "bool", "bytes", "bytearray"],
    )
    def test_non_str_filter_values_raise_type_error(self, fn_name: str, not_str: object) -> None:
        fn = _FILTER_FUNCTIONS[fn_name]
        with pytest.raises(TypeError):
            # The wrong filter type is the behaviour under test.
            fn("one two", filter=not_str)  # type: ignore[arg-type]

    @pytest.mark.parametrize("fn_name", sorted(_FILTER_FUNCTIONS))
    def test_the_filter_is_keyword_only(self, fn_name: str) -> None:
        fn = _FILTER_FUNCTIONS[fn_name]
        with pytest.raises(TypeError):
            fn("one two", "all")  # type: ignore[call-arg]

    @pytest.mark.parametrize("fn_name", sorted(_FILTER_FUNCTIONS))
    def test_unknown_filter_names_raise_the_advertised_set(self, fn_name: str) -> None:
        fn = _FILTER_FUNCTIONS[fn_name]
        with pytest.raises(ValueError) as exc_info:
            fn("one two", filter="words")
        assert str(exc_info.value) == (
            "filter must be one of ('all', 'non_whitespace', 'alphanumeric'), not \"words\""
        )

    @pytest.mark.parametrize("fn_name", sorted(_FILTER_FUNCTIONS))
    def test_lone_surrogate_filter_values_are_refused(self, fn_name: str) -> None:
        fn = _FILTER_FUNCTIONS[fn_name]
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            fn("one two", filter="ok\ud800ok")

    @pytest.mark.parametrize("fn_name", sorted(_FILTER_FUNCTIONS))
    def test_a_surrogate_text_outranks_an_unknown_filter(self, fn_name: str) -> None:
        fn = _FILTER_FUNCTIONS[fn_name]
        with pytest.raises(UnicodeEncodeError, match="surrogates not allowed"):
            fn("ok\ud800ok", filter="words")


# GIL_YIELD_CHUNK (src/py/mod.rs): the shared list marshalling checks its yield
# clock and releases the GIL once per batch of this many items. Sizes straddle
# the first batch boundary (one batch, one past it, and more than two), where a
# dropped, duplicated, or misindexed span would show.
_MARSHALLING_SPANS = (0, 1, 4096, 4097, 10_000)
_NON_EMPTY_SPANS = (1, 4096, 4097, 10_000)


class TestSharedListMarshalling:
    """The contract of the shared ``slice_to_list`` marshalling behind every
    span list these entry points return: ``grapheme_bounds``, ``word_bounds``,
    and ``CompiledRegex.find_spans`` here, and the fold origin getters through
    the same helper. The list is allocated once at its final length, kept out
    of the cyclic GC while it is filled, and returned as an ordinary tracked
    list holding atomic two-tuples of ints the collector never walks.

    Values are pinned on the three span shapes the callers produce: contiguous
    (each span ends where the next begins), gapped (a filtered word segment was
    dropped), and zero-width (an empty regex match). The contiguous shape is
    where the marshalling hands a span's ``end`` int to the next span's
    ``start``, the gapped shape is where it must not, and the zero-width shape
    is where one int serves both slots of a tuple. The word list values are
    also read back through ``word_count`` and ``word_bounds_iter`` at the same
    sizes, so the three spellings of one segmentation stay in step past the
    batch boundary as well as inside one batch.
    """

    @pytest.mark.parametrize("spans", _MARSHALLING_SPANS)
    def test_contiguous_spans_marshal_exactly(self, spans: int) -> None:
        """One grapheme cluster per character, and one word segment per
        punctuation character (WB999 splits the run), so every span ends
        exactly where the next one starts."""
        expected = [(index, index + 1) for index in range(spans)]
        assert grapheme_bounds("a" * spans) == expected
        assert word_bounds("." * spans) == expected
        assert word_count("." * spans) == spans
        assert list(word_bounds_iter("." * spans)) == expected

    @pytest.mark.parametrize("mode", ["non_whitespace", "alphanumeric"])
    @pytest.mark.parametrize("spans", _MARSHALLING_SPANS)
    def test_gapped_spans_marshal_exactly(self, spans: int, mode: str) -> None:
        """A letter followed by a space, repeated: both filtered modes drop the
        space segments, so neighbouring spans are separated by a gap and no int
        may be carried across one."""
        text = "a " * spans
        expected = [(2 * index, 2 * index + 1) for index in range(spans)]
        assert word_bounds(text, filter=mode) == expected
        assert word_count(text, filter=mode) == spans
        assert list(word_bounds_iter(text, filter=mode)) == expected

    @pytest.mark.parametrize("spans", _NON_EMPTY_SPANS)
    def test_zero_width_spans_marshal_exactly(self, spans: int) -> None:
        """An empty pattern matches at every offset including the end of the
        text, so every match is a zero-width span (``start == end``) where both
        tuple slots describe the same position, and a ``spans``-span result
        comes from text one codepoint shorter. The empty result cannot arise
        from an empty pattern (there is always the match at offset zero), so
        ``test_an_empty_result_is_a_fresh_ordinary_list`` covers it."""
        text = "a" * (spans - 1)
        expected = [(index, index) for index in range(spans)]
        assert CompiledRegex("").find_spans(text) == expected

    @pytest.mark.parametrize(
        "repetitions",
        [1, 1365, 1366, 3333],
        ids=["one-block", "one-chunk", "past-chunk", "ten-thousand-spans"],
    )
    def test_mixed_non_empty_and_zero_width_spans_marshal_exactly(
        self, repetitions: int
    ) -> None:
        """Adjacent letter matches, gaps, and empty matches exercise every
        lookahead transition in one real regex result. Reused state must be
        consumed after adjacency and discarded across a gap, including when
        that transition crosses a marshalling batch boundary."""
        text = "aabb" * repetitions
        expected = [
            span
            for index in range(repetitions)
            for span in (
                (4 * index, 4 * index + 1),
                (4 * index + 1, 4 * index + 2),
                (4 * index + 3, 4 * index + 3),
            )
        ]
        expected.append((4 * repetitions, 4 * repetitions))
        assert CompiledRegex("a|").find_spans(text) == expected

    def test_an_empty_result_is_a_fresh_ordinary_list(self) -> None:
        """The empty fast return hands back a new empty list per call, not a
        shared sentinel one caller could mutate under another."""
        first = grapheme_bounds("")
        second = grapheme_bounds("")
        assert first == [] and type(first) is list
        assert first is not second
        first.append((0, 0))
        assert second == []
        assert word_bounds("") == []
        assert CompiledRegex("a").find_spans("bbb") == []

    @pytest.mark.parametrize("spans", _NON_EMPTY_SPANS)
    def test_the_list_is_gc_tracked_and_its_spans_are_not(self, spans: int) -> None:
        """The returned list must stay an ordinary tracked list, so a caller
        can build reference cycles through it after the fill untracked it; its
        two-tuples of ints are atomic and immutable, so they come back untracked
        and never queue a collection."""
        results = (
            grapheme_bounds("a" * spans),
            word_bounds("." * spans),
            CompiledRegex("").find_spans("a" * (spans - 1)),
        )
        for bounds in results:
            assert len(bounds) == spans
            assert gc.is_tracked(bounds) is True
            tracked = [span for span in bounds if gc.is_tracked(span)]
            assert not tracked, f"{len(tracked)} spans stayed tracked by the cyclic GC"

    def test_concurrent_collection_never_sees_a_partially_filled_list(self) -> None:
        """A million-span result keeps one marshalling pass running well past
        the 7 ms GIL yield interval, so the fill hands the GIL away several
        times before the list is complete. A second thread collecting garbage
        and walking ``gc.get_objects()`` during those windows must never find a
        list that already has its final length but not all of its spans. Such a
        list still has NULL slots, and reading one follows a NULL pointer into
        a crash, so the exposure is asserted through the count of the list's
        referents instead: a NULL slot contributes none, and a complete list of
        ``spans`` spans has exactly ``spans`` of them.

        Deterministic by construction: the producer starts on an event, the
        inspector runs until the producer signals completion, and teardown
        joins the producer whatever happens.
        """
        spans = 1_000_000
        text = "a" * spans
        start = threading.Event()
        done = threading.Event()
        errors: list[BaseException] = []

        def produce() -> None:
            start.wait()
            try:
                # Four passes leave the window open across many GIL yields
                # while keeping the test under a second.
                for _ in range(4):
                    grapheme_bounds(text)
            except BaseException as exc:  # noqa: BLE001 -- recorded, asserted below
                errors.append(exc)
            finally:
                done.set()

        worker = threading.Thread(target=produce, name="grapheme-bounds-producer")
        worker.start()
        try:
            start.set()
            while not done.is_set():
                gc.collect()
                for candidate in gc.get_objects():
                    # A list being filled at its final length matches on the
                    # first check; one grown by appends never would, which is
                    # the shape this test exists to rule out.
                    if type(candidate) is not list or len(candidate) != spans:
                        continue
                    filled = len(gc.get_referents(candidate))
                    assert filled == spans, (
                        f"the cyclic GC saw a list of {spans} spans holding only {filled}"
                    )
        finally:
            start.set()
            worker.join()
        assert errors == []

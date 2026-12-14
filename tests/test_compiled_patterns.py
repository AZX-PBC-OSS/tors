"""Contract gate for ``tors.CompiledPatterns``: the pattern list compiled
once, the ``re.compile()`` answer to the free search spellings' per-call
automaton build (the ``CompiledLemmaDict`` discipline over the search
surface).

Every free spelling (``find_patterns``, ``find_patterns_iter``,
``count_matches``, ``replace_many``, ``replace_many_masked``) builds its
aho-corasick automaton and its duplicate-id remap from the pattern list on
every call. For a pipeline running the same fixed vocabulary (a redaction
list, a terminology rewrite table) over many texts, that build is a fixed
cost re-paid per call; ``CompiledPatterns(patterns)`` pays it once (one
detached build at construction) and every call afterwards runs the free
function's own scan over the held automaton, so parity is by construction.

The proof discipline here is parity with the free functions as the
strongest available oracle (they are themselves pinned against the
brute-force pure-Python references in tests/test_find_patterns.py and
tests/test_replace_many.py): the free functions' own gate batteries and
hypothesis strategies are re-run through compiled fixtures (imported from
those modules, the same rows and the same strategies, no restatement), so
a compiled disagreement is loud against a pinned baseline.

The one contract the compiled replace spellings add, pinned below: the
``replacements`` dict is validated at call time (values change per call;
the automaton is the compiled part) and must key exactly the compiled
pattern set, every pattern paired with a value and no others, because a
key the automaton cannot match could never be honored and a pattern with
no value could never be spliced; in the default case-sensitive mode the
exact set is what makes ``cp.replace_many(text, m) ==
tors.replace_many(text, m)`` hold by construction. ``replace_all`` takes
no dict: it is pinned against ``replace_many`` with one uniform value for
every pattern, across the whole option matrix and the free spelling's own
semantic crux rows.

``word_boundaries`` has no free-function twin to diff against, so that
section brings its own brute-force oracle: a leftmost-longest scan over the
raw scalars restricted to ``(?<!\\w)...(?!\\w)``. It is pinned with the
four superstring families the option exists for, a deterministic
three-folding-mode sweep, and a hypothesis property, so both the sweep-line
resolver and the raw-vs-folded boundary decision are differentially checked
rather than spot-checked.

``contains`` and ``find_overlapping`` have no free-function twin either. The
membership invariant ``contains(t) == bool(find(t)) == (count(t) > 0) ==
bool(find_overlapping(t))`` is pinned across the whole option matrix, and the
every-occurrence scan is differenced against its own brute-force oracle in
folded character space (deduplicated to the first original index, restricted
to the raw outer word boundaries when the option is on): an exhaustive
tiny-alphabet sweep, the boundary section's deterministic sweep, and two
hypothesis properties.

The amortization story is pinned as a measured wall cell: construction
plus N calls vs N free calls over a document-scale corpus with a fixed
large vocabulary, min-of-8 (the suite's shared methodology), load
disclosed on assertion failure, asserted with a generous margin.
"""

from __future__ import annotations

import itertools
import os
import sys
from collections.abc import Callable
from typing import TypedDict

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from test_find_patterns import (
    _GOLDEN_OVERLAP_CASES,
    _GOLDEN_OVERLAP_IDS,
    _MULTIBYTE_MAPPING_CASES,
    _MULTIBYTE_MAPPING_IDS,
    _ascii_text_patterns_and_text,
    _min_wall_ms,
    _patterns_and_text,
    _substring_patterns_and_text,
)
from test_replace_many import _replacements_and_text, _substring_key_replacements_and_text

from reference import SEARCH_DENSE_PATTERNS, prose, reference_find_patterns
from tors import (
    CompiledPatterns,
    KeyCaseFold,
    count_matches,
    find_patterns,
    replace_many,
    replace_many_masked,
)


# --- The option matrix ----------------------------------------------------------------
#
# Every `(case matching, word_boundaries)` combination the constructor accepts, the
# space the membership invariant and the option-lane boundary pins must hold over.
class _PatternOptions(TypedDict, total=False):
    """One constructor option set from the matrix (``total=False`` because each
    combination names only the flags it turns on)."""

    case_insensitive: bool
    case_fold: KeyCaseFold
    word_boundaries: bool


_OPTION_COMBINATIONS: tuple[_PatternOptions, ...] = (
    {},
    {"case_insensitive": True},
    {"case_insensitive": True, "case_fold": "unicode"},
    {"word_boundaries": True},
    {"case_insensitive": True, "word_boundaries": True},
    {"case_insensitive": True, "case_fold": "unicode", "word_boundaries": True},
)

# --- The free batteries re-run through compiled fixtures ------------------------------


@pytest.mark.parametrize(
    ("patterns", "text", "expected"),
    _GOLDEN_OVERLAP_CASES + _MULTIBYTE_MAPPING_CASES,
    ids=_GOLDEN_OVERLAP_IDS + _MULTIBYTE_MAPPING_IDS,
)
def test_golden_batteries_through_a_compiled_fixture(
    patterns: list[str], text: str, expected: list[tuple[int, int, int]]
) -> None:
    """The find-side golden batteries (the overlap semantics and the
    byte→char mapping crux), the same rows the free spelling pins,
    re-run through one compiled fixture per row: every spelling must
    answer the pinned expectation, agree with the free function, and
    agree with the brute-force oracle, and the empty-list row compiles
    (a zero-pattern fixture) and answers empty like the free early
    exit."""
    cp = CompiledPatterns(patterns)
    assert cp.find(text) == expected
    assert cp.find(text) == find_patterns(patterns, text)
    assert cp.find(text) == reference_find_patterns(patterns, text)
    assert cp.count(text) == len(expected)
    assert cp.count(text) == count_matches(patterns, text)
    assert list(cp.find_iter(text)) == expected


@given(_patterns_and_text())
@settings(max_examples=500)
def test_find_parity_over_multibyte_alphabets(
    patterns_text: tuple[list[str], str],
) -> None:
    """The multibyte differential, compiled side: the same strategy the
    free spelling drives (pattern lists with duplicates over every UTF-8
    width, texts over the same alphabet), every compiled spelling against
    its free twin, exact list equality (the free functions' own
    correctness against the reference is pinned in their own gate, so
    this is the shortest honest oracle chain)."""
    patterns, text = patterns_text
    cp = CompiledPatterns(patterns)
    assert cp.find(text) == find_patterns(patterns, text)
    assert cp.count(text) == count_matches(patterns, text)
    assert list(cp.find_iter(text)) == find_patterns(patterns, text)


@given(_ascii_text_patterns_and_text())
@settings(max_examples=200)
def test_find_parity_when_the_ascii_fast_path_is_taken(
    patterns_text: tuple[list[str], str],
) -> None:
    """The ASCII fast path's differential, compiled side: pure-ASCII text
    (where the scan's offsets pass through unconverted) through the
    compiled fixture, same parity requirement."""
    patterns, text = patterns_text
    assert text.isascii()
    cp = CompiledPatterns(patterns)
    assert cp.find(text) == find_patterns(patterns, text)
    assert cp.count(text) == count_matches(patterns, text)


@given(_substring_patterns_and_text())
@settings(max_examples=300)
def test_find_parity_over_arbitrary_unicode_with_substring_patterns(
    patterns_text: tuple[list[str], str],
) -> None:
    """The arbitrary-Unicode differential, compiled side: substring-biased
    pattern lists over hypothesis's full text strategy, the coverage class
    the fixed alphabets cannot reach."""
    patterns, text = patterns_text
    cp = CompiledPatterns(patterns)
    assert cp.find(text) == find_patterns(patterns, text)
    assert cp.count(text) == count_matches(patterns, text)


def test_find_parity_over_the_tiny_alphabet_sweep() -> None:
    """The deterministic exhaustive sweep, compiled side: every pattern
    list of size 0-3 over ``{"a", "ab", "b"}`` (duplicates included)
    crossed with every text over ``{"a", "b"}`` up to length 5 (2,520
    pairs), each list compiled once and all three compiled spellings run
    against their free twins, no sampling at all."""
    pattern_pool = ["a", "ab", "b"]
    pattern_lists: list[list[str]] = [[]]
    for size in 1, 2, 3:
        pattern_lists.extend(list(combo) for combo in itertools.product(pattern_pool, repeat=size))
    texts: list[str] = []
    for length in range(6):
        texts.extend("".join(combo) for combo in itertools.product("ab", repeat=length))
    for patterns in pattern_lists:
        cp = CompiledPatterns(patterns)
        for text in texts:
            assert cp.find(text) == find_patterns(patterns, text)
            assert cp.count(text) == count_matches(patterns, text)
            assert list(cp.find_iter(text)) == find_patterns(patterns, text)


def test_find_iter_protocol_shapes_through_a_compiled_fixture() -> None:
    """The iterator protocol pins, compiled side (the free iterator's own
    shapes): ``iter()`` hands back the same object, mid-iteration
    resumption yields the free function's remainder, exhaustion is
    stable, ``__length_hint__`` tracks partial consumption, and each
    yield is a 3-tuple of ints."""
    cp = CompiledPatterns(["ab", "b"])
    text = "abab"
    expected = find_patterns(["ab", "b"], text)
    it = cp.find_iter(text)
    assert iter(it) is it
    assert next(it) == expected[0]
    assert list(it) == expected[1:]
    with pytest.raises(StopIteration):
        next(it)
    it = cp.find_iter(text)
    assert it.__length_hint__() == len(expected)
    for consumed, _ in enumerate(expected, start=1):
        next(it)
        assert it.__length_hint__() == len(expected) - consumed
    assert it.__length_hint__() == 0
    for match in list(cp.find_iter(text)):
        assert type(match) is tuple
        assert len(match) == 3
        assert all(type(part) is int for part in match)


# --- The replace batteries re-run through compiled fixtures --------------------------


@pytest.mark.parametrize(
    ("text", "replacements", "expected"),
    [
        # The semantic crux rows of the free golden battery (test_replace_many
        # pins the full table inline; these are its load-bearing subset):
        # longest-wins regardless of dict order, resume-at-match-end, the
        # gap that passes through, deletion, the no-cascade lanes, and the
        # prefix chain, every row checked against the free function too.
        ("the catalogue", {"cat": "X", "catalogue": "Y"}, "the Y"),
        ("the catalogue", {"catalogue": "Y", "cat": "X"}, "the Y"),
        ("aaaa", {"aa": "b"}, "bb"),
        ("abcbc", {"ab": "X", "bc": "Y"}, "XcY"),
        ("banana", {"an": ""}, "ba"),
        ("a", {"a": "ba"}, "ba"),
        ("the cat sat", {"cat": "catalogue"}, "the catalogue sat"),
        ("abcdabcab", {"ab": "[ab]", "abc": "[abc]", "abcd": "[abcd]"}, "[abcd][abc][ab]"),
        ("café café", {"café": "CAFE"}, "CAFE CAFE"),
        ("京都東京京都", {"東京": "T", "京都": "K"}, "KTK"),
        ("nothing here", {"xyz": "Q"}, "nothing here"),
    ],
    ids=[
        "longest-at-same-start",
        "longest-is-order-independent",
        "resume-at-match-end",
        "chain-with-gap-passes-through",
        "deletion-via-empty-value",
        "no-rescan-of-output",
        "value-containing-a-key-does-not-cascade",
        "prefix-chain-rotating-lengths",
        "multibyte-key",
        "cjk-two-keys",
        "no-matches",
    ],
)
def test_replace_golden_rows_through_a_compiled_fixture(
    text: str, replacements: dict[str, str], expected: str
) -> None:
    """The replace semantic crux rows through a fixture compiled from the
    dict's keys: the answer is the pinned expectation and the free
    function's answer, and the masked spelling agrees with the free
    masked spelling on the same row."""
    cp = CompiledPatterns(list(replacements))
    assert cp.replace_many(text, replacements) == expected
    assert cp.replace_many(text, replacements) == replace_many(text, replacements)
    assert cp.replace_many_masked(text, replacements) == replace_many_masked(text, replacements)


@given(_replacements_and_text())
@settings(max_examples=500)
def test_replace_parity_over_multibyte_alphabets(
    text_replacements: tuple[str, dict[str, str]],
) -> None:
    """The multibyte differential, replace side: the same strategy the
    free spelling drives (deletion lanes, value-contains-key cascade
    lanes, every UTF-8 width), each dict's key set compiled once, both
    replace spellings against their free twins, exact string equality."""
    text, replacements = text_replacements
    cp = CompiledPatterns(list(replacements))
    assert cp.replace_many(text, replacements) == replace_many(text, replacements)
    assert cp.replace_many_masked(text, replacements) == replace_many_masked(text, replacements)
    assert len(cp.replace_many_masked(text, replacements)) == len(text)


@given(_substring_key_replacements_and_text())
@settings(max_examples=300)
def test_replace_parity_over_arbitrary_unicode_with_substring_keys(
    text_replacements: tuple[str, dict[str, str]],
) -> None:
    """The arbitrary-Unicode differential, replace side: substring-biased
    keys over hypothesis's full text strategy through compiled fixtures."""
    text, replacements = text_replacements
    cp = CompiledPatterns(list(replacements))
    assert cp.replace_many(text, replacements) == replace_many(text, replacements)
    assert cp.replace_many_masked(text, replacements) == replace_many_masked(text, replacements)


def test_replace_parity_over_the_tiny_alphabet_sweep() -> None:
    """The deterministic exhaustive sweep, replace side: every replacement
    dict over the keys ``{"a", "ab", "b"}`` with values from
    ``{"X", "", "ba"}`` (64 dicts including the empty one) crossed with
    every text over ``{"a", "b"}`` up to length 5 (63 texts), each key set
    compiled once, the map-based replace spellings against their free twins, no
    sampling at all."""
    keys = ["a", "ab", "b"]
    values = ["X", "", "ba"]
    dicts: list[dict[str, str]] = [{}]
    for size in 1, 2, 3:
        for key_combo in itertools.combinations(keys, size):
            for value_combo in itertools.product(values, repeat=size):
                dicts.append(dict(zip(key_combo, value_combo, strict=True)))
    texts: list[str] = []
    for length in range(6):
        texts.extend("".join(combo) for combo in itertools.product("ab", repeat=length))
    for replacements in dicts:
        cp = CompiledPatterns(list(replacements))
        for text in texts:
            assert cp.replace_many(text, replacements) == replace_many(text, replacements)
            assert cp.replace_many_masked(text, replacements) == replace_many_masked(
                text, replacements
            )


# --- The uniform replacement spelling ------------------------------------------------


class TestReplaceAll:
    """``replace_all`` is ``replace_many`` with one value for every compiled
    pattern: the same scan, options, splice, never-rescan rule, and identity
    contract without a per-call replacements dict. A uniform map is therefore
    its oracle (the option matrix included), with the splice's semantic crux
    pinned from the free spelling's own rows."""

    @pytest.mark.parametrize(
        ("patterns", "text", "replacement", "expected"),
        [
            (["cat", "catalogue"], "the catalogue sat", "[X]", "the [X] sat"),
            (["aa"], "aaaa", "b", "bb"),
            (["an"], "banana", "", "ba"),
            (["cat"], "a cat sat", "X", "a X sat"),
            (["a"], "a", "ba", "ba"),
            (["京都", "東京"], "京都東京京都", "T", "TTT"),
            (["xyz"], "nothing here", "X", "nothing here"),
            ([], "anything at all", "X", "anything at all"),
        ],
        ids=[
            "longest-at-same-start",
            "resume-at-match-end",
            "deletion",
            "single-pattern",
            "no-rescan-of-output",
            "cjk-two-keys",
            "no-matches",
            "empty-fixture",
        ],
    )
    def test_the_splice_semantics_are_pinned(
        self, patterns: list[str], text: str, replacement: str, expected: str
    ) -> None:
        cp = CompiledPatterns(patterns)
        assert cp.replace_all(text, replacement) == expected
        # The default-option free twin over a uniform map answers the same,
        # so the pinned rows and the two implementations agree.
        assert cp.replace_all(text, replacement) == replace_many(
            text, dict.fromkeys(patterns, replacement)
        )

    @pytest.mark.parametrize(
        "options",
        _OPTION_COMBINATIONS,
        ids=[
            "case-sensitive",
            "ascii-insensitive",
            "unicode-insensitive",
            "word-boundaries",
            "ascii-insensitive+word-boundaries",
            "unicode-insensitive+word-boundaries",
        ],
    )
    def test_parity_with_a_uniform_replacement_map_across_options(
        self, options: _PatternOptions
    ) -> None:
        cases = [
            (["cat", "catalogue"], "the CATALOGUE catalogue cat"),
            (["İstanbul", "Ⱥ"], "İSTANBUL xȺy İstanbul"),
            (["budget", "budget workshop"], "budget workshopper a budget workshop"),
            (["C++"], "C++17 use C++ here"),
            (["a"], ""),
        ]
        replacement = "[X]"
        for patterns, text in cases:
            cp = CompiledPatterns(patterns, **options)
            context = f"options {options!r}, patterns {patterns!r} over {text!r}"
            uniform = dict.fromkeys(patterns, replacement)
            assert cp.replace_all(text, replacement) == cp.replace_many(text, uniform), context
            if not options:
                assert cp.replace_all(text, replacement) == replace_many(text, uniform), context

    def test_duplicate_and_case_equivalent_patterns_share_the_uniform_replacement(self) -> None:
        assert CompiledPatterns(["cat", "cat"]).replace_all("cat cat", "X") == "X X"
        folded = CompiledPatterns(["Cat", "cat"], case_insensitive=True)
        assert folded.replace_all("CAT cat", "X") == "X X"

    def test_identity_lanes_return_the_input_object(self) -> None:
        cp = CompiledPatterns(["cat", "catalogue"])
        text = "nothing to see here"
        assert cp.replace_all(text, "X") is text
        net_identity = "the cat sat"
        assert cp.replace_all(net_identity, "cat") is net_identity
        empty = CompiledPatterns([])
        assert empty.replace_all(net_identity, "X") is net_identity
        changed = cp.replace_all(net_identity, "dog")
        assert changed == "the dog sat"
        assert changed is not net_identity

        # Identity compares the raw output, not a canonical folded pattern.
        ascii_folded = "CAT"
        assert CompiledPatterns(["Cat"], case_insensitive=True).replace_all(
            ascii_folded, ascii_folded
        ) is ascii_folded
        unicode_folded = "İ"
        assert CompiledPatterns(
            ["İ"], case_insensitive=True, case_fold="unicode"
        ).replace_all(unicode_folded, unicode_folded) is unicode_folded
        bounded_text = "cat"
        assert CompiledPatterns(["cat"], word_boundaries=True).replace_all(
            bounded_text, bounded_text
        ) is bounded_text

    def test_the_options_apply_exactly_as_replace_many(self) -> None:
        # The boundary hides a longer candidate that the boundary-valid
        # shorter one replaces, and both folding modes match through their
        # canonical form.
        bounded = CompiledPatterns(["budget", "budget workshop"], word_boundaries=True)
        assert bounded.replace_all("budget workshopper", "B") == "B workshopper"
        ascii_folded = CompiledPatterns(["Cat"], case_insensitive=True)
        assert ascii_folded.replace_all("a CAT and a Cat", "X") == "a X and a X"
        unicode_folded = CompiledPatterns(
            ["İstanbul"], case_insensitive=True, case_fold="unicode"
        )
        assert unicode_folded.replace_all("iSTANBUL then İstanbul", "X") == "X then X"

    @pytest.mark.parametrize(
        "replacement",
        [b"x", bytearray(b"x"), 123, None],
        ids=["bytes", "bytearray", "int", "none"],
    )
    def test_non_str_replacement_raises_type_error(self, replacement: object) -> None:
        cp = CompiledPatterns(["a"])
        with pytest.raises(TypeError):
            cp.replace_all("a", replacement)  # type: ignore[arg-type]

    def test_the_output_ceiling_refuses_with_an_operation_neutral_message(self) -> None:
        # 10,000 matches x a 100KB replacement is ~1GB of output from ~110KB
        # of input: refused past the documented 32 MiB ceiling. The
        # peak-memory half lives in tests/test_memory_spike_guards.py.
        single = CompiledPatterns(["a"])
        with pytest.raises(ValueError, match="ceiling") as excinfo:
            single.replace_all("a" * 10_000, "y" * 100_000)
        assert "replace_many" not in str(excinfo.value)
        # The multi-key automaton lane shares the ceiling.
        multi = CompiledPatterns(["a", "b"])
        with pytest.raises(ValueError, match="ceiling"):
            multi.replace_all("ab" * 500, "x" * 40_000)


# --- The identity-return contract -----------------------------------------------------


class TestIdentityContract:
    def test_no_match_map_returns_the_same_object(self) -> None:
        """The zero-cost lane, compiled side: a fixture whose patterns
        never match returns the original input object (the scan borrows
        the input when nothing splices)."""
        s = "nothing to see here"
        cp = CompiledPatterns(["xyz"])
        assert cp.replace_many(s, {"xyz": "Q"}) is s
        assert cp.replace_many_masked(s, {"xyz": "Q"}) is s

    def test_net_identity_map_returns_the_same_object(self) -> None:
        """The complete form, compiled side: keys that do match but
        re-emit their own text hand back the original object (a value
        equal to its key; the masked spelling's length arithmetic
        regrowing the key exactly)."""
        s = "aaa"
        cp = CompiledPatterns(["aa", "a"])
        assert cp.replace_many(s, {"aa": "aa", "a": "a"}) is s
        assert cp.replace_many_masked(s, {"aa": "aa", "a": "a"}) is s

    def test_the_empty_fixture_and_empty_dict_return_the_input(self) -> None:
        """The empty-list lane: a zero-pattern fixture accepts only the
        empty dict (the exact-key-set contract) and then answers the
        input object itself, the free empty-dict early exit's answer."""
        s = "any text at all"
        cp = CompiledPatterns([])
        assert cp.find(s) == []
        assert cp.count(s) == 0
        assert list(cp.find_iter(s)) == []
        assert cp.replace_many(s, {}) is s
        assert cp.replace_many_masked(s, {}) is s
        # A non-empty dict has no compiled pattern to pair with, so it is
        # refused rather than silently ignored.
        with pytest.raises(ValueError, match=r'unknown keys \["a"\]'):
            cp.replace_many(s, {"a": "b"})
        with pytest.raises(ValueError, match=r'unknown keys \["a"\]'):
            cp.replace_many_masked(s, {"a": "b"})

    def test_a_map_that_changes_anything_returns_a_new_object(self) -> None:
        """The contrapositive, compiled side: a real splice returns a
        fresh string, never the input object mutated or handed back
        unequal."""
        cp = CompiledPatterns(["a"])
        result = cp.replace_many("a", {"a": "b"})
        assert result == "b"
        assert result != "a"
        deleted = cp.replace_many("banana", {"a": ""})
        assert deleted == "bnn"


# --- The call-time replacements validation -------------------------------------------


class TestReplacementsValidation:
    def test_an_unknown_key_is_refused_and_named(self) -> None:
        """A key outside the compiled set could never be honored (the free
        function would have built it into its automaton), so the call is
        refused with ``ValueError`` naming the unknown key."""
        cp = CompiledPatterns(["cat", "catalogue"])
        with pytest.raises(ValueError, match=r'unknown keys \["dog"\]'):
            cp.replace_many("text", {"cat": "X", "dog": "Z"})

    def test_a_missing_pattern_is_refused_with_its_count(self) -> None:
        """A compiled pattern with no value could never be spliced; the
        call is refused with ``ValueError`` naming the missing count (the
        whole pattern set must be valued, order-free)."""
        cp = CompiledPatterns(["cat", "catalogue"])
        with pytest.raises(ValueError, match="1 pattern\\(s\\) missing a value"):
            cp.replace_many("text", {"cat": "X"})

    def test_an_empty_dict_on_a_nonempty_fixture_is_refused(self) -> None:
        """The one lane where the compiled contract deliberately differs
        from the free function's empty-dict early exit: a nonempty
        fixture has patterns that need values, so the empty dict is a
        missing-patterns refusal, not the identity return (the free
        function has no such case: its automaton is built from the dict,
        and an empty dict has nothing to value)."""
        cp = CompiledPatterns(["cat"])
        with pytest.raises(ValueError, match="missing a value"):
            cp.replace_many("text", {})
        with pytest.raises(ValueError, match="missing a value"):
            cp.replace_many_masked("text", {})

    def test_the_exact_set_passes_and_dict_order_cannot_matter(self) -> None:
        """The exact key set validates (order-free: leftmost-longest over
        unique keys makes the semantics order-free, and the validation is
        set equality), and two insertion orders of the same mapping
        answer identically."""
        cp = CompiledPatterns(["cat", "catalogue"])
        forward = {"cat": "X", "catalogue": "Y"}
        backward = {"catalogue": "Y", "cat": "X"}
        assert cp.replace_many("the catalogue", forward) == "the Y"
        assert cp.replace_many("the catalogue", forward) == cp.replace_many(
            "the catalogue", backward
        )

    def test_duplicate_patterns_in_the_list_collapse_to_the_one_key(self) -> None:
        """A duplicate pattern in the compiled list is one key in the set
        (the dict cannot carry it twice), and the find side still reports
        the first list index, the free function's own duplicate rule."""
        cp = CompiledPatterns(["abc", "abc"])
        assert cp.find("abcabc") == [(0, 3, 0), (3, 6, 0)]
        assert cp.replace_many("abcabc", {"abc": "X"}) == "XX"

    def test_an_empty_key_is_refused_with_the_free_message(self) -> None:
        """An empty key would match at every position, the free
        functions' own refusal, wherever it sits in the dict."""
        cp = CompiledPatterns(["ok"])
        with pytest.raises(ValueError, match="^empty pattern$"):
            cp.replace_many("some text", {"ok": "x", "": "y"})
        with pytest.raises(ValueError, match="^empty pattern$"):
            cp.replace_many_masked("some text", {"ok": "x", "": "y"})


# --- The construction and argument contracts -----------------------------------------


class TestArgumentContract:
    def test_empty_pattern_string_raises_value_error(self) -> None:
        """The free pattern-list contract, construction side: an empty
        pattern is refused up front with exactly
        ``ValueError("empty pattern")``, wherever it sits."""
        with pytest.raises(ValueError, match="^empty pattern$"):
            CompiledPatterns(["ok", ""])
        with pytest.raises(ValueError, match="^empty pattern$"):
            CompiledPatterns([""])

    def test_empty_pattern_list_compiles(self) -> None:
        """The free empty-list lane: an empty list is legal (the free
        spellings answer empty without building; the compiled one builds
        a zero-pattern automaton that finds nothing)."""
        assert len(CompiledPatterns([])) == 0

    @pytest.mark.parametrize(
        "not_str",
        [b"abc", bytearray(b"abc"), 123, None],
        ids=["bytes", "bytearray", "int", "none"],
    )
    def test_non_str_pattern_entries_raise_type_error(self, not_str: object) -> None:
        with pytest.raises(TypeError):
            CompiledPatterns(["ok", not_str])  # type: ignore[list-item]

    @pytest.mark.parametrize(
        "not_list",
        [("ok", "abc"), "abc", b"abc", 123, None],
        ids=["tuple", "str", "bytes", "int", "none"],
    )
    def test_non_list_patterns_raise_type_error(self, not_list: object) -> None:
        """``patterns`` is exactly ``list[str]``, the free spellings' own
        boundary (a tuple of the right strings still raises)."""
        with pytest.raises(TypeError):
            CompiledPatterns(not_list)  # type: ignore[arg-type]

    def test_list_length_override_does_not_drive_compilation(self) -> None:
        """Compilation walks the actual list slots; a subclass's lying length
        cannot provoke a huge reservation or hide its real entries."""

        class LyingLengthList(list[str]):
            def __len__(self) -> int:
                return 2**62

        cp = CompiledPatterns(LyingLengthList(["Cat"]), case_insensitive=True)
        assert len(cp) == 1
        assert cp.find("CAT") == [(0, 3, 0)]

    def test_lone_surrogates_boundary_contract(self) -> None:
        """Patterns, replacement keys/values, masks, and the scan text stay
        strict UTF-8; ``replace_many`` and ``replace_many_masked`` neutralize
        lone surrogates in ``text`` 1:1 to ``U+FFFD``."""
        with pytest.raises(UnicodeEncodeError):
            CompiledPatterns(["abc\ud800"])
        cp = CompiledPatterns(["abc"])
        with pytest.raises(UnicodeEncodeError):
            cp.find("abc\ud800")
        with pytest.raises(UnicodeEncodeError):
            cp.contains("abc\ud800")
        with pytest.raises(UnicodeEncodeError):
            cp.find_overlapping("abc\ud800")
        assert cp.replace_many("x\ud800abc", {"abc": "***"}) == "x\ufffd***"
        assert cp.replace_many("x\ud800y", {"abc": "***"}) == "x\ufffdy"
        assert cp.replace_many_masked("x\ud800abc", {"abc": ""}, "*") == "x\ufffd***"
        assert cp.replace_many_masked("x\ud800y", {"abc": ""}, "*") == "x\ufffdy"
        assert CompiledPatterns([]).replace_many("x\ud800y", {}) == "x\ufffdy"
        assert CompiledPatterns([]).replace_many_masked("x\ud800y", {}) == "x\ufffdy"
        # The scan family stays strict even on the zero-pattern fixture.
        with pytest.raises(UnicodeEncodeError):
            CompiledPatterns([]).contains("\ud800")
        with pytest.raises(UnicodeEncodeError):
            CompiledPatterns([]).find_overlapping("\ud800")
        with pytest.raises(UnicodeEncodeError):
            cp.replace_many("abc", {"a\ud800": "b"})
        with pytest.raises(UnicodeEncodeError):
            cp.replace_many("abc", {"a": "b\ud800"})
        with pytest.raises(UnicodeEncodeError):
            cp.replace_many_masked("abc", {"abc": "b"}, mask="\ud800")

    def test_surrogates_stay_strict_or_total_under_every_option(self) -> None:
        """The option lanes keep the boundary contract: strict UTF-8 for the
        scans, 1:1 ``U+FFFD`` neutralization for the replace spellings (the
        fold runs on the neutralized text)."""
        for options in _OPTION_COMBINATIONS:
            cp = CompiledPatterns(["abc"], **options)
            for scan in (cp.contains, cp.find, cp.count, cp.find_overlapping):
                with pytest.raises(UnicodeEncodeError):
                    scan("abc\ud800")
            with pytest.raises(UnicodeEncodeError):
                list(cp.find_iter("abc\ud800"))
            empty = CompiledPatterns([], **options)
            for scan in (empty.contains, empty.find, empty.count, empty.find_overlapping):
                with pytest.raises(UnicodeEncodeError):
                    scan("abc\ud800")
            with pytest.raises(UnicodeEncodeError):
                list(empty.find_iter("abc\ud800"))
            assert cp.replace_many("x\ud800abc", {"abc": "***"}) == "x\ufffd***"
            assert cp.replace_all("x\ud800abc", "***") == "x\ufffd***"
            assert cp.replace_many_masked("x\ud800abc", {"abc": ""}, "*") == "x\ufffd***"
            assert cp.replace_many("x\ud800y", {"abc": "***"}) == "x\ufffdy"
            assert cp.replace_all("x\ud800y", "***") == "x\ufffdy"
        with pytest.raises(UnicodeEncodeError):
            CompiledPatterns(["abc\ud800"], case_insensitive=True)

    @pytest.mark.parametrize(
        "not_str",
        [b"abc", bytearray(b"abc"), 123, None],
        ids=["bytes", "bytearray", "int", "none"],
    )
    def test_non_str_text_raises_type_error_on_every_method(self, not_str: object) -> None:
        cp = CompiledPatterns(["ok"])
        with pytest.raises(TypeError):
            cp.contains(not_str)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            cp.find(not_str)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            cp.count(not_str)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            cp.find_iter(not_str)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            cp.find_overlapping(not_str)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            cp.replace_many(not_str, {"ok": "x"})  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            cp.replace_many_masked(not_str, {"ok": "x"})  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            cp.replace_all(not_str, "x")  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "not_dict",
        [(("a", "b"),), [("a", "b")], "abc", 123, None],
        ids=["tuple-of-pairs", "list-of-pairs", "str", "int", "none"],
    )
    def test_non_dict_replacements_raise_type_error(self, not_dict: object) -> None:
        """``replacements`` is exactly ``dict[str, str]``, the free
        replace spellings' own boundary."""
        cp = CompiledPatterns(["a"])
        with pytest.raises(TypeError):
            cp.replace_many("text", not_dict)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            cp.replace_many_masked("text", not_dict)  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "not_str",
        [b"abc", bytearray(b"abc"), 123, None],
        ids=["bytes", "bytearray", "int", "none"],
    )
    def test_non_str_keys_and_values_raise_type_error(self, not_str: object) -> None:
        cp = CompiledPatterns(["a"])
        with pytest.raises(TypeError):
            cp.replace_many("text", {not_str: "b"})  # type: ignore[dict-item]
        with pytest.raises(TypeError):
            cp.replace_many("text", {"a": not_str})  # type: ignore[dict-item]

    def test_mask_must_be_exactly_one_character(self) -> None:
        """The free masked spelling's own rule, verbatim: the pad
        arithmetic requires a one-character mask."""
        cp = CompiledPatterns(["cat"])
        for bad in ("", "**", "abc", "éé", "東京"):
            with pytest.raises(ValueError, match="^mask must be exactly one character"):
                cp.replace_many_masked("cat", {"cat": "X"}, bad)

    def test_an_invalid_mask_still_raises_before_the_replacements_check(self) -> None:
        """The free spelling's own ordering (the mask is validated before
        any dict handling), pinned compiled-side: an invalid mask raises
        the mask ``ValueError`` even where the dict would also fail
        validation, so the mask check cannot silently move behind it."""
        cp = CompiledPatterns(["cat"])
        with pytest.raises(ValueError, match="^mask must be exactly one character"):
            cp.replace_many_masked("cat", {}, mask="**")

    def test_len_and_repr_mirror_the_source_list(self) -> None:
        """``len(cp)`` is the source list's length (duplicates included), and
        ``repr(cp)`` renders that count."""
        cp = CompiledPatterns(["a", "b", "a"])
        assert len(cp) == 3
        assert repr(cp) == "CompiledPatterns(3 patterns)"

    # `find_overlapping`'s `max_matches` follows the crate-wide integer
    # argument contract (`CompiledPatterns.__init__`'s `__index__` path) and is
    # validated before the core's empty-pattern fast path.

    @pytest.mark.parametrize(
        "not_int",
        [True, False, 1.5, "2", [], b"2", 2.0],
        ids=["true", "false", "float", "str", "list", "bytes", "integral-float"],
    )
    def test_max_matches_non_int_raises_type_error(self, not_int: object) -> None:
        for cp in (CompiledPatterns(["aa"]), CompiledPatterns([])):
            with pytest.raises(TypeError, match="max_matches"):
                cp.find_overlapping("aaa", max_matches=not_int)  # type: ignore[arg-type]

    def test_max_matches_checks_the_index_protocol_result(self) -> None:
        """A custom ``__index__`` result that is a ``bool`` or not an exact
        ``int`` is the same caller bug as passing one directly."""

        class BoolIndex:
            def __index__(self) -> bool:
                return True

        class NonIntIndex:
            def __index__(self) -> object:
                return "2"

        cp = CompiledPatterns(["aa"])
        with pytest.raises(TypeError, match="not bool"):
            cp.find_overlapping("aaa", max_matches=BoolIndex())  # type: ignore[arg-type]
        with pytest.raises(TypeError, match="must be an int"):
            cp.find_overlapping("aaa", max_matches=NonIntIndex())  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "value", [-1, -100, 2**100], ids=["minus-one", "minus-100", "past-usize"]
    )
    def test_max_matches_out_of_range_is_a_plain_value_error(self, value: int) -> None:
        """A negative or past-``usize`` budget raises ``ValueError`` without
        ``.kind``, even on the empty pattern list, so validation cannot move
        behind the empty-list fast path."""
        for cp in (CompiledPatterns(["aa"]), CompiledPatterns([])):
            with pytest.raises(ValueError) as raised:
                cp.find_overlapping("aaa", max_matches=value)
            assert "max_matches" in str(raised.value)
            assert getattr(raised.value, "kind", None) is None, (
                f"a validator refusal must carry no .kind, but {value} stamped "
                f"{raised.value.kind!r}"
            )

    def test_max_matches_dispatches_the_index_protocol_exactly_once(self) -> None:
        class CountingIndex:
            calls = 0

            def __index__(self) -> int:
                type(self).calls += 1
                return 2

        assert CompiledPatterns(["aa"]).find_overlapping(
            "aaa", max_matches=CountingIndex()  # type: ignore[arg-type]
        ) == [(0, 2, 0), (1, 3, 0)]
        assert CountingIndex.calls == 1

    def test_max_matches_leaves_a_caller_exception_untouched(self) -> None:
        class Violation(RuntimeError):
            pass

        class RaisingIndex:
            def __index__(self) -> int:
                raise Violation("caller-owned failure")

        with pytest.raises(Violation) as raised:
            CompiledPatterns(["aa"]).find_overlapping(
                "aaa", max_matches=RaisingIndex()  # type: ignore[arg-type]
            )
        assert getattr(raised.value, "kind", None) is None

    def test_max_matches_is_keyword_only(self) -> None:
        cp = CompiledPatterns(["aa"])
        with pytest.raises(TypeError):
            cp.find_overlapping("aaa", 1)  # type: ignore[call-arg]

    @pytest.mark.parametrize(
        "budget",
        [10**9, sys.maxsize * 2 + 1],
        ids=["large", "usize-max"],
    )
    def test_a_huge_budget_on_a_short_text_is_not_reserved(self, budget: int) -> None:
        """Every native ``usize`` budget is valid, including its maximum, and
        bounds the answer rather than the allocation."""
        assert CompiledPatterns(["a"]).find_overlapping("a", max_matches=budget) == [
            (0, 1, 0)
        ]


# --- Case-insensitive matching -------------------------------------------------------
#
# The Python surface delegates folding to the Rust core, so the oracle here is
# an independent brute-force leftmost-longest over scalars folded by an
# explicit simple-fold table: Unicode simple folding is not `str.lower()` for
# `ſ`, not `str.casefold()` for `İ`/`ẞ` (both expand), and its non-ASCII
# mappings can change a scalar's UTF-8 width, which is exactly what the sparse
# offset map has to survive.

_SIMPLE_FOLDS = {
    "İ": "i",  # U+0130 -> i, the CPython re.IGNORECASE tailoring
    "ı": "i",  # U+0131 -> i
    "ſ": "s",  # U+017F -> s
    "K": "k",  # U+212A -> k
    "ẞ": "ß",  # U+1E9E -> ß (3 bytes -> 2)
    "Ⱥ": "ⱥ",  # U+023A -> U+2C65 (2 bytes -> 3)
    "Ⱦ": "ⱦ",  # U+023E -> U+2C66 (2 bytes -> 3)
    "\u0345": "\u03b9",  # COMBINING GREEK YPOGEGRAMMENI -> iota (not `\w` raw, `\w` folded)
}

_FOLD_ALPHABET = ["a", "A", "b", "B", "é", "É", "東", "İ", "ı", "ſ", "K", "ẞ", "Ⱥ", "Ⱦ", "🦀"]


def _simple_fold(text: str) -> str:
    """The scalar-for-scalar simple fold of ``text`` over the test alphabet.
    Every ``str.lower()`` in this alphabet is one scalar (the expanding
    folds are all in the override table), so the fold preserves length and
    the offsets stay comparable to the raw text."""
    return "".join(_SIMPLE_FOLDS.get(ch, ch.lower()) for ch in text)


def _folded_reference_find(
    patterns: list[str], text: str, fold: Callable[[str], str] = _simple_fold
) -> list[tuple[int, int, int]]:
    """Brute-force leftmost-longest over the folded scalars, reporting the
    first original index of a canonical (folded) pattern."""
    folded_text = fold(text)
    folded_patterns = [fold(pattern) for pattern in patterns]
    first_index: dict[str, int] = {}
    for index, pattern in enumerate(folded_patterns):
        first_index.setdefault(pattern, index)
    out: list[tuple[int, int, int]] = []
    pos = 0
    while pos < len(folded_text):
        best: tuple[str, int] | None = None
        for pattern in folded_patterns:
            if (
                pattern
                and (best is None or len(pattern) > len(best[0]))
                and folded_text.startswith(pattern, pos)
            ):
                best = (pattern, first_index[pattern])
        if best is None:
            pos += 1
        else:
            out.append((pos, pos + len(best[0]), best[1]))
            pos += len(best[0])
    return out


def _folded_reference_replace(
    text: str, replacements: dict[str, str], mask: str | None = None
) -> str:
    """Brute-force leftmost-longest splice over the folded scalars: the raw
    span (same scalar count) is replaced by the value, masked to the span's
    scalar count when ``mask`` is given."""
    folded_text = _simple_fold(text)
    folded = {_simple_fold(key): value for key, value in replacements.items()}
    out: list[str] = []
    pos = 0
    while pos < len(folded_text):
        best_key: str | None = None
        for key in folded:
            if (
                key
                and (best_key is None or len(key) > len(best_key))
                and folded_text.startswith(key, pos)
            ):
                best_key = key
        if best_key is None:
            out.append(text[pos])
            pos += 1
            continue
        value = folded[best_key]
        if mask is None:
            out.append(value)
        else:
            kept = value[: len(best_key)]
            out.append(kept + mask * (len(best_key) - len(kept)))
        pos += len(best_key)
    return "".join(out)


def _canonical_replacements(patterns: list[str]) -> dict[str, str]:
    """One replacement key per canonical pattern (a collision-free map)."""
    replacements: dict[str, str] = {}
    for pattern in patterns:
        canonical = _simple_fold(pattern)
        replacements.setdefault(canonical, "X" if len(replacements) % 2 == 0 else "yz")
    return replacements


class TestCaseInsensitiveMatching:
    def test_ascii_insensitive_folds_letters_but_not_other_scalars(self) -> None:
        """``case_insensitive=True`` (the default ``case_fold="ascii"``)
        folds ASCII letters only: ``É`` does not match ``é``."""
        cp = CompiledPatterns(["Cat", "DOG", "É"], case_insensitive=True)
        text = "the CAT sat with a dog"
        assert cp.find(text) == [(4, 7, 0), (19, 22, 1)]
        assert cp.count(text) == 2
        assert cp.find("é É") == [(2, 3, 2)]
        assert cp.replace_many(text, {"CAT": "X", "dog": "Y", "É": "E"}) == (
            "the X sat with a Y"
        )
        assert cp.replace_many_masked(text, {"CAT": "X", "dog": "Y", "É": "E"}) == (
            "the X** sat with a Y**"
        )

    def test_unicode_insensitive_shrinking_folds_keep_raw_offsets(self) -> None:
        """Shrinking folds (``İ``/``ı`` 2 bytes -> 1, ``ſ``/``K`` -> 1,
        ``ẞ`` 3 -> 2) still report raw character indices."""
        cp = CompiledPatterns(
            ["İstanbul", "STRAẞE", "paſsword"],
            case_insensitive=True,
            case_fold="unicode",
        )
        assert cp.find("iSTANBUL then İstanbul") == [(0, 8, 0), (14, 22, 0)]
        assert cp.find("strasse STRAẞE straße") == [(8, 14, 1), (15, 21, 1)]
        assert cp.find("a PASSWORD and paſsword") == [(2, 10, 2), (15, 23, 2)]
        assert cp.count("PASSWORD paſsword") == 2

    def test_unicode_ascii_haystack_matches_patterns_folded_to_ascii(self) -> None:
        """The ASCII-haystack lane still applies Unicode folding to the
        patterns: these non-ASCII spellings canonicalize to ASCII and must
        match ASCII text in either case."""
        cp = CompiledPatterns(["ſ", "K", "İ"], case_insensitive=True, case_fold="unicode")
        expected = [(0, 1, 0), (2, 3, 1), (4, 5, 2)]
        assert cp.find("S k I") == expected
        assert list(cp.find_iter("S k I")) == expected
        assert cp.count("S k I") == 3

    def test_unicode_insensitive_growing_folds_keep_raw_offsets(self) -> None:
        """Growing folds (``Ⱥ``/``Ⱦ`` 2 bytes -> 3) map folded offsets back
        to the raw spans, and splicing uses those raw spans."""
        cp = CompiledPatterns(["Ⱥ", "Ⱦ"], case_insensitive=True, case_fold="unicode")
        assert cp.find("xȺyȾz") == [(1, 2, 0), (3, 4, 1)]
        assert cp.find("xⱥyⱦz") == [(1, 2, 0), (3, 4, 1)]
        assert cp.replace_many("xȺyȾ", {"Ⱥ": "A", "Ⱦ": "B"}) == "xAyB"
        assert cp.replace_many_masked("xȺyȾ", {"Ⱥ": "A", "Ⱦ": "B"}, mask="#") == "xAyB"

    def test_mixed_growing_and_shrinking_folds_cross_zero_delta(self) -> None:
        """``Ⱥİ`` folds to ``ⱥi``: the same scalar count over different byte
        widths, with the cumulative delta crossing from -1 back to 0."""
        cp = CompiledPatterns(["i", "ⱥi"], case_insensitive=True, case_fold="unicode")
        assert cp.find("Ⱥİ") == [(0, 2, 1)]
        assert cp.find("xİ") == [(1, 2, 0)]
        cp = CompiledPatterns(["ⱥi"], case_insensitive=True, case_fold="unicode")
        assert cp.find("aȺİb") == [(1, 3, 0)]
        assert cp.replace_many("aȺİb", {"ⱥi": "Z"}) == "aZb"

    def test_masked_replace_counts_the_raw_span_on_a_folded_haystack(self) -> None:
        cp = CompiledPatterns(["İ"], case_insensitive=True, case_fold="unicode")
        masked = cp.replace_many_masked("aİb", {"İ": ""}, mask="#")
        assert masked == "a#b"
        assert len(masked) == len("aİb")

    def test_replacement_keys_resolve_through_their_canonical_form(self) -> None:
        cp = CompiledPatterns(["Cat", "DOG"], case_insensitive=True)
        assert cp.replace_many("CAT dog", {"cat": "X", "dog": "Y"}) == "X Y"
        assert cp.replace_many("CAT dog", {"CAT": "X", "DoG": "Y"}) == "X Y"
        # Case-equivalent compiled patterns collapse to one canonical pattern,
        # so they need exactly one key, not one per spelling.
        collapsed = CompiledPatterns(["Cat", "cat"], case_insensitive=True)
        assert collapsed.replace_many("CAT cat", {"CAT": "X"}) == "X X"
        assert collapsed.replace_many_masked("CAT cat", {"cat": ""}, mask="#") == "### ###"

    def test_two_keys_for_one_folded_pattern_are_refused(self) -> None:
        """Fail closed: no value may be dropped by dict order, even when both
        spellings carry the same value."""
        cp = CompiledPatterns(["Cat"], case_insensitive=True)
        with pytest.raises(ValueError, match="supply exactly one key per compiled pattern"):
            cp.replace_many("CAT", {"Cat": "X", "cat": "Y"})
        with pytest.raises(ValueError, match="supply exactly one key per compiled pattern"):
            cp.replace_many("CAT", {"Cat": "X", "cat": "X"})
        with pytest.raises(ValueError, match="supply exactly one key per compiled pattern"):
            cp.replace_many_masked("CAT", {"Cat": "X", "cat": "Y"}, mask="#")
        with pytest.raises(ValueError, match='compiled pattern "cat"'):
            cp.replace_many("CAT", {"Cat": "X", "cat": "Y"})

        unicode_cp = CompiledPatterns(
            ["İstanbul"], case_insensitive=True, case_fold="unicode"
        )
        colliding = {"İstanbul": "X", "istanbul": "X"}
        with pytest.raises(ValueError, match="supply exactly one key per compiled pattern"):
            unicode_cp.replace_many("İSTANBUL", colliding)
        with pytest.raises(ValueError, match="supply exactly one key per compiled pattern"):
            unicode_cp.replace_many_masked("İSTANBUL", colliding)

    def test_a_missing_or_unknown_key_is_still_refused(self) -> None:
        cp = CompiledPatterns(["Cat", "DOG"], case_insensitive=True)
        with pytest.raises(ValueError, match=r'unknown keys \["bird"\]'):
            cp.replace_many("text", {"cat": "X", "dog": "Y", "bird": "Z"})
        with pytest.raises(ValueError, match="1 pattern\\(s\\) missing a value"):
            cp.replace_many("text", {"cat": "X"})
        # A dict that is both incomplete and colliding reports the incomplete
        # refusal first, the two-stage route's own precedence.
        with pytest.raises(ValueError, match="1 pattern\\(s\\) missing a value"):
            cp.replace_many("text", {"Cat": "X", "CAT": "Y"})

    def test_repr_reports_the_active_options_and_len_the_original_list(self) -> None:
        assert repr(CompiledPatterns(["a"])) == "CompiledPatterns(1 patterns)"
        assert repr(CompiledPatterns(["a"], case_insensitive=True)) == (
            "CompiledPatterns(1 patterns, case_insensitive=True)"
        )
        assert repr(CompiledPatterns(["a"], case_insensitive=True, case_fold="unicode")) == (
            "CompiledPatterns(1 patterns, case_insensitive=True, case_fold='unicode')"
        )
        assert len(CompiledPatterns(["a", "A", "a"], case_insensitive=True)) == 3
        assert CompiledPatterns(["a", "A"], case_insensitive=True).find("A a") == [
            (0, 1, 0),
            (2, 3, 0),
        ]

    def test_case_fold_is_a_closed_set_requiring_case_insensitivity(self) -> None:
        with pytest.raises(ValueError, match=r"case_fold must be one of \('ascii', 'unicode'\)"):
            CompiledPatterns(["a"], case_fold="bogus")
        # The uncompilable Rust state is refused up front with the exact
        # message and a plain ValueError (no redaction `.kind`).
        with pytest.raises(
            ValueError, match='case_fold="unicode" requires case_insensitive=true'
        ) as exc_info:
            CompiledPatterns(["a"], case_fold="unicode")
        assert getattr(exc_info.value, "kind", None) is None
        # The option is orthogonal to the fold validation, not a bypass for it.
        with pytest.raises(
            ValueError, match='case_fold="unicode" requires case_insensitive=true'
        ):
            CompiledPatterns(["a"], case_fold="unicode", word_boundaries=True)

    def test_the_empty_pattern_list_short_circuits_under_every_option(self) -> None:
        cp = CompiledPatterns([], case_insensitive=True, case_fold="unicode")
        assert cp.find("İ Ⱥ") == []
        assert cp.count("İ Ⱥ") == 0
        assert cp.contains("İ Ⱥ") is False
        assert cp.find_overlapping("İ Ⱥ") == []
        assert list(cp.find_iter("İ Ⱥ")) == []
        text = "İ Ⱥ"
        assert cp.replace_many(text, {}) is text
        assert cp.replace_many_masked(text, {}) is text
        # The O(1) shortcut is behind the normal strict text boundary, not a
        # way for lone surrogates to bypass it.
        for scan in (cp.find, cp.count, lambda value: list(cp.find_iter(value))):
            with pytest.raises(UnicodeEncodeError):
                scan("\ud800")
        for replacements in ({"\ud800": "x"}, {"unknown": "\ud800"}):
            with pytest.raises(UnicodeEncodeError):
                cp.replace_many("text", replacements)
            with pytest.raises(UnicodeEncodeError):
                cp.replace_many_masked("text", replacements)


@given(
    st.text(alphabet=_FOLD_ALPHABET, max_size=20),
    st.lists(st.text(alphabet=_FOLD_ALPHABET, min_size=1, max_size=3), max_size=3),
)
@settings(max_examples=300)
def test_unicode_case_insensitive_matches_the_folded_oracle(
    text: str, patterns: list[str]
) -> None:
    """The differential property: across an alphabet whose simple folds
    shrink, grow, and mix, every case-insensitive spelling agrees with the
    independent folded oracle (find, count, iterator, all replace lanes)."""
    cp = CompiledPatterns(patterns, case_insensitive=True, case_fold="unicode")
    expected = _folded_reference_find(patterns, text)
    assert cp.find(text) == expected
    assert cp.count(text) == len(expected)
    assert list(cp.find_iter(text)) == expected
    replacements = _canonical_replacements(patterns)
    assert cp.replace_many(text, replacements) == _folded_reference_replace(text, replacements)
    uniform = {_simple_fold(pattern): "[X]" for pattern in patterns}
    assert cp.replace_all(text, "[X]") == _folded_reference_replace(text, uniform)
    masked = cp.replace_many_masked(text, replacements, mask="#")
    assert masked == _folded_reference_replace(text, replacements, mask="#")
    assert len(masked) == len(text)


# --- Word boundaries ------------------------------------------------------------------
#
# The option narrows matching to whole words: CPython `re`'s
# `(?<!\w)LITERAL(?!\w)`, evaluated on the raw text. The oracle below is an
# independent brute-force leftmost-longest restricted to that rule, so the
# compiled answer is checked against a second implementation rather than
# against hand-computed spans.

_BOUNDARY_ALPHABET = ["a", "B", "é", "-", ".", "+", " ", "\u0345", "東", "🦀"]


def _is_word(ch: str) -> bool:
    """CPython ``re``'s ``\\w`` for one scalar: letters, numbers, and ``_``.

    ``re`` implements ``\\w`` as ``Py_UNICODE_ISALNUM(ch) or ch == "_"``, i.e.
    exactly ``str.isalnum()``; the Unicode demotion table the Rust side carries
    compensates for Rust's *broader* ``char::is_alphanumeric``, so the Python
    oracle states CPython's own rule directly.
    """
    return ch == "_" or ch.isalnum()


def _has_outer_word_boundaries(text: str, start: int, end: int) -> bool:
    before = text[start - 1] if start > 0 else ""
    after = text[end] if end < len(text) else ""
    return (not before or not _is_word(before)) and (not after or not _is_word(after))


def _identity_fold(text: str) -> str:
    return text


def _ascii_lower(text: str) -> str:
    """ASCII-only folding: the canonical form of ``case_insensitive=True``
    with the default ``case_fold="ascii"``."""
    return "".join(ch.lower() if ch.isascii() else ch for ch in text)


def _boundary_reference_find(
    patterns: list[str], text: str, fold: Callable[[str], str]
) -> list[tuple[int, int, int]]:
    """Brute-force leftmost-longest restricted to outer word boundaries.

    At each position the longest folded candidate that also satisfies
    ``(?<!\\w)...(?!\\w)`` on the *raw* scalars wins, and the scan then resumes
    past it; a boundary-invalid candidate consumes nothing, so a valid shorter
    one at the same or a later position is still reachable. ``fold`` is
    scalar-for-scalar, so a folded index is a raw index and the boundary test
    can read ``text`` itself.
    """
    folded_text = fold(text)
    assert len(folded_text) == len(text), "the oracle's fold must be scalar-for-scalar"
    folded_patterns = [fold(pattern) for pattern in patterns]
    first_index: dict[str, int] = {}
    for index, pattern in enumerate(folded_patterns):
        first_index.setdefault(pattern, index)
    out: list[tuple[int, int, int]] = []
    pos = 0
    while pos < len(folded_text):
        best: tuple[int, int] | None = None
        for pattern in folded_patterns:
            if not pattern or not folded_text.startswith(pattern, pos):
                continue
            end = pos + len(pattern)
            if not _has_outer_word_boundaries(text, pos, end):
                continue
            if best is None or len(pattern) > best[0]:
                best = (len(pattern), first_index[pattern])
        if best is None:
            pos += 1
        else:
            out.append((pos, pos + best[0], best[1]))
            pos += best[0]
    return out


def _splice_boundary_spans(
    text: str,
    matches: list[tuple[int, int, int]],
    values: list[str],
    mask: str | None = None,
) -> str:
    """The test-side splice of a match list: gaps verbatim, each span replaced
    by its pattern's value — or, with ``mask``, by the pinned mask rule — so
    every replace spelling's answer can be re-derived from the oracle's spans."""
    out: list[str] = []
    last = 0
    for start, end, pattern in matches:
        out.append(text[last:start])
        value = values[pattern]
        if mask is None:
            out.append(value)
        else:
            span = end - start
            kept = value[:span]
            out.append(kept + mask * (span - len(kept)))
        last = end
    out.append(text[last:])
    return "".join(out)


class TestWordBoundaries:
    def test_a_boundary_invalid_longer_candidate_never_shadows_a_shorter_one(self) -> None:
        """The reason the option cannot be a post-scan filter: "budget
        workshop" is the longer candidate at 0, is boundary-invalid (followed
        by "er"), and must not hide "budget"."""
        patterns = ["budget", "budget workshop"]
        cp = CompiledPatterns(patterns, word_boundaries=True)
        assert cp.find("budget workshopper") == [(0, 6, 0)]
        assert cp.count("budget workshopper") == 1
        assert cp.find("budget workshopper budget") == [(0, 6, 0), (19, 25, 0)]
        # The phrase is a match when it really is a whole phrase.
        assert cp.find("a budget workshop here") == [(2, 17, 1)]
        # Shadowing across different starts: a leftmost-longest scan would
        # have consumed "abc d"'s span and lost the valid "def" inside it.
        cp = CompiledPatterns(["abc d", "def"], word_boundaries=True)
        assert cp.find("abc def") == [(4, 7, 1)]
        assert CompiledPatterns(["abc d", "def"]).find("abc def") == [(0, 5, 0)]

    def test_non_word_literals_bound_their_own_outer_edges(self) -> None:
        """``C++``, ``.env``, and ``@admin`` do not start or end with a word
        scalar, so the outer rule alone decides their superstrings."""
        cp = CompiledPatterns(["C++"], word_boundaries=True)
        assert cp.find("use C++ here") == [(4, 7, 0)]
        assert cp.find("C++17 and C#") == []
        assert cp.find("C++") == [(0, 3, 0)]

        cp = CompiledPatterns([".env"], word_boundaries=True)
        assert cp.find("read .env now") == [(5, 9, 0)]
        # A non-word scalar may follow: `(?!\w)`, not `(?![^\s])`.
        assert cp.find("foo.env and .env.bak") == [(12, 16, 0)]

        cp = CompiledPatterns(["@admin"], word_boundaries=True)
        assert cp.find("@admin here") == [(0, 6, 0)]
        assert cp.find("ping @administrator") == []

    def test_same_end_candidates_and_nested_overlaps(self) -> None:
        """Both ``-b`` (0..2) and ``b`` (1..2) end at 2 and are
        boundary-valid, since ``-`` is not a word scalar: leftmost-longest
        takes the longer, earlier span whatever the list order. Nested keys
        inside an emitted match are dropped, not re-reported."""
        assert CompiledPatterns(["b", "-b"], word_boundaries=True).find("-b") == [(0, 2, 1)]
        assert CompiledPatterns(["-b", "b"], word_boundaries=True).find("-b") == [(0, 2, 0)]
        cp = CompiledPatterns(["foo bar", "bar", "foo"], word_boundaries=True)
        assert cp.find("foo bar foo bar") == [(0, 7, 0), (8, 15, 0)]
        assert cp.find("foo bar foo") == [(0, 7, 0), (8, 11, 2)]
        # Canonical deduplication keeps reporting the first list index.
        cp = CompiledPatterns(["Cat", "cat"], case_insensitive=True, word_boundaries=True)
        assert cp.find("CAT cat") == [(0, 3, 0), (4, 7, 0)]

    def test_nested_ascii_candidates_match_the_oracle_exhaustively(self) -> None:
        """Every pair of short word/punctuation patterns over every small
        haystack exercises the sweep's horizon drains, same-end candidates,
        and cursor overlap drops systematically rather than by random draw."""
        pattern_pool = ["a", "ab", "b", "-a", "-"]
        pattern_lists: list[list[str]] = [[]]
        for size in (1, 2):
            pattern_lists.extend(
                list(combo) for combo in itertools.product(pattern_pool, repeat=size)
            )
        texts = [
            "".join(combo)
            for length in range(7)
            for combo in itertools.product("ab-", repeat=length)
        ]
        for patterns in pattern_lists:
            cp = CompiledPatterns(patterns, word_boundaries=True)
            for text in texts:
                expected = _boundary_reference_find(patterns, text, _identity_fold)
                context = f"patterns {patterns!r} over {text!r}"
                assert cp.find(text) == expected, context
                assert cp.count(text) == len(expected), context
                assert list(cp.find_iter(text)) == expected, context

    def test_boundaries_compose_with_both_folding_modes(self) -> None:
        cp = CompiledPatterns(["Cat"], case_insensitive=True, word_boundaries=True)
        assert cp.find("the CAT sat") == [(4, 7, 0)]
        assert cp.find("CATALOGUE") == []

        cp = CompiledPatterns(
            ["İstanbul"], case_insensitive=True, case_fold="unicode", word_boundaries=True
        )
        assert cp.find("İSTANBUL ok") == [(0, 8, 0)]
        assert cp.find("İSTANBULU ok") == []
        # A growing fold (`Ⱥ` is 2 raw bytes, 3 folded) still reports raw
        # character offsets at the edge.
        cp = CompiledPatterns(
            ["Ⱥ"], case_insensitive=True, case_fold="unicode", word_boundaries=True
        )
        assert cp.find("x Ⱥ y") == [(2, 3, 0)]
        assert cp.find("xȺy") == []

    @pytest.mark.parametrize(
        ("raw", "folded"),
        [("ı", "i"), ("K", "k"), ("Ⱦ", "ⱦ")],
        ids=["dotless-i-shrinks", "kelvin-shrinks", "t-with-stroke-grows"],
    )
    def test_dotless_i_kelvin_and_t_stroke_keep_raw_boundary_spans(
        self, raw: str, folded: str
    ) -> None:
        """These shrinking and growing folds compose with boundaries:
        folded matching still splices the raw span, and adjacent word scalars
        reject both the raw and folded spellings."""
        text = f"{raw} {folded} x{raw}y x{folded}y"
        cp = CompiledPatterns(
            [folded], case_insensitive=True, case_fold="unicode", word_boundaries=True
        )
        expected = [(0, len(raw), 0), (len(raw) + 1, len(raw) + 1 + len(folded), 0)]

        assert cp.find(text) == expected
        assert cp.count(text) == 2
        assert list(cp.find_iter(text)) == expected
        assert cp.replace_many(text, {folded: ""}) == f"  x{raw}y x{folded}y"
        assert cp.replace_many_masked(text, {folded: ""}, mask="#") == (
            f"{'#' * len(raw)} {'#' * len(folded)} x{raw}y x{folded}y"
        )

    def test_boundaries_read_the_raw_text_not_the_folded_copy(self) -> None:
        """U+0345 is not ``\\w`` but its simple fold is ``ι``, which is.
        Evaluating the outer rule on the folded haystack would reject both
        rows; the raw reading accepts them."""
        assert not _is_word("\u0345")
        assert _is_word(_simple_fold("\u0345"))
        cp = CompiledPatterns(
            ["b"], case_insensitive=True, case_fold="unicode", word_boundaries=True
        )
        assert cp.find("\u0345b") == [(1, 2, 0)]
        cp = CompiledPatterns(
            ["a"], case_insensitive=True, case_fold="unicode", word_boundaries=True
        )
        assert cp.find("a\u0345") == [(0, 1, 0)]
        # Inside a word the same scalar still suppresses nothing it should not.
        assert cp.find("aa\u0345") == []

    def test_count_replace_and_masked_agree_with_find(self) -> None:
        """The single-pattern replace must bypass the ``str::match_indices``
        shortcut (an exact whole-text byte scan, which would also replace the
        "cat" inside "concatenate"), and the masked spelling must count the raw
        span's characters."""
        cp = CompiledPatterns(["cat"], word_boundaries=True)
        assert cp.replace_many("concatenate cat", {"cat": "X"}) == "concatenate X"
        assert cp.replace_many_masked("concatenate cat", {"cat": "X"}) == "concatenate X**"

        patterns = ["budget", "budget workshop"]
        text = "budget workshopper budget workshop"
        cp = CompiledPatterns(patterns, word_boundaries=True)
        replacements = {"budget": "B", "budget workshop": "BW"}
        found = cp.find(text)
        assert cp.count(text) == len(found)
        assert cp.replace_many(text, replacements) == _splice_boundary_spans(
            text, found, [replacements[pattern] for pattern in patterns]
        )
        masked = cp.replace_many_masked(text, replacements)
        assert masked == _splice_boundary_spans(
            text, found, [replacements[pattern] for pattern in patterns], mask="*"
        )
        assert len(masked) == len(text)

        # A folded scalar stays one masked slot.
        cp = CompiledPatterns(
            ["İ"], case_insensitive=True, case_fold="unicode", word_boundaries=True
        )
        assert cp.replace_many_masked("a İ b", {"İ": ""}, "#") == "a # b"

    def test_repr_flags_come_last_in_fixed_order(self) -> None:
        """Every option combination renders its active flags in the fixed
        order ``case_insensitive``, ``case_fold``, ``word_boundaries``."""
        assert repr(CompiledPatterns(["a"], word_boundaries=True)) == (
            "CompiledPatterns(1 patterns, word_boundaries=True)"
        )
        assert repr(CompiledPatterns(["a"], case_insensitive=True, word_boundaries=True)) == (
            "CompiledPatterns(1 patterns, case_insensitive=True, word_boundaries=True)"
        )
        assert (
            repr(
                CompiledPatterns(
                    ["a"],
                    case_insensitive=True,
                    case_fold="unicode",
                    word_boundaries=True,
                )
            )
            == "CompiledPatterns(1 patterns, case_insensitive=True, "
            "case_fold='unicode', word_boundaries=True)"
        )

    def test_the_empty_pattern_list_short_circuits_with_boundaries(self) -> None:
        cp = CompiledPatterns([], word_boundaries=True)
        text = "anything at all"
        assert cp.find(text) == []
        assert cp.count(text) == 0
        assert cp.contains(text) is False
        assert cp.find_overlapping(text) == []
        assert list(cp.find_iter(text)) == []
        assert cp.replace_many(text, {}) is text
        assert cp.replace_many_masked(text, {}) is text

    def test_the_deterministic_boundary_sweep_matches_the_oracle(self) -> None:
        """A fixed pseudo-random sweep over the boundary alphabet, crossed with
        pattern lists drawn from each text's own scalars: find, count, the
        iterator, and all replace spellings against the brute-force oracle in
        all three folding modes."""
        _run_boundary_sweep(_identity_fold)
        _run_boundary_sweep(_ascii_lower, case_insensitive=True)
        _run_boundary_sweep(_simple_fold, case_insensitive=True, case_fold="unicode")


def _run_boundary_sweep(
    fold: Callable[[str], str],
    *,
    case_insensitive: bool = False,
    case_fold: KeyCaseFold = "ascii",
) -> None:
    """One folding mode's deterministic sweep: `fold` is both the mode's
    canonical form (what the engine compares through) and what the oracle
    folds with, so the replacement keys below are the engine's own canonical
    patterns."""
    state = 0x1234_5678_9ABC_DEF1

    def next_value() -> int:
        nonlocal state
        state = (state * 6364136223846793005 + 1442695040888963407) & ((1 << 64) - 1)
        return state >> 33

    for case in range(120):
        length = case % 18
        text = "".join(
            _BOUNDARY_ALPHABET[next_value() % len(_BOUNDARY_ALPHABET)] for _ in range(length)
        )
        patterns: list[str] = []
        for _ in range(3 if text else 0):
            start = next_value() % len(text)
            size = 1 + next_value() % min(len(text) - start, 3)
            patterns.append(text[start : start + size])
        context = f"case {case}: patterns {patterns!r} over {text!r}"
        cp = CompiledPatterns(
            patterns, word_boundaries=True, case_insensitive=case_insensitive, case_fold=case_fold
        )
        expected = _boundary_reference_find(patterns, text, fold)
        assert cp.find(text) == expected, context
        assert cp.count(text) == len(expected), context
        assert list(cp.find_iter(text)) == expected, context
        assert cp.find_overlapping(text) == _folded_reference_find_overlapping(
            patterns, text, fold, word_boundaries=True
        ), context
        assert cp.contains(text) == bool(expected), context

        # One replacement key per canonical pattern (a collision-free map),
        # values alternating in length so both mask branches fire.
        replacements: dict[str, str] = {}
        for index, pattern in enumerate(patterns):
            replacements.setdefault(fold(pattern), "X" if index % 2 == 0 else "yz")
        values = [replacements[fold(pattern)] for pattern in patterns]
        assert cp.replace_many(text, replacements) == _splice_boundary_spans(
            text, expected, values
        ), context
        assert cp.replace_all(text, "[X]") == _splice_boundary_spans(
            text, expected, ["[X]"] * len(patterns)
        ), context
        masked = cp.replace_many_masked(text, replacements)
        assert masked == _splice_boundary_spans(text, expected, values, mask="*"), context
        assert len(masked) == len(text), context


@given(
    st.text(alphabet=_BOUNDARY_ALPHABET, max_size=18),
    st.lists(st.text(alphabet=_BOUNDARY_ALPHABET, min_size=1, max_size=3), max_size=3),
)
@settings(max_examples=300)
def test_word_boundary_matching_matches_the_oracle(
    text: str, patterns: list[str]
) -> None:
    """The differential property: across an alphabet that mixes word scalars,
    punctuation, spaces, an astral scalar, and U+0345, every boundary-mode
    spelling agrees with the independent raw-boundary oracle — under plain
    matching and under Unicode simple folding, where raw and folded boundary
    classes can disagree."""
    cp = CompiledPatterns(patterns, word_boundaries=True)
    expected = _boundary_reference_find(patterns, text, _identity_fold)
    assert cp.find(text) == expected
    assert cp.count(text) == len(expected)
    assert list(cp.find_iter(text)) == expected

    folded = CompiledPatterns(
        patterns, case_insensitive=True, case_fold="unicode", word_boundaries=True
    )
    folded_expected = _boundary_reference_find(patterns, text, _simple_fold)
    assert folded.find(text) == folded_expected
    assert folded.count(text) == len(folded_expected)


@given(_substring_patterns_and_text())
@settings(max_examples=300)
def test_word_boundaries_over_arbitrary_unicode_match_the_oracle(
    patterns_text: tuple[list[str], str],
) -> None:
    """Substring-biased patterns over arbitrary Unicode verify that raw
    boundary classification and character offsets hold outside the curated
    boundary alphabet, including digits, marks, and less common scripts."""
    patterns, text = patterns_text
    cp = CompiledPatterns(patterns, word_boundaries=True)
    expected = _boundary_reference_find(patterns, text, _identity_fold)

    assert cp.find(text) == expected
    assert cp.count(text) == len(expected)
    assert list(cp.find_iter(text)) == expected


# --- Membership and overlapping matches ----------------------------------------------
#
# `contains` is the membership question and `find_overlapping` the every-occurrence
# scan (`find` reports only the non-overlapping leftmost-longest subset). Neither has
# a free-function twin, so the oracle below is an independent every-occurrence
# reference in folded character space: it enumerates each position against each
# canonical (folded) pattern, restricted to the raw outer word boundaries when the
# option is on, and sorts `(start, end, pattern_index)`.


def _folded_reference_find_overlapping(
    patterns: list[str],
    text: str,
    fold: Callable[[str], str],
    *,
    word_boundaries: bool = False,
) -> list[tuple[int, int, int]]:
    """Every occurrence of every canonical (folded) pattern, deduplicated to the
    first original index and sorted ``(start, end, pattern_index)``.

    ``fold`` is scalar-for-scalar, so a folded index is a raw index and the
    boundary rule can read ``text`` itself.
    """
    folded_text = fold(text)
    assert len(folded_text) == len(text), "the oracle's fold must be scalar-for-scalar"
    first_index: dict[str, int] = {}
    for index, pattern in enumerate(patterns):
        first_index.setdefault(fold(pattern), index)
    out: list[tuple[int, int, int]] = []
    for start in range(len(folded_text)):
        for pattern, index in first_index.items():
            end = start + len(pattern)
            if not folded_text.startswith(pattern, start):
                continue
            if word_boundaries and not _has_outer_word_boundaries(text, start, end):
                continue
            out.append((start, end, index))
    out.sort()
    return out


class TestMembership:
    def test_contains_is_the_membership_question_across_options(self) -> None:
        """``contains(t) == bool(find(t)) == (count(t) > 0) ==
        bool(find_overlapping(t))`` on every option combination, over a battery
        that includes an overlap-only hit, a boundary-only rejection, both fold
        directions, an empty text, and the empty pattern list."""
        cases: list[tuple[list[str], str]] = [
            (["abc", "abcd"], "abcd"),
            (["aa"], "aaa"),
            (["a"], "bbb"),
            (["Cat"], "a concatenate"),
            (["İ"], "İSTANBUL"),
            (["Ⱥ"], "xȺy"),
            (["budget", "budget workshop"], "budget workshopper"),
            (["C++"], "C++17"),
            (["a"], ""),
            ([], "anything"),
        ]
        for options in _OPTION_COMBINATIONS:
            for patterns, text in cases:
                cp = CompiledPatterns(patterns, **options)
                context = f"options {options!r}, patterns {patterns!r} over {text!r}"
                contains = cp.contains(text)
                assert type(contains) is bool, context
                assert contains == bool(cp.find(text)), context
                assert contains == (cp.count(text) > 0), context
                assert contains == bool(cp.find_overlapping(text)), context


class TestOverlappingMatches:
    def test_every_occurrence_is_reported_in_canonical_order(self) -> None:
        """The overlap the leftmost-longest scan necessarily hides, the
        nested and same-start candidates, the dedup rule, and character
        offsets over multibyte text."""
        cp = CompiledPatterns(["aa"])
        assert cp.find("aaa") == [(0, 2, 0)]
        assert cp.find_overlapping("aaa") == [(0, 2, 0), (1, 3, 0)]

        assert CompiledPatterns(["b", "ab", "a"]).find_overlapping("ab") == [
            (0, 1, 2),
            (0, 2, 1),
            (1, 2, 0),
        ]
        # Starts and ends both overlap: sorted by (start, end, pattern).
        assert CompiledPatterns(["aba", "ba", "a"]).find_overlapping("ababa") == [
            (0, 1, 2),
            (0, 3, 0),
            (1, 3, 1),
            (2, 3, 2),
            (2, 5, 0),
            (3, 5, 1),
            (4, 5, 2),
        ]

        # Duplicates and case-equivalent spellings are one canonical pattern,
        # reported once per occurrence under the first list index.
        assert CompiledPatterns(["abc", "abc"]).find_overlapping("abcabc") == [
            (0, 3, 0),
            (3, 6, 0),
        ]
        assert CompiledPatterns(["Cat", "cat"], case_insensitive=True).find_overlapping(
            "CAT cat"
        ) == [(0, 3, 0), (4, 7, 0)]

        # Character offsets, not byte offsets, for multibyte and astral spans.
        assert CompiledPatterns(["é", "東京", "🦀"]).find_overlapping("é東京🦀") == [
            (0, 1, 0),
            (1, 3, 1),
            (3, 4, 2),
        ]

        # No match, empty text, and every `find` span appearing here unchanged.
        assert cp.find_overlapping("") == []
        assert cp.find_overlapping("bbb") == []
        patterns = ["ab", "bab", "b"]
        cp = CompiledPatterns(patterns)
        found = cp.find("abab")
        overlapping = cp.find_overlapping("abab")
        assert overlapping == [(0, 2, 0), (1, 2, 2), (1, 4, 1), (2, 4, 0), (3, 4, 2)]
        assert all(span in overlapping for span in found)

    def test_offsets_survive_both_fold_directions(self) -> None:
        """A shrinking fold (``İ`` 2 bytes -> 1) and a growing fold (``Ⱥ``
        2 -> 3) still report raw character offsets for every occurrence."""
        cp = CompiledPatterns(["İ"], case_insensitive=True, case_fold="unicode")
        assert cp.find_overlapping("İİ") == [(0, 1, 0), (1, 2, 0)]
        cp = CompiledPatterns(["Ⱥ"], case_insensitive=True, case_fold="unicode")
        assert cp.find_overlapping("xȺȺy") == [(1, 2, 0), (2, 3, 0)]
        cp = CompiledPatterns(["Ⱥİ"], case_insensitive=True, case_fold="unicode")
        assert cp.find_overlapping("aȺİȺİb") == [(1, 3, 0), (3, 5, 0)]

    def test_boundary_mode_reports_every_boundary_valid_occurrence(self) -> None:
        """``find`` resolves the phrase as one leftmost-longest match; the
        overlapping scan reports both boundary-valid candidates at that start,
        and neither reports the boundary-invalid superstring."""
        cp = CompiledPatterns(["budget", "budget workshop"], word_boundaries=True)
        assert cp.find("budget workshop") == [(0, 15, 1)]
        assert cp.find_overlapping("budget workshop") == [(0, 6, 0), (0, 15, 1)]
        assert cp.find_overlapping("budget workshopper") == [(0, 6, 0)]
        assert cp.contains("budget workshopper")
        assert not cp.contains("budgetworkshopper")

    def test_overlapping_matches_over_the_tiny_alphabet_match_the_oracle(self) -> None:
        """The exhaustive sweep: every pattern list of size 0-2 over
        ``{"a", "ab", "b"}`` crossed with every text over ``{"a", "b"}`` up to
        length 4. Overlaps, duplicates, and nested candidates are the whole
        point of the scan, and this space enumerates them completely."""
        pattern_pool = ["a", "ab", "b"]
        pattern_lists: list[list[str]] = [[]]
        for size in (1, 2):
            pattern_lists.extend(
                list(combo) for combo in itertools.product(pattern_pool, repeat=size)
            )
        texts = [
            "".join(combo)
            for length in range(5)
            for combo in itertools.product("ab", repeat=length)
        ]
        for patterns in pattern_lists:
            cp = CompiledPatterns(patterns)
            for text in texts:
                assert cp.find_overlapping(text) == _folded_reference_find_overlapping(
                    patterns, text, _identity_fold
                ), f"patterns {patterns!r} over {text!r}"

    def test_large_vocabularies_match_the_oracle_under_every_option(self) -> None:
        """Cross the 100-pattern construction boundary with nested matches,
        both fold directions, and a boundary-invalid occurrence. The small
        vocabulary oracles cannot reach this automaton representation."""
        patterns = ["a", "aa", "aaa", "ab", "b", "İ", "Ⱥ", "ⱥi"] + [
            f"unused{index:03d}" for index in range(100)
        ]
        text = "Aaa ab İ Ⱥİ xȺy"
        modes: tuple[tuple[_PatternOptions, Callable[[str], str]], ...] = (
            ({}, _identity_fold),
            ({"case_insensitive": True}, _ascii_lower),
            ({"case_insensitive": True, "case_fold": "unicode"}, _simple_fold),
            ({"word_boundaries": True}, _identity_fold),
            ({"case_insensitive": True, "word_boundaries": True}, _ascii_lower),
            (
                {
                    "case_insensitive": True,
                    "case_fold": "unicode",
                    "word_boundaries": True,
                },
                _simple_fold,
            ),
        )
        for options, fold in modes:
            cp = CompiledPatterns(patterns, **options)
            bounded = options.get("word_boundaries", False)
            expected = (
                _boundary_reference_find(patterns, text, fold)
                if bounded
                else _folded_reference_find(patterns, text, fold)
            )
            overlapping = _folded_reference_find_overlapping(
                patterns, text, fold, word_boundaries=bounded
            )
            context = f"options {options!r}"

            assert cp.find(text) == expected, context
            assert list(cp.find_iter(text)) == expected, context
            assert cp.count(text) == len(expected), context
            assert cp.contains(text) == bool(expected), context
            assert cp.find_overlapping(text) == overlapping, context

            replacements: dict[str, str] = {}
            for index, pattern in enumerate(patterns):
                replacements.setdefault(fold(pattern), "X" if index % 2 == 0 else "yz")
            values = [replacements[fold(pattern)] for pattern in patterns]
            assert cp.replace_many(text, replacements) == _splice_boundary_spans(
                text, expected, values
            ), context
            assert cp.replace_all(text, "[X]") == _splice_boundary_spans(
                text, expected, ["[X]"] * len(patterns)
            ), context
            masked = cp.replace_many_masked(text, replacements)
            assert masked == _splice_boundary_spans(
                text, expected, values, mask="*"
            ), context
            assert len(masked) == len(text), context


class TestBoundedOverlapScan:
    """``find_overlapping(..., max_matches=N)``: the unbounded answer while it
    holds at most ``N`` occurrences, and a fail-closed ``ValueError`` with
    ``.kind == "match_limit_exceeded"`` as soon as one more exists, so a caller
    names the largest list it will accept instead of discovering it."""

    def test_none_is_the_unbounded_answer(self) -> None:
        cp = CompiledPatterns(["aa"])
        assert cp.find_overlapping("aaa") == [(0, 2, 0), (1, 3, 0)]
        assert cp.find_overlapping("aaa", max_matches=None) == cp.find_overlapping("aaa")

    def test_the_budget_is_exact_on_both_sides(self) -> None:
        """``k`` occurrences answer at ``max_matches=k`` with the unbounded
        list verbatim, and one more occurrence refuses at ``max_matches=k``,
        for ``k = 0, 1, 2, 100``."""
        cp = CompiledPatterns(["aa"])
        for k in (0, 1, 2, 100):
            text = "a" * (k + 1)  # k overlapping occurrences of "aa"
            unbounded = cp.find_overlapping(text)
            assert len(unbounded) == k
            assert cp.find_overlapping(text, max_matches=k) == unbounded, f"k={k}"

            over = "a" * (k + 2)  # k + 1 occurrences
            assert len(cp.find_overlapping(over)) == k + 1, f"k={k}"
            with pytest.raises(ValueError) as raised:
                cp.find_overlapping(over, max_matches=k)
            assert type(raised.value) is ValueError, f"k={k}"
            assert raised.value.kind == "match_limit_exceeded", f"k={k}"
            assert str(raised.value) == f"max_matches exceeded: more than {k} matches"

    def test_zero_fails_closed_on_the_first_occurrence(self) -> None:
        """``max_matches=0`` asserts that no occurrence exists: empty and
        non-matching inputs (including the empty pattern list) answer ``[]``,
        and the first valid occurrence refuses."""
        cp = CompiledPatterns(["aa"])
        assert cp.find_overlapping("", max_matches=0) == []
        assert cp.find_overlapping("a", max_matches=0) == []
        assert cp.find_overlapping("bbb", max_matches=0) == []
        assert CompiledPatterns([]).find_overlapping("aaa", max_matches=0) == []
        with pytest.raises(ValueError) as raised:
            cp.find_overlapping("aa", max_matches=0)
        assert raised.value.kind == "match_limit_exceeded"
        assert str(raised.value) == "max_matches exceeded: more than 0 matches"

    def test_nested_overlaps_enforce_the_exact_budget(self) -> None:
        """The amplification shape: 100 nested patterns over 1,000 characters
        are 95,050 occurrences. A budget below the count refuses (including
        one below by a single occurrence), and the exact budget answers the
        whole list rather than truncating it."""
        patterns = ["a" * size for size in range(1, 101)]
        text = "a" * 1_000
        cp = CompiledPatterns(patterns)
        unbounded = cp.find_overlapping(text)
        assert len(unbounded) == 95_050
        for budget in (16, 95_049):
            with pytest.raises(ValueError) as raised:
                cp.find_overlapping(text, max_matches=budget)
            assert raised.value.kind == "match_limit_exceeded"
            assert str(raised.value) == f"max_matches exceeded: more than {budget} matches"
        assert cp.find_overlapping(text, max_matches=95_050) == unbounded

    def test_a_two_hundred_pattern_vocabulary_refuses_cleanly(self) -> None:
        """The document-scale refusal: 200 nested patterns over 100,000
        characters would report nearly twenty million occurrences; a budget of
        50 refuses after the 51st instead of materializing them."""
        cp = CompiledPatterns(["a" * size for size in range(1, 201)])
        with pytest.raises(ValueError) as raised:
            cp.find_overlapping("a" * 100_000, max_matches=50)
        assert raised.value.kind == "match_limit_exceeded"
        assert str(raised.value) == "max_matches exceeded: more than 50 matches"

    def test_the_budget_counts_only_reportable_occurrences(self) -> None:
        """Boundary-invalid candidates are filtered before the count, and the
        fold modes do not change which occurrences exist."""
        bounded = CompiledPatterns(["budget", "budget workshop"], word_boundaries=True)
        assert bounded.find_overlapping("budget workshopper", max_matches=1) == [(0, 6, 0)]
        with pytest.raises(ValueError) as raised:
            bounded.find_overlapping("budget workshop", max_matches=1)
        assert raised.value.kind == "match_limit_exceeded"
        assert bounded.find_overlapping("budget workshop", max_matches=2) == [
            (0, 6, 0),
            (0, 15, 1),
        ]

        folded = CompiledPatterns(["Ⱥ", "İ"], case_insensitive=True, case_fold="unicode")
        text = "aȺİȺİb"
        expected = folded.find_overlapping(text)
        assert folded.find_overlapping(text, max_matches=len(expected)) == expected
        with pytest.raises(ValueError) as raised:
            folded.find_overlapping(text, max_matches=len(expected) - 1)
        assert raised.value.kind == "match_limit_exceeded"

    def test_the_budget_counts_canonical_occurrences_once(self) -> None:
        """Duplicates and case-equivalent spellings are one canonical pattern,
        so each occurrence costs one slot, and astral spans still count in
        character offsets."""
        duplicated = CompiledPatterns(["abc", "abc"])
        assert duplicated.find_overlapping("abcabc", max_matches=2) == [
            (0, 3, 0),
            (3, 6, 0),
        ]
        with pytest.raises(ValueError) as raised:
            duplicated.find_overlapping("abcabc", max_matches=1)
        assert raised.value.kind == "match_limit_exceeded"

        astral = CompiledPatterns(["é", "東京", "🦀"])
        assert astral.find_overlapping("é東京🦀", max_matches=3) == [
            (0, 1, 0),
            (1, 3, 1),
            (3, 4, 2),
        ]
        with pytest.raises(ValueError) as raised:
            astral.find_overlapping("é東京🦀", max_matches=2)
        assert raised.value.kind == "match_limit_exceeded"


@given(
    st.text(alphabet=_FOLD_ALPHABET, max_size=12),
    st.lists(st.text(alphabet=_FOLD_ALPHABET, min_size=1, max_size=3), max_size=3),
)
@settings(max_examples=200)
def test_overlapping_matches_match_the_every_occurrence_oracle(
    text: str, patterns: list[str]
) -> None:
    """The overlapping differential over an alphabet whose simple folds shrink,
    grow, and mix: the compiled every-occurrence answer against the oracle,
    with membership and ``find`` agreeing."""
    cp = CompiledPatterns(patterns, case_insensitive=True, case_fold="unicode")
    expected = _folded_reference_find_overlapping(patterns, text, _simple_fold)
    assert cp.find_overlapping(text) == expected
    assert all(span in expected for span in cp.find(text))
    assert cp.contains(text) == bool(expected)


@given(
    st.text(alphabet=_FOLD_ALPHABET, max_size=12),
    st.lists(st.text(alphabet=_FOLD_ALPHABET, min_size=1, max_size=3), max_size=3),
)
@settings(max_examples=200)
def test_bounded_overlapping_matches_the_oracle_at_the_exact_bound(
    text: str, patterns: list[str]
) -> None:
    """The budget's differential: at the exact occurrence count the answer is
    the oracle's, and one below refuses rather than shortening the list."""
    cp = CompiledPatterns(patterns, case_insensitive=True, case_fold="unicode")
    expected = _folded_reference_find_overlapping(patterns, text, _simple_fold)
    assert cp.find_overlapping(text, max_matches=len(expected)) == expected
    if expected:
        with pytest.raises(ValueError) as raised:
            cp.find_overlapping(text, max_matches=len(expected) - 1)
        assert raised.value.kind == "match_limit_exceeded"


@given(_substring_patterns_and_text())
@settings(max_examples=300)
def test_overlapping_matches_over_arbitrary_unicode_match_the_oracle(
    patterns_text: tuple[list[str], str],
) -> None:
    """The every-occurrence scan outside the curated alphabets: substring-biased
    patterns over hypothesis's full text strategy (astral scalars, combining
    marks, any script), where the byte→char conversion has the most room to go
    wrong, plain and under ``word_boundaries``."""
    patterns, text = patterns_text
    cp = CompiledPatterns(patterns)
    expected = _folded_reference_find_overlapping(patterns, text, _identity_fold)
    assert cp.find_overlapping(text) == expected
    assert cp.contains(text) == bool(expected)

    bounded = CompiledPatterns(patterns, word_boundaries=True)
    bounded_expected = _folded_reference_find_overlapping(
        patterns, text, _identity_fold, word_boundaries=True
    )
    assert bounded.find_overlapping(text) == bounded_expected
    assert bounded.contains(text) == bool(bounded_expected)


@given(
    st.text(alphabet=_BOUNDARY_ALPHABET, max_size=12),
    st.lists(st.text(alphabet=_BOUNDARY_ALPHABET, min_size=1, max_size=3), max_size=3),
)
@settings(max_examples=200)
def test_boundary_overlaps_match_the_raw_boundary_oracle(
    text: str, patterns: list[str]
) -> None:
    """The same differential under ``word_boundaries=True``, plain and
    Unicode-folded: the raw boundary rule decides which occurrences exist, and
    the folded scan reports the raw character spans."""
    bounded = CompiledPatterns(patterns, word_boundaries=True)
    expected = _folded_reference_find_overlapping(
        patterns, text, _identity_fold, word_boundaries=True
    )
    assert bounded.find_overlapping(text) == expected
    assert bounded.contains(text) == bool(expected)

    folded = CompiledPatterns(
        patterns, case_insensitive=True, case_fold="unicode", word_boundaries=True
    )
    folded_expected = _folded_reference_find_overlapping(
        patterns, text, _simple_fold, word_boundaries=True
    )
    assert folded.find_overlapping(text) == folded_expected
    assert folded.contains(text) == bool(folded_expected)


# --- The amortization wall cell -------------------------------------------------------
#
# The story being pinned: a fixed large vocabulary over a document-scale
# corpus, where the free spellings' per-call automaton build is a fixed
# cost re-paid N times and the compiled fixture pays it once. Min-of-8
# (the suite's shared methodology), ambient load included on assertion
# failure, asserted with a generous margin (the measured ratio sits far
# below the ceiling, so only a real per-call build regression or a lost
# shared scan can blow through it).


def _ambient_load_note() -> str:
    if hasattr(os, "getloadavg"):
        load = tuple(round(x, 2) for x in os.getloadavg())
        return f", ambient load {load}"
    return ""


def _fixed_vocabulary(size: int) -> list[str]:
    """A deterministic fixed vocabulary of ``size`` unique patterns: the
    dense 17-word set (real matches over the prose corpus) plus filler
    entries built as prose words with a unique base-26 suffix (the
    benches/diff.rs dictionary trick: three letters cover 26^3 > 10,000,
    so every entry is unique by construction, no dedup pass, the same
    bytes on every run)."""
    fillers = size - len(SEARCH_DENSE_PATTERNS)
    words: list[str] = []
    for word in prose(64 * 1024).split():
        if word not in words:
            words.append(word)
    out = list(SEARCH_DENSE_PATTERNS)
    for i in range(fillers):
        suffix = "".join(chr(ord("a") + d) for d in (i // 676, (i // 26) % 26, i % 26))
        out.append(words[i % len(words)] + suffix)
    return out


# The amortization cell's shape: a fixed 10,000-pattern vocabulary (large
# enough that the free spellings' per-call automaton build is the dominant
# share of a free call, the h5 shape) over a 256 KiB document corpus (a
# large real document), N=25 calls. The measured numbers and the load at
# measurement time live in the two tests' docstrings.
_AMORTIZATION_VOCAB_SIZE = 10_000
_AMORTIZATION_TEXT_BYTES = 256 * 1024
_AMORTIZATION_CALLS = 25


@pytest.mark.timing
def test_compiled_amortizes_the_build_over_a_fixed_vocabulary() -> None:
    """Construction + N calls vs N free calls, the amortization story:
    over a 256 KiB document corpus with a fixed 10,000-pattern vocabulary,
    N=25 ``find`` calls. Measured on the dev box (WSL2, 28 logical cores,
    CPython 3.12; ambient load 2.2 at measurement): free total 178.7 ms
    min-of-8 after warm-up (25 automaton builds + 25 scans + 25
    match-marshalling passes; the build is the dominant share, ~4 ms of
    each ~7 ms call), compiled total (construction included) 86.2 ms,
    ratio 0.48. The 0.75 ceiling is the generous margin (~1.5x headroom
    over the measured ratio): only a real regression, a per-call rebuild
    sneaking back into the compiled route (ratio ~1.0) or the free route
    losing its shared scan, can blow through it.

    Timing lane + 8-draw min (was 3, unmarked): the fleet-oversubscription
    precedent (tests/test_grounding_performance.py) — a min-of-3 at these
    millisecond walls can miss every quiet window on a loaded runner and
    the measured ratio dips into the ceiling's headroom; the wider draw
    spans several scheduler eras, and the lane keeps the load-sensitive
    draws off the fast matrix legs. The ceiling is unchanged."""
    text = prose(_AMORTIZATION_TEXT_BYTES)
    patterns = _fixed_vocabulary(_AMORTIZATION_VOCAB_SIZE)

    def free_run() -> None:
        for _ in range(_AMORTIZATION_CALLS):
            find_patterns(patterns, text)

    def compiled_run() -> None:
        cp = CompiledPatterns(patterns)
        for _ in range(_AMORTIZATION_CALLS):
            cp.find(text)

    free_ms = _min_wall_ms(free_run, samples=8)
    compiled_ms = _min_wall_ms(compiled_run, samples=8)
    assert compiled_ms < free_ms * 0.75, (
        f"amortization regression: construction + {_AMORTIZATION_CALLS} compiled "
        f"calls took {compiled_ms:.1f}ms against {_AMORTIZATION_CALLS} free calls' "
        f"{free_ms:.1f}ms (measured ratio 0.48, ceiling 0.75{_ambient_load_note()}); "
        "the compiled route is rebuilding per call or the scans diverged"
    )


@pytest.mark.timing
def test_compiled_amortizes_the_build_on_the_replace_side() -> None:
    """The same story, replace side (the h5 canonical consumer: a fixed
    rewrite table over a document pipeline): the same 10,000-pattern
    vocabulary as a ``dict[str, str]`` rewrite table over the same 256 KiB
    corpus, N=25 ``replace_many`` calls. Measured on the dev box
    (same environment, ambient load 2.2): free total 127.7 ms min-of-8
    (25 dict walks and 25 automaton rebuilds), compiled total
    (construction + 25 dict walks + 25 validations + 25 scans) 42.6 ms,
    ratio 0.33. Same generous 0.75 ceiling (~2.3x headroom).

    Timing lane + 8-draw min (was 3, unmarked): the find-side cell's
    rationale, verbatim — the fleet-oversubscription precedent
    (tests/test_grounding_performance.py), the ceiling unchanged."""
    text = prose(_AMORTIZATION_TEXT_BYTES)
    vocabulary = _fixed_vocabulary(_AMORTIZATION_VOCAB_SIZE)
    replacements = {pattern: pattern.upper() for pattern in vocabulary}

    def free_run() -> None:
        for _ in range(_AMORTIZATION_CALLS):
            replace_many(text, replacements)

    def compiled_run() -> None:
        cp = CompiledPatterns(list(replacements))
        for _ in range(_AMORTIZATION_CALLS):
            cp.replace_many(text, replacements)

    free_ms = _min_wall_ms(free_run, samples=8)
    compiled_ms = _min_wall_ms(compiled_run, samples=8)
    assert compiled_ms < free_ms * 0.75, (
        f"amortization regression (replace): construction + "
        f"{_AMORTIZATION_CALLS} compiled calls took {compiled_ms:.1f}ms against "
        f"{_AMORTIZATION_CALLS} free calls' {free_ms:.1f}ms (measured ratio "
        f"0.33, ceiling 0.75{_ambient_load_note()})"
    )

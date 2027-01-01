"""Unicode simple case folding in the key matcher.

Pinned by observable output: folded unicode case equivalents, folding
across every match mode, folding applied to exact keys without
segmentation, folding before separator recognition, width changes mapped
through the camel pass, raw camel boundaries kept, simple (not full)
folding, ``case_fold`` validation, agreement with CPython's
``re.IGNORECASE``, and the redactor's budgets and error kinds.
"""

from __future__ import annotations

import re
import unicodedata

import pytest

import tors

# --- Unicode simple case folding -------------------------------------------

# The documented fold pairs: Unicode 17.0.0 simple case folding
# (`CaseFolding.txt` statuses `C` and `S`) plus the `U+0130`/`U+0131` to `i`
# tailoring CPython's `re.IGNORECASE` applies. Each row is a registered key and
# a query key that matches it under `case_fold="unicode"` and not under the
# default `"ascii"`.
UNICODE_CASE_FOLD_PAIRS = [
    ("latin-long-s", "passwd", "x.pa\u017fswd"),
    ("kelvin-sign", "api_key", "x.api_\u212aey"),
    ("dotted-capital-i", "admin", "adm\u0130n"),
    ("dotless-i", "admin", "adm\u0131n"),
    ("cyrillic", "\u043f\u0430\u0440\u043e\u043b\u044c", "x.\u041f\u0410\u0420\u041e\u041b\u042c"),
    (
        "greek-final-sigma",
        "\u03ba\u03c9\u03b4\u03b9\u03ba\u03bf\u03c2",
        "x.\u039a\u03a9\u0394\u0399\u039a\u039f\u03a3",
    ),
    ("latin-extended", "caf\u00e9", "x.CAF\u00c9"),
]


@pytest.mark.parametrize(
    ("entry", "key"),
    [case[1:] for case in UNICODE_CASE_FOLD_PAIRS],
    ids=[case[0] for case in UNICODE_CASE_FOLD_PAIRS],
)
def test_key_matcher_folds_unicode_case_equivalents(entry: str, key: str) -> None:
    unicode_fold = tors.CompiledKeyMatcher([entry], case_fold="unicode")
    assert unicode_fold.matching_key(key) == entry
    assert unicode_fold.is_sensitive(key) is True
    # The default alphabet stays ASCII-only: a Unicode case equivalent is a
    # different key there.
    assert tors.CompiledKeyMatcher([entry]).matching_key(key) is None


@pytest.mark.parametrize("match_mode", ["exact", "segment", "substring"])
def test_key_matcher_unicode_fold_covers_every_match_mode(match_mode: str) -> None:
    matcher = tors.CompiledKeyMatcher(["passwd"], match_mode=match_mode, case_fold="unicode")
    key = {
        "exact": "pa\u017fswd",
        "segment": "x.pa\u017fswd",
        "substring": "zpa\u017fswdz",
    }[match_mode]
    assert matcher.matching_key(key) == "passwd"


def test_key_matcher_unicode_fold_applies_to_exact_keys_without_segmentation() -> None:
    matcher = tors.CompiledKeyMatcher(["other"], exact_keys=["api_\u212aey"], case_fold="unicode")
    assert matcher.matching_key("API_KEY") == "api_\u212aey"
    # `exact_keys` stay whole-key literals: neither camel-split nor
    # separator-canonicalized, whatever the fold alphabet.
    assert matcher.matching_key("x.api_key") is None
    literal = tors.CompiledKeyMatcher(["other"], exact_keys=["api_key"], case_fold="unicode")
    assert literal.matching_key("api-\u212aey") is None


def test_key_matcher_folds_before_recognizing_separators() -> None:
    """Separator bytes are recognized in folded coordinates, so a Unicode
    case equivalent of a separator letter separates segments."""
    matcher = tors.CompiledKeyMatcher(
        ["a_b"], separators="k_", separator_equivalence=True, case_fold="unicode"
    )
    for key in ["a_b", "aKb", "akb", "a\u212ab"]:
        assert matcher.matching_key(key) == "a_b", key
    # `k` is a letter under the default separators, so the folded `k` there
    # never separates.
    assert (
        tors.CompiledKeyMatcher(
            ["api_key"], separator_equivalence=True, case_fold="unicode"
        ).matching_key("api\u212aey")
        is None
    )


@pytest.mark.parametrize(
    ("source", "folded"),
    [
        ("\u023a", "\u2c65"),
        ("\u023e", "\u2c66"),
        ("\u212a", "k"),
        ("\u017f", "s"),
        ("\u0130", "i"),
        ("\u0131", "i"),
        ("\u1e9e", "\u00df"),
        ("\u03a9", "\u03c9"),
    ],
    ids=["grow-a", "grow-t", "kelvin", "long-s", "dotted-i", "dotless-i", "sharp-s", "omega"],
)
def test_key_matcher_unicode_fold_maps_width_changes_through_camel_pass(
    source: str, folded: str
) -> None:
    """A folded scalar inside a camel-span keeps the raw match coordinates."""
    matcher = tors.CompiledKeyMatcher(
        [f"a{folded}b_key"],
        split_camel_case=True,
        separator_equivalence=True,
        case_fold="unicode",
    )
    assert matcher.matching_key(f"xA{source}bKey") == f"a{folded}b_key"


def test_key_matcher_unicode_fold_keeps_raw_camel_boundaries() -> None:
    """Camel-case boundaries are the raw ASCII transitions, detected before
    folding: a folded non-ASCII letter is not a boundary."""
    split = tors.CompiledKeyMatcher(["passwd"], split_camel_case=True, case_fold="unicode")
    assert split.matching_key("xPa\u017fswdKey") == "passwd"
    composed = tors.CompiledKeyMatcher(
        ["api_key"], split_camel_case=True, separator_equivalence=True, case_fold="unicode"
    )
    assert composed.matching_key("xApiKey") == "api_key"
    # `\u212a` folds to `k` but is not a raw ASCII boundary, so `api_key`
    # cannot match across it while the single-word key still can.
    assert composed.matching_key("xApi\u212aey") is None
    single_word = tors.CompiledKeyMatcher(["apikey"], split_camel_case=True, case_fold="unicode")
    assert single_word.matching_key("xApi\u212aey") == "apikey"
    # With no punctuation separators, the raw camel boundary is still enough
    # to reach a Unicode-folded registration through the ASCII fast path.
    camel_only = tors.CompiledKeyMatcher(
        ["pa\u017fswd"], separators="", split_camel_case=True, case_fold="unicode"
    )
    assert camel_only.matching_key("xPasswdKey") == "pa\u017fswd"
    assert camel_only.matching_key("xPa\u017fswdKey") == "pa\u017fswd"


def test_key_matcher_unicode_fold_is_simple_not_full() -> None:
    # A 1:1 scalar fold: `ß`/`ẞ` are a case pair, but `ß` is not `ss` and
    # `ﬁ` is not `fi` (no full folding, no NFKC).
    sharp_s = tors.CompiledKeyMatcher(["\u00df"], case_fold="unicode")
    assert sharp_s.matching_key("\u1e9e") == "\u00df"
    assert (
        tors.CompiledKeyMatcher(["ss"], match_mode="substring", case_fold="unicode").matching_key(
            "pa\u00dfwd"
        )
        is None
    )
    assert (
        tors.CompiledKeyMatcher(["fi"], match_mode="substring", case_fold="unicode").matching_key(
            "\ufb01"
        )
        is None
    )


def test_key_matcher_validates_case_fold() -> None:
    assert tors.CompiledKeyMatcher(["api"], case_fold="ascii").is_sensitive("API") is True

    with pytest.raises(ValueError, match="case_fold") as unknown:
        tors.CompiledKeyMatcher(["api"], case_fold="full")  # type: ignore[arg-type]
    assert getattr(unknown.value, "kind", None) == "refused"
    assert "'ascii'" in str(unknown.value)
    assert "'unicode'" in str(unknown.value)

    with pytest.raises(ValueError, match="case_fold") as sensitive:
        tors.CompiledKeyMatcher(["api"], case_insensitive=False, case_fold="unicode")
    assert getattr(sensitive.value, "kind", None) == "refused"
    # Naming the default spelling explicitly is legal and keeps the requested
    # sensitivity.
    assert (
        tors.CompiledKeyMatcher(["Api"], case_insensitive=False, case_fold="ascii").is_sensitive(
            "api"
        )
        is False
    )

    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher(["api"], case_fold=None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        tors.CompiledKeyMatcher(["api"], case_fold=1)  # type: ignore[arg-type]


def test_key_matcher_unicode_fold_matches_cpython_re_ignorecase() -> None:
    """The fold contract is "CPython's `re.IGNORECASE` equivalence classes",
    so the engine is diffed against the running interpreter's own regex
    engine instead of a restated table.

    The candidate universe is every scalar the interpreter's own case
    mappings move in either direction (`ı` is a fixed point of `str.lower`
    and still matches `i` through `str.upper`), grouped by shared lowercase
    and uppercase spellings and cross-checked against `re` one class at a
    time: a single `re.findall` over the whole universe string derives each
    class in one C-level scan, and the derived class must be exactly the
    grouping. `İ` is the one spelling no case method reports (`re` folds it
    to plain `i` where its full lowercase is `i` followed by `U+0307`), so it
    is united explicitly. One matcher then registers every class
    representative, and `matching_key` must answer that representative for
    every member: both directions at once (a missed relation answers `None`,
    a merged pair answers another class's representative).

    The reference table is UCD 17.0.0, so the diff runs over the
    interpreter's own repertoire and the table's newer mappings are pinned
    below: a 16.0.0 interpreter cannot see them, and a 17.0.0 one must agree.
    """
    universe = [
        char
        for codepoint, char in enumerate(map(chr, range(0x110000)))
        if not (0xD800 <= codepoint <= 0xDFFF)
        and (char.lower() != char or char.upper() != char)
    ]
    assert universe, "the interpreter reports no cased scalars at all"

    parent: dict[str, str] = {}

    def find(node: str) -> str:
        while parent[node] != node:
            node = parent[node]
        return node

    def unite(left: str, right: str) -> None:
        parent.setdefault(left, left)
        parent.setdefault(right, right)
        left, right = find(left), find(right)
        if left != right:
            parent[left] = right

    for char in universe:
        parent[char] = char
    for char in universe:
        unite(char, char.lower())
        unite(char, char.upper())
    unite("\u0130", "i")
    grouping: dict[str, list[str]] = {}
    for char in universe:
        grouping.setdefault(find(char), []).append(char)

    text = "".join(universe)
    group_of: dict[str, str] = {}
    representatives: list[str] = []
    for members in grouping.values():
        representative = members[0]
        derived = set(re.findall(re.escape(representative), text, re.IGNORECASE))
        assert derived == set(members), (
            representative,
            sorted(derived - set(members)),
            sorted(set(members) - derived),
        )
        representatives.append(representative)
        for char in members:
            group_of[char] = representative

    matcher = tors.CompiledKeyMatcher(
        representatives, match_mode="exact", case_fold="unicode"
    )
    # The other modes exercise the same folded automaton with different
    # boundary checks. NUL and dots cannot belong to a cased class, so their
    # framing cannot introduce a second candidate.
    substring_matcher = tors.CompiledKeyMatcher(
        representatives, match_mode="substring", case_fold="unicode"
    )
    segment_matcher = tors.CompiledKeyMatcher(
        representatives, match_mode="segment", separators=".", case_fold="unicode"
    )
    # `exact_keys` has its own folded-spelling binary search, rather than
    # using the automaton above. Diff that path over the same classes too.
    exact_matcher = tors.CompiledKeyMatcher(
        [], exact_keys=representatives, match_mode="exact", case_fold="unicode"
    )
    for char in universe:
        expected = group_of[char]
        matched = matcher.matching_key(char)
        assert matched == expected, (char, matched, expected)
        substring_matched = substring_matcher.matching_key(f"\0{char}\0")
        assert substring_matched == expected, (char, substring_matched, expected)
        segment_matched = segment_matcher.matching_key(f".{char}.")
        assert segment_matched == expected, (char, segment_matched, expected)
        exact_matched = exact_matcher.matching_key(char)
        assert exact_matched == expected, (char, exact_matched, expected)

    # This representative UCD 17.0.0 pair is after the UCD 16.0.0 that
    # CPython 3.14 carries, so the interpreter cannot see it there (both
    # scalars are unassigned) while the engine must.
    ucd_17_upper, ucd_17_lower = "\U00016ea0", "\U00016ebb"
    ucd_17 = tors.CompiledKeyMatcher([ucd_17_lower], match_mode="exact", case_fold="unicode")
    assert ucd_17.matching_key(ucd_17_upper) == ucd_17_lower
    interpreter_ucd = tuple(int(part) for part in unicodedata.unidata_version.split("."))
    if interpreter_ucd >= (17,):
        assert unicodedata.category(ucd_17_upper) != "Cn"
        assert ucd_17_upper.lower() == ucd_17_lower
    else:
        assert unicodedata.category(ucd_17_upper) == "Cn"

    # UCD 18.0.0's `U+1DF40` -> `U+1DF41` is not in the table yet.
    ucd_18 = tors.CompiledKeyMatcher(["\U0001df41"], match_mode="exact", case_fold="unicode")
    assert ucd_18.matching_key("\U0001df40") is None

def test_redactor_budgets_and_error_kinds() -> None:
    with pytest.raises(ValueError, match="max_spans") as exc_neg:
        tors.CompiledRedactor([], max_spans=-1)
    assert getattr(exc_neg.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="priority") as exc_prio:
        tors.CompiledRedactor(
            [
                {
                    "kind": "prefix",
                    "name": "p",
                    "prefixes": ["sk-"],
                    "min_tail": 4,
                    "priority": 2**100,
                }
            ]
        )
    assert "must be an int, not int" not in str(exc_prio.value)
    assert getattr(exc_prio.value, "kind", None) == "refused"

    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "p", "prefixes": ["sk-"], "min_tail": 4}],
        max_spans=0,
    )
    with pytest.raises(ValueError, match="max_spans") as exc_spans:
        redactor.scrub("sk-aaaa")
    assert getattr(exc_spans.value, "kind", None) == "span_limit_exceeded"

    with pytest.raises(ValueError, match="max_chars") as exc_neg_chars:
        redactor.scrub_folded("sk-aaaa", max_chars=-1)
    assert getattr(exc_neg_chars.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="max_chars") as exc_huge_chars:
        redactor.scrub_folded("sk-aaaa", max_chars=2**100)
    assert getattr(exc_huge_chars.value, "kind", None) == "refused"

    rule_free = tors.CompiledRedactor([])
    assert rule_free.scrub_folded("sk-aaaa", max_chars=2**32 - 1) == "sk-aaaa"
    with pytest.raises(ValueError) as exc_ceiling_chars:
        rule_free.scrub_folded("sk-aaaa", max_chars=2**32)
    assert "max_chars must be an integer in 0..=4294967295" in str(exc_ceiling_chars.value)
    assert getattr(exc_ceiling_chars.value, "kind", None) == "refused"

    with pytest.raises(ValueError, match="max_chars") as exc_char_limit:
        redactor.scrub_folded("sk-aaaa", max_chars=2)
    assert getattr(exc_char_limit.value, "kind", None) == "char_limit_exceeded"



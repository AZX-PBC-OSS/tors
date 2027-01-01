"""The literals rule: a whole set of exact spellings in one automaton.

Pinned by observable output: longest-start-first suppression of nested
literals, allowlist and validator interaction with rejected longer spellings,
independent allow-prefix folding, fail-closed union of partial overlaps,
agreement with a naive overlapping reference matcher, boundary and ASCII
case folding, label replacement and staging, and detection through an
evasion fold.
"""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

import tors

# --- the literals rule -----------------------------------------------------


def test_literals_rule_matches_a_runtime_set_of_strings() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["alpha-secret", "beta-secret"])]
    )
    text = "x alpha-secret y beta-secret z"
    assert redactor.scrub(text) == "x *** y *** z"
    spans = [
        {"start": 2, "end": 14, "rule": "known", "label": "known"},
        {"start": 17, "end": 28, "rule": "known", "label": "known"},
    ]
    assert redactor.find_spans(text) == spans
    assert redactor.scrub_report(text) == {
        "text": "x *** y *** z",
        "counts": {"known": 2},
        "spans": spans,
    }
    assert redactor.contains(text) is True
    assert redactor.contains("nothing here") is False
    # A literal set is one rule, not one rule per spelling, so a set well past
    # MAX_RULES still compiles and shares one automaton.
    wide = tors.CompiledRedactor(
        [tors.Rule.literals("known", [f"customer-{index}" for index in range(400)])]
    )
    assert wide.scrub("customer-399 customer-0") == "*** ***"


def test_literals_present_each_start_longest_first() -> None:
    """A literal nested inside a longer one is suppressed, not reported beside
    it: each start is drained longest first, so the contained spelling never
    becomes its own span."""
    redactor = tors.CompiledRedactor([tors.Rule.literals("known", ["foo", "foo_bar"])])
    assert redactor.find_spans("foo_bar", resolve_overlaps=False) == [
        {"start": 0, "end": 7, "rule": "known", "label": "known"}
    ]
    assert redactor.scrub("foo_bar foo") == "*** ***"


def test_a_rejected_longer_literal_does_not_hide_a_shorter_one() -> None:
    allowed = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["foo", "foo_bar"], allow_exact=["foo_bar"])]
    )
    assert allowed.scrub("foo_bar") == "***_bar"
    assert allowed.contains("foo_bar") is True
    suffix_allowed = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["foo_bar", "bar"], allow_exact=["foo_bar"])]
    )
    assert suffix_allowed.scrub("foo_bar") == "foo_***"
    assert suffix_allowed.contains("foo_bar") is True
    validated = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["AB12", "ABCD"], validator="has_digit")]
    )
    assert validated.scrub("ABCD AB12") == "ABCD ***"
    assert validated.contains("ABCD AB12") is True
    assert validated.contains("ABCD") is False


def test_literals_allow_prefixes_fold_independently_of_matching() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.literals(
                "known",
                ["PublicSecret", "other"],
                case_insensitive=True,
                allow_prefixes=["public"],
                allow_case_insensitive=True,
            )
        ]
    )
    assert redactor.scrub("publicsecret other") == "publicsecret ***"
    assert redactor.contains("publicsecret") is False


def test_literals_partial_overlaps_union_into_one_fail_closed_span() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["foo_bar", "bar_baz"])]
    )
    assert redactor.scrub("foo_bar_baz") == "***"
    assert redactor.find_spans("foo_bar_baz") == [
        {"start": 0, "end": 11, "rule": "known", "label": "known"}
    ]


@given(
    literals=st.lists(
        st.sampled_from(["a", "aa", "aaa", "ab", "aba", "ba", "bab", "b", "_"]),
        min_size=1,
        max_size=5,
        unique=True,
    ),
    text=st.text(alphabet=st.sampled_from(["a", "b", "_"]), max_size=12),
)
@settings(max_examples=200, deadline=None)
def test_literals_match_a_naive_overlapping_reference(
    literals: list[str], text: str
) -> None:
    candidates: list[tuple[int, int]] = []
    for literal in literals:
        start = text.find(literal)
        while start >= 0:
            candidates.append((start, start + len(literal)))
            start = text.find(literal, start + 1)

    survivors: list[tuple[int, int]] = []
    covered = 0
    for start, end in sorted(candidates, key=lambda span: (span[0], -span[1])):
        if end > covered:
            survivors.append((start, end))
            covered = end

    resolved: list[tuple[int, int]] = []
    for start, end in survivors:
        if resolved and start < resolved[-1][1]:
            resolved[-1] = (resolved[-1][0], max(resolved[-1][1], end))
        else:
            resolved.append((start, end))
    expected = text
    for start, end in reversed(resolved):
        expected = expected[:start] + "***" + expected[end:]

    redactor = tors.CompiledRedactor([tors.Rule.literals("known", literals)])
    assert redactor.find_spans(text, resolve_overlaps=False) == [
        {"start": start, "end": end, "rule": "known", "label": "known"}
        for start, end in survivors
    ]
    assert redactor.scrub(text) == expected
    assert redactor.contains(text) is bool(survivors)


def test_literals_boundaries_and_ascii_case_folding() -> None:
    token = tors.CompiledRedactor(
        [
            tors.Rule.literals(
                "known", ["secret"], left_boundary="token", right_boundary="token"
            )
        ]
    )
    assert token.scrub("secret secretive xsecret secret-suffix") == (
        "*** secretive xsecret secret-suffix"
    )
    excluded = tors.CompiledRedactor(
        [
            tors.Rule.literals(
                "known", ["42"], left_boundary={"exclude": {"chars": "0123456789x"}}
            )
        ]
    )
    assert excluded.scrub("142 42 x42") == "142 *** x42"
    nested_boundary = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["foo", "foo-bar"], right_boundary="word")]
    )
    assert nested_boundary.scrub("foo-barx") == "***-barx"
    folded = tors.CompiledRedactor(
        [tors.Rule.literals("known", ["TeSt", "vÉ"], case_insensitive=True)]
    )
    assert folded.scrub("test TEST vé VÉ") == "*** *** vé ***"


def test_literals_rule_honours_label_replacement_and_staging() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.literals(
                "known",
                ["alpha-secret"],
                label="known secret",
                replace=tors.Replace.literal("[known]"),
            )
        ]
    )
    assert redactor.scrub("alpha-secret") == "[known]"
    assert redactor.scrub_report("alpha-secret") == {
        "text": "[known]",
        "counts": {"known": 1},
        "spans": [{"start": 0, "end": 12, "rule": "known", "label": "known secret"}],
    }
    # A staged literal rule scans the previous stage's output like any rule.
    staged = tors.CompiledRedactor(
        [
            tors.Rule.kv("kv", ["password"], replace="<token>"),
            tors.Rule.literals("known", ["<token>"], replace="[known]", stage=1),
        ]
    )
    assert staged.scrub("password=x") == "password=[known]"


def test_literals_are_detected_through_an_evasion_fold() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.literals("known", ["alphasecret"])])
    text = "alpha\u200bsecret"
    assert redactor.scrub(text) == text
    assert redactor.scrub_folded(text, mode="ascii_printable") == "***"
    assert redactor.contains_folded(text, mode="ascii_printable") is True
    assert redactor.find_spans_folded(text, mode="ascii_printable") == [
        {"start": 0, "end": 12, "rule": "known", "label": "known"}
    ]

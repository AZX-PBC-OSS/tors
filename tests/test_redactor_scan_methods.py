"""The scan methods: ``scrub``, ``contains``, ``matched_labels``,
``find_spans``, and their folded twins.

Pinned by observable output: object identity when nothing fires or a
replacement reproduces the input, the fire predicate, sorted and
deduplicated matched labels that fail closed and ignore the span budget,
codepoint spans in both resolution modes, report agreement with ``scrub``
counting only winners, merged first-fire ordering, input-coordinate spans
across rules and stages, replacement provenance that never reports an empty
span, rejected matches never hiding a valid overlap, folded lanes revealing
NFKC, invisible, renderless, and Turkish evasions while sharing the fold
argument contract, folded monotonicity when folding drops token boundaries,
fire/scrub/labels agreement in every fold mode, allowlists outranking a
nested valid card, fullstop resolution, capture validation with
lane-isolated memoization, quoted-frame preservation, and ``find_spans_folded``
reporting exactly the spans ``scrub_folded`` replaces, defaulting to the
``nfkc_invisible`` mode.
"""

from __future__ import annotations

from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors
from redactor_support import _FOLD_MODES

# --- the scan methods ------------------------------------------------------


def test_scrub_returns_the_identical_object_when_nothing_fires() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    text = "nothing sensitive"
    assert redactor.scrub(text) is text
    assert redactor.scrub("sk-abc12345") == "***"


def test_scrub_returns_the_identical_object_when_a_replacement_reproduces_the_input() -> None:
    text = "sk-abcd"
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, replace=text)]
    )

    assert redactor.contains(text) is True
    assert redactor.find_spans(text)
    assert redactor.scrub(text) is text


def test_contains_answers_the_fire_predicate() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    assert redactor.contains("x sk-abc12345 y") is True
    assert redactor.contains("x y") is False


def test_matched_labels_classifies_what_fired_sorted_and_deduplicated() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix("z_last", ["ZED"], min_tail=1, label="credential"),
            tors.Rule.prefix("a_first", ["ALPHA"], min_tail=1, label="credential"),
            tors.Rule.kv("password", ["password"], label="credential"),
            tors.Rule.builtin("jwt", "log:jwt_tokens", label="token"),
        ]
    )
    # Two rules share one label, so the classification names that kind once.
    assert redactor.matched_labels("ALPHAa ZEDb") == ["credential"]
    assert redactor.matched_labels("x y") == []
    # A label classifies where `counts` accounts per rule name.
    assert redactor.scrub_report("account=ALPHAa")["counts"] == {"a_first": 1}
    # The label set is the labels `find_spans` reports without overlap
    # resolution, so a resolved winner cannot hide a rule that matched.
    overlap = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "abc",
                "label": "outer",
                "segments": [{"kind": "literal", "value": "abcdefghij"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
            {
                "kind": "segment",
                "name": "bcd",
                "label": "inner",
                "segments": [{"kind": "literal", "value": "fghijklmno"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    assert overlap.matched_labels("abcdefghijklmno") == ["inner", "outer"]
    assert len(overlap.find_spans("abcdefghijklmno")) == 1


def test_matched_labels_fails_closed_and_ignores_the_span_budget() -> None:
    rules = [tors.Rule.prefix("sk", ["sk-"], min_tail=4)]
    # No span is materialized, so `max_spans` cannot bound the classification.
    unbounded = tors.CompiledRedactor(rules, max_spans=0)
    assert unbounded.matched_labels("sk-abc12345 sk-def67890") == ["sk"]
    assert unbounded.matched_labels_folded("sk-abc12345 sk-def67890") == ["sk"]
    with pytest.raises(ValueError) as over_budget:
        unbounded.scrub("sk-abc12345 sk-def67890")
    assert getattr(over_budget.value, "kind", None) == "span_limit_exceeded"
    # Under the redact policy `contains` answers True; a classification that
    # never examined the text must not look clean, so it raises.
    policy = tors.CompiledRedactor(
        rules,
        max_input_chars=4,
        on_limit_exceeded="redact",
        overflow_replacement="[too long]",
    )
    assert policy.contains("sk-abc12345") is True
    with pytest.raises(ValueError) as raised:
        policy.matched_labels("sk-abc12345")
    assert getattr(raised.value, "kind", None) == "input_limit_exceeded"
    with pytest.raises(ValueError) as folded:
        policy.matched_labels_folded("sk-abc12345")
    assert getattr(folded.value, "kind", None) == "input_limit_exceeded"
    # The fold's own output cap is also fail-closed under the redact policy.
    fold_policy = tors.CompiledRedactor(
        rules, on_limit_exceeded="redact", overflow_replacement="[too long]"
    )
    with pytest.raises(ValueError) as fold_cap:
        fold_policy.matched_labels_folded("sk-abc12345", max_chars=4)
    assert getattr(fold_cap.value, "kind", None) == "char_limit_exceeded"
    # An incoherent option is an argument refusal, not an overflow answer.
    with pytest.raises(ValueError) as invalid_fold:
        policy.matched_labels_folded(
            "sk-abc12345", mode="ascii_printable", fold_fullstop=True
        )
    assert getattr(invalid_fold.value, "kind", None) == "refused"


def test_matched_labels_folded_classifies_both_lanes() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix("cennan", ["w-"], min_tail=32, tail_charset="token_dot"),
            tors.Rule.literals("token", ["raw-token"]),
        ]
    )
    evasion = "w-\u200b" + "a" * 32
    assert redactor.matched_labels(evasion) == []
    assert redactor.matched_labels_folded(evasion, mode="ascii_printable") == ["cennan"]
    mixed = f"raw-token {evasion}"
    assert redactor.matched_labels_folded(mixed, mode="ascii_printable") == [
        "cennan",
        "token",
    ]
    for text in [evasion, mixed, "nothing", ""]:
        labels = redactor.matched_labels_folded(text, mode="ascii_printable")
        assert bool(labels) is redactor.contains_folded(text, mode="ascii_printable")
    # An incoherent fold option refuses rather than answering an empty set.
    with pytest.raises(ValueError, match="fold_fullstop"):
        redactor.matched_labels_folded("x", mode="ascii_printable", fold_fullstop=True)
    # A rule-free classification still folds far enough to enforce its cap.
    empty = tors.CompiledRedactor([])
    assert empty.matched_labels_folded("abc", max_chars=3) == []
    with pytest.raises(ValueError) as empty_cap:
        empty.matched_labels_folded("abc", max_chars=2)
    assert getattr(empty_cap.value, "kind", None) == "char_limit_exceeded"


@pytest.mark.parametrize(
    "builder",
    [
        lambda label: tors.Rule.builtin("b", "secret:aws_access_key", label=label),
        lambda label: tors.Rule.prefix("p", ["sk-"], min_tail=4, label=label),
        lambda label: tors.Rule.literals("l", ["alpha-secret"], label=label),
        lambda label: tors.Rule.segment(
            "s", [tors.Seg.literal("abcdefghij")], label=label
        ),
        lambda label: tors.Rule.context(
            "c", ["dob"], [tors.Seg.digits(8)], label=label
        ),
        lambda label: tors.Rule.kv("k", ["password"], label=label),
    ],
    ids=["builtin", "prefix", "literals", "segment", "context", "kv"],
)
@given(
    text=st.lists(
        st.sampled_from(
            [
                "abcdefghij",
                "alpha-secret",
                "sk-",
                "password=",
                "dob ",
                "12345678",
                "AKIAIOSFODNN7EXAMPLE",
                "a",
                "b",
                "-",
                "=",
                "&",
                " ",
                "9",
                "\u200b",
            ]
        ),
        max_size=8,
    ).map("".join)
)
@settings(max_examples=200, deadline=None)
def test_matched_labels_match_unresolved_spans_and_fire_predicates(
    builder: Any, text: str
) -> None:
    """Raw and folded classifications equal their unresolved span labels and
    are non-empty exactly when the corresponding fire predicate answers."""
    redactor = tors.CompiledRedactor([builder("kind")])
    labels = redactor.matched_labels(text)
    expected = sorted({span["label"] for span in redactor.find_spans(text, resolve_overlaps=False)})
    assert labels == expected
    assert bool(labels) is redactor.contains(text)

    # The generated zero-width spaces make this a mutated-fold lane as well as
    # an identity lane; ascii_printable drops them before detection.
    folded_labels = redactor.matched_labels_folded(text, mode="ascii_printable")
    folded_expected = sorted(
        {
            span["label"]
            for span in redactor.find_spans_folded(
                text, mode="ascii_printable", resolve_overlaps=False
            )
        }
    )
    assert folded_labels == folded_expected
    assert bool(folded_labels) is redactor.contains_folded(text, mode="ascii_printable")


def test_find_spans_reports_codepoints_and_both_resolution_modes() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "abc",
                "segments": [{"kind": "literal", "value": "abcdefghij"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
            {
                "kind": "segment",
                "name": "bcd",
                "segments": [{"kind": "literal", "value": "fghijklmno"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    assert redactor.find_spans("abcdefghijklmno") == [
        {"start": 0, "end": 15, "rule": "abc", "label": "abc"}
    ]
    raw = redactor.find_spans("abcdefghijklmno", resolve_overlaps=False)
    assert [(span["start"], span["end"], span["rule"]) for span in raw] == [
        (0, 10, "abc"),
        (5, 15, "bcd"),
    ]
    # Codepoint indices, not bytes.
    accented = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "acute",
                "segments": [{"kind": "literal", "value": "é"}],
                "left_boundary": "none",
                "right_boundary": "none",
            }
        ]
    )
    assert accented.find_spans("é!") == [{"start": 0, "end": 1, "rule": "acute", "label": "acute"}]


def test_kv_preserve_key_applies_to_every_replacement_but_drop() -> None:
    text = "?password=hunter2&x=1"
    # literal / template / token keep the key and delimiter...
    for replace in (
        {"mode": "literal", "value": "***"},
        {"mode": "template", "template": "<{rule}>"},
        {"mode": "token", "prefix": "pw"},
    ):
        redactor = tors.CompiledRedactor(
            [{"kind": "kv", "name": "password", "keys": ["password"], "replace": replace}]
        )
        assert redactor.scrub(text).startswith("?password=")
    # ...and a drop removes the pair whole.
    dropped = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "replace": {"mode": "drop"},
            }
        ]
    )
    assert dropped.scrub(text) == "?&x=1"


def test_escape_carveouts_admit_a_marker_behind_an_escape() -> None:
    text = "x%2Fsk-abc12345"
    plain = {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}
    assert tors.CompiledRedactor([plain]).scrub(text) == text
    carved = {**plain, "escape_carveouts": True}
    assert tors.CompiledRedactor([carved]).scrub(text) == "x%2F***"


def test_scrub_report_agrees_with_scrub_and_counts_only_winners() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "outer",
                "priority": 10,
                "segments": [{"kind": "literal", "value": "abcdefghij"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<A>"),
            },
            {
                "kind": "segment",
                "name": "inner",
                "segments": [{"kind": "literal", "value": "fghijklmno"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    report = redactor.scrub_report("abcdefghijklmno!")
    assert report["text"] == redactor.scrub("abcdefghijklmno!")
    assert report["text"] == "<A>!"
    assert report["counts"] == {"outer": 1}
    assert report["spans"] == [{"start": 0, "end": 15, "rule": "outer", "label": "outer"}]


def test_scrub_report_counts_merge_same_name_rules_in_first_fire_order() -> None:
    # Two rules share a name: the report keeps one count entry per name, where
    # that name first fired, and merges every rule's hits into it.
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "shared",
                "segments": [{"kind": "literal", "value": "aa"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
            {
                "kind": "segment",
                "name": "other",
                "segments": [{"kind": "literal", "value": "bb"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
            {
                "kind": "segment",
                "name": "shared",
                "segments": [{"kind": "literal", "value": "cc"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    report = redactor.scrub_report("cc bb aa aa")
    assert list(report["counts"].items()) == [("shared", 3), ("other", 1)]
    assert report["text"] == redactor.scrub("cc bb aa aa") == "*** *** *** ***"
    assert redactor.scrub_report("nothing")["counts"] == {}


def test_span_reports_are_ordered_by_input_start_across_rules_and_stages() -> None:
    late = {
        "kind": "segment",
        "name": "late",
        "segments": [{"kind": "literal", "value": "zz"}],
        "left_boundary": "none",
        "right_boundary": "none",
        "stage": 0,
    }
    early = {
        "kind": "segment",
        "name": "early",
        "segments": [{"kind": "literal", "value": "aa"}],
        "left_boundary": "none",
        "right_boundary": "none",
        "stage": 1,
    }
    redactor = tors.CompiledRedactor([late, early])

    expected = [
        {"start": 0, "end": 2, "rule": "early", "label": "early"},
        {"start": 4, "end": 6, "rule": "late", "label": "late"},
    ]
    assert redactor.find_spans("aa  zz") == expected
    assert redactor.scrub_report("aa  zz")["spans"] == expected

    raw = tors.CompiledRedactor([late, {**early, "stage": 0}]).find_spans(
        "aa  zz", resolve_overlaps=False
    )
    assert raw == expected


def test_a_rejected_segment_match_does_not_hide_a_valid_overlap() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "card",
                "segments": [
                    {"kind": "run", "charset": "digits", "min": 1, "capture": True},
                    {"kind": "literal", "value": "x"},
                ],
                "left_boundary": "none",
                "right_boundary": "none",
                "validator": "luhn",
            }
        ]
    )
    text = "1378282246310005x"
    # The 16-digit outer capture is Luhn-invalid, while the overlapping
    # 15-digit capture at byte 1 is valid. Filtering the outer candidate must
    # not spend its whole span and suppress the valid inner candidate.
    assert tors.scrub_pii(text[:-1], rules=["credit_card"]) == text[:-1]
    assert tors.scrub_pii(text[1:-1], rules=["credit_card"]).startswith("cc~")

    assert redactor.scrub(text) == "1***"


def test_a_rejected_kv_match_does_not_hide_a_valid_nested_match() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "card",
                ["password"],
                key_match="substring",
                anchors=[],
                quote_modes=["unquoted"],
                validator="luhn",
            )
        ]
    )
    text = "password=x:password=378282246310005"

    # The outer value is not a card. The nested pair's value is Luhn-valid
    # and must not be spent merely because it sits inside that outer value.
    assert redactor.scrub(text) == "password=x:password=***"
    assert redactor.contains(text)
    assert redactor.find_spans(text) == [
        {"start": 11, "end": 35, "rule": "card", "label": "card"}
    ]


def test_folded_rejected_segment_match_does_not_hide_a_valid_overlap() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "card",
                [
                    tors.Seg.run("digits", min=1, capture=True),
                    tors.Seg.literal("x"),
                ],
                left_boundary="none",
                right_boundary="none",
                validator="luhn",
            )
        ]
    )
    # NFKC folds only the terminator; both candidate captures remain ASCII
    # digits, so the direct scan is a control for the checksum verdicts.
    assert redactor.scrub("1378282246310005x") == "1***"

    assert redactor.scrub_folded("1378282246310005ｘ") == "1***"
    assert redactor.contains_folded("1378282246310005ｘ") is True


def test_scrub_report_spans_are_input_coordinates_across_stages() -> None:
    redactor = tors.CompiledRedactor(
        [
            {"kind": "builtin", "name": "userinfo", "builtin": "log:uri_userinfo", "stage": 0},
            {
                "kind": "segment",
                "name": "fs_path",
                "stage": 1,
                "segments": [
                    {"kind": "literal", "value": "/"},
                    {"kind": "delimited", "delim": "/", "charset": "path_seg"},
                ],
                "left_boundary": {"exclude": {"chars": ":/"}},
                "right_boundary": "none",
            },
        ]
    )
    text = "https://user:pass@host/var/app/file.py"
    assert redactor.scrub(text) == "https://user:***@host***"
    spans = redactor.scrub_report(text)["spans"]
    assert [(span["rule"], span["start"], span["end"]) for span in spans] == [
        ("userinfo", 13, 17),
        ("fs_path", 22, 38),
    ]


@pytest.mark.parametrize("text", ["abSECRETzz", "abSECRET"], ids=["interior", "at-eof"])
def test_report_span_ending_before_an_earlier_drop_excludes_the_dropped_bytes(text: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "drop_secret",
                "segments": [{"kind": "literal", "value": "SECRET"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.drop(),
                "stage": 0,
            },
            {
                "kind": "segment",
                "name": "prefix",
                "segments": [{"kind": "literal", "value": "ab"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("<x>"),
                "stage": 1,
            },
        ]
    )

    expected = [
        {"start": 0, "end": 2, "rule": "prefix", "label": "prefix"},
        {"start": 2, "end": 8, "rule": "drop_secret", "label": "drop_secret"},
    ]
    assert redactor.scrub_report(text)["spans"] == expected
    assert redactor.find_spans(text) == expected


def test_a_later_span_inside_an_earlier_replacement_keeps_its_source_span() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "outer",
                [tors.Seg.literal("abc")],
                left_boundary="none",
                right_boundary="none",
                replace="XYZ",
                stage=0,
            ),
            tors.Rule.segment(
                "inner",
                [tors.Seg.literal("Y")],
                left_boundary="none",
                right_boundary="none",
                stage=1,
            ),
        ]
    )

    assert redactor.scrub("abc") == "X***Z"
    expected = [
        {"start": 0, "end": 3, "rule": "outer", "label": "outer"},
        {"start": 0, "end": 3, "rule": "inner", "label": "inner"},
    ]
    assert redactor.find_spans("abc") == expected
    assert redactor.scrub_report("abc")["spans"] == expected


def test_a_later_span_ending_before_a_drop_does_not_absorb_it() -> None:
    def literal(name: str, value: str, replacement: str, stage: int) -> dict[str, object]:
        return {
            "kind": "segment",
            "name": name,
            "segments": [{"kind": "literal", "value": value}],
            "left_boundary": "none",
            "right_boundary": "none",
            "replace": replacement,
            "stage": stage,
        }

    redactor = tors.CompiledRedactor(
        [
            literal("drop_a", "a", "", 0),
            literal("replace_y", "y", "Y", 1),
            literal("replace_x", "x", "X", 2),
        ]
    )
    expected = [
        {"start": 0, "end": 1, "rule": "replace_x", "label": "replace_x"},
        {"start": 1, "end": 2, "rule": "drop_a", "label": "drop_a"},
        {"start": 2, "end": 3, "rule": "replace_y", "label": "replace_y"},
    ]

    assert redactor.scrub("xay") == "XY"
    assert redactor.find_spans("xay") == expected
    assert redactor.scrub_report("xay")["spans"] == expected

    # Adjacent replacements leave an EMPTY copied range between them. The
    # dropped `a`'s zero-width provenance must survive that range too.
    adjacent = tors.CompiledRedactor(
        [
            literal("drop_a", "a", "", 0),
            literal("keep_x", "x", "x", 1),
            literal("replace_y", "y", "Y", 1),
            literal("replace_x", "x", "X", 2),
        ]
    )
    adjacent_expected = [
        {"start": 0, "end": 1, "rule": "keep_x", "label": "keep_x"},
        {"start": 0, "end": 1, "rule": "replace_x", "label": "replace_x"},
        *expected[1:],
    ]
    assert adjacent.scrub("xay") == "XY"
    assert adjacent.find_spans("xay") == adjacent_expected
    assert adjacent.scrub_report("xay")["spans"] == adjacent_expected


def test_nested_replacement_provenance_never_reports_an_empty_span() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "grow",
                [tors.Seg.literal("a")],
                left_boundary="none",
                right_boundary="none",
                replace="aba",
                stage=0,
            ),
            tors.Rule.segment(
                "drop_a",
                [tors.Seg.literal("a")],
                left_boundary="none",
                right_boundary="none",
                replace=tors.Replace.drop(),
                stage=1,
            ),
            tors.Rule.segment(
                "drop_b",
                [tors.Seg.literal("b")],
                left_boundary="none",
                right_boundary="none",
                replace=tors.Replace.drop(),
                stage=2,
            ),
        ]
    )

    report = redactor.scrub_report("aa")
    assert report["text"] == ""
    assert report["spans"] == [
        {"start": 0, "end": 1, "rule": "grow", "label": "grow"},
        {"start": 0, "end": 1, "rule": "drop_a", "label": "drop_a"},
        {"start": 0, "end": 1, "rule": "drop_a", "label": "drop_a"},
        {"start": 0, "end": 1, "rule": "drop_b", "label": "drop_b"},
        {"start": 1, "end": 2, "rule": "grow", "label": "grow"},
        {"start": 1, "end": 2, "rule": "drop_a", "label": "drop_a"},
        {"start": 1, "end": 2, "rule": "drop_a", "label": "drop_a"},
        {"start": 1, "end": 2, "rule": "drop_b", "label": "drop_b"},
    ]
    assert all(span["start"] < span["end"] for span in report["spans"])


def test_scrub_folded_default_mode_folds_nfkc_onto_the_original() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    # Fullwidth `ｓｋ－` becomes `sk-` only after NFKC; the original span is
    # what gets redacted.
    assert redactor.scrub_folded("ｓｋ－abc12345") == "***"
    assert redactor.scrub_folded("nothing here") == "nothing here"


def test_scrub_folded_detects_through_invisibles_and_splices_the_original() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "cennan_pat",
                "prefixes": ["w-", "wa-"],
                "tail_charset": "token_dot",
                "min_tail": 32,
            },
            {
                "kind": "prefix",
                "name": "cennan_minted",
                "prefixes": ["cn-"],
                "tail_charset": "token_dot",
                "min_tail": 56,
            },
        ]
    )
    pat = "w-\u200b" + "a" * 32
    assert redactor.scrub_folded(pat, mode="ascii_printable") == "***"
    minted = "cn-123456\u2014789012." + "b" * 43
    assert redactor.scrub_folded(minted, mode="ascii_printable") == "***"
    # Nothing to fold (pure ASCII identity path) reuses the plain pipeline.
    assert redactor.scrub_folded("plain text", mode="ascii_printable") == "plain text"
    # A non-identity fold with no candidate also returns the original object.
    harmless = "nothing \u200bhere"
    assert redactor.scrub_folded(harmless, mode="ascii_printable") is harmless
    with pytest.raises(ValueError, match="mode"):
        redactor.scrub_folded("x", mode="nope")
    with pytest.raises(ValueError, match="fold_fullstop"):
        redactor.scrub_folded("x", mode="ascii_printable", fold_fullstop=True)


def test_scrub_folded_and_contains_folded_nfkc_default_ignorable_preserves_whitespace() -> None:
    card = tors.CompiledRedactor([tors.Rule.builtin("card", "pii:credit_card")])
    # U+2063 (INVISIBLE SEPARATOR) is a Default_Ignorable_Code_Point outside
    # `minimal`: `nfkc_default_ignorable` strips it and catches the card.
    split = "4111\u20631111\u20631111\u20631111"
    assert card.contains(split) is False
    assert card.contains_folded(split, mode="nfkc_invisible") is False
    assert card.contains_folded(split, mode="nfkc_default_ignorable") is True
    assert card.scrub_folded(split, mode="nfkc_default_ignorable") == "***"

    # Unlike `nfkc_renderless`, `nfkc_default_ignorable` preserves spaces and
    # newlines so separate numbers on adjacent lines are not glued together.
    multiline_spaces = "4111 1111 1111\n1111"
    assert card.contains_folded(multiline_spaces, mode="nfkc_default_ignorable") is False
    assert card.scrub_folded(multiline_spaces, mode="nfkc_default_ignorable") is multiline_spaces
    assert card.contains_folded(multiline_spaces, mode="nfkc_renderless") is True

    multiline_newlines = "4111\n1111\n1111\n1111"
    assert card.contains_folded(multiline_newlines, mode="nfkc_default_ignorable") is False
    assert (
        card.scrub_folded(multiline_newlines, mode="nfkc_default_ignorable") is multiline_newlines
    )
    assert card.contains_folded(multiline_newlines, mode="nfkc_renderless") is True


def test_scrub_folded_nfkc_renderless_reveals_renderless_and_turkish_evasions() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    # A Hangul filler splits the tail: the raw scan and nfkc_invisible both
    # keep it, and the combined mode drops it before detection.
    filler = "sk-\u3164abc12345"
    assert redactor.scrub(filler) == filler
    assert redactor.scrub_folded(filler, mode="nfkc_invisible") == filler
    assert redactor.scrub_folded(filler, mode="nfkc_renderless") == "***"
    # The Turkish I spellings split the tail below min_tail until the
    # combined mode folds them onto ASCII `i`.
    for turkish in ("sk-ab\u0130cdef", "sk-ab\u0131cdef"):
        assert redactor.scrub_folded(turkish, mode="nfkc_invisible") == turkish
        assert redactor.scrub_folded(turkish, mode="nfkc_renderless") == "***"
    # A fold with no candidate still returns the original object.
    harmless = "nothing \u3164here"
    assert redactor.scrub_folded(harmless, mode="nfkc_renderless") is harmless


def test_contains_folded_answers_the_folded_fire_predicate() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, replace=tors.Replace.drop())]
    )
    token = "sk-\u200babc12345"
    # The raw scan cannot see through the zero-width space; one fold can.
    assert redactor.contains(token) is False
    assert redactor.contains_folded(token, mode="ascii_printable") is True
    # The predicate, not a text difference: a replacement that reproduces the
    # match leaves `scrub_folded`'s output unchanged while the rule fires.
    echo = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk", ["sk-"], min_tail=4, replace=tors.Replace.literal("sk-abc12345")
            )
        ]
    )
    assert echo.scrub_folded("sk-abc12345") == "sk-abc12345"
    assert echo.contains_folded("sk-abc12345") is True

    # The non-identity lane is a fire predicate too: folding reveals the
    # candidate, and the replacement reproduces the original evasive source.
    # Comparing output with input would wrongly answer False here.
    evasive = "sk-\u200babc12345"
    evasive_echo = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, replace=tors.Replace.literal(evasive))]
    )
    assert evasive_echo.scrub_folded(evasive, mode="ascii_printable") is evasive
    assert evasive_echo.contains_folded(evasive, mode="ascii_printable") is True

    # The identity-fold lane answers exactly `contains`.
    assert redactor.contains_folded("x sk-abc12345 y") is True
    assert redactor.contains_folded("x y") is False


def test_folded_scan_entry_points_share_the_fold_argument_contract() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.prefix("sk", ["sk-"], min_tail=4)])
    entry_points = [
        redactor.scrub_folded,
        redactor.contains_folded,
        redactor.find_spans_folded,
    ]
    # The refusal type and text are shared, not merely the same exception
    # family: every public folded entry point observes one argument contract.
    for text, kwargs, kind in [
        ("x", {"mode": "nope"}, "refused"),
        ("x", {"mode": "ascii_printable", "fold_fullstop": True}, "refused"),
        ("sk-abc12345", {"max_chars": 4}, "char_limit_exceeded"),
    ]:
        messages = []
        for entry_point in entry_points:
            with pytest.raises(ValueError) as error:
                entry_point(text, **kwargs)
            messages.append(str(error.value))
            assert getattr(error.value, "kind", None) == kind, (kwargs, kind)
        assert len(set(messages)) == 1, (text, kwargs, messages)


def test_contains_folded_nfkc_renderless_reveals_renderless_and_turkish_evasions() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    filler = "sk-\u3164abc12345"
    assert redactor.contains_folded(filler, mode="nfkc_invisible") is False
    assert redactor.contains_folded(filler, mode="nfkc_renderless") is True
    for turkish in ("sk-ab\u0130cdef", "sk-ab\u0131cdef"):
        assert redactor.contains_folded(turkish, mode="nfkc_invisible") is False
        assert redactor.contains_folded(turkish, mode="nfkc_renderless") is True
    # The default mode is `nfkc_invisible`: fullwidth `ｓｋ－` folds to `sk-`.
    assert redactor.contains_folded("ｓｋ－abc12345") is True


def test_folded_scan_is_monotonic_when_folding_drops_token_boundaries() -> None:
    """Folding must never miss a secret that raw `contains`/`scrub` detects."""
    jwt_redactor = tors.CompiledRedactor([tors.Rule.builtin("jwt_tokens", "log:jwt_tokens")])
    aws_redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("aws_access_key", "secret:aws_access_key")]
    )
    gh_redactor = tors.CompiledRedactor([tors.Rule.builtin("github_token", "secret:github_token")])

    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + "A" * 43
    gh = "ghp_" + "a" * 36

    cases = [
        (jwt_redactor, "x\t" + jwt, "x\t***"),
        (aws_redactor, "label\nAKIAIOSFODNN7EXAMPLE", "label\n***"),
        (gh_redactor, "foo\u00a0" + gh, "foo\u00a0***"),
        (jwt_redactor, "user\r\n" + jwt, "user\r\n***"),
        (jwt_redactor, "x\u200b" + jwt, "x\u200b***"),
        (jwt_redactor, "™" + jwt, "™***"),
    ]
    for redactor, text, expected_raw in cases:
        assert redactor.contains(text) is True
        assert redactor.scrub(text) == expected_raw
        for mode in _FOLD_MODES:
            assert redactor.contains_folded(text, mode=mode) is True, (text, mode)
            scrubbed = redactor.scrub_folded(text, mode=mode)
            assert scrubbed != text, (text, mode)
            assert "***" in scrubbed, (text, mode)
    assert jwt_redactor.scrub_folded("x\t" + jwt, mode="nfkc_renderless") == "x\t***"

    # Both secrets in one call: the raw lane keeps the tab-separated first one
    # while the fold reveals the tab-split second one.
    sk_redactor = tors.CompiledRedactor([tors.Rule.prefix("sk", ["sk-"], min_tail=4)])
    combined = "x\tsk-abc12345 sk-\tabc12345"
    assert sk_redactor.scrub(combined) == "x\t*** sk-\tabc12345"
    assert sk_redactor.scrub_folded(combined, mode="renderless") == "x\t*** ***"


# Whether the `sk-` + six-character-tail rule fires under each mode. The
# modes that keep the evasive scalar split the token and miss it; the modes
# that drop or fold it reveal the whole token.
_FOLDED_AGREEMENT = [
    pytest.param(
        "sk-\ud800abc12345",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": True,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="lone-surrogate",
    ),
    pytest.param(
        "sk-\ud800\udc00abc12345",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": True,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="adjacent-surrogate-pair",
    ),
    pytest.param(
        "sk-\u3164abc12345",
        {
            "minimal": False,
            "default_ignorable": True,
            "renderless": True,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": True,
            "nfkc_renderless": True,
        },
        id="hangul-filler",
    ),
    pytest.param(
        "sk-\u2800abc12345",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": True,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="blank-filler",
    ),
    pytest.param(
        "sk-\x00abc12345",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": True,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="nul-control",
    ),
    pytest.param(
        "sk-ab\u0130cdef12",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": False,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="turkish-dotted-i",
    ),
    pytest.param(
        "sk-ab\u0131cdef12",
        {
            "minimal": False,
            "default_ignorable": False,
            "renderless": False,
            "ascii_printable": True,
            "nfkc_invisible": False,
            "nfkc_default_ignorable": False,
            "nfkc_renderless": True,
        },
        id="turkish-dotless-i",
    ),
    pytest.param(
        "sk-abc12345",
        dict.fromkeys(_FOLD_MODES, True),
        id="identity-fold",
    ),
    pytest.param(
        "nothing here",
        dict.fromkeys(_FOLD_MODES, False),
        id="no-match",
    ),
]


@pytest.mark.parametrize("text, fires_by_mode", _FOLDED_AGREEMENT)
def test_folded_fire_scrub_and_labels_agree_in_every_fold_mode(
    text: str, fires_by_mode: dict[str, bool]
) -> None:
    """The predicate, splice, and classification answer the same question.

    The no-rule redactor's ``scrub_folded`` is the independent no-splice
    reference (it returns the argument, or its 1:1 neutralization on the
    surrogate lane), so an output difference from the real redactor can only
    be a splice. The label oracle is the unresolved two-lane span report."""
    redactor = tors.CompiledRedactor([tors.Rule.prefix("sk", ["sk-"], min_tail=6)])
    no_rules = tors.CompiledRedactor([])
    for mode in _FOLD_MODES:
        unchanged = no_rules.scrub_folded(text, mode=mode)
        fires = redactor.contains_folded(text, mode=mode)
        assert fires is fires_by_mode[mode], mode
        scrubbed = redactor.scrub_folded(text, mode=mode)
        assert (scrubbed != unchanged) is fires, mode
        labels = redactor.matched_labels_folded(text, mode=mode)
        expected = sorted(
            {
                span["label"]
                for span in redactor.find_spans_folded(
                    text, mode=mode, resolve_overlaps=False
                )
            }
        )
        assert labels == expected, mode
        assert bool(labels) is fires, mode
        if fires:
            # The whole input is the credential, so the splice is its replacement.
            assert scrubbed == "***", mode


def test_contains_folded_and_scrub_folded_agree_on_a_validator_rejection() -> None:
    """A validator that rejects the capture answers ``False`` in every mode,
    exactly as ``scrub_folded`` leaves the text unspliced."""
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=6, validator="has_digit")]
    )
    for mode in _FOLD_MODES:
        assert redactor.contains_folded("sk-abcdefgh", mode=mode) is False, mode
        assert redactor.scrub_folded("sk-abcdefgh", mode=mode) == "sk-abcdefgh", mode
        assert redactor.matched_labels_folded("sk-abcdefgh", mode=mode) == [], mode
        assert redactor.contains_folded("sk-abc12345", mode=mode) is True, mode
        assert redactor.scrub_folded("sk-abc12345", mode=mode) == "***", mode
        assert redactor.matched_labels_folded("sk-abc12345", mode=mode) == ["sk"], mode


def test_a_folded_scan_unfolds_onto_the_evasive_argument_span() -> None:
    """The documented fold → detect → unfold path on one assembled line.

    Surrogate units, blank fillers and a bidi control are spread through the
    source; ``nfkc_renderless`` removes them, the detector sees the contiguous
    credential, and ``unfold_spans`` lands the hit on the evasive argument
    span rather than on the folded text."""
    source = (
        "\ud800\udc00"
        + "user adm\u0130n"
        + "\u3164\u2800\u200b"
        + " AKIA"
        + "\u202e"
        + "IOSFODNN7EXAMPLE"
        + "\u3002\ud800"
    )
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("aws_access_key", ["AKIA"], min_tail=12, tail_charset="upper_alnum")]
    )
    folded = tors.fold_with_offsets(source, mode="nfkc_renderless")
    assert folded.text == "user admin AKIAIOSFODNN7EXAMPLE."

    # The raw scan cannot span the bidi control inside the split secret.
    assert redactor.contains(source) is False

    (folded_span,) = redactor.find_spans(folded.text)
    assert folded.text[folded_span["start"] : folded_span["end"]] == "AKIAIOSFODNN7EXAMPLE"
    (span,) = tors.unfold_spans(folded, [folded_span])
    assert (span["start"], span["end"]) == (16, 37)
    assert source[span["start"] : span["end"]] == "AKIA\u202eIOSFODNN7EXAMPLE"

    # The one-call spelling splices the same original span and returns valid
    # UTF-8: each lone surrogate is the boundary's 1:1 replacement, and every
    # non-secret evasion byte is left where the argument had it.
    assert (
        redactor.scrub_folded(source, mode="nfkc_renderless")
        == "\ufffd\ufffduser adm\u0130n\u3164\u2800\u200b ***\u3002\ufffd"
    )


def test_contains_folded_allowlists_the_unfolded_original() -> None:
    text = "ｓｋ－abc12345"

    # The ASCII spelling exempts the folded candidate, but not the original
    # fullwidth span. Filtering the folded bytes would wrongly suppress it.
    folded_allowance = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-"],
                min_tail=4,
                allow_exact=["sk-abc12345"],
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert folded_allowance.scrub_folded(text) == ""
    assert folded_allowance.contains_folded(text) is True

    # Conversely, an allowance for the actual source span must survive the
    # fold; filtering the folded bytes would wrongly report a fire.
    original_allowance = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-"],
                min_tail=4,
                allow_exact=[text],
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert original_allowance.scrub_folded(text) is text
    assert original_allowance.contains_folded(text) is False

    # The case-folding flag composes with that projection: an ASCII-folded
    # exemption never sees the evasion fold's output, because the allowlist
    # reads the original span and folds only its ASCII letters. The fullwidth
    # span is not an ASCII-folded `sk-abc12345`, so it stays redacted.
    folded_case_allowance = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-", "ｓｋ－"],
                min_tail=4,
                allow_exact=["SK-ABC12345"],
                allow_case_insensitive=True,
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert folded_case_allowance.scrub_folded(text) == ""
    assert folded_case_allowance.contains_folded(text) is True
    # ...while the source spelling still exempts the pair with the flag on, so
    # the projection and the folding are independent, not alternatives.
    source_case_allowance = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-", "ｓｋ－"],
                min_tail=4,
                allow_exact=[text],
                allow_case_insensitive=True,
                replace=tors.Replace.drop(),
            )
        ]
    )
    assert source_case_allowance.scrub_folded(text) is text
    assert source_case_allowance.contains_folded(text) is False


def test_contains_folded_honours_fullstop_resolution() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-"],
                min_tail=4,
                tail_charset="token_dot",
                replace=tors.Replace.drop(),
            )
        ]
    )
    text = "sk-ab。cdef"

    assert redactor.contains_folded(text, mode="nfkc_invisible") is True
    assert redactor.contains_folded(text, mode="nfkc_invisible", fold_fullstop=True) is True
    assert redactor.contains_folded(text, mode="nfkc_invisible", fold_fullstop=False) is False


def test_contains_folded_validates_the_folded_capture() -> None:
    card = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "card",
                [tors.Seg.run("digits", min=16, max=16)],
                left_boundary="none",
                right_boundary="none",
                validator="luhn",
                replace=tors.Replace.drop(),
            )
        ]
    )
    # Superscript digits fold to a Luhn-valid ASCII run. The validator reads
    # the folded capture, so the rule fires and the ORIGINAL superscript span
    # is what gets spliced.
    superscript = "\u2074" + "\u00b9" * 15
    folded = tors.fold_with_offsets(superscript).text
    assert folded == "4" + "1" * 15
    assert card.scrub_folded(superscript) == ""
    assert card.contains_folded(superscript) is True
    (span,) = card.find_spans_folded(superscript)
    assert (span["start"], span["end"]) == (0, len(superscript))

    # The folded-invalid control: the same 16-digit shape with a wrong check
    # digit matches the rule but fails the validator on the folded bytes.
    invalid = "\u2074" + "\u00b9" * 14 + "\u00b2"
    assert card.scrub_folded(invalid) == invalid
    assert card.contains_folded(invalid) is False

    # Mode isolation: the table modes keep superscripts as non-ASCII scalars,
    # so the digit run never forms.
    for mode in ("minimal", "default_ignorable", "renderless"):
        assert card.contains_folded(superscript, mode=mode) is False, mode


def test_folded_lane_validators_match_a_card_split_by_invisibles() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "card",
                ["ACM-"],
                min_tail=16,
                tail_charset="digits",
                left_boundary="none",
                right_boundary="none",
                validator="luhn",
                replace=tors.Replace.mask_capture(),
            )
        ]
    )
    # A card split by three internal zero-width spaces and one with an adjacent
    # deletion gap right after the prefix: the raw lane cannot span the
    # invisible, the folded lane reads the rejoined card, and `mask_capture`
    # keeps the frame while masking the whole original tail.
    for text in (
        "ACM-4012\u200b8888\u200b8888\u200b1881",
        "ACM-\u200b4012888888881881",
    ):
        assert redactor.scrub(text) == text
        assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is True
        assert redactor.scrub_folded(text, mode="nfkc_default_ignorable") == "ACM-***"
        for resolve_overlaps in (True, False):
            spans = redactor.find_spans_folded(
                text,
                mode="nfkc_default_ignorable",
                resolve_overlaps=resolve_overlaps,
            )
            assert [(span["start"], span["end"]) for span in spans] == [(0, len(text))], (
                text,
                resolve_overlaps,
            )


def test_folded_lanes_do_not_share_validator_memoization() -> None:
    # The raw and folded lanes hold different bytes at the same offsets. A
    # shared scan would replay the folded verdict for the raw capture and
    # report a raw span that no rule validated.
    sk = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk",
                ["sk-"],
                min_tail=1,
                max_tail=5,
                tail_charset="non_ws_delim",
                validator="has_digit",
            )
        ]
    )
    text = "sk-a\u200ba111"
    spans = sk.find_spans_folded(text, mode="minimal", resolve_overlaps=False)
    assert [(span["start"], span["end"]) for span in spans] == [(0, len(text))]

    acm = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "acm",
                ["ACM-"],
                min_tail=1,
                max_tail=16,
                tail_charset="non_ws_delim",
                left_boundary="token",
                right_boundary="none",
                validator="has_digit",
            )
        ]
    )
    text = "ACM-\uff11\uff12\uff13\uff14abcdefghijkl"
    spans = acm.find_spans_folded(text, mode="nfkc_invisible", resolve_overlaps=False)
    assert [(span["start"], span["end"]) for span in spans] == [(0, len(text))]


def test_an_allowlisted_region_outranks_a_nested_valid_card() -> None:
    def card(allow_prefixes: tuple[str, ...]) -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [
                tors.Rule.kv(
                    "card",
                    ["password"],
                    key_match="substring",
                    anchors=[],
                    quote_modes=["unquoted"],
                    allow_prefixes=allow_prefixes,
                    validator="luhn",
                    replace=tors.Replace.mask_capture(),
                )
            ]
        )

    # A zero-width space hides the key from the raw lane and a fullwidth `=`
    # hides the nested pair, so only the folded lane sees either.
    text = "pass\u200bword=vault:password\uff1d378282246310005"
    exempt = card(("vault:",))
    assert exempt.contains(text) is False
    assert exempt.scrub_folded(text, mode="nfkc_default_ignorable") == text
    assert exempt.contains_folded(text, mode="nfkc_default_ignorable") is False
    unresolved = exempt.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    )
    assert unresolved == []

    # Removing the allowlist reveals the nested card.
    revealed = card(())
    assert revealed.contains_folded(text, mode="nfkc_default_ignorable") is True
    assert (
        revealed.scrub_folded(text, mode="nfkc_default_ignorable")
        == "pass\u200bword=vault:password\uff1d***"
    )


def test_a_folded_rejection_never_hides_a_raw_survivor() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "card",
                ["ACM-"],
                min_tail=16,
                tail_charset="digits",
                left_boundary="none",
                right_boundary="none",
                validator="luhn",
                replace=tors.Replace.mask_capture(),
            )
        ]
    )
    # The raw lane accepts the 16 ASCII digits. The folded lane sees the
    # trailing fullwidth digit as a 17th digit and rejects, and the union must
    # still redact the raw span.
    text = "ACM-4111888888881881\uff11"
    assert redactor.contains(text) is True
    assert redactor.contains_folded(text, mode="nfkc_invisible") is True
    assert redactor.scrub_folded(text, mode="nfkc_invisible") == "ACM-***\uff11"


@pytest.mark.parametrize(
    "mode",
    [
        "ascii_printable",
        "renderless",
        "minimal",
        "default_ignorable",
        "nfkc_invisible",
        "nfkc_default_ignorable",
        "nfkc_renderless",
    ],
)
@pytest.mark.parametrize(
    "text",
    [
        "sk-abc12345",
        "sk-\u200babc12345",
        "sk-\u2063abc12345",
        "sk-\u3164abc12345",
        "sk-ab\u0130cdef",
        "sk-ab\u0131cdef",
        "ｓｋ－abc12345",
        "nothing \u200bhere",
        "sk-ab",
        "",
    ],
)
def test_contains_folded_agrees_with_scrub_folded(mode: str, text: str) -> None:
    """The predicate is exactly `scrub_folded` firing, observed through a
    `Drop` replacement (any fire deletes the match, so it is a text change)."""
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, replace=tors.Replace.drop())]
    )

    assert redactor.contains_folded(text, mode=mode) is (
        redactor.scrub_folded(text, mode=mode) != text
    )


def test_folded_kv_capture_preserves_the_original_quoted_frame() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.kv("password", ["password"], anchors=[], quote_modes=["single"])]
    )
    text = "password='sec\u200bret'"

    assert redactor.scrub_folded(text, mode="ascii_printable") == "password='***'"


def _splice(text: str, spans: list[tors.RedactorSpan], replacement: str = "***") -> str:
    """An independent reference splice: every span replaced in place."""
    out: list[str] = []
    cursor = 0
    for span in spans:
        out.append(text[cursor : span["start"]])
        out.append(replacement)
        cursor = span["end"]
    out.append(text[cursor:])
    return "".join(out)


def test_find_spans_folded_reports_the_spans_scrub_folded_replaces() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.prefix("sk", ["sk-"], min_tail=4)])
    # The raw lane cannot span the zero-width space; the folded lane can, and
    # its span covers the evasive source scalar the fold dropped.
    evasive = "sk-\u200babc12345"
    assert redactor.contains(evasive) is False
    assert redactor.find_spans_folded(evasive, mode="ascii_printable") == [
        {"start": 0, "end": len(evasive), "rule": "sk", "label": "sk"}
    ]
    assert redactor.scrub_folded(evasive, mode="ascii_printable") == "***"
    # An identity fold reports exactly what the raw report does.
    raw = "x sk-abc12345"
    assert redactor.find_spans_folded(raw, mode="ascii_printable") == redactor.find_spans(raw)
    assert redactor.find_spans_folded(raw, mode="ascii_printable") == [
        {"start": 2, "end": 13, "rule": "sk", "label": "sk"}
    ]


def test_find_spans_folded_reports_resolved_unions_and_unresolved_candidates() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "outer",
                [tors.Seg.literal("abcdefghij")],
                left_boundary="none",
                right_boundary="none",
                priority=10,
            ),
            tors.Rule.segment(
                "inner",
                [tors.Seg.literal("fghijklmno")],
                left_boundary="none",
                right_boundary="none",
            ),
        ]
    )
    text = "abcdefghijklmno\u200b!"
    # Resolved: the fail-closed union, reported once under the winning rule.
    assert redactor.find_spans_folded(text, mode="ascii_printable") == [
        {"start": 0, "end": 16, "rule": "outer", "label": "outer"}
    ]
    # Unresolved: every lane's surviving candidate, in input coordinates. The
    # shared `(0, 10)` is reported once (both lanes project it), while the
    # two `inner` spellings both survive: the folded lane's span covers the
    # scalar its fold dropped, so neither is a duplicate of the raw one.
    assert redactor.find_spans_folded(text, mode="ascii_printable", resolve_overlaps=False) == [
        {"start": 0, "end": 10, "rule": "outer", "label": "outer"},
        {"start": 5, "end": 16, "rule": "inner", "label": "inner"},
        {"start": 5, "end": 15, "rule": "inner", "label": "inner"},
    ]


@pytest.mark.parametrize("mode", _FOLD_MODES)
def test_find_spans_folded_agrees_with_scrub_folded(mode: str) -> None:
    """The report is the splice's own spans: replacing every reported span
    with the rule's replacement reproduces ``scrub_folded``'s output, and a
    report is non-empty exactly when the folded scans fire."""
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, replace=tors.Replace.literal("***"))]
    )
    for text in [
        "sk-abc12345 and sk-def67890",
        "sk-\u200babc12345 tail",
        "ｓｋ－abc12345",
        "sk-ab\u0130cdef",
        "nothing \u200bhere",
        "",
    ]:
        spans = redactor.find_spans_folded(text, mode=mode)
        assert bool(spans) is redactor.contains_folded(text, mode=mode), (mode, text)
        assert _splice(text, spans) == redactor.scrub_folded(text, mode=mode), (mode, text)
        for span in spans:
            assert 0 <= span["start"] < span["end"] <= len(text), (mode, text)
            assert (span["rule"], span["label"]) == ("sk", "sk"), (mode, text)


def test_find_spans_folded_defaults_to_the_nfkc_invisible_mode() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4, tail_charset="token_dot")]
    )
    fullwidth = "ｓｋ－abc12345"
    assert redactor.find_spans_folded(fullwidth) == [
        {"start": 0, "end": len(fullwidth), "rule": "sk", "label": "sk"}
    ]
    assert redactor.find_spans_folded(fullwidth, mode="ascii_printable") == []
    # `fold_fullstop` follows the mode's own default unless it is given.
    fullstop = "sk-ab。cdef"
    assert redactor.find_spans_folded(fullstop) == [
        {"start": 0, "end": len(fullstop), "rule": "sk", "label": "sk"}
    ]
    assert redactor.find_spans_folded(fullstop, fold_fullstop=False) == []



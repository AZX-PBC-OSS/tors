"""Multi-stage and multi-round folded monotonicity.

Pinned by observable output: astral spans on Python codepoint offsets, a
multiround refusal when the raw shadow keeps changing, drop provenance that
preserves raw coverage, budgets that never charge raw-shadow spans,
unresolved spans keeping their projected obligation geometry, span-limit
refusals that never leak the secret, object identity for unchanged input,
and a ``max_spans`` overflow that raises instead of truncating.
"""

from __future__ import annotations

from typing import Any

import pytest

import tors
from redactor_support import (
    REDACTOR_RULE_PARITY,
    _expect_report_refusals,
    _expect_round_refusal,
    _redactor_parity_options,
    _rewrite,
)

# --- multi-stage and multi-round folded monotonicity ------------------------


def _parity_case(name: str) -> dict[str, Any]:
    for case in REDACTOR_RULE_PARITY["cases"]:
        if case["name"] == name:
            return case
    raise KeyError(name)


@pytest.mark.parametrize(
    ("text", "expected", "expected_spans"),
    [
        (
            "\U0001f510access_token: tok123\npassword: pwd123",
            "\U0001f510access_token: ***",
            [
                {"start": 15, "end": 31, "rule": "oauth", "label": "oauth"},
                {
                    "start": 15,
                    "end": 38,
                    "rule": "password_kv",
                    "label": "password_kv",
                },
            ],
        ),
        (
            "access_token: tok123\U0001f510\npassword: pwd123",
            "access_token: ***",
            [
                {"start": 14, "end": 31, "rule": "oauth", "label": "oauth"},
                {
                    "start": 14,
                    "end": 38,
                    "rule": "password_kv",
                    "label": "password_kv",
                },
            ],
        ),
    ],
    ids=["astral-before", "astral-between"],
)
def test_folded_multistage_astral_spans_use_python_codepoint_offsets(
    text: str, expected: str, expected_spans: list[dict[str, object]]
) -> None:
    rules = _parity_case("folded-monotonic-multistage-oauth-then-kv")["rules"]
    redactor = tors.CompiledRedactor(rules)
    assert "pwd123" not in redactor.scrub(text)
    out = redactor.scrub_folded(text, mode="ascii_printable")
    assert out == expected
    assert "pwd123" not in out
    assert redactor.scrub_folded(out, mode="ascii_printable") == out
    assert redactor.find_spans_folded(text, mode="ascii_printable") == expected_spans
    for span in expected_spans:
        start = span["start"]
        end = span["end"]
        assert isinstance(start, int) and isinstance(end, int)
        assert text[start:end]


def test_folded_multiround_refuses_when_the_raw_shadow_keeps_changing() -> None:
    def build(**options: Any) -> tors.CompiledRedactor:
        return tors.CompiledRedactor(
            [
                tors.Rule.literals("swallow", ["foldmeseed"]),
                _rewrite("forward", 0, "x", "y"),
                _rewrite("seed", 1, "seed", "x"),
                _rewrite("back", 1, "y", "x"),
            ],
            max_rounds=2,
            **options,
        )

    text = "fold\u200bme\nseed"
    thrown = build()
    _expect_round_refusal(lambda: thrown.scrub_folded(text, mode="ascii_printable"))
    _expect_round_refusal(lambda: thrown.scrub(text))
    redacted = build(on_limit_exceeded="redact", overflow_replacement="[overflow]")
    assert redacted.scrub_folded(text, mode="ascii_printable") == "[overflow]"
    assert redacted.scrub(text) == "[overflow]"
    for redactor in (thrown, redacted):
        _expect_report_refusals(redactor, text)


def test_folded_multiround_drop_provenance_preserves_raw_coverage() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.literals("drop", ["aa"], replace=tors.Replace.drop(), stage=0),
            tors.Rule.literals("plant", ["bb"], replace="aa", stage=1),
        ],
        max_rounds=2,
    )

    divergent = 0

    def visit(text: str, remaining: int) -> None:
        nonlocal divergent
        raw = redactor.find_spans(text)
        folded = redactor.find_spans_folded(text, mode="ascii_printable")
        divergent += int(raw != folded)
        for span in raw:
            for position in range(span["start"], span["end"]):
                assert any(
                    projected["start"] <= position < projected["end"]
                    for projected in folded
                ), (text, span, folded)
        if remaining:
            for scalar in ("a", "b", "\u200b", "\n"):
                visit(text + scalar, remaining - 1)

    visit("", 4)
    assert divergent > 0


def test_folded_multistage_budget_does_not_charge_raw_shadow_spans() -> None:
    rules = [
        tors.Rule.kv("token_kv", ["token"], allow_spaces=True, stage=0),
        tors.Rule.kv("password_kv", ["password"], allow_spaces=True, stage=1),
    ]
    redactor = tors.CompiledRedactor(rules, max_spans=1)
    text = "token: tok123\npassword=pwd123"
    with pytest.raises(ValueError, match="max_spans") as refused:
        redactor.scrub(text)
    assert getattr(refused.value, "kind", None) == "span_limit_exceeded"
    out = redactor.scrub_folded(text, mode="nfkc_renderless")
    assert out == "token: ***"
    assert "pwd123" not in out


def test_folded_multistage_unresolved_spans_keep_projected_obligation_geometry() -> None:
    oauth = _parity_case("folded-monotonic-multistage-oauth-then-kv")
    redactor = tors.CompiledRedactor(oauth["rules"])
    assert redactor.find_spans_folded(
        oauth["text"], mode=oauth["fold_mode"], resolve_overlaps=False
    ) == [
        {"start": 14, "end": 30, "rule": "oauth", "label": "oauth"},
        {"start": 14, "end": 20, "rule": "oauth", "label": "oauth"},
        {"start": 21, "end": 37, "rule": "password_kv", "label": "password_kv"},
    ]
    assert redactor.matched_labels_folded(
        oauth["text"], mode=oauth["fold_mode"]
    ) == ["oauth", "password_kv"]

    anchor = _parity_case("folded-monotonic-replacement-created-anchor-multistage")
    redactor = tors.CompiledRedactor(anchor["rules"])
    unresolved = redactor.find_spans_folded(
        anchor["text"], mode=anchor["fold_mode"], resolve_overlaps=False
    )
    assert all(span["rule"] != "password_kv" for span in unresolved)


def test_folded_multistage_span_limit_refusal_does_not_leak_secret() -> None:
    case = _parity_case("folded-multistage-span-limit-throws")
    redactor = tors.CompiledRedactor(
        case["rules"], **_redactor_parity_options(case)
    )
    with pytest.raises(ValueError, match="max_spans") as refused:
        redactor.scrub_folded(case["text"], mode=case["fold_mode"])
    assert getattr(refused.value, "kind", None) == "span_limit_exceeded"
    assert "pwd123" not in str(refused.value)


def test_folded_multistage_unchanged_input_returns_the_original_object() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv("token_kv", ["token"], allow_spaces=True, stage=0),
            tors.Rule.kv("password_kv", ["password"], allow_spaces=True, stage=1),
        ]
    )
    text = "status=200"
    assert redactor.scrub_folded(text, mode="ascii_printable") is text
    assert redactor.scrub_folded(text, mode="nfkc_renderless") is text


def test_max_spans_raises_instead_of_truncating() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}],
        max_spans=1,
    )
    assert redactor.scrub("sk-abc12345") == "***"
    two = "sk-abc12345 and sk-def67890"
    with pytest.raises(ValueError, match="max_spans"):
        redactor.scrub(two)
    with pytest.raises(ValueError, match="max_spans"):
        redactor.scrub_report(two)
    with pytest.raises(ValueError, match="max_spans"):
        redactor.find_spans(two)
    with pytest.raises(ValueError, match="max_spans"):
        redactor.find_spans(two, resolve_overlaps=False)
    folded_two = "sk-ab\u200bc12345 and sk-de\u200bf67890"
    with pytest.raises(ValueError, match="max_spans"):
        redactor.scrub_folded(folded_two, mode="ascii_printable")
    with pytest.raises(ValueError, match="max_spans"):
        redactor.find_spans_folded(folded_two, mode="ascii_printable")
    with pytest.raises(ValueError, match="max_spans"):
        redactor.find_spans_folded(folded_two, mode="ascii_printable", resolve_overlaps=False)
    # A raw-only secret and a fold-only one are two resolved spans, so the
    # budget refuses rather than silently dropping the one the union exposed.
    with pytest.raises(ValueError, match="max_spans"):
        redactor.scrub_folded("sk-abc12345 sk-\u200bdef67890", mode="ascii_printable")
    # The one secret both scans find is one span, charged once.
    assert redactor.scrub_folded("sk-abc12345\u200b", mode="ascii_printable") == "***"



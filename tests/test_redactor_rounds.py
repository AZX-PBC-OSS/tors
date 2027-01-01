"""Bounded multi-round convergence: staged expansion under a round budget.

Pinned by observable output: compile-time validation of ``max_rounds`` and
the u32 parser ceiling with narrow semantic caps on every bounded field,
single-round behavior as the pass every earlier release shipped, round-limit
refusals that name the offending rule and stage without echoing secrets,
cascade convergence on the second or third round, Python character
coordinates across rounds, the idempotent-rule span charge, output growth
unbound by ``max_input_chars``, the growth-ceiling refusal of a runaway
later round, limit-policy routing for round refusals, and single-input
classification methods staying on original coordinates across rounds.
"""

from __future__ import annotations

from collections.abc import Callable

import pytest

import tors
from redactor_support import _expect_report_refusals, _expect_round_refusal, _rewrite

# --- bounded multi-round convergence ---------------------------------------


def _two_link_cascade() -> list[dict[str, object]]:
    """Stage 1 turns ``G`` into ``XY`` and stage 0 expands ``XY``, so no
    single pass can see both links of the chain."""
    return [_rewrite("grow", 1, "G", "XY"), _rewrite("expand", 0, "XY", "abcdefghijkl")]


def _three_link_cascade() -> list[dict[str, object]]:
    """One link per stage, so reaching the redaction takes three rounds."""
    return [
        _rewrite("third", 2, "ccc", "bbb"),
        _rewrite("second", 1, "bbb", "aaa"),
        _rewrite("first", 0, "aaa", "***"),
    ]


def test_max_rounds_is_validated_at_compile_time() -> None:
    for max_rounds in (1, 32):
        tors.CompiledRedactor([], max_rounds=max_rounds)
    for max_rounds in (0, -1, 33, 2**128):
        with pytest.raises(ValueError, match="max_rounds") as refused:
            tors.CompiledRedactor([], max_rounds=max_rounds)
        assert getattr(refused.value, "kind", None) == "refused"
    # An omitted keyword takes the default, but an explicit `None`, `bool`,
    # float, or str is refused rather than read as one round.
    for refused_value in (None, False, True, 1.5, "2"):
        with pytest.raises(TypeError):
            tors.CompiledRedactor([], max_rounds=refused_value)  # type: ignore[arg-type]


def test_spec_integer_parser_ceiling_is_u32_max_with_narrow_semantic_caps() -> None:
    ceiling = 2**32 - 1
    over = ceiling + 1

    def prefix(**fields: object) -> dict[str, object]:
        return {
            "kind": "prefix",
            "name": "x",
            "prefixes": ["sk-"],
            "min_tail": 1,
            **fields,
        }

    def segment(segment_field: dict[str, object]) -> dict[str, object]:
        return {"kind": "segment", "name": "x", "segments": [segment_field]}

    parser_bounded = [
        ("min_tail", lambda value: prefix(min_tail=value)),
        ("max_tail", lambda value: prefix(max_tail=value)),
        (
            "min",
            lambda value: segment(
                {"kind": "run", "charset": "digits", "min": value}
            ),
        ),
        (
            "max",
            lambda value: segment(
                {"kind": "run", "charset": "digits", "min": 1, "max": value}
            ),
        ),
        (
            "min_parts",
            lambda value: segment(
                {
                    "kind": "delimited",
                    "delim": "/",
                    "charset": "digits",
                    "min_parts": value,
                }
            ),
        ),
        (
            "max_parts",
            lambda value: segment(
                {
                    "kind": "delimited",
                    "delim": "/",
                    "charset": "digits",
                    "min_parts": 1,
                    "max_parts": value,
                }
            ),
        ),
        (
            "min_part_len",
            lambda value: segment(
                {
                    "kind": "delimited",
                    "delim": "/",
                    "charset": "digits",
                    "min_part_len": value,
                }
            ),
        ),
        (
            "max_part_len",
            lambda value: segment(
                {
                    "kind": "delimited",
                    "delim": "/",
                    "charset": "digits",
                    "min_part_len": 1,
                    "max_part_len": value,
                }
            ),
        ),
    ]
    for field, build in parser_bounded:
        tors.CompiledRedactor([build(ceiling)])
        with pytest.raises(ValueError, match=field) as refused:
            tors.CompiledRedactor([build(over)])
        assert getattr(refused.value, "kind", None) == "refused"
        assert f"{field} must be an integer in 0..={ceiling}" in str(refused.value)

    for field, build, semantic in [
        (
            "max_sep_bytes",
            lambda value: {
                "kind": "context",
                "name": "x",
                "phrases": ["id"],
                "value_segments": [{"kind": "run", "charset": "digits", "min": 1}],
                "max_sep_bytes": value,
            },
            "max_sep_bytes must be in 1..=32",
        ),
        (
            "max",
            lambda value: segment(
                {
                    "kind": "repeat",
                    "item": {"kind": "literal", "value": "a"},
                    "min": 1,
                    "max": value,
                }
            ),
            "repeat max must be in 1..=16",
        ),
        (
            "min",
            lambda value: segment(
                {
                    "kind": "repeat",
                    "item": {"kind": "literal", "value": "a"},
                    "min": value,
                    "max": 1,
                }
            ),
            "repeat min must be <= max",
        ),
    ]:
        with pytest.raises(ValueError, match=semantic) as semantic_refusal:
            tors.CompiledRedactor([build(ceiling)])
        assert getattr(semantic_refusal.value, "kind", None) == "refused"
        with pytest.raises(ValueError, match=field) as parser_refusal:
            tors.CompiledRedactor([build(over)])
        assert getattr(parser_refusal.value, "kind", None) == "refused"
        assert f"{field} must be an integer in 0..={ceiling}" in str(parser_refusal.value)

    with pytest.raises(ValueError, match="max_rounds must be in 1..=32") as semantic_rounds:
        tors.CompiledRedactor([], max_rounds=ceiling)
    assert getattr(semantic_rounds.value, "kind", None) == "refused"
    with pytest.raises(ValueError, match="max_rounds must be an integer in 0..=") as rounds:
        tors.CompiledRedactor([], max_rounds=over)
    assert getattr(rounds.value, "kind", None) == "refused"

    for field in ("max_spans", "max_input_chars"):
        tors.CompiledRedactor([], **{field: ceiling})
        expected = f"{field} must be an integer in 0..={ceiling}"
        with pytest.raises(ValueError, match=expected) as refused:
            tors.CompiledRedactor([], **{field: over})
        assert getattr(refused.value, "kind", None) == "refused"


def test_one_round_is_the_single_pass_every_earlier_release_shipped() -> None:
    doubled = [_rewrite("double", 0, "a", "aa")]
    assert tors.CompiledRedactor(doubled).scrub("a") == "aa"
    assert tors.CompiledRedactor(doubled, max_rounds=1).scrub("a") == "aa"
    assert tors.CompiledRedactor(_two_link_cascade()).scrub("G") == "XY"


def test_a_rule_that_keeps_matching_its_own_output_refuses_at_two_rounds() -> None:
    redactor = tors.CompiledRedactor([_rewrite("double", 0, "a", "aa")], max_rounds=2)
    with pytest.raises(
        ValueError,
        match=r'max_rounds exceeded: still changing after 2 rounds \(rule "double" in stage 0\)',
    ) as refused:
        redactor.scrub("a")
    assert getattr(refused.value, "kind", None) == "round_limit_exceeded"

    # The round-limit diagnostic names the offending rule and stage without
    # echoing matched input bytes.
    secret = "SECRET_TOKEN_987654"
    secret_loop = tors.CompiledRedactor(
        [_rewrite("secret_loop", 1, secret, secret + secret)], max_rounds=2
    )
    with pytest.raises(
        ValueError,
        match=(
            r'max_rounds exceeded: still changing after 2 rounds '
            r'\(rule "secret_loop" in stage 1\)'
        ),
    ) as secret_refused:
        secret_loop.scrub(secret)
    assert getattr(secret_refused.value, "kind", None) == "round_limit_exceeded"
    assert secret not in str(secret_refused.value)


def test_a_second_round_converges_a_two_link_cascade() -> None:
    redactor = tors.CompiledRedactor(_two_link_cascade(), max_rounds=2)
    assert redactor.scrub("G") == "abcdefghijkl"
    report = redactor.scrub_report("G")
    assert report == {
        "text": "abcdefghijkl",
        "counts": {"grow": 1, "expand": 1},
        "spans": [
            {"start": 0, "end": 1, "rule": "grow", "label": "grow"},
            {"start": 0, "end": 1, "rule": "expand", "label": "expand"},
        ],
    }
    assert report["spans"] == redactor.find_spans("G")
    assert report["spans"] == redactor.find_spans_folded("G", mode="ascii_printable")
    assert redactor.scrub_folded("G", mode="ascii_printable") == "abcdefghijkl"
    # One edit per round, so two spans are charged and the confirmation pass
    # behind the spent budget charges nothing.
    assert tors.CompiledRedactor(_two_link_cascade(), max_rounds=2, max_spans=2).scrub("G") == (
        "abcdefghijkl"
    )
    with pytest.raises(ValueError, match="max_spans"):
        tors.CompiledRedactor(_two_link_cascade(), max_rounds=2, max_spans=1).scrub("G")


def test_multi_round_reports_keep_python_character_coordinates() -> None:
    redactor = tors.CompiledRedactor(
        [_rewrite("grow", 1, "G", "XY"), _rewrite("expand", 0, "XY", "é")],
        max_rounds=2,
    )
    text = "😀G"
    spans = [
        {"start": 1, "end": 2, "rule": "grow", "label": "grow"},
        {"start": 1, "end": 2, "rule": "expand", "label": "expand"},
    ]

    report = redactor.scrub_report(text)
    assert report["text"] == "😀é"
    assert report["spans"] == spans
    assert redactor.find_spans(text) == spans
    assert redactor.find_spans_folded(text, mode="nfkc_invisible") == spans


def test_a_third_link_refuses_at_two_rounds_and_converges_at_three() -> None:
    with pytest.raises(ValueError, match="max_rounds") as refused:
        tors.CompiledRedactor(_three_link_cascade(), max_rounds=2).scrub("ccc")
    assert getattr(refused.value, "kind", None) == "round_limit_exceeded"
    assert tors.CompiledRedactor(_three_link_cascade(), max_rounds=3).scrub("ccc") == "***"


def test_a_self_idempotent_rule_is_charged_once_across_rounds() -> None:
    # `password=<value>` renders `password=***`, so round 1 re-fires the same
    # rule on its own output and reproduces those bytes. That second match
    # must charge nothing: one span is the whole budget.
    redactor = tors.CompiledRedactor([tors.Rule.kv("kv", ["password"])], max_rounds=2, max_spans=1)
    assert redactor.scrub("password=hunter2") == "password=***"
    assert redactor.scrub_report("password=hunter2") == {
        "text": "password=***",
        "counts": {"kv": 1},
        "spans": [{"start": 0, "end": 16, "rule": "kv", "label": "kv"}],
    }
    # Round 0 changes no bytes on its own output, so the scan answers the
    # argument object itself.
    already_clean = "password=***"
    assert redactor.scrub(already_clean) is already_clean
    # The same suppression covers a URL rule that rewrites one URL to another.
    url_rule = tors.Rule.url("link", replace="https://masked.test")
    masked = tors.CompiledRedactor([url_rule], max_rounds=2, max_spans=1)
    assert masked.scrub("https://secret.test/path") == "https://masked.test"
    assert masked.scrub_report("https://secret.test/path")["counts"] == {"link": 1}


def test_multi_round_outputs_are_not_bound_by_max_input_chars() -> None:
    # `max_input_chars` admits input, never an intermediate or final output: a
    # 95-scalar input may converge to 106 scalars under a 100-scalar cap.
    text = "a" * 50 + "G" + "a" * 44
    capped = tors.CompiledRedactor(_two_link_cascade(), max_rounds=2, max_input_chars=100)
    assert len(capped.scrub(text)) == 106
    assert len(capped.scrub_folded(text, mode="ascii_printable")) == 106
    with pytest.raises(ValueError, match="max_input_chars") as refused:
        capped.scrub("a" * 101)
    assert getattr(refused.value, "kind", None) == "input_limit_exceeded"
    assert tors.CompiledRedactor(_two_link_cascade(), max_rounds=2).scrub("G") == "abcdefghijkl"


def test_the_growth_ceiling_refuses_a_runaway_later_round() -> None:
    # A 100-byte input and a 101-byte first round leave the ceiling at its
    # 64 KiB floor, so only the second round's expansion decides the outcome.
    text = "a" * 50 + "G" + "a" * 49

    def specs(expansion: str) -> list[dict[str, object]]:
        return [_rewrite("grow", 1, "G", "XY"), _rewrite("expand", 0, "XY", expansion)]

    assert len(tors.CompiledRedactor(specs("z" * 65_437), max_rounds=2).scrub(text)) == 65_536
    with pytest.raises(
        ValueError,
        match=(
            r"max_rounds growth ceiling exceeded: 65536 bytes from a 100-byte input "
            r'and a 101-byte first round \(rule "expand" in stage 0\)'
        ),
    ) as refused:
        tors.CompiledRedactor(specs("z" * 65_438), max_rounds=2).scrub(text)
    assert getattr(refused.value, "kind", None) == "round_limit_exceeded"

    # The growth-ceiling diagnostic names the offending rule and stage without
    # echoing matched input bytes.
    secret = "SECRET_GROWTH_TOKEN_987654"
    secret_growth = tors.CompiledRedactor(
        [
            _rewrite("seed", 2, secret, "TRIGGER"),
            _rewrite("burst", 1, "TRIGGER", "Z" * 35_000),
        ],
        max_rounds=2,
    )
    with pytest.raises(
        ValueError,
        match=r'max_rounds growth ceiling exceeded: .*\(rule "burst" in stage 1\)',
    ) as secret_refused:
        secret_growth.scrub(f"{secret} {secret}")
    assert getattr(secret_refused.value, "kind", None) == "round_limit_exceeded"
    assert secret not in str(secret_refused.value)
    assert "TRIGGER" not in str(secret_refused.value)


@pytest.mark.parametrize(
    ("specs", "text"),
    [
        (lambda: [_rewrite("double", 0, "a", "aa")], "a"),
        (
            lambda: [
                _rewrite("grow", 1, "G", "XY"),
                _rewrite("expand", 0, "XY", "z" * 65_438),
            ],
            "a" * 50 + "G" + "a" * 49,
        ),
    ],
    ids=["round-budget", "growth-ceiling"],
)
def test_round_refusals_route_through_the_limit_policy(
    specs: Callable[[], list[dict[str, object]]], text: str
) -> None:
    throwing = tors.CompiledRedactor(specs(), max_rounds=2)
    redacting = tors.CompiledRedactor(
        specs(),
        max_rounds=2,
        on_limit_exceeded="redact",
        overflow_replacement="[overflow]",
    )
    _expect_round_refusal(lambda: throwing.scrub(text))
    _expect_round_refusal(lambda: throwing.scrub_folded(text, mode="ascii_printable"))
    # The policy answers the two scrubs fail-closed; a report or a resolved
    # span list can never be fabricated from a scan that did not converge.
    assert redacting.scrub(text) == "[overflow]"
    assert redacting.scrub_folded(text, mode="ascii_printable") == "[overflow]"
    _expect_report_refusals(throwing, text)
    _expect_report_refusals(redacting, text)


def test_single_input_methods_stay_on_original_coordinates_across_rounds() -> None:
    redactor = tors.CompiledRedactor(_two_link_cascade(), max_rounds=2)
    # `expand` fires only on a later round's `XY`; the single-input
    # classification and the unresolved span report may not see it on `G`.
    assert redactor.contains("G") is True
    assert redactor.contains_folded("G", mode="ascii_printable") is True
    assert redactor.matched_labels("G") == ["grow"]
    assert redactor.matched_labels_folded("G", mode="ascii_printable") == ["grow"]
    unresolved = redactor.find_spans("G", resolve_overlaps=False)
    assert unresolved == [{"start": 0, "end": 1, "rule": "grow", "label": "grow"}]
    assert (
        redactor.find_spans_folded("G", mode="ascii_printable", resolve_overlaps=False)
        == unresolved
    )

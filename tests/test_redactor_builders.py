"""The rule builders and the direct mapping schema they produce.

Pinned by observable output: builder specs equal to their direct-mapping
dictionaries field for field (including defaults), closed-value annotations
matching the public contract, builder/direct interchangeability of compiled
behavior, the sequential builtin chain behind ``log:pg_detail_lines``, and
the refusal of a bare ``str`` sequence argument that would explode into
single-character list items.
"""

from __future__ import annotations

import inspect
from collections.abc import Sequence
from typing import Any, Literal, get_type_hints

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors

# --- the builders ----------------------------------------------------------


@given(
    st.lists(
        st.one_of(
            st.just("DETAIL:"),
            st.just("DETAIL"),
            st.just("\\n"),
            st.just("\\r"),
            st.just("\n"),
            st.just("\r\n"),
            st.sampled_from([" ", "|", "+", "'", '"', ")", "]", "x", "secret"]),
        ),
        max_size=16,
    ).map("".join)
)
@settings(max_examples=500, deadline=None, derandomize=True)
def test_builtin_pg_detail_lines_matches_the_sequential_builtin_chain(text: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "builtin",
                "name": "detail",
                "builtin": "log:pg_detail_lines",
                "replace": tors.Replace.drop(),
            }
        ]
    )

    assert redactor.scrub(text) == tors.scrub_log_text(text, rules=["pg_detail_lines"])


def test_direct_builder_closed_value_annotations_match_the_public_contract() -> None:
    assert get_type_hints(tors.Rule.context)["redact_target"] == Literal["value", "full"]
    assert get_type_hints(tors.Rule.kv)["key_match"] == tors.RedactorMatchMode
    assert get_type_hints(tors.Rule.kv)["anchors"] == Sequence[tors.RedactorAnchor]
    assert get_type_hints(tors.Rule.kv)["quote_modes"] == Sequence[tors.RedactorQuoteMode]
    assert get_type_hints(tors.Rule.kv)["case_fold"] == tors.KeyCaseFold
    assert get_type_hints(tors.Rule.kv)["validator"] == tors.RedactorValidator | None
    assert get_type_hints(tors.Rule.prefix)["tail_charset"] == (
        tors.RedactorCharsetName | dict[str, Any]
    )
    assert get_type_hints(tors.Rule.prefix)["left_boundary"] == (
        tors.RedactorBoundaryName | dict[str, Any]
    )
    assert get_type_hints(tors.Seg.run)["charset"] == tors.RedactorCharsetName | dict[str, Any]
    parameters = inspect.signature(tors.Rule.kv).parameters
    assert parameters["key_match"].default == "exact"
    assert parameters["anchors"].default == ("query", "conninfo")
    assert parameters["quote_modes"].default == ("single", "double", "unquoted")
    assert parameters["case_fold"].default == "ascii"
    assert parameters["split_camel_case"].default is False
    assert parameters["separator_equivalence"].default is False
    assert inspect.signature(tors.Rule.builtin).parameters[
        "allow_case_insensitive"
    ].default is False


def test_builders_produce_the_direct_mapping_schema() -> None:
    assert tors.Rule.prefix("sk", ["sk-"], min_tail=4) == {
        "kind": "prefix",
        "name": "sk",
        "prefixes": ["sk-"],
        "min_tail": 4,
        "max_tail": None,
        "maximal": True,
        "tail_charset": "token",
        "case_insensitive": False,
        "left_boundary": "token",
        "right_boundary": "none",
        "escape_carveouts": False,
        "validator": None,
        "allow_prefixes": [],
        "allow_exact": [],
        "allow_case_insensitive": False,
        "label": None,
        "priority": 0,
        "stage": 0,
        "replace": None,
    }
    assert tors.Rule.builtin("b", "log:jwt_tokens") == {
        "kind": "builtin",
        "name": "b",
        "builtin": "log:jwt_tokens",
        "allow_prefixes": [],
        "allow_exact": [],
        "allow_case_insensitive": False,
        "label": None,
        "priority": 0,
        "stage": 0,
        "replace": None,
    }
    assert tors.Rule.kv("k", ["password"])["case_fold"] == "ascii"
    assert tors.Rule.kv("k", ["password"])["split_camel_case"] is False
    assert tors.Rule.kv("k", ["password"])["separator_equivalence"] is False
    assert tors.Rule.literals("l", ["alpha-secret"]) == {
        "kind": "literals",
        "name": "l",
        "literals": ["alpha-secret"],
        "case_insensitive": False,
        "left_boundary": "none",
        "right_boundary": "none",
        "validator": None,
        "allow_prefixes": [],
        "allow_exact": [],
        "allow_case_insensitive": False,
        "label": None,
        "priority": 0,
        "stage": 0,
        "replace": None,
    }
    assert tors.Seg.digits(4, 8) == {
        "kind": "run",
        "charset": "digits",
        "min": 4,
        "max": 8,
        "maximal": False,
        "capture": False,
    }
    assert tors.Replace.mask_capture() == {"mode": "mask_capture", "mask": "***"}
    assert tors.Replace.token() == {"mode": "token", "prefix": None}


@pytest.mark.parametrize(
    "built, direct",
    [
        (
            tors.Rule.prefix("p", ["sk-"], min_tail=4),
            {"kind": "prefix", "name": "p", "prefixes": ["sk-"], "min_tail": 4},
        ),
        (
            tors.Rule.segment("s", [tors.Seg.literal("abc")]),
            {
                "kind": "segment",
                "name": "s",
                "segments": [tors.Seg.literal("abc")],
            },
        ),
        (
            tors.Rule.context("c", ["dob"], [tors.Seg.digits(8)], validator="calendar_date"),
            {
                "kind": "context",
                "name": "c",
                "phrases": ["dob"],
                "value_segments": [tors.Seg.digits(8)],
                "validator": "calendar_date",
            },
        ),
        (
            tors.Rule.kv("k", ["password"], replace=tors.Replace.literal("[x]")),
            {
                "kind": "kv",
                "name": "k",
                "keys": ["password"],
                "replace": tors.Replace.literal("[x]"),
            },
        ),
        (
            tors.Rule.builtin("b", "log:jwt_tokens", stage=2),
            {"kind": "builtin", "name": "b", "builtin": "log:jwt_tokens", "stage": 2},
        ),
        (
            tors.Rule.literals("l", ["alpha-secret"], left_boundary="token"),
            {
                "kind": "literals",
                "name": "l",
                "literals": ["alpha-secret"],
                "left_boundary": "token",
            },
        ),
    ],
)
def test_builder_and_direct_spec_are_interchangeable(
    built: dict[str, object], direct: dict[str, object]
) -> None:
    text = "sk-abc12345 dob 02/29/2024 ?password=x"
    assert tors.CompiledRedactor([built]).scrub(text) == tors.CompiledRedactor([direct]).scrub(
        text
    )
    assert tors.CompiledRedactor([built]).find_spans(text) == tors.CompiledRedactor(
        [direct]
    ).find_spans(text)


@pytest.mark.parametrize(
    ("build", "param"),
    [
        (lambda value: tors.Rule.prefix("p", value), "prefixes"),
        (lambda value: tors.Rule.literals("l", value), "literals"),
        (lambda value: tors.Rule.segment("s", value), "segments"),
        (lambda value: tors.Rule.context("c", value, [tors.Seg.digits(4)]), "phrases"),
        (lambda value: tors.Rule.context("c", ["dob"], value), "value_segments"),
        (lambda value: tors.Rule.kv("k", value), "keys"),
        (lambda value: tors.Rule.kv("k", ["password"], anchors=value), "anchors"),
        (
            lambda value: tors.Rule.kv("k", ["password"], quote_modes=value),
            "quote_modes",
        ),
        (lambda value: tors.Rule.prefix("p", ["sk-"], allow_prefixes=value), "allow_prefixes"),
        (lambda value: tors.Rule.prefix("p", ["sk-"], allow_exact=value), "allow_exact"),
        (lambda value: tors.Rule.url("u", schemes=value), "schemes"),
        (lambda value: tors.Rule.url("u", allow_hosts=value), "allow_hosts"),
    ],
    ids=lambda cell: cell if isinstance(cell, str) else "",
)
def test_a_bare_str_sequence_argument_is_refused_by_the_builder(
    build: object, param: str
) -> None:
    """``str`` satisfies ``Sequence[str]``, so ``list("Bearer")`` is a rule
    whose phrases are single letters — a rule that scans different text than
    the caller wrote. The engine refuses that value in the direct mapping
    schema, and the builders must refuse it identically or the two spellings
    stop being interchangeable.

    Red→green: before the guard the builder emitted ``['B', 'e', 'a', ...]``
    and ``CompiledRedactor([that])`` compiled happily, redacting every ``e``
    followed by digits.
    """
    with pytest.raises(TypeError, match=rf"{param} must be a sequence"):
        build("Bearer")  # type: ignore[operator]

"""The named validators and charset specs that gate rule matches.

Pinned by observable output: each named validator accepting its good shape
and rejecting its bad one at scan time, the refusal of an unknown validator
name at compile time, and every named charset admitting its member character
while excluding the outsider.
"""

from __future__ import annotations

import pytest

import tors

# --- validators ------------------------------------------------------------


@pytest.mark.parametrize(
    ("validator", "value_segments", "good", "bad"),
    [
        ("luhn", [{"kind": "run", "charset": "digits", "min": 16, "max": 16, "maximal": False}],
         "4111111111111111", "4111111111111112"),
        ("iban_mod97", [{"kind": "run", "charset": "alnum", "min": 15, "max": 34}],
         "GB82WEST12345698765432", "GB82WEST12345698765433"),
        ("ipv4", [{"kind": "run", "charset": {"chars": "0123456789."}, "min": 7, "max": 15}],
         "192.168.0.1", "256.0.0.1"),
        ("us_ssn", [{"kind": "run", "charset": {"chars": "0123456789-"}, "min": 11, "max": 11}],
         "123-45-6789", "666-45-6789"),
        ("us_aba_routing", [{"kind": "run", "charset": "digits", "min": 9, "max": 9}],
         "021000021", "021000022"),
        ("us_npi_luhn", [{"kind": "run", "charset": "digits", "min": 10, "max": 10}],
         "1234567893", "1234567890"),
        ("has_digit", [{"kind": "run", "charset": "non_ws_delim", "min": 4}], "ab1d", "abxd"),
        ("geo_coordinates",
         [{"kind": "run", "charset": {"chars": "-0123456789, ."}, "min": 5, "max": 24}],
         "37.7749, -122.4194", "95.1234, 10.1234"),
        ("calendar_date",
         [{"kind": "run", "charset": {"chars": "0123456789/-"}, "min": 8, "max": 10}],
         "02/29/2024", "02/29/2023"),
    ],
)
def test_every_validator_gates_its_rule(
    validator: str,
    value_segments: list[dict[str, object]],
    good: str,
    bad: str,
) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "field",
                "phrases": ["id"],
                "sep_chars": " \t:",
                "value_segments": value_segments,
                "validator": validator,
                "right_boundary": "none",
            }
        ]
    )
    assert redactor.scrub(f"id: {good}") == "id: ***"
    assert redactor.scrub(f"id: {bad}") == f"id: {bad}"


def test_unknown_validator_is_refused() -> None:
    with pytest.raises(ValueError, match="validator"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "prefix",
                    "name": "x",
                    "prefixes": ["a"],
                    "min_tail": 1,
                    "validator": "regex",
                }
            ]
        )


@pytest.mark.parametrize(
    ("charset", "member", "outsider"),
    [
        ("alnum", "1", "-"),
        ("alpha", "a", "1"),
        ("digits", "7", "a"),
        ("hex", "f", "g"),
        ("upper_alnum", "A", "a"),
        ("token", "_", "."),
        ("token_dot", ".", "/"),
        ("base64", "+", "!"),
        ("path_seg", "-", "/"),
        ("non_ws_delim", "!", " "),
    ],
)
def test_each_named_charset_spec(charset: str, member: str, outsider: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "two",
                "segments": [
                    {"kind": "run", "charset": charset, "min": 2, "max": 2, "maximal": False}
                ],
                "left_boundary": "none",
                "right_boundary": "none",
            }
        ]
    )
    assert redactor.scrub(member * 2) == "***"
    assert redactor.scrub(member + outsider) == member + outsider

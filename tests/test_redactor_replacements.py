"""Replacement modes: literal, template, drop, token, and mask_capture.

Pinned by observable output: literal/template/drop behavior and the
unmatched-placeholder refusal, pinned token digests for every salt spelling,
verbatim metadata substitution inside a template label, the value/full
redaction-target contract for context drops, cached-suffix safety when an
overlapping candidate has an empty capture, whole-value mask coverage, and
frame preservation with capture-scoped validation under mask_capture.
"""

from __future__ import annotations

import pytest

import tors
from redactor_support import DEFAULT_SALT, digest

# --- replacements ----------------------------------------------------------


def test_literal_template_and_drop_replacements() -> None:
    literal = tors.CompiledRedactor(
        [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}]
    )
    assert literal.scrub("sk-abc12345") == "***"
    templated = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "sk",
                "label": "api key",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "replace": {"mode": "template", "template": "<{label}|{rule}>"},
            }
        ]
    )
    assert templated.scrub("sk-abc12345") == "<api key|sk>"
    dropped = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "sk",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "replace": {"mode": "drop"},
            }
        ]
    )
    assert dropped.scrub("a sk-abc12345 b") == "a  b"
    with pytest.raises(ValueError, match="placeholder"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "prefix",
                    "name": "sk",
                    "prefixes": ["sk-"],
                    "min_tail": 4,
                    "replace": {"mode": "template", "template": "{nope}"},
                }
            ]
        )


@pytest.mark.parametrize(
    ("salt", "expected"),
    [
        (None, digest(DEFAULT_SALT, "secret1234567890")),
        ("", digest("", "secret1234567890")),
        ("custom", digest("custom", "secret1234567890")),
    ],
)
def test_token_replacement_pins_every_salt_spelling(salt: str | None, expected: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "token",
                "prefixes": ["secret"],
                "min_tail": 6,
                "replace": {"mode": "token", "prefix": "tok"},
            }
        ],
        salt=salt,
    )
    # Pinned golden digests: sha256(salt || match)'s first 12 hex chars.
    assert redactor.scrub("secret1234567890") == f"tok~{expected}"
    assert expected == {
        None: "a53aa2d1d971",
        "": "23f4d99f562b",
        "custom": "571dab0e0062",
    }[salt]


def test_template_rejects_an_unmatched_closing_brace_before_a_placeholder() -> None:
    with pytest.raises(ValueError, match="unmatched"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "prefix",
                    "name": "sk",
                    "prefixes": ["sk-"],
                    "min_tail": 4,
                    "replace": {"mode": "template", "template": "}{rule}"},
                }
            ]
        )


def test_template_substitutes_metadata_verbatim() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "actual-rule",
                "label": "{rule}",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "replace": {"mode": "template", "template": "<{label}|{rule}>"},
            }
        ]
    )

    # Placeholder recognition belongs to the template, not to the metadata
    # inserted into it. A label that literally says `{rule}` stays literal.
    assert redactor.scrub("sk-abc12345") == "<{rule}|actual-rule>"


def test_context_drop_honours_the_value_redaction_target() -> None:
    value = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "auth",
                "phrases": ["bearer"],
                "value_segments": [{"kind": "run", "charset": "token", "min": 6}],
                "redact_target": "value",
                "replace": tors.Replace.drop(),
            }
        ]
    )
    full = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "auth",
                "phrases": ["bearer"],
                "value_segments": [{"kind": "run", "charset": "token", "min": 6}],
                "redact_target": "full",
                "replace": tors.Replace.drop(),
            }
        ]
    )

    assert value.scrub("Bearer secret123") == "Bearer "
    assert full.scrub("Bearer secret123") == ""


def test_context_empty_capture_after_a_cached_suffix_does_not_panic() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "digits",
                "phrases": ["a", "b1"],
                "value_segments": [tors.Seg.run("non_ws_delim", min=0)],
                "sep_chars": " :",
                "max_sep_bytes": 1,
                "left_boundary": "none",
                "right_boundary": "none",
                "validator": "has_digit",
            }
        ]
    )

    # The `a` candidate caches suffixes for `:b1:`. The overlapping `b1`
    # candidate then has an empty capture at the same end; it is invalid,
    # not an index past the cached verdicts.
    assert redactor.scrub("a :b1:") == "a ***"


def test_context_mask_capture_covers_the_whole_value_not_a_marked_subsegment() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "field",
                "phrases": ["id"],
                "sep_chars": ":",
                "value_segments": [
                    {"kind": "literal", "value": "abc", "capture": True},
                    {"kind": "literal", "value": "def"},
                ],
                "replace": tors.Replace.mask_capture(),
            }
        ]
    )

    assert redactor.scrub("id:abcdef") == "id:***"


def test_mask_capture_preserves_the_frame_and_validates_the_capture() -> None:
    prefix = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "sk",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "replace": tors.Replace.mask_capture(),
            }
        ]
    )
    assert prefix.scrub("sk-abc12345") == "sk-***"
    context = tors.CompiledRedactor(
        [
            {
                "kind": "context",
                "name": "bearer",
                "phrases": ["bearer"],
                "value_segments": [{"kind": "run", "charset": "token", "min": 6}],
                "replace": tors.Replace.mask_capture("###"),
            }
        ]
    )
    assert context.scrub("Bearer secret1234567890") == "Bearer ###"
    kv = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "replace": tors.Replace.mask_capture(),
            }
        ]
    )
    assert kv.scrub("?password=hunter2") == "?password=***"
    captured = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "card",
                "segments": [
                    {"kind": "literal", "value": "card:"},
                    {"kind": "run", "charset": "digits", "min": 16, "max": 16, "maximal": False,
                     "capture": True},
                ],
                "validator": "luhn",
                "replace": tors.Replace.mask_capture(),
            }
        ]
    )
    assert captured.scrub("card:4111111111111111") == "card:***"
    # The validator checks the CAPTURE: the frame is not a Luhn number, so a
    # rule validating the full span would never fire.
    assert captured.scrub("card:4111111111111112") == "card:4111111111111112"

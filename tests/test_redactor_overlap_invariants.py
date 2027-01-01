"""Fail-closed overlap invariants: a partial overlap merges into a union
that leaves no fragment in clear.

Pinned by observable output: an allowlisted or validator-rejected
high-priority candidate can never hide a secret it overlaps, same-rule
segment and kv partial overlaps leave no tail, a token replacement digests
the whole merged union, expanded capture and mask unions cover the other
secret's tail, same-value context alternatives preserve JSON frames, and
folded stages keep their stage semantics, fold later-stage inputs created by
replacements, and stay well-formed when NFKC expansion empties a capture.
"""

from __future__ import annotations

import pytest

import tors
from redactor_support import DEFAULT_SALT, digest

# --- fail-closed invariants ------------------------------------------------


def test_an_allowlisted_high_priority_candidate_cannot_hide_a_secret() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "outer",
                "priority": 10,
                "prefixes": ["aa-"],
                "min_tail": 4,
                "allow_prefixes": ["aa-AAAA"],
                "replace": tors.Replace.literal("[outer]"),
            },
            {
                "kind": "prefix",
                "name": "inner",
                "prefixes": ["secret"],
                "min_tail": 5,
                "left_boundary": "word",
            },
        ]
    )
    assert redactor.scrub("aa-AAAA-secret12345") == "aa-AAAA-***"


def test_a_validator_rejected_high_priority_candidate_cannot_hide_a_secret() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "prefix",
                "name": "outer",
                "priority": 10,
                "prefixes": ["abcdefgh-"],
                "min_tail": 4,
                "validator": "luhn",
                "replace": tors.Replace.literal("[outer]"),
            },
            {
                "kind": "prefix",
                "name": "inner",
                "prefixes": ["secret"],
                "min_tail": 3,
                "left_boundary": "word",
            },
        ]
    )
    assert redactor.scrub("abcdefgh-secret123") == "abcdefgh-***"


def test_partial_overlap_merges_into_a_fail_closed_union() -> None:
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
                "replace": tors.Replace.literal("<B>"),
            },
        ]
    )
    # The union [0..15) is redacted whole, with the higher-priority rule's
    # metadata and a single count entry.
    assert redactor.scrub("abcdefghijklmno!") == "<A>!"
    assert redactor.scrub_report("abcdefghijklmno!")["counts"] == {"outer": 1}


def test_same_rule_segment_partial_overlap_does_not_leave_a_tail() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "marker",
                [tors.Seg.literal("aba")],
                left_boundary="none",
                right_boundary="none",
            )
        ]
    )

    # The matches at [0, 3) and [2, 5) are both survivors. Spending the
    # first match during enumeration hides the second and exposes its tail.
    assert redactor.scrub("ababa") == "***"
    assert redactor.find_spans("ababa") == [
        {"start": 0, "end": 5, "rule": "marker", "label": "marker"}
    ]
    # The folded lane shares the enumeration and maps the union back to the
    # original fullwidth scalar rather than leaving its tail folded away.
    assert redactor.scrub_folded("abａba") == "***"


def test_same_rule_kv_partial_overlap_does_not_leave_a_quoted_tail() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "creds",
                ["password"],
                key_match="substring",
                anchors=[],
                quote_modes=["unquoted", "double"],
            )
        ]
    )
    text = 'password=x:password="secret"'

    # The outer unquoted value ends at the inner value's opening quote. The
    # nested double-quoted pair starts inside that match but ends after it;
    # consuming the outer pair would leave the quoted secret in the output.
    assert redactor.scrub(text) == "***"
    assert redactor.find_spans(text) == [
        {"start": 0, "end": len(text), "rule": "creds", "label": "creds"}
    ]
    assert redactor.scrub_folded('password=x:password＝"secret"') == "***"


def test_token_replacement_digests_the_whole_merged_union() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "outer",
                "priority": 10,
                "segments": [{"kind": "literal", "value": "abcdefghij"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.token(),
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
    assert redactor.scrub("abcdefghijklmno!") == f"~{digest(DEFAULT_SALT, 'abcdefghijklmno')}!"


@pytest.mark.parametrize("replace", [tors.Replace.literal("<redacted>"), tors.Replace.token()])
def test_an_expanded_capture_union_never_preserves_the_other_secrets_tail(
    replace: dict[str, object],
) -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "kv",
                "name": "password",
                "keys": ["password"],
                "priority": 10,
                "replace": replace,
            },
            {
                "kind": "segment",
                "name": "overlapping_secret",
                "segments": [{"kind": "literal", "value": "cdef&next"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )

    # The KV candidate owns `password=abcdef`; the second secret overlaps at
    # `c` and extends through `&next`. Preserving only the KV capture would
    # leak `&next`, so an expanded union must be replaced as a whole.
    expected = (
        f"~{digest(DEFAULT_SALT, 'password=abcdef&next')}"
        if replace["mode"] == "token"
        else "<redacted>"
    )
    assert redactor.scrub("password=abcdef&next") == expected


def test_an_expanded_mask_capture_falls_back_to_the_whole_union() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "outer",
                "priority": 10,
                "segments": [
                    {"kind": "literal", "value": "abcdef"},
                    {"kind": "run", "charset": "alpha", "min": 4, "max": 4, "maximal": False,
                     "capture": True},
                ],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.mask_capture("<mask>"),
            },
            {
                "kind": "segment",
                "name": "inner",
                "segments": [{"kind": "literal", "value": "ghijklmno"}],
                "left_boundary": "none",
                "right_boundary": "none",
            },
        ]
    )
    # Unexpanded: the captured tail is masked, the frame survives.
    assert redactor.scrub("abcdefghij!") == "abcdef<mask>!"
    # Expanded: the union [0..15) grows past `outer`'s own bounds, so the
    # whole union is masked — never the frame of a span it no longer owns.
    assert redactor.scrub("abcdefghijklmno!") == "<mask>!"


def test_same_value_context_alternatives_preserve_json_frames() -> None:
    array_chars = (
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789=;/ _.-"
    )

    def array_context(name: str, priority: int, peel: bool) -> dict[str, object]:
        value_segments: list[dict[str, object]] = [
            {"kind": "literal", "value": ' ["'},
            {
                "kind": "repeat",
                "item": {
                    "kind": "run",
                    "charset": {"chars": array_chars},
                    "min": 1,
                    "maximal": True,
                },
                "min": 1,
                "max": 16,
                "sep": '", "',
            },
            {"kind": "literal", "value": '"]'},
        ]
        if peel:
            value_segments.append(
                {"kind": "run", "charset": "non_ws_delim", "min": 1, "max": 1}
            )
        return {
            "kind": "context",
            "name": name,
            "priority": priority,
            "phrases": ['set-cookie"', 'x-api-key"'],
            "value_segments": value_segments,
            "sep_chars": ":",
            "max_sep_bytes": 1,
            "left_boundary": "word",
            "right_boundary": "word",
            "redact_target": "value",
            "replace": tors.Replace.literal(' "***"'),
        }

    rules = [array_context("full_array", 4, False), array_context("prefix_peel", 3, True)]
    redactor = tors.CompiledRedactor(rules)
    two_rounds = tors.CompiledRedactor(rules, max_rounds=2)
    cases = [
        (
            '{"set-cookie": ["session=abc; Path=/"]}',
            '{"set-cookie": "***"}',
            [{"start": 2, "end": 38, "rule": "full_array", "label": "full_array"}],
            [
                {"start": 2, "end": 38, "rule": "full_array", "label": "full_array"},
                {"start": 2, "end": 39, "rule": "prefix_peel", "label": "prefix_peel"},
            ],
        ),
        (
            '{"headers": {"x-api-key": ["k1", "k2"]}, "status": 200}',
            '{"headers": {"x-api-key": "***"}, "status": 200}',
            [{"start": 14, "end": 38, "rule": "full_array", "label": "full_array"}],
            [
                {"start": 14, "end": 38, "rule": "full_array", "label": "full_array"},
                {"start": 14, "end": 39, "rule": "prefix_peel", "label": "prefix_peel"},
            ],
        ),
    ]
    for text, expected, resolved, unresolved in cases:
        assert redactor.scrub(text) == expected
        report = redactor.scrub_report(text)
        assert report["text"] == expected
        assert report["counts"] == {"full_array": 1}
        assert report["spans"] == resolved
        assert redactor.find_spans(text) == resolved
        assert redactor.find_spans(text, resolve_overlaps=False) == unresolved
        assert redactor.contains(text) is True
        assert redactor.matched_labels(text) == ["full_array", "prefix_peel"]
        assert redactor.scrub_folded(text, mode="ascii_printable") == expected
        assert redactor.find_spans_folded(text, mode="ascii_printable") == resolved
        assert two_rounds.scrub(text) == expected
        assert two_rounds.scrub(expected) is expected


def test_scrub_folded_preserves_stage_semantics_when_the_fold_is_not_identity() -> None:
    rules = [
        {
            "kind": "prefix",
            "name": "first",
            "prefixes": ["sk-"],
            "min_tail": 4,
            "replace": tors.Replace.literal("<one>"),
            "stage": 0,
        },
        {
            "kind": "segment",
            "name": "second",
            "segments": [{"kind": "literal", "value": "<one>"}],
            "left_boundary": "none",
            "right_boundary": "none",
            "replace": tors.Replace.literal("<two>"),
            "stage": 1,
        },
    ]
    redactor = tors.CompiledRedactor(rules)

    assert redactor.scrub_folded("sk-abc12345") == "<two>"
    # An unrelated non-ASCII scalar makes the fold non-identity; it must not
    # disable the second stage for the same secret.
    assert redactor.scrub_folded("sk-abc12345 é", mode="ascii_printable") == "<two> é"


def test_scrub_folded_folds_a_later_stage_input_created_by_a_replacement() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "plant",
                "segments": [{"kind": "literal", "value": "plant"}],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.literal("sk-\u200babc12345"),
            },
            {
                "kind": "prefix",
                "name": "secret",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "stage": 1,
            },
        ]
    )

    # The argument's ASCII identity fold says nothing about the stage-1 input:
    # stage 0's replacement introduces the zero-width space that stage 1 must
    # fold away before looking for the secret.
    assert redactor.scrub_folded("plant", mode="ascii_printable") == "***"


def test_scrub_folded_empty_capture_after_nfkc_expansion_stays_well_formed() -> None:
    redactor = tors.CompiledRedactor(
        [
            {
                "kind": "segment",
                "name": "empty-value",
                "segments": [
                    {"kind": "literal", "value": "id:"},
                    {"kind": "run", "charset": "non_ws_delim", "min": 1},
                    {"kind": "run", "charset": "digits", "min": 0, "capture": True},
                ],
                "left_boundary": "none",
                "right_boundary": "none",
                "replace": tors.Replace.mask_capture(),
            }
        ]
    )
    text = "id:\ufdfa\u200b"

    # U+FDFA expands to 18 folded scalars and the trailing zero-width space
    # is dropped. The empty capture must map to ONE original boundary, not
    # clamp its start past its end and drop original bytes. The raw scan of
    # this text matches a longer span of the same rule, so its capture wins and
    # the folded answer stays identical to `scrub`'s.
    assert redactor.scrub_folded(text) == "id:\ufdfa\u200b***"
    assert redactor.scrub_folded(text) == redactor.scrub(text)

    # Splitting the keyword with an invisible scalar leaves only the folded
    # lane matching, which pins the mapped empty capture itself.
    split = "i\u200bd:\ufdfa\u200b"
    assert redactor.contains(split) is False
    assert redactor.scrub_folded(split) == "i\u200bd:\ufdfa***\u200b"



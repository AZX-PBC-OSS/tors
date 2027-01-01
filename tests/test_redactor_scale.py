"""Adversarial shapes at scale: dense rules, deep nesting, long runs, and
cross-stage composition keep budgets, stage order, and provenance exact.

Pinned by observable output: exact nested prefix validator families,
identity on near misses, exact end-to-end dense reports, linear-scan
validator refusals, ``max_spans`` counting redactions not candidates, a
staged literal pipeline matching an independent provenance oracle, folded
redaction covering dropped boundary scalars, hyphen left-boundary spans,
strict subsumption around bare scheme credentials, URI query frames not
leaking following bare credentials, companion coverage across multiple
frames and after inline frame capacity, escaped oauth query siblings
surviving api-key composition, exempt outer api-keys not suppressing
nested oauth, order invariance of equal-end anchor suppression, priority
survivors not shadowed, serialized header arrays with per-element
allowlists agreeing across expanded and reversed stages, api-key query
fixed points, owner lanes mirrored on tail-guarded spans, cross-stage
filtered owners never re-masked, allowlisted api-key fallbacks and quoted
correlations, json-shaped conninfo tails as single-pass fixed points, and
folded confirmation preserving carried raw owner claims.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

import tors
from redactor_support import DEFAULT_SALT, digest

# --- adversarial shapes at scale -------------------------------------------


@pytest.mark.parametrize(
    ("validator", "text", "expected"),
    [
        ("has_digit", "sk-" * 2_000 + "1", "***"),
        ("has_digit", "sk-" * 2_000, "sk-" * 2_000),
        ("geo_coordinates", "sk-" * 2_000, "sk-" * 2_000),
        ("luhn", "sk-" * 2_000, "sk-" * 2_000),
    ],
    ids=["has_digit-match", "has_digit-all-fail", "geo-all-fail", "luhn-all-fail"],
)
def test_nested_prefix_validator_family_is_exact(
    validator: str, text: str, expected: str
) -> None:
    """A nested capture family — every marker sees the same tail run — is
    answered once per sweep, not once per start: the digit-bearing tail
    scrubs and each all-fail family is identity, exactly."""
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "sk", ["sk-"], min_tail=1, left_boundary="none", validator=validator
            )
        ]
    )
    assert redactor.scrub(text) == expected


def test_nested_kv_geo_near_miss_is_identity() -> None:
    """The `kv` arm enumerates the candidates nested in a rejected value, so
    its captures are no longer disjoint: a quoted capture shares its end
    with the comma-free unquoted family inside it. One suffix pass answers
    that family; without it every nested start would re-walk the tail."""
    geo_kv = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "geo",
                ["password"],
                key_match="substring",
                anchors=[],
                quote_modes=["single", "unquoted"],
                validator="geo_coordinates",
            )
        ]
    )
    text = "password='" + "1=" * 2_000 + "'"
    assert geo_kv.scrub(text) == text


@pytest.mark.parametrize(
    "value",
    [
        "'" + "1" * 2_000 + ",0=password=x'",
        '"' + "1" * 2_000 + ',0=password=x"',
        '\\"' + "1" * 2_000 + ',0=password=x\\"',
        "\\'" + "1" * 2_000 + ",0=password=x\\'",
        # The libpq case is the doubled quote: `''` is content, not a
        # close, so the whole value is still one run.
        "'" + "1" * 2_000 + "''0,0,0=password=x'",
    ],
    ids=["single", "double", "escaped-double", "escaped-single", "libpq_single"],
)
def test_quoted_comma_bearing_kv_near_miss_is_identity(value: str) -> None:
    """A quoted `kv` capture hands the validator the inner value rather
    than a leading quote, so a comma-bearing near-miss is SCANNED instead
    of refused at byte 0. The value opens one quote run; the comma makes
    it un-sweepable, so that one scan must stay the only one — a quadratic
    shape would re-read the tail once per candidate. The out-of-range
    `lat` makes the geo scan read every digit before rejecting it, and
    the `=password=x` tail keeps the delimiter enumeration busy behind
    that one quoted value."""
    comma_geo = tors.CompiledRedactor(
        [
            tors.Rule.kv(
                "geo",
                ["password"],
                key_match="substring",
                anchors=[],
                quote_modes=[
                    "single",
                    "double",
                    "json_escaped",
                    "libpq_single",
                    "unquoted",
                ],
                validator="geo_coordinates",
            )
        ]
    )
    text = "password=" + value
    assert comma_geo.scrub(text) == text


def test_dense_report_is_exact_end_to_end() -> None:
    """One span per two bytes, so the report is as long as the input and
    every ordering/mapping step sees Theta(n) spans. The full pipeline —
    scrub, the ordered report spans, and the unresolved span list — stays
    exact."""
    dense = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "ab",
                [tors.Seg.literal("ab")],
                left_boundary="none",
                right_boundary="none",
            )
        ]
    )
    units = 2_000
    text = "ab" * units
    assert dense.scrub(text) == "***" * units
    report = dense.scrub_report(text)
    assert len(report["spans"]) == units
    assert report["spans"][-1] == {
        "start": 2 * units - 2,
        "end": 2 * units,
        "rule": "ab",
        "label": "ab",
    }
    assert len(dense.find_spans(text, resolve_overlaps=False)) == units


def test_geo_validator_refuses_a_capture_it_cannot_scan_linearly() -> None:
    """`geo_coordinates` reads a comma-separated decimal pair, which cannot
    be derived from a shared tail: a nestable capture that may be both
    unbounded and comma-bearing is refused, and every shape that stays
    linear compiles."""
    comma = {"chars": "0123456789,"}
    with pytest.raises(ValueError, match="set max_tail"):
        tors.CompiledRedactor(
            [
                tors.Rule.prefix(
                    "x",
                    ["a-"],
                    min_tail=1,
                    tail_charset=comma,
                    validator="geo_coordinates",
                )
            ]
        )
    tors.CompiledRedactor(
        [
            tors.Rule.prefix(
                "x",
                ["a-"],
                min_tail=1,
                max_tail=24,
                tail_charset=comma,
                validator="geo_coordinates",
            )
        ]
    )
    # A comma-free charset needs no bound: one suffix pass answers it.
    tors.CompiledRedactor(
        [tors.Rule.prefix("x", ["a-"], min_tail=1, validator="geo_coordinates")]
    )
    with pytest.raises(ValueError, match="give every run a max"):
        tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "x",
                    ["geo"],
                    [tors.Seg.run(comma, min=1), tors.Seg.literal(","),
                     tors.Seg.run("digits", min=1)],
                    validator="geo_coordinates",
                )
            ]
        )
    tors.CompiledRedactor(
        [
            tors.Rule.context(
                "x",
                ["geo"],
                [tors.Seg.run({"chars": "0123456789, ."}, min=5, max=24)],
                validator="geo_coordinates",
            )
        ]
    )
    # Bounding only the number of parts does not bound a delimited
    # capture: one part can still consume the whole comma-bearing run.
    with pytest.raises(ValueError, match="give every run a max"):
        tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "x",
                    ["geo"],
                    [
                        tors.Seg.delimited(
                            ",",
                            comma,
                            min_parts=1,
                            max_parts=1,
                            max_part_len=None,
                            capture=True,
                        )
                    ],
                    validator="geo_coordinates",
                )
            ]
        )
    # A Repeat's separator is part of its capture too. An unbounded item
    # plus a comma separator is the same nested-validation hazard even
    # when the item's own charset is comma-free.
    with pytest.raises(ValueError, match="give every run a max"):
        tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "x",
                    ["geo"],
                    [
                        tors.Seg.repeat(
                            tors.Seg.run("digits", min=1),
                            min=1,
                            max=2,
                            sep=",",
                            capture=True,
                        )
                    ],
                    validator="geo_coordinates",
                )
            ]
        )
    # Context validation always sees the whole value, not just a marked
    # segment. A bounded marker cannot make an adjacent unbounded
    # comma-bearing run cheap to validate.
    with pytest.raises(ValueError, match="give every run a max"):
        tors.CompiledRedactor(
            [
                tors.Rule.context(
                    "x",
                    ["geo"],
                    [
                        tors.Seg.run(comma, min=1, max=4, capture=True),
                        tors.Seg.run(comma, min=1),
                    ],
                    validator="geo_coordinates",
                )
            ]
        )
    # A segment rule's capture is its last capture-marked segment (or the
    # whole match), and a validator-rejected match no longer consumes its
    # span, so distinct starts can share one capture end: an unbounded
    # comma-bearing capture is the same quadratic shape and is refused.
    with pytest.raises(ValueError, match="give every run a max"):
        tors.CompiledRedactor(
            [
                tors.Rule.segment(
                    "x",
                    [
                        tors.Seg.run({"chars": "0123456789"}, min=1),
                        tors.Seg.literal(", "),
                        tors.Seg.run("digits", min=1),
                    ],
                    left_boundary="none",
                    right_boundary="none",
                    validator="geo_coordinates",
                )
            ]
        )
    # Bounding the runs restores the linear shape.
    tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "x",
                [
                    tors.Seg.run({"chars": "0123456789"}, min=1, max=24),
                    tors.Seg.literal(", "),
                    tors.Seg.run("digits", min=1, max=24),
                ],
                left_boundary="none",
                right_boundary="none",
                validator="geo_coordinates",
            )
        ]
    )


def test_max_spans_counts_redactions_not_candidates() -> None:
    """`max_spans` bounds redactions, and overlapping candidates resolve
    into one: refusing on the candidate count would refuse a valid input.
    """
    two = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=4)], max_spans=1
    )
    with pytest.raises(ValueError, match="max_spans"):
        two.scrub("sk-abc12345 and sk-def67890")

    # Three candidates that overlap into one union still fit the budget.
    nested = tors.CompiledRedactor(
        [tors.Rule.prefix("sk", ["sk-"], min_tail=1, left_boundary="none")],
        max_spans=1,
    )
    assert nested.scrub("sk-sk-sk-1") == "***"
    assert len(nested.scrub_report("sk-sk-sk-1")["spans"]) == 1


@given(
    text=st.text(alphabet=st.sampled_from(["a", "b", "x", "y", "é"]), max_size=10),
    rules=st.lists(
        st.tuples(
            st.sampled_from(["a", "b", "ab", "aba", "x", "Y", "é", "aé", "éa"]),
            st.sampled_from(["", "X", "Y", "aba", "*", "é", "éx"]),
        ),
        min_size=1,
        max_size=4,
    ),
)
@settings(max_examples=500, deadline=None, derandomize=True)
def test_staged_literal_pipeline_matches_an_independent_provenance_oracle(
    text: str, rules: list[tuple[str, str]]
) -> None:
    """Overlapping literal stages agree with a simple character-provenance model.

    Each current character carries the original interval it came from. The
    oracle enumerates every overlapping literal occurrence, unions them, and
    gives every replacement character the union's whole provenance. This is
    deliberately independent of OriginMap's piece/cursor machinery.
    """
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                f"r{stage}",
                [tors.Seg.literal(literal)],
                left_boundary="none",
                right_boundary="none",
                replace=replacement,
                stage=stage,
            )
            for stage, (literal, replacement) in enumerate(rules)
        ]
    )
    current = text
    provenance = [(index, index + 1) for index in range(len(text))]
    collected: list[tuple[int, int, str]] = []
    for stage, (literal, replacement) in enumerate(rules):
        candidates = []
        at = 0
        while (found := current.find(literal, at)) != -1:
            candidates.append((found, found + len(literal)))
            at = found + 1
        resolved: list[tuple[int, int]] = []
        for start, end in candidates:
            if resolved and start < resolved[-1][1]:
                resolved[-1] = (resolved[-1][0], max(end, resolved[-1][1]))
            else:
                resolved.append((start, end))
        if not resolved:
            continue
        output_parts = []
        next_provenance = []
        cursor = 0
        for start, end in resolved:
            original_start = provenance[start][0]
            original_end = provenance[end - 1][1]
            collected.append((original_start, original_end, f"r{stage}"))
            output_parts.append(current[cursor:start])
            output_parts.append(replacement)
            next_provenance.extend(provenance[cursor:start])
            next_provenance.extend([(original_start, original_end)] * len(replacement))
            cursor = end
        output_parts.append(current[cursor:])
        next_provenance.extend(provenance[cursor:])
        current = "".join(output_parts)
        provenance = next_provenance

    expected_spans = [
        {"start": start, "end": end, "rule": rule, "label": rule}
        for start, end, rule in sorted(collected, key=lambda span: span[0])
    ]
    expected_counts: dict[str, int] = {}
    for _, _, rule in collected:
        expected_counts[rule] = expected_counts.get(rule, 0) + 1

    assert redactor.scrub(text) == current
    report = redactor.scrub_report(text)
    assert report["text"] == current
    assert report["spans"] == expected_spans
    assert report["counts"] == expected_counts
    assert redactor.find_spans(text) == expected_spans


@given(
    text=st.lists(
        st.sampled_from(["sk-", "ｓｋ－", "x", " ", "\u200b", "\u2063", "\u00ad", "\u3002", "é"]),
        max_size=30,
    ).map("".join),
    mode=st.sampled_from(
        [
            "minimal",
            "default_ignorable",
            "renderless",
            "ascii_printable",
            "nfkc_invisible",
            "nfkc_default_ignorable",
            "nfkc_renderless",
        ]
    ),
)
@settings(max_examples=500, deadline=None, derandomize=True)
def test_folded_redaction_covers_dropped_boundary_scalars(text: str, mode: str) -> None:
    """Folded redaction covers the source span, including dropped boundaries.

    Candidate detection runs directly on the public fold and the public unfold
    API supplies the kept-scalar coordinates. A redactor must additionally
    consume adjacent scalars the fold dropped: under ``ascii_printable`` those
    can be printable credential material, not just invisible formatting. The
    oracle derives that expansion independently by folding each neighbouring
    source scalar on its own. Dropping one literal rule makes the splice exact.
    """
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.segment(
                "marker",
                [tors.Seg.literal("sk-")],
                left_boundary="none",
                right_boundary="none",
                replace=tors.Replace.drop(),
            )
        ]
    )
    folded = tors.fold_with_offsets(text, mode=mode)
    folded_spans = redactor.find_spans(folded.text)
    original_spans = []
    for span in tors.unfold_spans(folded, folded_spans):
        start, end = span["start"], span["end"]
        while start > 0 and tors.fold_with_offsets(text[start - 1], mode=mode).text == "":
            start -= 1
        while end < len(text) and tors.fold_with_offsets(text[end], mode=mode).text == "":
            end += 1
        if original_spans and start < original_spans[-1]["end"]:
            original_spans[-1]["end"] = max(end, original_spans[-1]["end"])
        else:
            original_spans.append({"start": start, "end": end})

    expected_parts = []
    cursor = 0
    for span in original_spans:
        start, end = span["start"], span["end"]
        expected_parts.append(text[cursor:start])
        cursor = end
    expected_parts.append(text[cursor:])

    assert redactor.scrub_folded(text, mode=mode) == "".join(expected_parts)
    assert redactor.contains_folded(text, mode=mode) is bool(original_spans)


def test_builtin_secret_and_pii_rules_enforce_hyphen_left_boundary_spans() -> None:
    """Builtin secret and PII api_keys rules share the hyphen left boundary
    policy and report spans starting at the prefix head, never the hyphen."""
    aws = "AKIA" "B2C4E6G8H1J3K5M9"
    hf = "hf_" + "a" * 20
    sk_proj = "sk-proj-" + "a" * 20

    secret_redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("aws", "secret:aws_access_key"),
            tors.Rule.builtin("hf", "secret:huggingface_token"),
            tors.Rule.builtin("openai", "secret:openai_key"),
            tors.Rule.builtin("jwt", "secret:jwt_token"),
            tors.Rule.builtin("legacy", "secret:github_legacy_token"),
        ]
    )
    pii_redactor = tors.CompiledRedactor([tors.Rule.builtin("keys", "pii:api_keys")])

    for lead, token in [("-", aws), ("build-", hf), ("-", sk_proj)]:
        text = f"{lead}{token}"
        for redactor in (secret_redactor, pii_redactor):
            spans = redactor.find_spans(text)
            assert len(spans) == 1, (text, spans)
            assert (spans[0]["start"], spans[0]["end"]) == (len(lead), len(text))
            assert text[spans[0]["start"] : spans[0]["end"]] == token
            assert redactor.scrub(text) == f"{lead}***"

    for untouched in [
        f"my_{aws}",
        f"env_{hf}",
        "deploy-cn-north-1-production-service-v2",
        "project-xai-explainability-pipeline",
        "locale-sk-slovakia-translations-bundle",
        "-Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
        "-0123456789abcdef0123456789abcdef01234567",
    ]:
        assert secret_redactor.find_spans(untouched) == []
        assert pii_redactor.find_spans(untouched) == []


@pytest.mark.parametrize("scheme", ["Bearer", "Token", "Basic"])
def test_strict_subsumption_preserves_bare_scheme_credentials_outside_strict_frames(
    scheme: str,
) -> None:
    """Post-filter strict subsumption must not drop an uncovered bare-scheme
    companion span when a strict candidate only covers a later header frame."""
    secret = "sk-live-ABCDEF123456"
    text = f'{scheme} {secret}&Authorization:"Authorization:'
    folded_text = f'{scheme} {secret}&Auth\u200borization:"Authorization:'

    fused_plain = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    fused_allow = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", allow_exact=["not-present"])]
    )
    strict_legacy = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
            tors.Rule.builtin("legacy", "log:auth_headers"),
        ]
    )
    strict_default = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
            tors.Rule.builtin("default", "log:default"),
        ]
    )
    strict_legacy_extended = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
            tors.Rule.builtin("legacy", "log:auth_headers"),
            tors.Rule.builtin("extended", "log:auth_headers_extended"),
        ]
    )
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )

    for redactor in (
        fused_plain,
        fused_allow,
        strict_legacy,
        strict_default,
        strict_legacy_extended,
        expanded,
    ):
        out = redactor.scrub(text)
        assert secret not in out, (scheme, out)
        assert redactor.scrub(out) == out
        spans = redactor.find_spans(text)
        secret_start = text.index(secret)
        secret_end = secret_start + len(secret)
        assert any(s["start"] <= secret_start and s["end"] >= secret_end for s in spans), (
            scheme,
            spans,
        )

    assert fused_allow.scrub(text) == fused_plain.scrub(text)

    for sample in (text, folded_text):
        folded_out = fused_allow.scrub_folded(sample)
        assert secret not in folded_out, (scheme, sample, folded_out)
        assert fused_allow.scrub_folded(folded_out) == folded_out


@pytest.mark.parametrize("scheme", ["Bearer", "Token", "Basic"])
@pytest.mark.parametrize(
    ("text_template", "expected_template"),
    [
        (
            "Authorization: Bearer tok {scheme} {secret}",
            "Authorization: Bearer *** {scheme} ***",
        ),
        (
            "{scheme} {secret}&Authorization: Bearer tok {scheme} {secret2}",
            "{scheme} ***&Authorization: Bearer *** {scheme} ***",
        ),
    ],
    ids=["companion-after-strict-frame", "interleaved-before-and-after-strict-frame"],
)
def test_strict_subsumption_keeps_uncovered_companions_around_strict_frames(
    scheme: str, text_template: str, expected_template: str
) -> None:
    """A companion span outside a surviving strict frame's coverage must
    survive on either side of the frame."""
    secret = "sk-live-ABCDEF123456"
    second = "SECRETMARK99-ABCDEF12"
    text = text_template.format(scheme=scheme, secret=secret, secret2=second)
    expected = expected_template.format(scheme=scheme)

    for redactor in (
        tors.CompiledRedactor(
            [
                tors.Rule.builtin("strict", "log:auth_headers_strict"),
                tors.Rule.builtin("legacy", "log:auth_headers"),
            ]
        ),
        tors.CompiledRedactor(
            [tors.Rule.builtin("all", "log:all", allow_exact=["not-present"])]
        ),
        tors.CompiledRedactor(
            [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
        ),
    ):
        out = redactor.scrub(text)
        assert out == expected, (scheme, out)
        assert redactor.scrub(out) == out
        assert secret not in out
        assert second not in out


@given(
    scheme=st.sampled_from(["Bearer", "Token", "Basic"]),
    header=st.sampled_from(
        [
            "Authorization: Bearer tok",
            'Authorization: Bearer "tok"',
            'Authorization:"Authorization:',
            "Proxy-Authorization=opaque_tok",
            "Authorization: Bearer ***",
            "Authorization:",
        ]
    ),
    before=st.sampled_from(["", " ", "&", "|", ","]),
    after=st.sampled_from([" ", "&", "|", ","]),
)
@settings(max_examples=150, deadline=None)
def test_strict_subsumption_covers_bare_credentials_on_both_sides_of_frames(
    scheme: str, header: str, before: str, after: str
) -> None:
    """Strict/companion compositions cover guarded bare credentials on either
    side of every frame shape, including companions extending past a frame."""
    first = "sk-live-ABCDEF123456"
    second = "SECRETMARK99-ABCDEF12"
    text = f"{scheme} {first}{before}{header}{after}{scheme} {second}"
    legacy = tors.CompiledRedactor([tors.Rule.builtin("legacy", "log:auth_headers")])
    baseline = legacy.scrub(text)
    assume(first not in baseline and second not in baseline)
    redactors = (
        tors.CompiledRedactor(
            [
                tors.Rule.builtin("strict", "log:auth_headers_strict"),
                tors.Rule.builtin("legacy", "log:auth_headers"),
            ]
        ),
        tors.CompiledRedactor(
            [tors.Rule.builtin("all", "log:all", allow_exact=["not-present"])]
        ),
        tors.CompiledRedactor(
            [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
        ),
    )

    folded_text = text.replace("Authorization", "Auth\u200borization")
    for redactor in redactors:
        out = redactor.scrub(text)
        assert first not in out, (text, out)
        assert second not in out, (text, out)
        assert redactor.scrub(out) == out
        spans = redactor.find_spans(text)
        for secret in (first, second):
            start = text.index(secret)
            end = start + len(secret)
            assert any(s["start"] <= start and s["end"] >= end for s in spans), (
                text,
                secret,
                spans,
            )

        folded_out = redactor.scrub_folded(folded_text)
        assert first not in folded_out, (folded_text, folded_out)
        assert second not in folded_out, (folded_text, folded_out)
        assert redactor.scrub_folded(folded_out) == folded_out
        folded_spans = redactor.find_spans_folded(folded_text)
        for secret in (first, second):
            start = folded_text.index(secret)
            end = start + len(secret)
            assert any(
                s["start"] <= start and s["end"] >= end for s in folded_spans
            ), (folded_text, secret, folded_spans)


def test_uri_query_frame_does_not_leak_following_bare_credential() -> None:
    first = "sk-live-ABCDEF123456"
    second = "sk-live-ZZZZZZZZZZZZZ9"
    for scheme in ("Token", "Basic"):
        for after in (",", " "):
            text = (
                f"{scheme} {first}&Proxy-Authorization=opaque_tok"
                f"{after}{scheme} {second}"
            )
            for redactor in (
                tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
                tors.CompiledRedactor(
                    [
                        tors.Rule.builtin("strict", "log:auth_headers_strict"),
                        tors.Rule.builtin("legacy", "log:auth_headers"),
                    ]
                ),
            ):
                out = redactor.scrub(text)
                assert first not in out, (scheme, after, out)
                assert second not in out, (scheme, after, out)
                assert redactor.scrub(out) == out, (scheme, after, out)


def test_companion_coverage_crosses_multiple_uri_query_frames() -> None:
    secrets = ("SECRETFIRST-ABCDEF12", "SECRETSECOND-ABCDEF12", "SECRETTHIRD-ABCDEF12")
    for separator in (",", " ", "&"):
        text = (
            f"Token {secrets[0]}&Proxy-Authorization=opaque_tok"
            f"{separator}Token {secrets[1]}&Authorization=other_opaque_tok"
            f"{separator}Basic {secrets[2]}"
        )
        for redactor in (
            tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
            tors.CompiledRedactor(
                [
                    tors.Rule.builtin("strict", "log:auth_headers_strict"),
                    tors.Rule.builtin("legacy", "log:auth_headers"),
                ]
            ),
        ):
            out = redactor.scrub(text)

            for secret in secrets:
                assert secret not in out, (separator, out)
                start = text.index(secret)
                assert any(
                    span["start"] <= start and span["end"] >= start + len(secret)
                    for span in redactor.find_spans(text)
                ), (separator, secret, out)
            assert redactor.scrub(out) == out, (separator, out)


def test_companion_coverage_after_inline_frame_capacity() -> None:
    secrets = [f"SECRET{i}-ABCDEF12" for i in range(10)]
    text = f"Token {secrets[0]}" + "".join(
        f"&Proxy-Authorization=opaque_tok{i},Token {secret}"
        for i, secret in enumerate(secrets[1:], start=1)
    )
    for redactor in (
        tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
        tors.CompiledRedactor(
            [
                tors.Rule.builtin("strict", "log:auth_headers_strict"),
                tors.Rule.builtin("legacy", "log:auth_headers"),
            ]
        ),
    ):
        out = redactor.scrub(text)

        for secret in secrets:
            assert secret not in out, out
        assert redactor.scrub(out) == out


def test_escaped_oauth_query_sibling_survives_api_key_composition() -> None:
    text = 'x-api-key=access_token=\\"SECRETMARK42\\"&secret2'
    expected = "x-api-key=***&secret2"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cookies", "log:cookie_headers"),
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
            tors.Rule.builtin("keys", "log:api_key_headers"),
        ]
    )

    assert tors.scrub_log_text(text, "all") == expected
    assert redactor.scrub(text) == expected
    assert "SECRETMARK42" not in redactor.scrub(text)
    assert redactor.scrub(expected) == expected


def test_exempt_outer_api_key_does_not_suppress_nested_oauth() -> None:
    text = 'x-api-key=access_token=\\"SECRETMARK42\\"&secret2'
    oauth_only = tors.CompiledRedactor(
        [tors.Rule.builtin("oauth", "log:oauth_tokens")]
    )
    expected = oauth_only.scrub(text)
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                allow_exact=['access_token=\\"SECRETMARK42\\"'],
            ),
        ]
    )

    out = redactor.scrub(text)

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub(out) == out


def test_query_sibling_oauth_credential_survives_nested_anchor_suppression() -> None:
    text = 'x-api-key=access_token=\\"FIRSTSECRET\\"&access_token=SECONDSECRET'
    expected = tors.scrub_log_text(text, ["api_key_headers", "oauth_tokens"])
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
            tors.Rule.builtin("keys", "log:api_key_headers"),
        ]
    )

    out = redactor.scrub(text)

    assert out == expected
    assert "FIRSTSECRET" not in out
    assert "SECONDSECRET" not in out
    assert redactor.scrub(out) == out


def test_folded_nested_oauth_query_sibling_survives_api_key_composition() -> None:
    text = 'x-api-key=access_\u200btoken=\\"SECRETMARK42\\"&secret2'
    expected = "x-api-key=***&secret2"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
            tors.Rule.builtin("keys", "log:api_key_headers"),
        ]
    )

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == out


def test_folded_nested_oauth_suppression_handles_deletion_gap_at_value_boundary() -> None:
    text = 'x-api-key=access_\u200btoken=\\"\u200bSECRETMARK42\\"&secret2'
    expected = "x-api-key=***&secret2"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("api", "log:api_key_headers"),
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
        ]
    )

    assert redactor.scrub(text) == expected
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == out


def test_folded_nested_oauth_suppression_keeps_sibling_across_deletion_gaps() -> None:
    text = 'x-api-key\u200b=access_\u200btoken=\\"SECRETMARK42\\"&secret2'
    expected = "x-api-key\u200b=***&secret2"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("api", "log:api_key_headers"),
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
        ]
    )

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == out


def test_nested_anchor_suppression_is_invariant_to_equal_end_declaration_order() -> None:
    text = 'x-api-key=access_token=\\"SECRETMARK42\\"&safe'
    expected = "x-api-key=***&safe"
    low_first = tors.CompiledRedactor(
        [
            tors.Rule.builtin("api_low", "log:api_key_headers", priority=0),
            tors.Rule.builtin("api_high", "log:api_key_headers", priority=100),
            tors.Rule.builtin("oauth", "log:oauth_tokens", priority=50),
        ]
    )
    high_first = tors.CompiledRedactor(
        [
            tors.Rule.builtin("api_high", "log:api_key_headers", priority=100),
            tors.Rule.builtin("api_low", "log:api_key_headers", priority=0),
            tors.Rule.builtin("oauth", "log:oauth_tokens", priority=50),
        ]
    )

    low_out = low_first.scrub(text)
    high_out = high_first.scrub(text)

    assert low_out == expected
    assert high_out == expected
    assert "SECRETMARK42" not in low_out
    assert low_first.find_spans(text) == high_first.find_spans(text)
    assert low_first.scrub(low_out) == low_out
    assert high_first.scrub(high_out) == high_out


def test_longer_lower_priority_survivor_does_not_shadow_higher_priority_eligible_survivor() -> None:
    text = (
        'msg Authorization: Bearer x-api-key=access_token='
        '\\"SECRETMARK42\\"&safe&more, tail'
    )
    expected = "msg Authorization: Bearer ***, tail"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict_low", "log:auth_headers_strict", priority=0),
            tors.Rule.builtin("api_high", "log:api_key_headers", priority=100),
            tors.Rule.builtin("oauth", "log:oauth_tokens", priority=50),
        ]
    )

    out = redactor.scrub(text)

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub(out) == out


def test_builtin_serialized_header_arrays_support_per_element_allowlists_and_reports() -> None:
    text = '{"x-api-key": ["public-a", "secret-1", "also-ok"], "user": "ada"}'
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                allow_prefixes=["public-"],
                allow_exact=["also-ok"],
            )
        ]
    )
    expected = '{"x-api-key": ["public-a", "***", "also-ok"], "user": "ada"}'
    masked = redactor.scrub(text)
    assert masked == expected
    assert "secret-1" not in masked
    assert json.loads(masked) == {
        "x-api-key": ["public-a", "***", "also-ok"],
        "user": "ada",
    }
    start = text.index("secret-1")
    reported = [
        {"start": start, "end": start + len("secret-1"), "rule": "keys", "label": "keys"}
    ]
    assert redactor.find_spans(text) == reported
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"keys": 1},
        "spans": reported,
    }
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == ["keys"]
    assert redactor.scrub(masked) == masked
    assert redactor.find_spans(masked) == []
    assert redactor.contains(masked) is False

    two_secret_text = '{"x-api-key": ["secret-1", "secret-2"], "user": "ada"}'
    tight = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", "log:api_key_headers")], max_spans=1
    )
    with pytest.raises(ValueError, match="max_spans"):
        tight.scrub(two_secret_text)
    one_secret_text = '{"x-api-key": ["secret-1"], "user": "ada"}'
    assert tight.scrub(one_secret_text) == '{"x-api-key": ["***"], "user": "ada"}'


def test_builtin_serialized_header_arrays_support_custom_replacements() -> None:
    text = '{"x-api-key": ["SECRETALPHA", "SECRETBETA"], "user": "ada"}'
    for replace in (tors.Replace.literal("<redacted>"), tors.Replace.template("<{rule}>")):
        redactor = tors.CompiledRedactor(
            [tors.Rule.builtin("keys", "log:api_key_headers", replace=replace)]
        )
        masked = redactor.scrub(text)
        assert "SECRETALPHA" not in masked
        assert "SECRETBETA" not in masked
        assert json.loads(masked)["user"] == "ada"
        value = "<redacted>" if replace["mode"] == "literal" else "<keys>"
        assert json.loads(masked)["x-api-key"] == [value, value]
        assert redactor.scrub(masked) == masked

    token_redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys", "log:api_key_headers", replace=tors.Replace.token("tok")
            )
        ]
    )
    tokenized = token_redactor.scrub(text)
    expected = [
        f"tok~{digest(DEFAULT_SALT, 'SECRETALPHA')}",
        f"tok~{digest(DEFAULT_SALT, 'SECRETBETA')}",
    ]
    assert expected[0] != expected[1]
    assert json.loads(tokenized)["x-api-key"] == expected


def test_serialized_header_arrays_agree_across_all_expanded_and_reversed_stages() -> None:
    text = (
        '{"authorization": ["Bearer SECRETALPHA", "Custom SECRETBETA"], '
        '"x-api-key": ["SECRETGAMMA"], '
        '"set-cookie": ["session=SECRETDELTA; Path=/"], "user": "ada"}'
    )
    expected = (
        '{"authorization": ["Bearer ***", "***"], '
        '"x-api-key": ["***"], '
        '"set-cookie": ["***"], "user": "ada"}'
    )
    preset = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )
    reversed_stages = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cookie", "log:cookie_headers", stage=3),
            tors.Rule.builtin("keys", "log:api_key_headers", stage=2),
            tors.Rule.builtin("strict", "log:auth_headers_strict", stage=1),
            tors.Rule.builtin("auth", "log:auth_headers", stage=0),
        ]
    )
    for redactor in (preset, expanded, reversed_stages):
        masked = redactor.scrub(text)
        assert masked == expected
        for secret in ("SECRETALPHA", "SECRETBETA", "SECRETGAMMA", "SECRETDELTA"):
            assert secret not in masked
        assert json.loads(masked)["user"] == "ada"
        assert redactor.scrub(masked) == masked
        assert redactor.find_spans(masked) == []
    assert [
        (span["start"], span["end"]) for span in preset.find_spans(text)
    ] == [(span["start"], span["end"]) for span in expanded.find_spans(text)]


def test_folded_serialized_cookie_arrays_match_raw_scrub_and_spans() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    for text in (
        '{"set-cookie": ["session=SECRETALPHA; Path=/"], "user": "ada"}',
        '{"cookie": ["sid=1 x-api-\u200bkey: sk-SECRET123"], "user": "ada"}',
        '{"cookie": ["a=1", {"cookie": ["msg: Cookie: sid=SECRETALPHA"]}]}',
    ):
        raw = redactor.scrub(text)
        folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
        assert folded == raw, text
        assert "SECRET" not in folded
        assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == raw
        assert redactor.find_spans_folded(
            text, mode="nfkc_default_ignorable"
        ) == redactor.find_spans(text)
        assert redactor.find_spans_folded(
            text, mode="nfkc_default_ignorable", resolve_overlaps=False
        ) == redactor.find_spans(text, resolve_overlaps=False)


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
@pytest.mark.parametrize(
    "text",
    [
        "?api_key=***",
        "?api_key=*** rejected",
        "?api_key=\u00a0*** trailing",
        '{"url":"https://x?api_key=***"}',
        r'{"msg":"{\"url\":\"https://x?api_key=***\",\"ok\":1}"}',
        r'{"msg":"{\"url\":\"https://x?api_key=***\"}"}',
    ],
)
def test_api_key_query_fixed_point_emits_zero_spans_and_keeps_replacements(
    spec: str, text: str
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys", spec, replace=tors.Replace.literal("[REDACTED]")
            )
        ],
        max_spans=1,
    )

    assert redactor.scrub(text) == text
    assert redactor.find_spans(text) == []
    assert redactor.contains(text) is False
    assert redactor.matched_labels(text) == []
    report = redactor.scrub_report(text)
    assert report["text"] == text
    assert report["spans"] == []
    assert report["counts"] == {}
    assert redactor.find_spans_folded(text, mode="nfkc_default_ignorable") == []
    assert (
        redactor.scrub_folded(text, mode="nfkc_default_ignorable") == text
    )


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
def test_api_key_query_exact_allowlist_is_not_remasked_by_conninfo(
    spec: str,
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", spec, allow_exact=["public-tok"])]
    )

    assert redactor.scrub("?api_key=public-tok") == "?api_key=public-tok"
    assert redactor.find_spans("?api_key=public-tok") == []
    assert redactor.contains("?api_key=public-tok") is False
    assert redactor.scrub("?api_key=secret-tok") == "?api_key=***"
    if spec == "log:all":
        assert redactor.scrub("?api_key=public-tok&password=secret") == (
            "?api_key=public-tok&password=***"
        )
    else:
        assert redactor.scrub("?api_key=public-tok&password=secret") == (
            "?api_key=public-tok&password=secret"
        )


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '{"url":"https://x?api_key=abc;password=secret", "status": 401}',
            '{"url":"https://x?api_key=***", "status": 401}',
        ),
        (
            '{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}',
            '{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}',
        ),
        (
            "curl -H 'GET https://x?api_key=tok_secret' https://y",
            "curl -H 'GET https://x?api_key=***' https://y",
        ),
        (
            "?api_key=\u00a0secret trailing",
            "?api_key=\u00a0*** trailing",
        ),
        (
            'GET https://x?api_key="a&token=secret" rejected',
            'GET https://x?api_key="***" rejected',
        ),
        (
            'GET https://x?api_key="tok", retrying',
            'GET https://x?api_key="***", retrying',
        ),
        (
            'GET https://x?api_key="tok",secret rejected',
            'GET https://x?api_key=*** rejected',
        ),
        (
            'GET https://x?api_key="a"SECRETMARK;password=secret", "status": 401',
            'GET https://x?api_key=***", "status": 401',
        ),
        (
            r'{"msg":"{\"url\":\"https://x?api_key=tok\",\"next\":\"https://y?token=secret&ok=1\"}"}',
            r'{"msg":"{\"url\":\"https://x?api_key=***\",\"next\":\"https://y?token=***&ok=1\"}"}',
        ),
        (
            r'{"msg":"{\"url\":\"https://x?api_key=tok\"}"}',
            r'{"msg":"{\"url\":\"https://x?api_key=***\"}"}',
        ),
    ],
)
@pytest.mark.parametrize(
    "stages",
    [
        (("keys", "log:api_key_headers", 0), ("query", "log:uri_query_creds_extended", 1)),
        (("keys", "log:api_key_headers", 1), ("query", "log:uri_query_creds_extended", 0)),
    ],
    ids=["api-key-then-query", "query-then-api-key"],
)
def test_api_key_query_conninfo_ownership_holds_across_stage_orders(
    text: str, expected: str, stages: tuple[tuple[str, str, int], ...]
) -> None:
    redactors = (
        tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
        tors.CompiledRedactor(
            [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
        ),
        tors.CompiledRedactor(
            [
                tors.Rule.builtin(name, spec, stage=stage)
                for name, spec, stage in stages
            ]
        ),
    )
    for redactor in redactors:
        out = redactor.scrub(text)
        assert out == expected
        assert redactor.scrub(expected) == expected
        if "password=***" not in expected and "token=***" not in expected:
            assert redactor.find_spans(expected) == []
        if text.startswith("{"):
            assert json.loads(out) == json.loads(expected)
        else:
            assert "tok_secret" not in out
            assert "secret" not in out


def test_api_key_owned_extent_mirrors_owner_lane_on_tail_guarded_span() -> None:
    """The conninfo pass must not re-enter a span the owner lane already covers."""
    text = "?api_key=abc&Authorization: Bearer;password=secret"
    owner_only = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", "log:api_key_headers")]
    )
    start = text.index("abc")
    assert owner_only.find_spans(text) == [
        {"start": start, "end": len(text), "rule": "keys", "label": "keys"}
    ]

    composed = tors.CompiledRedactor(
        [
            tors.Rule.builtin("keys", "log:api_key_headers"),
            tors.Rule.builtin(
                "lp", "log:libpq_conninfo_creds", priority=10, replace="[LIB]"
            ),
        ]
    )
    assert composed.scrub(text) == "?api_key=***"
    assert [span["rule"] for span in composed.find_spans(text)] == ["keys"]
    assert composed.matched_labels(text) == ["keys"]


@pytest.mark.parametrize("replacement", ["REDACTED", "[REDACTED]"])
def test_cross_stage_filtered_api_key_owner_replacement_is_not_remasked(
    replacement: str,
) -> None:
    """A later-stage conninfo fallback must not re-mask an earlier owner's replacement."""
    text = "GET https://x?api_key=other"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                allow_prefixes=["sk-"],
                replace=replacement,
                stage=0,
            ),
            tors.Rule.builtin("query", "log:uri_query_creds_extended", stage=1),
        ],
        max_rounds=2,
    )
    expected = f"GET https://x?api_key={replacement}"
    assert redactor.scrub(text) == expected
    assert redactor.scrub(expected) == expected
    assert redactor.scrub_folded(text) == expected
    assert redactor.scrub_folded(expected) == expected
    assert redactor.scrub_report(text)["counts"] == {"keys": 1}


@pytest.mark.parametrize("replacement", [tors.Replace.drop(), tors.Replace.token("tok")])
def test_cross_stage_filtered_api_key_owner_drop_and_token_are_not_remasked(
    replacement: dict[str, Any],
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                allow_prefixes=["sk-"],
                replace=replacement,
                stage=0,
            ),
            tors.Rule.builtin("query", "log:uri_query_creds_extended", stage=1),
        ],
        max_rounds=1 if replacement == tors.Replace.token("tok") else 2,
    )
    text = "GET https://x?api_key=other"

    out = redactor.scrub(text)

    if replacement == tors.Replace.drop():
        assert out == "GET https://x?api_key="
        assert redactor.scrub(out) == out
        assert redactor.scrub_folded(out) == out
    else:
        assert out.startswith("GET https://x?api_key=tok~")
        assert "***" not in out
        assert redactor.scrub(out).startswith("GET https://x?api_key=tok~")
    assert redactor.scrub_report(text)["counts"] == {"keys": 1}


def test_exempt_api_key_suffix_after_a_preserved_prefix_still_falls_back() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                allow_exact=["Bearer 1234567890"],
                stage=0,
            ),
            tors.Rule.builtin("query", "log:uri_query_creds_extended", stage=1),
        ]
    )
    text = "GET https://x?api_key=github~0123456789ab Bearer 1234567890"

    assert redactor.scrub(text) == "GET https://x?api_key=github~0123456789ab ***"


def test_allowlisted_api_key_composition_preserves_quoted_correlation_token() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys", "log:api_key_headers", allow_prefixes=["sk-"], stage=0
            ),
            tors.Rule.builtin("query", "log:uri_query_creds_extended", stage=1),
        ]
    )
    text = 'GET https://x?api_key="github~0123456789ab"'

    assert redactor.scrub(text) == text


def test_lone_allowlisted_api_key_owner_keeps_owner_spans_without_fallback() -> None:
    allowlisted = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys", "log:api_key_headers", allow_prefixes=["sk-"]
            )
        ],
        max_spans=1,
    )
    allowed = "GET https://x?api_key=sk-REALSECRET"
    assert allowlisted.scrub(allowed) == allowed
    assert allowlisted.find_spans(allowed) == []

    masked = "GET https://x?api_key=other_secret"
    masked_out = allowlisted.scrub(masked)
    assert masked_out == "GET https://x?api_key=***"
    assert "other_secret" not in masked_out
    secret_start = masked.index("other_secret")
    assert allowlisted.find_spans(masked) == [
        {
            "start": secret_start,
            "end": secret_start + len("other_secret"),
            "rule": "keys",
            "label": "keys",
        }
    ]

    canonical = "GET https://x?api_key=***"
    assert allowlisted.scrub(canonical) == canonical
    assert allowlisted.find_spans(canonical) == []
    with pytest.raises(ValueError, match="max_spans"):
        allowlisted.scrub("GET https://x?api_key=one&api_key=two")

    unfiltered = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all")], max_spans=1
    )
    assert unfiltered.scrub(canonical) == canonical
    assert unfiltered.find_spans(canonical) == []
    with pytest.raises(ValueError, match="max_spans"):
        unfiltered.scrub("GET https://x?api_key=one&api_key=two")

    composed = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys", "log:api_key_headers", allow_prefixes=["sk-"]
            ),
            tors.Rule.builtin("query", "log:uri_query_creds_extended"),
        ]
    )
    assert composed.scrub(allowed) == "GET https://x?api_key=***"
    assert composed.find_spans(canonical) == []
    assert composed.scrub(canonical) == canonical


def test_allowlisted_api_key_owner_does_not_hide_extended_query_match() -> None:
    allowlisted = tors.CompiledRedactor(
        [
            tors.Rule.builtin("query", "log:uri_query_creds_extended"),
            tors.Rule.builtin(
                "keys", "log:api_key_headers", allow_prefixes=["sk-"]
            ),
        ]
    )
    text = "GET https://x?api_key=sk-REALSECRET"
    out = allowlisted.scrub(text)
    assert out == "GET https://x?api_key=***"
    assert "sk-REALSECRET" not in out
    assert allowlisted.scrub(out) == out
    secret_start = text.index("sk-REALSECRET")
    expected_spans = [
        {
            "start": secret_start,
            "end": secret_start + len("sk-REALSECRET"),
            "rule": "query",
            "label": "query",
        }
    ]
    assert allowlisted.find_spans(text) == expected_spans
    assert allowlisted.find_spans(text, resolve_overlaps=False) == expected_spans
    assert allowlisted.scrub_report(text) == {
        "text": out,
        "counts": {"query": 1},
        "spans": expected_spans,
    }
    assert allowlisted.contains(text) is True
    assert allowlisted.matched_labels(text) == ["query"]

    # Non-allowlisted control: api_key_headers still owns and masks the value
    # while keeping JSON framing intact.
    non_allowlisted_in = '{"url":"https://x?api_key=other_secret", "status": 401}'
    non_allowlisted_out = allowlisted.scrub(non_allowlisted_in)
    assert non_allowlisted_out == '{"url":"https://x?api_key=***", "status": 401}'
    assert json.loads(non_allowlisted_out) == {
        "url": "https://x?api_key=***",
        "status": 401,
    }
    assert allowlisted.scrub(non_allowlisted_out) == non_allowlisted_out
    owner_start = non_allowlisted_in.index("other_secret")
    owner_spans = [
        {
            "start": owner_start,
            "end": owner_start + len("other_secret"),
            "rule": "keys",
            "label": "keys",
        }
    ]
    assert allowlisted.find_spans(non_allowlisted_in) == owner_spans
    assert allowlisted.find_spans(non_allowlisted_in, resolve_overlaps=False) == owner_spans
    assert allowlisted.matched_labels(non_allowlisted_in) == ["keys"]

    # Canonical fixed-point control: active api_key_headers preserves borrowed
    # zero-span behavior on already-masked ?api_key=***.
    canonical = "GET https://x?api_key=***"
    for redactor in (
        tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
        tors.CompiledRedactor(
            [
                tors.Rule.builtin("query", "log:uri_query_creds_extended"),
                tors.Rule.builtin("keys", "log:api_key_headers"),
            ]
        ),
        allowlisted,
    ):
        assert redactor.scrub(canonical) is canonical
        assert redactor.find_spans(canonical) == []

    # Both stage orders preserve the owner-shaped quoted value and diagnostics.
    for allow_kwargs in (
        {"allow_prefixes": ["sk-"]},
        {"allow_exact": ["sk-REALSECRET"]},
    ):
        for query_stage, keys_stage in ((0, 1), (1, 0)):
            redactor = tors.CompiledRedactor(
                [
                    tors.Rule.builtin(
                        "query", "log:uri_query_creds_extended", stage=query_stage
                    ),
                    tors.Rule.builtin(
                        "keys",
                        "log:api_key_headers",
                        stage=keys_stage,
                        **allow_kwargs,
                    ),
                ]
            )
            for text, expected in (
                (
                    'GET https://x?api_key="tok", retrying',
                    'GET https://x?api_key="***", retrying',
                ),
                (
                    'GET https://x?api_key="tok" rejected',
                    'GET https://x?api_key="***" rejected',
                ),
                (
                    "GET https://x?api_key=***",
                    "GET https://x?api_key=***",
                ),
            ):
                out = redactor.scrub(text)
                assert out == expected, (allow_kwargs, query_stage, text, out)
                assert redactor.scrub(out) == out
            folded_in = "GET https://x?api_key=sk-REALSECRET"
            folded_out = redactor.scrub_folded(folded_in)
            assert "sk-REALSECRET" not in folded_out
            assert redactor.scrub_folded(folded_out) == folded_out

    for rule_name in ("log:uri_query_creds_extended", "log:uri_query_creds_bare"):
        redactor = tors.CompiledRedactor(
            [
                tors.Rule.builtin("query", rule_name),
                tors.Rule.builtin(
                    "keys", "log:api_key_headers", allow_prefixes=["sk-"]
                ),
            ]
        )
        out = redactor.scrub("GET https://x?api_key=sk-REALSECRET")
        assert out == "GET https://x?api_key=***", (rule_name, out)
        assert redactor.scrub(out) == out


def test_filtered_api_key_owner_does_not_hide_nested_libpq_credential() -> None:
    text = '{"url":"https://x?api_key=sk-abc;password=secret", "status": 401}'
    expected = '{"url":"https://x?api_key=sk-abc;password=***", "status": 401}'
    secret_start = text.index("secret")
    expected_spans = [
        {
            "start": secret_start,
            "end": secret_start + len("secret"),
            "rule": "conninfo",
            "label": "conninfo",
        }
    ]
    for filter_kwargs in (
        {"allow_prefixes": ["sk-"]},
        {"allow_exact": ["sk-abc;password=secret"]},
    ):
        # An exact exemption judges the current stage's candidate text, so a
        # preceding nested redaction intentionally changes that text. Exercise
        # its original-candidate contract in one stage; a prefix exemption is
        # stable across both stage orders.
        stage_orders = ((0, 0),) if "allow_exact" in filter_kwargs else ((0, 1), (1, 0))
        for conninfo_stage, keys_stage in stage_orders:
            redactor = tors.CompiledRedactor(
                [
                    tors.Rule.builtin("conninfo", "log:libpq_conninfo_creds", stage=conninfo_stage),
                    tors.Rule.builtin(
                        "keys",
                        "log:api_key_headers",
                        stage=keys_stage,
                        **filter_kwargs,
                    ),
                ]
            )

            out = redactor.scrub(text)

            assert out == expected, (filter_kwargs, conninfo_stage, out)
            assert json.loads(out) == json.loads(expected)
            if "allow_exact" not in filter_kwargs:
                assert redactor.scrub(out) == out
            assert redactor.find_spans(text) == expected_spans
            assert redactor.find_spans(text, resolve_overlaps=False) == expected_spans
            assert redactor.scrub_report(text) == {
                "text": expected,
                "counts": {"conninfo": 1},
                "spans": expected_spans,
            }
            assert redactor.contains(text) is True
            assert redactor.matched_labels(text) == ["conninfo"]
            assert redactor.scrub_folded(text) == expected
            assert redactor.find_spans_folded(text) == expected_spans
            assert redactor.find_spans_folded(text, resolve_overlaps=False) == expected_spans


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('?password=secret,"next":"secret2"', "?password=***"),
        ('?password=secret,"next":"secret2"}', "?password=***"),
        ('?password=secret,"next":"secret2"]', "?password=***"),
        ('?pwd=***,"next":"secret2"', "?pwd=***"),
        (r'?password=secret\"', "?password=***"),
        (r'?password=secret\"}', "?password=***"),
        ('Error(\'password=secret\',"next":"secret2"', "Error('password=***"),
        (
            '{"url":"https://x?password=secret","next":"secret2"',
            '{"url":"https://x?password=***',
        ),
        (
            'curl -H \'GET https://x?password=secret\',"next":"secret2"',
            "curl -H 'GET https://x?password=***",
        ),
        (
            r'{"msg":"{\"url\":\"https://x?password=secret\",\"next\":\"secret2\""',
            r'{"msg":"{\"url\":\"https://x?password=***',
        ),
        (
            '{"url":"https://x?password=secret","token":"secret2"}',
            '{"url":"https://x?password=***"}',
        ),
        (
            r'{"url":"https://x?password=secret\","token":"secret2"}',
            '{"url":"https://x?password=***',
        ),
        (
            '{"url":"https://x?password=secret"","next":"https://y?token=secret2"}',
            '{"url":"https://x?password=***',
        ),
    ],
    ids=[
        "unclosed-sibling",
        "object-close",
        "array-close",
        "masked-prefix",
        "escaped-close",
        "escaped-object-close",
        "unclosed-repr",
        "unclosed-json",
        "unclosed-shell",
        "unclosed-serialized",
        "credential-sibling",
        "escaped-credential-sibling",
        "doubled-close",
    ],
)
def test_json_shaped_conninfo_tails_are_single_pass_fixed_points(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])

    out = redactor.scrub(text)

    assert out == expected
    assert "secret2" not in out
    assert redactor.scrub(out) == out


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '{"url":"https://x?api_key=tok","next":"https://y?password=secret"}',
            '{"url":"https://x?api_key=***","next":"https://y?password=***"}',
        ),
        (
            '{"url":"https://x?api_key=tok","next":"https://y?token=secret"}',
            '{"url":"https://x?api_key=***","next":"https://y?token=***"}',
        ),
        (
            '{"url":"https://x?password=\'secret\'","next":"https://y?token=secret2"}',
            '{"url":"https://x?password=***","next":"https://y?token=***"}',
        ),
    ],
    ids=["password-sibling", "token-sibling", "quoted-leg-json-sibling"],
)
def test_compact_json_conninfo_siblings_preserve_valid_json_in_compiled_redactor(
    text: str, expected: str
) -> None:
    for redactor in (
        tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")]),
        tors.CompiledRedactor(
            [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
        ),
    ):
        out = redactor.scrub(text)
        assert json.loads(out) == json.loads(expected)
        assert 'api_key=tok"' not in out
        assert '=secret"' not in out
        assert '=secret2"' not in out
        assert out == expected
        assert redactor.scrub(out) == out


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("?api_key=secret\u200b rejected", "?api_key=*** rejected"),
        ("?api_key=\u200bsecret rejected", "?api_key=*** rejected"),
        ("?api_key=secret\u200b&next=1", "?api_key=***&next=1"),
        ("?api_key=***\u200b rejected", "?api_key=*** rejected"),
    ],
)
def test_folded_api_key_query_preserves_raw_shadow_monotonicity(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])

    raw = redactor.scrub(text)
    folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert raw == expected
    assert folded == expected
    assert "secret" not in folded
    assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == expected


def test_folded_confirmation_preserves_carried_raw_owner_claims() -> None:
    text = "?api_key=other&pass\u200bword=secret&T"
    specs = [
        tors.Rule.builtin(
            "keys",
            "log:api_key_headers",
            allow_prefixes=["sk-"],
            replace="sk-REDACTED",
            stage=0,
        ),
        tors.Rule.builtin("q", "log:uri_query_creds_extended", stage=1),
        tors.Rule.literals("spawn", ["T"], replace="?password=secret", stage=2),
    ]
    expected = "?api_key=***&pass\u200bword=***&?password=***"

    converged = tors.CompiledRedactor(specs, max_rounds=3)
    assert converged.scrub_folded(text, mode="nfkc_default_ignorable") == expected

    budgeted = tors.CompiledRedactor(specs, max_rounds=2)
    assert budgeted.scrub_folded(text, mode="nfkc_default_ignorable") == expected
    assert budgeted.scrub_folded(expected, mode="nfkc_default_ignorable") == expected

    one_round = tors.CompiledRedactor(specs, max_rounds=1)
    assert one_round.scrub_folded(text, mode="nfkc_default_ignorable") != expected

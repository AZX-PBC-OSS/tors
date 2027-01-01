"""Composed builtin interactions: anchor ownership, folding, and convergence.

Builtins composed in one redactor preserve owner anchors across scan surfaces,
keep masking anchor-shaped values standalone, and converge across rounds.
Exempting one strict builtin must not suppress an independent auth builtin or
hide a nested companion secret; folded anchors reconcile monotonic spans, and
a failed structural anchor handoff fails closed across redactor scans.
"""

from __future__ import annotations

import ast
import json

import pytest

import tors
from redactor_support import (
    _PRESERVED_PREFIX_SEMICOLON_LED_CASES,
    _PRESERVED_PREFIX_SEMICOLON_LED_IDS,
)

_PRIVATE_KEY_BLOCK = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----"


@pytest.mark.parametrize(
    ("spec", "rule_name", "text", "expected", "second_call", "spans", "anchor", "secrets"),
    [
        (
            "log:all",
            "all",
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer x-api-key: ***",
            "Authorization: Bearer x-api-key: ***",
            [(33, 42)],
            "x-api-key: ***",
            ("secret123",),
        ),
        (
            "log:all",
            "all",
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            "Authorization: Bearer Cookie: ***",
            [(30, 43)],
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            "log:all",
            "all",
            "Authorization: proxy_authorization : secret123",
            "Authorization: proxy_authorization : ***",
            "Authorization: proxy_authorization : ***",
            [(37, 46)],
            "proxy_authorization : ***",
            ("secret123",),
        ),
        (
            "log:all",
            "all",
            f"Authorization: Bearer tok/{_PRIVATE_KEY_BLOCK}",
            "Authorization: Bearer ***/***",
            "Authorization: Bearer ***",
            [(22, 25), (26, 84)],
            None,
            ("tok", "BODY"),
        ),
        (
            "log:default",
            "default",
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            "Authorization: Bearer Cookie: ***",
            [(30, 43)],
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            "log:default",
            "default",
            "Authorization: Bearer access_token: secret123",
            "Authorization: Bearer access_token: ***",
            "Authorization: Bearer access_token: ***",
            [(36, 45)],
            "access_token: ***",
            ("secret123",),
        ),
        (
            "log:default",
            "default",
            f"Authorization: Bearer tok/{_PRIVATE_KEY_BLOCK}",
            "Authorization: Bearer ***/***",
            "Authorization: Bearer ***",
            [(22, 25), (26, 84)],
            None,
            ("tok", "BODY"),
        ),
        (
            "log:default",
            "default",
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer ***",
            "Authorization: Bearer ***",
            [(22, 41)],
            None,
            ("secret123",),
        ),
        (
            "log:default",
            "default",
            "Authorization: Bearer x-api-key=secret123",
            "Authorization: Bearer ***",
            "Authorization: Bearer ***",
            [(22, 41)],
            None,
            ("secret123",),
        ),
        (
            "log:default",
            "default",
            "Authorization: Bearer Authorization=opaque_tok",
            "Authorization: Bearer ***",
            "Authorization: Bearer ***",
            [(22, 46)],
            None,
            ("opaque_tok",),
        ),
    ],
    ids=[
        "all-api-key-anchor",
        "all-cookie-anchor",
        "all-proxy-authorization-anchor",
        "all-mid-value-pem",
        "default-cookie-anchor",
        "default-oauth-anchor",
        "default-mid-value-pem",
        "default-unspaced-api-key-colon",
        "default-unspaced-api-key-equals",
        "default-nested-authorization-equals",
    ],
)
def test_log_presets_preserve_owner_anchors_across_scan_surfaces(
    spec: str,
    rule_name: str,
    text: str,
    expected: str,
    second_call: str,
    spans: list[tuple[int, int]],
    anchor: str | None,
    secrets: tuple[str, ...],
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin(rule_name, spec)])
    out = redactor.scrub(text)

    assert out == expected
    assert redactor.scrub(out) == second_call
    assert redactor.scrub(second_call) == second_call
    expected_spans = [
        {"start": start, "end": end, "rule": rule_name, "label": rule_name}
        for start, end in spans
    ]
    report = redactor.scrub_report(text)
    assert report == {
        "text": expected,
        "counts": {rule_name: len(spans)},
        "spans": expected_spans,
    }
    assert redactor.find_spans(text) == expected_spans
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == [rule_name]
    assert redactor.scrub_folded(text) == expected
    assert redactor.find_spans_folded(text) == expected_spans
    assert redactor.contains_folded(text) is True
    assert redactor.matched_labels_folded(text) == [rule_name]
    if anchor is not None:
        assert anchor in out
    for secret in secrets:
        assert secret not in out, (text, secret)


@pytest.mark.parametrize(
    ("text", "expected", "second_call", "anchor", "secrets"),
    [
        (
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer x-api-key: ***",
            "Authorization: Bearer x-api-key: ***",
            "x-api-key: ***",
            ("secret123",),
        ),
        (
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            "Authorization: Bearer Cookie: ***",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            "Authorization: Token x-api-key: secret123",
            "Authorization: Token x-api-key: ***",
            "Authorization: Token x-api-key: ***",
            "x-api-key: ***",
            ("secret123",),
        ),
        (
            "Authorization: Basic Cookie: sid=secret123",
            "Authorization: Basic Cookie: ***",
            "Authorization: Basic Cookie: ***",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            "Authorization: DPoP x-api-key: secret123",
            "Authorization: DPoP x-api-key: ***",
            "Authorization: DPoP x-api-key: ***",
            "x-api-key: ***",
            ("secret123",),
        ),
        (
            "Authorization: DPoP Cookie: sid=secret123",
            "Authorization: DPoP Cookie: ***",
            "Authorization: DPoP Cookie: ***",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            "Authorization: proxy_authorization : secret123",
            "Authorization: proxy_authorization : ***",
            "Authorization: proxy_authorization : ***",
            "proxy_authorization : ***",
            ("secret123",),
        ),
        (
            f"Authorization: Bearer tok/{_PRIVATE_KEY_BLOCK}",
            "Authorization: Bearer ***/***",
            "Authorization: Bearer ***",
            None,
            ("tok", "BODY"),
        ),
        (
            "(Authorization: Bearer abcdef123456)",
            "(Authorization: Bearer ***)",
            "(Authorization: Bearer ***)",
            "(Authorization: Bearer ***)",
            ("abcdef123456",),
        ),
    ],
    ids=[
        "bearer-api-key",
        "bearer-cookie",
        "token-api-key",
        "basic-cookie",
        "dpop-api-key",
        "dpop-cookie",
        "proxy-authorization-spaced",
        "mid-value-pem",
        "outer-closer",
    ],
)
def test_expanded_all_builtins_match_log_all_on_auth_composition_cases(
    text: str,
    expected: str,
    second_call: str,
    anchor: str | None,
    secrets: tuple[str, ...],
) -> None:
    preset = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )

    for redactor in (preset, expanded):
        out = redactor.scrub(text)
        assert out == expected
        assert redactor.scrub(out) == second_call
        assert redactor.scrub(second_call) == second_call
        for secret in secrets:
            assert secret not in out, (text, secret)
        if anchor is not None:
            assert anchor in out
    assert [
        (span["start"], span["end"]) for span in preset.find_spans(text)
    ] == [
        (span["start"], span["end"]) for span in expanded.find_spans(text)
    ]


@pytest.mark.parametrize(
    ("rules", "text", "expected", "spans", "rule_name", "anchor", "secrets"),
    [
        (
            [
                tors.Rule.builtin("auth", "log:auth_headers"),
                tors.Rule.builtin("cookie", "log:cookie_headers"),
            ],
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            [(30, 43)],
            "cookie",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            [
                tors.Rule.builtin("auth", "log:auth_headers"),
                tors.Rule.builtin("keys", "log:api_key_headers"),
            ],
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer x-api-key: ***",
            [(33, 42)],
            "keys",
            "x-api-key: ***",
            ("secret123",),
        ),
        (
            [
                tors.Rule.builtin("ext", "log:auth_headers_extended"),
                tors.Rule.builtin("oauth", "log:oauth_tokens"),
            ],
            "Authorization: DPoP access_token: secret123",
            "Authorization: DPoP access_token: ***",
            [(34, 43)],
            "oauth",
            "access_token: ***",
            ("secret123",),
        ),
        (
            [
                tors.Rule.builtin("auth", "log:auth_headers", stage=0),
                tors.Rule.builtin("cookie", "log:cookie_headers", stage=1),
            ],
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            [(30, 43)],
            "cookie",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            [
                tors.Rule.builtin("auth", "log:auth_headers", stage=0),
                tors.Rule.builtin("ext", "log:auth_headers_extended", stage=1),
                tors.Rule.builtin("strict", "log:auth_headers_strict", stage=2),
                tors.Rule.builtin("cookie", "log:cookie_headers", stage=3),
            ],
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            [(30, 43)],
            "cookie",
            "Cookie: ***",
            ("sid=secret123",),
        ),
        (
            [
                tors.Rule.builtin("auth", "log:auth_headers", stage=0),
                tors.Rule.builtin("oauth", "log:oauth_tokens", stage=1),
            ],
            "Authorization: Bearer access_token: secret123",
            "Authorization: Bearer access_token: ***",
            [(36, 45)],
            "oauth",
            "access_token: ***",
            ("secret123",),
        ),
    ],
    ids=[
        "same-stage-auth-cookie",
        "same-stage-auth-api-key",
        "same-stage-extended-oauth",
        "staged-auth-cookie",
        "staged-auth-extended-strict-cookie",
        "staged-auth-oauth",
    ],
)
def test_composed_auth_builtins_preserve_owner_anchors_across_scan_surfaces(
    rules: list[dict[str, object]],
    text: str,
    expected: str,
    spans: list[tuple[int, int]],
    rule_name: str,
    anchor: str,
    secrets: tuple[str, ...],
) -> None:
    redactor = tors.CompiledRedactor(rules)
    out = redactor.scrub(text)

    assert out == expected
    assert redactor.scrub(out) == expected
    expected_spans = [
        {"start": start, "end": end, "rule": rule_name, "label": rule_name}
        for start, end in spans
    ]
    report = redactor.scrub_report(text)
    assert report == {
        "text": expected,
        "counts": {rule_name: len(spans)},
        "spans": expected_spans,
    }
    assert redactor.find_spans(text) == expected_spans
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == [rule_name]
    assert redactor.scrub_folded(text) == expected
    assert redactor.find_spans_folded(text) == expected_spans
    assert redactor.contains_folded(text) is True
    assert redactor.matched_labels_folded(text) == [rule_name]
    assert anchor in out
    for secret in secrets:
        assert secret not in out, (text, secret)


@pytest.mark.parametrize(
    ("text", "expected", "masked", "extended_masked"),
    [
        (
            '{"msg": "Authorization: Bearer ""Zq9SecretMarker"}',
            '{"msg": "Authorization: Bearer ***"}',
            '""Zq9SecretMarker',
            None,
        ),
        (
            'Authorization: CustomScheme "" TOPSECRET123',
            "Authorization: ***",
            'CustomScheme "" TOPSECRET123',
            '"" TOPSECRET123',
        ),
    ],
    ids=["empty-wrapper-known-scheme", "empty-quote-unknown-scheme"],
)
def test_empty_quote_builtins_agree_across_compiled_scan_surfaces(
    text: str, expected: str, masked: str, extended_masked: str | None
) -> None:
    strict = tors.CompiledRedactor(
        [tors.Rule.builtin("credential", "log:auth_headers_strict")]
    )
    start = text.index(masked)
    strict_spans = [
        {
            "start": start,
            "end": start + len(masked),
            "rule": "credential",
            "label": "credential",
        }
    ]

    assert strict.scrub(text) == expected
    assert strict.scrub(expected) == expected
    assert strict.find_spans(text) == strict_spans
    assert strict.scrub_report(text) == {
        "text": expected,
        "counts": {"credential": 1},
        "spans": strict_spans,
    }
    assert strict.scrub_folded(text) == expected
    assert strict.find_spans_folded(text) == strict_spans

    preset = tors.CompiledRedactor([tors.Rule.builtin("family", "log:all")])
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )
    assert preset.scrub(text) == expanded.scrub(text) == expected
    assert [(span["start"], span["end"]) for span in preset.find_spans(text)] == [
        (span["start"], span["end"]) for span in expanded.find_spans(text)
    ]

    staged = tors.CompiledRedactor(
        [
            tors.Rule.builtin("extended", "log:auth_headers_extended", stage=0),
            tors.Rule.builtin("strict", "log:auth_headers_strict", stage=1),
        ]
    )
    staged_spans = [
        {
            "start": start,
            "end": start + len(masked),
            "rule": "strict",
            "label": "strict",
        }
    ]
    if extended_masked is not None:
        extended_start = text.index(extended_masked)
        staged_spans.append(
            {
                "start": extended_start,
                "end": extended_start + len(extended_masked),
                "rule": "extended",
                "label": "extended",
            }
        )
    assert staged.scrub(text) == expected
    assert staged.scrub(expected) == expected
    assert staged.find_spans(text) == staged_spans
    assert staged.scrub_report(text) == {
        "text": expected,
        "counts": {
            span["rule"]: 1 for span in staged_spans
        },
        "spans": staged_spans,
    }


@pytest.mark.parametrize(
    ("spec", "text", "allow_prefix"),
    [
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme ""public-a, secret-b',
            'CustomScheme ""public-',
        ),
        (
            "log:auth_headers_strict",
            'Authorization: *** ""public-a, secret-b',
            '""public-',
        ),
        (
            "log:api_key_headers",
            'x-api-key: ) ""public-a, secret-b',
            ') ""public-',
        ),
        *_PRESERVED_PREFIX_SEMICOLON_LED_CASES,
    ],
    ids=[
        "unknown-scheme",
        "preserved-prefix",
        "closer-and-empty-quote",
        *_PRESERVED_PREFIX_SEMICOLON_LED_IDS,
    ],
)
def test_empty_frame_led_credentials_stay_atomic_under_prefix_allowlists(
    spec: str, text: str, allow_prefix: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("credential", spec, allow_prefixes=[allow_prefix])]
    )

    assert redactor.scrub(text) == text
    assert redactor.find_spans(text) == []
    assert redactor.scrub_report(text) == {
        "text": text,
        "counts": {},
        "spans": [],
    }
    assert redactor.scrub_folded(text) == text
    assert redactor.find_spans_folded(text) == []


@pytest.mark.parametrize(
    "header",
    [
        "X-Authorization",
        "X-Forwarded-Authorization",
        "Authorİzation",
        "Authorızation",
        "proxy_authorızation",
    ],
    ids=[
        "hyphen-prefixed",
        "forwarded-authorization",
        "unicode-upper-i",
        "unicode-dotless-i",
        "unicode-proxy-authorization",
    ],
)
def test_composed_auth_builtins_preserve_following_legacy_headers(header: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
        ]
    )
    text = f"Bearer abcdefghijklmnop1|{header}: Bearer opaque_tok"
    expected = f"Bearer ***|{header}: Bearer ***"

    out = redactor.scrub(text)

    assert out == expected
    assert "abcdefghijklmnop1" not in out
    assert "opaque_tok" not in out
    assert redactor.scrub(out) == expected


@pytest.mark.parametrize(
    "header",
    [
        "X-Authori\u200bzation",
        "X-Forwarded-Authori\u200bzation",
        "Authorİzati\u200bon",
        "Authorızati\u200bon",
        "proxy_authorızati\u200bon",
    ],
    ids=[
        "hyphen-prefixed",
        "forwarded-authorization",
        "unicode-upper-i",
        "unicode-dotless-i",
        "unicode-proxy-authorization",
    ],
)
def test_folded_composed_auth_preserves_repaired_legacy_headers(header: str) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
        ]
    )
    text = f"Authorization: Bearer abcdef123456\n{header}: Bearer opaque_tok"
    expected = f"Authorization: Bearer ***\n{header}: Bearer ***"
    assert "opaque_tok" in redactor.scrub(text)

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "abcdef123456" not in out
    assert "opaque_tok" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    spans = redactor.find_spans_folded(text, mode="nfkc_default_ignorable")
    secret_start = text.index("opaque_tok")
    assert any(
        span["start"] == secret_start and span["end"] == secret_start + len("opaque_tok")
        for span in spans
    )


@pytest.mark.parametrize(
    "companion_spec",
    ["log:auth_headers", "log:auth_headers_extended"],
    ids=["basic", "extended"],
)
def test_an_exempt_strict_builtin_does_not_suppress_an_independent_auth_builtin(
    companion_spec: str,
) -> None:
    text = "Authorization: Bearer abcdef123456"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "strict", "log:auth_headers_strict", allow_exact=["abcdef123456"]
            ),
            tors.Rule.builtin("companion", companion_spec),
        ]
    )

    out = redactor.scrub(text)

    assert out == "Authorization: Bearer ***"
    assert "abcdef123456" not in out
    expected_spans = [
        {"start": 22, "end": 34, "rule": "companion", "label": "companion"}
    ]
    assert redactor.scrub_report(text) == {
        "text": out,
        "counts": {"companion": 1},
        "spans": expected_spans,
    }
    assert redactor.find_spans(text) == expected_spans
    assert redactor.find_spans(text, resolve_overlaps=False) == expected_spans
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == ["companion"]
    assert redactor.scrub_folded(text) == out
    assert redactor.find_spans_folded(text) == expected_spans
    assert (
        redactor.find_spans_folded(text, resolve_overlaps=False) == expected_spans
    )
    assert redactor.contains_folded(text) is True
    assert redactor.matched_labels_folded(text) == ["companion"]
    assert redactor.scrub(out) == out


@pytest.mark.parametrize(
    "companion_spec",
    ["log:auth_headers", "log:auth_headers_extended"],
    ids=["basic", "extended"],
)
def test_an_exempt_strict_builtin_does_not_hide_a_nested_companion_secret(
    companion_spec: str,
) -> None:
    text = "Authorization: Bearer abc,Authorization: secret-token-123456"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "strict", "log:auth_headers_strict", allow_exact=["secret-token-123456"]
            ),
            tors.Rule.builtin("companion", companion_spec),
        ]
    )

    out = redactor.scrub(text)
    folded = redactor.scrub_folded(
        text.replace("Bearer", "Bear\u200ber"), mode="nfkc_default_ignorable"
    )

    assert "secret-token-123456" not in out
    assert "secret-token-123456" not in folded


def test_an_exempt_log_all_preset_does_not_hide_a_nested_companion_secret() -> None:
    text = "Authorization: Bearer abc,Authorization: secret-token-123456"
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", allow_exact=["secret-token-123456"])]
    )

    out = redactor.scrub(text)
    folded = redactor.scrub_folded(
        text.replace("Bearer", "Bear\u200ber"), mode="nfkc_default_ignorable"
    )

    assert "secret-token-123456" not in out
    assert "secret-token-123456" not in folded


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Bearer ret-token-123456,Authorization:6", "Bearer ***,Authorization:***"),
        ("Bearer \u200bproxy_authorization=6", "Bearer \u200bproxy_authorization=***"),
    ],
    ids=["nested-header", "folded-header"],
)
def test_expanded_log_all_matches_fused_on_strict_frame_fallback_boundaries(
    text: str, expected: str
) -> None:
    preset = tors.CompiledRedactor([tors.Rule.builtin("family", "log:all")])
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )

    assert preset.scrub(text) == expanded.scrub(text) == expected
    assert [(s["start"], s["end"]) for s in preset.find_spans(text)] == [
        (s["start"], s["end"]) for s in expanded.find_spans(text)
    ]
    folded = preset.scrub_folded(text, mode="nfkc_default_ignorable")
    assert folded == expanded.scrub_folded(text, mode="nfkc_default_ignorable") == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "Proxy-Authorization:Bearer proxy_authorization=Bearer "
            "secret-token-123456,Authorization=",
            "Proxy-Authorization:Bearer *** secret-token-123456,Authorization=",
        ),
        ("Bearer \u200bAuthorization:56", "Bearer \u200bAuthorization:***"),
    ],
    ids=["extended-fallback", "folded-strict-survivor"],
)
def test_allowlisted_log_all_matches_expanded_extended_fallback(
    text: str, expected: str
) -> None:
    allow_exact = ["secret-token-123456"]
    preset = tors.CompiledRedactor(
        [tors.Rule.builtin("family", "log:all", allow_exact=allow_exact)]
    )
    expanded = tors.CompiledRedactor(
        [
            tors.Rule.builtin(name, f"log:{name}", allow_exact=allow_exact)
            for name in tors.LOG_RULES_ALL
        ]
    )

    assert preset.scrub(text) == expanded.scrub(text) == expected
    assert preset.scrub_folded(text, mode="nfkc_default_ignorable") == expanded.scrub_folded(
        text, mode="nfkc_default_ignorable"
    ) == expected
    assert [(s["start"], s["end"]) for s in preset.find_spans(text)] == [
        (s["start"], s["end"]) for s in expanded.find_spans(text)
    ]


def test_log_all_allowlist_preserves_expanded_nested_auth_resolution() -> None:
    text = "Authorization: Bearer abc,Authorization: secret-token-123456"
    allow_exact = ["not-present"]
    preset = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", allow_exact=allow_exact)]
    )
    expanded = tors.CompiledRedactor(
        [
            tors.Rule.builtin(name, f"log:{name}", allow_exact=allow_exact)
            for name in tors.LOG_RULES_ALL
        ]
    )

    expected_spans = [(22, 25), (41, 60)]
    expected = "Authorization: Bearer ***,Authorization: ***"
    assert [(s["start"], s["end"]) for s in preset.find_spans(text)] == [
        (s["start"], s["end"]) for s in expanded.find_spans(text)
    ] == expected_spans
    assert preset.scrub(text) == expanded.scrub(text) == expected

    folded = text.replace("Bearer", "Bear\u200ber")
    folded_expected = "Authorization: ***,Authorization: ***"
    folded_spans = [(15, 26), (42, 61)]
    assert preset.scrub_folded(folded) == expanded.scrub_folded(folded) == folded_expected
    assert [(s["start"], s["end"]) for s in preset.find_spans_folded(folded)] == [
        (s["start"], s["end"]) for s in expanded.find_spans_folded(folded)
    ] == folded_spans


def test_strict_auth_subsumption_preserves_independent_preset_lanes() -> None:
    text = "Authorization: Bearer Cookie: sid=secret123"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
            tors.Rule.builtin("default", "log:default"),
        ]
    )

    out = redactor.scrub(text)

    assert out == "Authorization: Bearer Cookie: ***"
    assert "secret123" not in out
    assert redactor.scrub(out) == out


@pytest.mark.parametrize("scheme", ["", "Bearer "], ids=["schemeless", "bearer"])
def test_strict_auth_subsumption_does_not_override_independent_lane_priority(
    scheme: str,
) -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0." + "A" * 43
    text = f"Authorization: {scheme}{jwt}"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "strict",
                "log:auth_headers_strict",
                replace=tors.Replace.literal("[strict]"),
            ),
            tors.Rule.builtin(
                "default",
                "log:default",
                priority=10,
                replace=tors.Replace.literal("[default]"),
            ),
        ]
    )

    out = redactor.scrub(text)

    # The default preset's higher priority wins without strict subsumption
    # discarding its independent JWT lane.
    assert out == "Authorization: [default]"
    assert redactor.find_spans(text)[0]["rule"] == "default"


def test_folded_fire_predicates_project_strict_auth_companions_without_allowlists() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
            tors.Rule.builtin("companion", "log:auth_headers"),
        ]
    )
    for text in (
        "Authori\u200bzation: Bearer abcdef123456",
        "Authori\u200bzation: Bearer abcdef1234567890",
    ):
        mode = "nfkc_default_ignorable"
        out = redactor.scrub_folded(text, mode=mode)
        assert out == "Authori\u200bzation: Bearer ***"
        spans = redactor.find_spans_folded(text, mode=mode, resolve_overlaps=False)
        assert [s["label"] for s in spans] == ["strict"]
        assert redactor.contains_folded(text, mode=mode) is True
        assert redactor.matched_labels_folded(text, mode=mode) == ["strict"]


@pytest.mark.parametrize(
    "preset",
    ["log:default", "log:all", "log:auth_headers"],
    ids=["default", "all", "auth-headers"],
)
def test_compiled_redactor_preserves_nested_legacy_auth_anchors(preset: str) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", preset)])
    for text, legacy_expected in (
        (
            "Authorization: Bearer X-Authorization: Basic secret123",
            "Authorization: Bearer X-Authorization: Basic ***",
        ),
        (
            "Authorization: Bearer Author\u0130zation: Basic secret123",
            "Authorization: Bearer Author\u0130zation: Basic ***",
        ),
    ):
        expected = (
            "Authorization: Bearer ***" if preset == "log:all" else legacy_expected
        )
        raw = redactor.scrub(text)
        assert raw == expected
        assert "secret123" not in raw
        assert redactor.scrub(raw) == raw
        folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
        assert folded == expected
        assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == folded
    text = "Authorization: Bearer Authorization: Basic secret123"
    expected = "Authorization: Bearer Authorization: Basic ***"
    raw = redactor.scrub(text)
    assert raw == expected
    assert "secret123" not in raw
    assert redactor.scrub(raw) == raw
    folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
    assert folded == expected
    assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == folded

    deleted_nl_x = "Authorization: Bearer\nX-Authorization: Basic secret123"
    want_nl_x = (
        "Authorization: ***\nX-Authorization: Basic ***"
        if preset == "log:all"
        else "Authorization: Bearer\nX-Authorization: Basic ***"
    )
    assert redactor.scrub(deleted_nl_x) == want_nl_x
    assert redactor.scrub_folded(deleted_nl_x, mode="ascii_printable") == want_nl_x
    deleted_nl_uni = "Authorization: Bearer\nAuthor\u0130zation: Basic secret123"
    want_nl_uni = (
        "Authorization: ***\nAuthor\u0130zation: Basic ***"
        if preset == "log:all"
        else "Authorization: Bearer\nAuthor\u0130zation: Basic ***"
    )
    assert redactor.scrub(deleted_nl_uni) == want_nl_uni
    assert redactor.scrub_folded(deleted_nl_uni, mode="renderless") == want_nl_uni


def test_compiled_redactor_handles_legacy_boundary_wrapper_closer_and_long_hyphen_folded() -> None:
    all_redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    glued = "Authorization: Bearer \\cAuthor\u0131zation=Basic Basic secret123"
    assert all_redactor.scrub(glued) == "Authorization: Bearer ***"
    assert (
        all_redactor.scrub_folded(glued, mode="nfkc_default_ignorable")
        == "Authorization: Bearer ***"
    )

    for text, expected in (
        ('"Authorization: "Basic secret123', '"Authorization: "Basic ***'),
        ('x-api-key: "Authorization: "Basic secret123', "x-api-key: ***"),
        ('"Proxy-Authorization: "Basic secret123', '"Proxy-Authorization: "Basic ***'),
        ('{"msg": "Authorization: "}', '{"msg": "Authorization: "}'),
        (
            '{"msg": "Authorization: "} Basic secret123',
            '{"msg": "Authorization: "} Basic secret123',
        ),
    ):
        assert all_redactor.scrub(text) == expected

    default_redactor = tors.CompiledRedactor([tors.Rule.builtin("def", "log:default")])
    for text, expected in (
        (
            "Authorization: Bearer abc\nAuthorization: Basic secret123",
            "Authorization: Bearer ***\nAuthorization: Basic ***",
        ),
        (
            "Authorization: Bearer abc\nAuthorization=Basic secret123",
            "Authorization: Bearer ***\nAuthorization=Basic ***",
        ),
        (
            "Authorization: Bearer abc\nproxy_authorization: Basic secret123",
            "Authorization: Bearer ***\nproxy_authorization: Basic ***",
        ),
    ):
        assert default_redactor.scrub_folded(text, mode="renderless") == expected
    assert (
        all_redactor.scrub_folded(
            "Authorization: Bearer abc\nAuthor\u0131zation: Basic secret123",
            mode="renderless",
        )
        == "Authorization: Bearer ***\nAuthor\u0131zation: Basic ***"
    )

    long_folded_hdr = "X-Very-Long-Custom-Prefix-Authori\u200bzation"
    for redactor, long_expected in (
        (
            default_redactor,
            (
                f"Authorization: Bearer {long_folded_hdr}: Basic ***",
                f"Authorization: Bearer ***|{long_folded_hdr}: Basic ***",
            ),
        ),
        (
            all_redactor,
            (
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
        ),
    ):
        for text, expected in zip(
            (
                f"Authorization: Bearer {long_folded_hdr}: Basic secret123",
                f"Authorization: Bearer tok|{long_folded_hdr}: Basic secret123",
            ),
            long_expected,
            strict=True,
        ):
            out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
            assert out == expected
            assert "secret123" not in out
        nl_long = (
            "Authorization: Bearer abc\n"
            "X-Very-Long-Custom-Prefix-Authorization: Basic secret123"
        )
        assert redactor.scrub_folded(nl_long, mode="renderless") == (
            "Authorization: Bearer ***\nX-Very-Long-Custom-Prefix-Authorization: Basic ***"
        )


def test_staged_folded_splice_resets_cache_for_later_stage_spans_and_labels() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers", stage=0),
            tors.Rule.builtin("cookie", "log:cookie_headers", stage=1),
        ]
    )
    text = "Authorization: Bearer abcdef1234567890 Co\u200bokie: sid=secret123"
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
    assert out == "Authorization: Bearer *** Co\u200bokie: ***"
    assert redactor.find_spans_folded(text, mode="nfkc_default_ignorable") == [
        {"start": 22, "end": 38, "rule": "auth", "label": "auth"},
        {"start": 48, "end": 61, "rule": "cookie", "label": "cookie"},
    ]
    assert redactor.matched_labels_folded(text, mode="nfkc_default_ignorable") == [
        "auth",
        "cookie",
    ]


def test_an_exempt_strict_builtin_allows_a_folded_auth_companion() -> None:
    text = "Authori\u200bzation: Bearer abcdef123456"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "strict", "log:auth_headers_strict", allow_exact=["abcdef123456"]
            ),
            tors.Rule.builtin("companion", "log:auth_headers"),
        ]
    )

    out = redactor.scrub_folded(text)

    assert out == "Authori\u200bzation: Bearer ***"
    assert "abcdef123456" not in out
    assert redactor.find_spans_folded(text, resolve_overlaps=False) == [
        {"start": 23, "end": 35, "rule": "companion", "label": "companion"}
    ]
    assert redactor.contains_folded(text) is True
    assert redactor.matched_labels_folded(text) == ["companion"]
    assert redactor.scrub_folded(out) == out


@pytest.mark.parametrize(
    ("allow_exact", "expected", "labels", "contains", "spans"),
    [
        (["secret123"], "Authorization: Bearer x-api-key: secret123", [], False, []),
        (
            ["x-api-key:"],
            "Authorization: Bearer x-api-key: ***",
            ["all"],
            True,
            [(33, 42)],
        ),
    ],
    ids=["secret-exact-exempts", "anchor-exact-keeps-secret-masked"],
)
def test_log_all_allowlists_preserve_anchor_ownership(
    allow_exact: list[str],
    expected: str,
    labels: list[str],
    contains: bool,
    spans: list[tuple[int, int]],
) -> None:
    text = "Authorization: Bearer x-api-key: secret123"
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", allow_exact=allow_exact)]
    )
    out = redactor.scrub(text)

    assert out == expected
    assert redactor.scrub(out) == out
    expected_spans = [
        {"start": start, "end": end, "rule": "all", "label": "all"}
        for start, end in spans
    ]
    report = redactor.scrub_report(text)
    assert report == {
        "text": expected,
        "counts": {"all": len(spans)} if spans else {},
        "spans": expected_spans,
    }
    assert redactor.find_spans(text) == expected_spans
    assert redactor.contains(text) is contains
    assert redactor.matched_labels(text) == labels
    assert redactor.scrub_folded(text) == expected
    assert redactor.matched_labels_folded(text) == labels
    assert redactor.contains_folded(text) is contains


@pytest.mark.parametrize(
    ("spec", "text", "expected", "secret"),
    [
        (
            "log:auth_headers",
            "Authorization: Bearer Cookie:sid=secret123",
            "Authorization: Bearer ***",
            "sid=secret123",
        ),
        (
            "log:auth_headers",
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer ***",
            "secret123",
        ),
        (
            "log:auth_headers_extended",
            "Authorization: DPoP access_token:secret123",
            "Authorization: DPoP ***",
            "secret123",
        ),
        (
            "log:auth_headers_extended",
            "Authorization: DPoP x-api-key:secret123",
            "Authorization: DPoP ***",
            "secret123",
        ),
    ],
    ids=[
        "auth-headers-cookie",
        "auth-headers-api-key",
        "auth-headers-extended-oauth",
        "auth-headers-extended-api-key",
    ],
)
def test_standalone_compiled_auth_builtins_keep_masking_anchor_shaped_values(
    spec: str, text: str, expected: str, secret: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])
    out = redactor.scrub(text)

    assert out == expected
    assert redactor.scrub(out) == out
    assert secret not in out
    assert redactor.contains(text) is True
    assert redactor.matched_labels(text) == ["auth"]


def test_composed_auth_and_secret_builtins_converge_across_rounds() -> None:
    rules = [
        tors.Rule.builtin("auth", "log:auth_headers", stage=0),
        tors.Rule.builtin("secret", "log:secret_tokens", stage=1),
    ]
    text = f"Authorization: Bearer tok/{_PRIVATE_KEY_BLOCK}"
    single = tors.CompiledRedactor(rules)
    assert single.scrub(text) == "Authorization: Bearer ***/***"

    converged = tors.CompiledRedactor(rules, max_rounds=2)
    out = converged.scrub(text)
    assert out == "Authorization: Bearer ***"
    assert converged.scrub(out) == out
    assert "BODY" not in out
    assert "tok/" not in out
    expected_spans = [
        {"start": 22, "end": 25, "rule": "auth", "label": "auth"},
        {"start": 22, "end": 84, "rule": "auth", "label": "auth"},
        {"start": 26, "end": 84, "rule": "secret", "label": "secret"},
    ]
    report = converged.scrub_report(text)
    assert report == {
        "text": out,
        "counts": {"auth": 2, "secret": 1},
        "spans": expected_spans,
    }
    assert converged.find_spans(text) == expected_spans
    assert converged.contains(text) is True
    assert converged.matched_labels(text) == ["auth", "secret"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            'Authorization: Bearer Cookie: "sid=secret123"\u200b',
            "Authorization: Bearer ***",
        ),
        (
            'Authorization: Bearer access_token: "secret123"\u200b',
            "Authorization: Bearer ***",
        ),
        (
            'Authorization: Bearer x-api-key: "secret123"\u200b',
            "Authorization: Bearer ***",
        ),
    ],
    ids=["cookie", "oauth", "api-key"],
)
def test_folded_owner_anchors_keep_quoted_value_redaction_geometry(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    assert redactor.scrub(text) == expected

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "secret123" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)


def test_folded_legacy_auth_anchor_reconciliation_survives_api_key_companion() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("keys", "log:api_key_headers"),
        ]
    )
    text = (
        "Authorization: Bearer X-Authori\u200bzation: Basic secret123\n"
        "x-api-key: X-Authori\u200bzation: Basic secret456"
    )
    expected = (
        "Authorization: Bearer X-Authori\u200bzation: Basic ***\n"
        "x-api-key: ***"
    )

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "secret123" not in out
    assert "secret456" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    spans = redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    )
    assert {span["rule"] for span in spans} == {"auth", "keys"}


def test_failed_structural_anchor_handoff_fails_closed_across_redactor_scans() -> None:
    text = '\u200bx-api-key: access_token="a"} secret'
    expected = "\u200bx-api-key: ***"
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("keys", "log:api_key_headers"),
            tors.Rule.builtin("oauth", "log:oauth_tokens"),
        ]
    )
    expected_spans = [
        {"start": 12, "end": len(text), "rule": "keys", "label": "keys"}
    ]

    assert redactor.scrub(text) == expected
    assert redactor.scrub(expected) is expected
    assert redactor.scrub_report(text)["text"] == expected
    assert redactor.find_spans(text) == expected_spans
    assert redactor.scrub_folded(text, mode="nfkc_default_ignorable") == expected
    assert redactor.scrub_folded(expected, mode="nfkc_default_ignorable") == expected
    assert (
        redactor.find_spans_folded(text, mode="nfkc_default_ignorable")
        == expected_spans
    )
    assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is True


@pytest.mark.parametrize(
    ("text", "expected", "secret"),
    [
        ("Cookie: a=1 Cookie: sid=secret\u200b", "Cookie: ***", "secret"),
        ("Cookie: a=1 Coo\u200bkie: sid=secret", "Cookie: ***", "secret"),
        ('Cookie: "a=1 Cookie: sid=secret\u200b"', 'Cookie: "***"', "secret"),
        (
            'Authorization: "a=1 x-api-key: secret\u200b"',
            'Authorization: "***"',
            "secret",
        ),
        (
            'x-api-key: "a=1 Coo\u200bkie: sid=secret"',
            'x-api-key: "***"',
            "secret",
        ),
    ],
)
def test_folded_same_line_cookie_and_quoted_containers_preserve_monotonicity(
    text: str, expected: str, secret: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    raw = redactor.scrub(text)
    folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert raw == expected
    assert folded == expected
    assert secret not in folded
    assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == expected
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    ) == redactor.find_spans(text, resolve_overlaps=False)
    assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is True
    assert redactor.matched_labels_folded(text, mode="nfkc_default_ignorable") == ["all"]


@pytest.mark.parametrize(
    ("text", "expected", "matches_raw_spans"),
    [
        ("Cookie: a=1\nCookie: sid=secret", "Cookie: ***\nCookie: ***", True),
        (
            "Cookie: a=1\nCoo\u200bkie: sid=secret",
            "Cookie: ***\nCoo\u200bkie: ***",
            False,
        ),
    ],
    ids=["canonical-repeated-header", "fold-repaired-header"],
)
def test_folded_deleted_record_separator_preserves_cookie_monotonicity(
    text: str, expected: str, matches_raw_spans: bool
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])

    folded = redactor.scrub_folded(text, mode="ascii_printable")

    assert folded == expected
    assert "secret" not in folded
    assert redactor.scrub_folded(folded, mode="ascii_printable") == expected
    if matches_raw_spans:
        assert redactor.find_spans_folded(
            text, mode="ascii_printable"
        ) == redactor.find_spans(text)


@pytest.mark.parametrize(
    ("text", "expected", "secret"),
    [
        ('x-api-key: Cookie: "sid=tok1"\u200b', "x-api-key: ***", "tok1"),
        ('x-api-key: access_token="tok1"\u200b', "x-api-key: ***", "tok1"),
    ],
)
def test_folded_merged_anchor_spans_validate_every_member_anchor(
    text: str, expected: str, secret: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    raw = redactor.scrub(text)
    folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert raw == expected
    assert folded == expected
    assert secret not in folded
    assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == expected
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)


@pytest.mark.parametrize(
    ("rules", "text", "expected"),
    [
        (
            [
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 0),
            ],
            "Cookie: a=1 x-api-\u200bkey: sk-SECRET123",
            "Cookie: *** x-api-\u200bkey: ***",
        ),
        (
            [("all", "log:all", 0)],
            "Cookie: a=1 x-api-\u200bkey: sk-SECRET123",
            "Cookie: *** x-api-\u200bkey: ***",
        ),
        (
            [
                ("cookie", "log:cookie_headers", 0),
                ("oauth", "log:oauth_tokens", 0),
            ],
            "Cookie: a=1 access_\u200btoken: secret123",
            "Cookie: *** access_\u200btoken: ***",
        ),
        (
            [("all", "log:all", 0)],
            "Cookie: a=1 access_\u200btoken: secret123",
            "Cookie: *** access_\u200btoken: ***",
        ),
        (
            [
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 1),
            ],
            "Cookie: a=1 x-api-\u200bkey: sk-SECRET123",
            "Cookie: *** x-api-\u200bkey: ***",
        ),
        (
            [
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 1),
            ],
            "Cookie: a=1 Coo\u200bkie: sid=secret",
            "Cookie: ***",
        ),
        (
            [("all", "log:all", 0)],
            "Cookie: a=1 Coo\u200bkie: sid=secret1 x-api-\u200bkey: secret2",
            "Cookie: *** x-api-\u200bkey: ***",
        ),
    ],
)
def test_folded_cross_rule_non_auth_anchors_survive_reconciliation(
    rules: list[tuple[str, str, int]], text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin(name, builtin, stage=stage) for name, builtin, stage in rules]
    )
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
    assert out == expected
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected


def test_folded_short_unrelated_match_does_not_prove_anchor_value_coverage() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cookie", "log:cookie_headers"),
            tors.Rule.builtin(
                "keys", "log:api_key_headers", allow_exact=["sk-SECRET123"]
            ),
            tors.Rule.literals("prefix", ["sk-"]),
        ]
    )
    text = "Cookie: a=1 x-api-\u200bkey: sk-SECRET123"
    expected = redactor.scrub(text)

    assert expected == "Cookie: ***"
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "SECRET123" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    ) == redactor.find_spans(text, resolve_overlaps=False)
    assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is True
    assert set(
        redactor.matched_labels_folded(text, mode="nfkc_default_ignorable")
    ) == set(redactor.matched_labels(text))


def test_folded_later_anchor_owner_allowlist_does_not_uncover_value() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("cookie", "log:cookie_headers", stage=0),
            tors.Rule.builtin(
                "keys",
                "log:api_key_headers",
                stage=1,
                allow_exact=["sk-SECRET123"],
            ),
        ]
    )
    text = "Cookie: a=1 x-api-\u200bkey: sk-SECRET123"
    expected = redactor.scrub(text)

    assert expected == "Cookie: ***"
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "sk-SECRET123" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected


@pytest.mark.parametrize(
    "text",
    [
        '{"hdr": "Cookie: a=1 x-api-\u200bkey: sk-SECRET123"}',
        '{"hdr": "Cookie: \\"a=1 x-api-\u200bkey: sk-SECRET123\\""}',
        repr('{"hdr": "Cookie: \\\\"a=1 x-api-\u200bkey: sk-SECRET123\\\\""}'),
        '{"hdr": "Authorization: \\"Bearer secr\u200bet123\\""}',
        '{"hdr": "Cookie: \\"sid=secr\u200bet123\\""}',
    ],
)
def test_folded_wrapper_quoted_containers_match_raw_scrub_and_spans(
    text: str,
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    raw = redactor.scrub(text)
    folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
    assert folded == raw
    assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == raw
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    ) == redactor.find_spans(text)


def test_folded_redacted_anchor_chain_is_a_fixed_point() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    text = (
        "Authorization: Bearer x-api-\u200bkey: secret123\n"
        "Cookie: sid=secret456\n"
        "access_\u200btoken: secret789"
    )
    expected = (
        "Authorization: Bearer x-api-\u200bkey: ***\n"
        "Cookie: ***\n"
        "access_\u200btoken: ***"
    )

    out = redactor.scrub_folded(text, mode="ascii_printable")

    assert out == expected
    assert redactor.scrub_folded(out, mode="ascii_printable") == expected, (
        redactor.find_spans_folded(
            out, mode="ascii_printable", resolve_overlaps=False
        )
    )


def test_folded_handoff_allowlist_exempts_the_original_credential() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", allow_exact=["tok1"])]
    )
    text = "x-api-\u200bkey: access_token=tok1"

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == text
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") is out
    assert redactor.find_spans_folded(text, mode="nfkc_default_ignorable") == []
    assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is False
    assert redactor.matched_labels_folded(text, mode="nfkc_default_ignorable") == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "\u200bx-api-key: access_token=tok1, k2",
            "\u200bx-api-key: access_token=tok1, ***",
        ),
        (
            "x-api-\u200bkey: access_token=tok1, k2",
            "x-api-\u200bkey: access_token=tok1, ***",
        ),
    ],
    ids=["leading-fold", "folded-header-name"],
)
def test_folded_failed_handoff_prefix_exemption_still_masks_list_tail(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "all", "log:all", allow_prefixes=["access_token=tok1"]
            )
        ]
    )
    canonical = "x-api-key: access_token=tok1, k2"
    assert redactor.scrub(canonical) == "x-api-key: access_token=tok1, ***"

    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected, redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    )
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    assert "k2" not in out
    unresolved = redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable", resolve_overlaps=False
    )
    assert [
        (text[span["start"] : span["end"]], span["label"]) for span in unresolved
    ] == [("k2", "all")]
    assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is True
    assert redactor.matched_labels_folded(text, mode="nfkc_default_ignorable") == ["all"]


@pytest.mark.parametrize(
    "spec", ["log:bare_bearer", "log:bare_bearer_strict"], ids=["basic", "strict"]
)
def test_composed_bare_bearer_and_secret_builtins_redact_padded_token_before_pem(
    spec: str,
) -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("bearer", spec),
            tors.Rule.builtin("secret", "log:secret_tokens"),
        ]
    )
    text = f"Bearer abcdef123456==/{_PRIVATE_KEY_BLOCK}\nok\u200b"
    expected = "Bearer ***/***\nok\u200b"

    assert redactor.scrub(text) == expected
    out = redactor.scrub_folded(text, mode="nfkc_default_ignorable")

    assert out == expected
    assert "abcdef123456==" not in out
    assert "BODY" not in out
    assert redactor.scrub_folded(out, mode="nfkc_default_ignorable") == expected
    assert redactor.find_spans_folded(
        text, mode="nfkc_default_ignorable"
    ) == redactor.find_spans(text)


@pytest.mark.parametrize(
    "spec", ["log:bare_bearer", "log:bare_bearer_strict"], ids=["basic", "strict"]
)
@pytest.mark.parametrize(
    ("separator", "mode"),
    [("\n", "ascii_printable"), ("\ufb00", "nfkc_default_ignorable")],
    ids=["deleted-newline", "nfkc-expansion"],
)
def test_folded_bare_bearer_preserves_a_mid_value_pem_header(
    spec: str, separator: str, mode: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("bearer", spec)])
    text = f"Bearer abcdef123456{separator}{_PRIVATE_KEY_BLOCK}"
    expected = f"Bearer ***{separator}{_PRIVATE_KEY_BLOCK}"

    out = redactor.scrub_folded(text, mode=mode)

    assert out == expected
    assert redactor.scrub_folded(out, mode=mode) == expected


def test_folded_auth_preserves_a_pem_header_after_a_deleted_line_break() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", "log:auth_headers")])
    text = f"Authorization: Bearer abcdef123456\n{_PRIVATE_KEY_BLOCK}"
    expected = f"Authorization: Bearer ***\n{_PRIVATE_KEY_BLOCK}"

    out = redactor.scrub_folded(text, mode="ascii_printable")

    assert out == expected
    assert redactor.scrub_folded(out, mode="ascii_printable") == expected


def test_log_all_single_pass_diverges_from_ordered_chain() -> None:
    # Documented contract (`docs/api.md`, "Rounds" under `tors.CompiledRedactor`):
    # `CompiledRedactor` scans the original text independently per builtin and
    # splices adjacent spans in one pass, whereas `scrub_log_text` applies
    # canonical ordered passes over each pass's output.
    log_redactor = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    divergent = r"https://u:p@h\nDETAIL:secret"
    redactor_out = log_redactor.scrub(divergent)
    chain_out = tors.scrub_log_text(divergent, "all")
    assert redactor_out == "https://******"
    assert chain_out == "https://***"
    assert log_redactor.scrub(redactor_out) == redactor_out
    assert tors.scrub_log_text(chain_out, "all") == chain_out


def test_compiled_redactor_single_pass_masks_nested_anchor_tail() -> None:
    nested_anchor = (
        "Authorization: Bearer Authorization: a Authorization: Bearer abc SECRETMARK99"
    )
    for builtin in ("log:auth_headers_strict", "log:all"):
        redactor = tors.CompiledRedactor([tors.Rule.builtin("r", builtin)])
        got = redactor.scrub(nested_anchor)
        assert "SECRETMARK99" not in got
        assert got == "Authorization: Bearer Authorization: ***"
        assert redactor.scrub(got) == got


@pytest.mark.parametrize(
    ("text", "builtin", "expected"),
    [
        ('access_token=""SECRETMARK99', "log:all", "access_token=***"),
        ('access_token="abc"SECRETMARK99', "log:all", "access_token=***"),
        ('password=""SECRETMARK99', "log:default", "password=***"),
        ('password="abc"SECRETMARK99', "log:default", "password=***"),
        ("password=''SECRETMARK99", "log:default", "password=***"),
        ('?password=""SECRETMARK99&next=1', "log:default", "?password=***&next=1"),
    ],
)
def test_compiled_redactor_single_pass_masks_glued_conninfo_quote_suffix(
    text: str, builtin: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("r", builtin)])
    got = redactor.scrub(text)
    assert "SECRETMARK99" not in got
    assert got == expected
    assert redactor.scrub(got) == got


def test_a_staged_userinfo_then_contact_email_pipeline_redacts_a_log_fields_email() -> None:
    # The reason the userinfo grammar stops at a log delimiter: stage 0's
    # `log:uri_userinfo_full` leaves a field's address intact, so stage 1's
    # `pii:contact_email` can redact it whole instead of receiving only a
    # domain after a swallowed userinfo span.
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("userinfo_full", "log:uri_userinfo_full", stage=0),
            tors.Rule.builtin(
                "email", "pii:contact_email", stage=1, replace="[REDACTED]"
            ),
        ]
    )
    email_marker = tors.scrub_pii("ada@example.test")
    assert email_marker.startswith("@example.test~")
    assert "ada" not in email_marker
    for text, expected in (
        (
            "url=https://example.test&email=ada@example.test",
            "url=https://example.test&email=[REDACTED]",
        ),
        (
            "url=https://example.test;email=ada@example.test",
            "url=https://example.test;email=[REDACTED]",
        ),
        (
            "url=https://example.test&ts=10:00:00&email=ada@example.test",
            "url=https://example.test&ts=10:00:00&email=[REDACTED]",
        ),
        (
            "url=https://example.test:8080&email=ada@example.test",
            "url=https://example.test:8080&email=[REDACTED]",
        ),
        (
            "url=https://example.test:8080;email=ada@example.test",
            "url=https://example.test:8080;email=[REDACTED]",
        ),
        (
            "url=https://example.test:8080,email=ada@example.test",
            "url=https://example.test:8080,email=[REDACTED]",
        ),
        (
            "url=https://127.0.0.1:8080&email=ada@example.test",
            "url=https://127.0.0.1:8080&email=[REDACTED]",
        ),
        (
            "url=https://localhost:8080&email=ada@example.test",
            "url=https://localhost:8080&email=[REDACTED]",
        ),
        (
            "url=https://example.test:8080&ts=10:00:00&email=ada@example.test",
            "url=https://example.test:8080&ts=10:00:00&email=[REDACTED]",
        ),
        (
            '{"url":"https://example.test:8080","email":"ada@example.test"}',
            '{"url":"https://example.test:8080","email":"[REDACTED]"}',
        ),
        (
            "{'url':'https://example.test','email':'ada@example.test'}",
            "{'url':'https://example.test','email':'[REDACTED]'}",
        ),
    ):
        assert redactor.scrub(text) == expected, text
        # The sequential public calls agree: the log scrub leaves the origin and
        # email intact, and the contact-email pass redacts the address while
        # preserving the URL origin verbatim.
        assert tors.scrub_log_text(text) is text
        sequential = tors.scrub_pii(tors.scrub_log_text(text))
        assert "ada@example.test" not in sequential
        assert sequential == expected.replace("[REDACTED]", email_marker)

    # Firing stage-0 hand-off: stage 0 (`log:uri_userinfo_full`) masks the
    # passwordless authority token while stopping at `&`, so stage 1
    # (`pii:contact_email`) still redacts the trailing email field.
    firing = "url=https://token@host&email=ada@example.test"
    assert redactor.scrub(firing) == "url=https://***@host&email=[REDACTED]"
    log_scrubbed = tors.scrub_log_text(firing, rules=["uri_userinfo_full"])
    assert log_scrubbed == "url=https://***@host&email=ada@example.test"
    sequential_firing = tors.scrub_pii(log_scrubbed)
    assert "ada@example.test" not in sequential_firing
    assert sequential_firing == f"url=https://***@host&email={email_marker}"

    # A ported passwordless token: the boundary records the `@` before the
    # port, so stage 0 masks the token instead of leaking it and stage 1 still
    # receives the whole trailing address.
    ported = "url=https://token@host:8080&email=ada@example.test"
    ported_expected = "url=https://***@host:8080&email=[REDACTED]"
    assert redactor.scrub(ported) == ported_expected
    ported_log = tors.scrub_log_text(ported, rules=["uri_userinfo_full"])
    assert ported_log == "url=https://***@host:8080&email=ada@example.test"
    sequential_ported = tors.scrub_pii(ported_log)
    assert "ada@example.test" not in sequential_ported
    assert sequential_ported == f"url=https://***@host:8080&email={email_marker}"
    # The token itself never survives either stage.
    assert "token" not in redactor.scrub(ported)


def test_builtin_cookie_headers_redacts_cookie_values_and_preserves_prose() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "cookie", "builtin": "log:cookie_headers"}]
    )

    assert redactor.scrub("Cookie: sid=abc; theme=dark") == "Cookie: ***"
    assert (
        redactor.scrub(
            'Set-Cookie: sid="abc"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly'
        )
        == "Set-Cookie: ***"
    )
    assert redactor.scrub('{"Cookie": "sid=abc; b=2"}') == '{"Cookie": "***"}'
    assert (
        redactor.scrub("curl -H 'Cookie: sid=\"abc\"; b=2' https://example.com")
        == "curl -H 'Cookie: ***' https://example.com"
    )
    for text in [
        "cookie: chocolate chip",
        "No cookie: retrying",
        '{"cookie": "enabled"}',
        "Cookie: ***",
    ]:
        assert redactor.scrub(text) is text, text


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('Cookie: theme="dark", session=SECRETVALUE', "Cookie: ***"),
        ('Cookie: a="1", b="SECRET", c=SECRET2', "Cookie: ***"),
        (
            'Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE',
            "Cookie: ***",
        ),
        (
            'Cookie: theme="dark", "user": "ada"',
            'Cookie: ***, "user": "ada"',
        ),
        (
            'Cookie: theme="dark"\r\nHost: example.com',
            "Cookie: ***\r\nHost: example.com",
        ),
        (r'Cookie: theme="a\\", session=SECRET', "Cookie: ***"),
        (
            '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}',
            '{"msg": "hdr Cookie: ***", "user": "ada"}',
        ),
        (
            r'''{'payload': '{"msg": "hdr Cookie: theme=\\"dark\\", session=SECRET''',
            r'''{'payload': '{"msg": "hdr Cookie: ***''',
        ),
        (
            r'["hdr Cookie: sid=foo\\", "safe"]',
            r'["hdr Cookie: ***", "safe"]',
        ),
        ("Cookie: sid=abc')secret", "Cookie: ***"),
        ('log(Cookie: theme="dark")', "log(Cookie: ***)"),
        (
            "Cookie: theme='a\", \"session=SECRETVALUE\"",
            "Cookie: ***",
        ),
    ],
)
def test_builtin_cookie_headers_masks_comma_joined_quoted_values(
    text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "cookie", "builtin": "log:cookie_headers"}]
    )

    masked = redactor.scrub(text)

    assert masked == expected
    assert "SECRET" not in masked
    assert "opaque_cookie_val" not in masked
    assert redactor.scrub(masked) == masked
    assert redactor.find_spans(masked) == []
    assert redactor.scrub_report(text)["text"] == expected


def test_log_all_cookie_handoff_masks_quoted_comma_cookie_value() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "all", "builtin": "log:all"}]
    )
    text = 'x-api-key: Cookie: theme="dark", session=SECRETVALUE'

    masked = redactor.scrub(text)

    assert masked == "x-api-key: Cookie: ***"
    assert "SECRET" not in masked
    assert redactor.scrub(masked) == masked
    assert redactor.find_spans(masked) == []


def test_builtin_cookie_headers_preserves_json_and_repr_siblings_after_masking() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "cookie", "builtin": "log:cookie_headers"}]
    )

    json_text = '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}'
    masked_json = redactor.scrub(json_text)
    assert masked_json == '{"msg": "hdr Cookie: ***", "user": "ada"}'
    assert "SECRET" not in masked_json
    assert json.loads(masked_json) == {"msg": "hdr Cookie: ***", "user": "ada"}

    repr_text = "{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}"
    masked_repr = redactor.scrub(repr_text)
    assert masked_repr == "{'msg': 'hdr Cookie: ***', 'user': 'ada'}"
    assert "SECRET" not in masked_repr
    assert ast.literal_eval(masked_repr) == {"msg": "hdr Cookie: ***", "user": "ada"}

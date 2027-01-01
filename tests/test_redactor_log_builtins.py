"""The ``log:*`` builtin presets: span geometry and scan parity.

Each log builtin's compiled spans are pinned by observable output — whole
userinfo masking, bare-bearer token shapes, punctuation-terminated credentials,
the guarded bare scheme contract, the strict auth grammar, scheme-collapsed
correlation — and the ``log:all`` preset matches its expanded builtin rules,
agrees with the scrub chain on composite text, and stays a fixed point on
adjacent empty frames.
"""

from __future__ import annotations

import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors


def test_builtin_auth_headers_applies_the_guarded_bare_scheme_contract() -> None:
    redactor = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "auth", "builtin": "log:auth_headers"}]
    )

    assert redactor.scrub("Token ghp_0123456789abcdef") == "Token ***"
    assert redactor.scrub("Basic dXNlcjpwYXNzMTIzNDU2") == "Basic ***"
    assert redactor.scrub("Authorization: Bearer short") == "Authorization: Bearer ***"
    for text in ["bearer of bad news", "Token abcdefghijklmnop", "Basic dXNlcjpwYXNz"]:
        assert redactor.scrub(text) is text, text


def test_builtin_uri_userinfo_full_masks_the_whole_userinfo_with_redactor_spans() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("userinfo_full", "log:uri_userinfo_full")]
    )

    # The opt-in widest mode subsumes the password rule: a passwordless
    # authority masks too, and the spans are the whole userinfo segment.
    text = "https://token@h postgres://u:pw@db/x"
    assert redactor.scrub(text) == "https://***@h postgres://***@db/x"
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["uri_userinfo_full"])
    report = redactor.scrub_report(text)
    assert report["text"] == "https://***@h postgres://***@db/x"
    assert [(span["start"], span["end"]) for span in report["spans"]] == [(8, 13), (27, 31)]
    # Empty and colon-only userinfo, and a host-only authority, stay as they are.
    for untouched in [
        "https://@host",
        "https://:@host",
        "https://::\\nDETAIL:x",
        "https://example.com:8080/api",
    ]:
        assert redactor.scrub(untouched) is untouched, untouched
        assert redactor.find_spans(untouched) == [], untouched
    # The password-only rule keeps its own narrower span on the same text.
    narrow = tors.CompiledRedactor([tors.Rule.builtin("userinfo", "log:uri_userinfo")])
    assert narrow.scrub(text) == "https://token@h postgres://u:***@db/x"


def test_builtin_bare_bearer_masks_token_shaped_values_with_redactor_spans() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("bearer", "log:bare_bearer")])

    text = "Bearer status-secret and Bearer ab1234"
    masked = "Bearer *** and Bearer ***"
    assert redactor.scrub(text) == masked
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["bare_bearer"])
    report = redactor.scrub_report(text)
    assert report["text"] == masked
    assert [(span["start"], span["end"]) for span in report["spans"]] == [
        (7, 20),
        (32, 38),
    ]
    # The prose the conservative `auth_headers` guard protects stays as it is,
    # and so does an already-masked value.
    for untouched in [
        "bearer status-secret",
        "Bearer secretword",
        "Bearer Authorization: Bearer short",
        "Bearer ***",
        # An assignment anchor or header frame owns its value: the bare lane
        # never reports a span that would overwrite the key.
        'Bearer access_token="my-real-oauth-secret-value"',
        'WWW-Authenticate: Bearer realm="admin", error="invalid_token"',
        'Bearer realm=" admin"',
        'Bearer password= mysecret',
    ]:
        assert redactor.scrub(untouched) is untouched, untouched
        assert redactor.find_spans(untouched) == [], untouched
    # A singly escaped padded token masks on the single-pass surface exactly as
    # it does through the chain.
    escaped = r'\"Bearer dG9rZW4=\"'
    assert redactor.scrub(escaped) == r'\"Bearer ***\"'
    assert redactor.scrub(escaped) == tors.scrub_log_text(escaped, ["bare_bearer"])
    # Both grammars scan independently and union overlapping spans, so the
    # composed builtins match `scrub_log_text(..., ["auth_headers", "bare_bearer"])`
    # across mixed and doubled-scheme inputs.
    combined = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("bearer", "log:bare_bearer"),
        ]
    )
    mixed = "Authorization: Bearer short Bearer ab1234"
    assert combined.scrub(mixed) == "Authorization: Bearer *** Bearer ***"
    assert combined.scrub(mixed) == tors.scrub_log_text(
        mixed, ["auth_headers", "bare_bearer"]
    )
    for doubled, expected in (
        ("Authorization: Bearer Bearer ab1234", "Authorization: Bearer *** ***"),
        (
            "Authorization: Token Bearer status-secret",
            "Authorization: Token *** ***",
        ),
        ("Authorization: Bearer (Bearer ab1234)", "Authorization: Bearer ***)"),
    ):
        assert combined.scrub(doubled) == expected, doubled
        assert (
            tors.scrub_log_text(doubled, ["auth_headers", "bare_bearer"]) == expected
        ), doubled
    # `log:auth_headers` keeps its own pinned verdict on the same text.
    narrow = tors.CompiledRedactor([tors.Rule.builtin("auth", "log:auth_headers")])
    assert narrow.scrub(mixed) == "Authorization: Bearer *** Bearer ab1234"


@pytest.mark.parametrize(
    ("text", "expected", "start", "end"),
    [
        # The reported shapes: a token followed by punctuation, a phrase-ending
        # colon, or the query separator is one span that ends before it.
        (
            "upstream said Bearer abc123secret: token expired",
            "upstream said Bearer ***: token expired",
            21,
            33,
        ),
        ("retry with Bearer abc123secret!", "retry with Bearer ***!", 18, 30),
        ("Bearer abc123secret#", "Bearer ***#", 7, 19),
        (
            "callback url=https://api.test/cb?auth=Bearer abc123secret&",
            "callback url=https://api.test/cb?auth=Bearer ***&",
            45,
            57,
        ),
    ],
)
def test_builtin_bare_bearer_masks_punctuation_terminated_credentials(
    text: str, expected: str, start: int, end: int
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("bearer", "log:bare_bearer")])
    assert redactor.scrub(text) == expected
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["bare_bearer"])
    assert redactor.find_spans(text) == [
        {"start": start, "end": end, "rule": "bearer", "label": "bearer"}
    ]
    # A single compiled pass is already the fixed point.
    assert redactor.scrub(expected) == expected
    # The default-replacement `log:all` builtin leaves no secret behind either.
    all_default = tors.CompiledRedactor([tors.Rule.builtin("all", "log:all")])
    assert "abc123secret" not in all_default.scrub(text)


@pytest.mark.parametrize(
    ("text", "expected", "spans"),
    [
        # The reported shapes under the published preset: every mask carries the
        # caller's replacement, and no part of the secret survives.
        (
            "upstream said Bearer abc123secret: token expired",
            "upstream said Bearer [REDACTED]: token expired",
            [(21, 33)],
        ),
        (
            "retry with Bearer abc123secret!",
            "retry with Bearer [REDACTED]!",
            [(18, 30)],
        ),
        ("Bearer abc123secret#", "Bearer [REDACTED]#", [(7, 19)]),
        # The query shape masks whole: the bare lane takes the token and the
        # query lane the `?auth=` value.
        (
            "callback url=https://api.test/cb?auth=Bearer abc123secret&",
            "callback url=https://api.test/cb?auth=[REDACTED] [REDACTED]&",
            [(38, 44), (45, 57)],
        ),
        # Span coordinates are character indices, so a non-ASCII prefix shifts
        # them by characters rather than bytes.
        (
            "héllo Bearer abc123secret! tail",
            "héllo Bearer [REDACTED]! tail",
            [(13, 25)],
        ),
        (
            "日本語 Bearer abc123secret: token",
            "日本語 Bearer [REDACTED]: token",
            [(11, 23)],
        ),
        (
            "🔐 Bearer abc123secret! tail",
            "🔐 Bearer [REDACTED]! tail",
            [(9, 21)],
        ),
    ],
)
def test_builtin_all_preset_masks_punctuation_terminated_credentials(
    text: str, expected: str, spans: list[tuple[int, int]]
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("all", "log:all", replace=tors.Replace.literal("[REDACTED]"))]
    )
    got = redactor.scrub(text)
    assert got == expected
    assert [
        (reported["start"], reported["end"])
        for reported in redactor.find_spans(text)
    ] == spans
    assert "abc123secret" not in got


def test_builtin_uri_query_creds_bare_masks_index_zero_parameters() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("bare_query", "log:uri_query_creds_bare")]
    )

    text = "key=x&token=y"
    assert redactor.scrub(text) == "key=***&token=***"
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["uri_query_creds_bare"])
    report = redactor.scrub_report(text)
    assert report["text"] == "key=***&token=***"
    assert [(span["start"], span["end"]) for span in report["spans"]] == [
        (4, 5),
        (12, 13),
    ]
    # Only a byte-0, `?`, or `&` anchor arms the lane, and the narrow rule
    # keeps its pinned verdict on the same text.
    for untouched in [" key=x", "x=1 key=x", "%6bey=x", "key="]:
        assert redactor.scrub(untouched) is untouched, untouched
        assert redactor.find_spans(untouched) == [], untouched
    narrow = tors.CompiledRedactor(
        [tors.Rule.builtin("query", "log:uri_query_creds_extended")]
    )
    assert narrow.scrub("key=x") == "key=x"


def test_builtin_auth_headers_extended_masks_the_structural_grammar() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth_ext", "log:auth_headers_extended")]
    )

    text = "Proxy-Authorization: Basic dXNlcjpwYXNz"
    assert redactor.scrub(text) == "Proxy-Authorization: Basic ***"
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["auth_headers_extended"])
    report = redactor.scrub_report(text)
    assert [(span["start"], span["end"]) for span in report["spans"]] == [(27, 39)]
    # The opaque scheme-less branch, an `#auth-param` list, and a swallowed
    # trailing field each report the value span the chain splices.
    for case, expected in (
        ("Authorization: abcdefghijklmnop1234", "Authorization: ***"),
        (
            'Authorization: Digest username="Mufasa", realm="x"',
            "Authorization: Digest ***",
        ),
        (
            "Authorization: Bearer abcdef123456 status=200",
            "Authorization: Bearer *** status=200",
        ),
        ("Authorization: Bearer ***", "Authorization: Bearer ***"),
    ):
        assert redactor.scrub(case) == expected, case
        assert redactor.scrub(case) == tors.scrub_log_text(
            case, ["auth_headers_extended"]
        ), case
    # Prose, 2-word PascalCase enums, challenge headers, and hyphen-prefixed
    # header names are spared.
    for untouched in [
        "Authorization: InvalidSignature",
        "Authorization: unable to authenticate",
        'WWW-Authenticate: Bearer realm="admin"',
        "X-Authorization: Bearer abcdef123456",
    ]:
        assert redactor.scrub(untouched) is untouched, untouched
        assert redactor.find_spans(untouched) == [], untouched


def test_builtin_ambiguous_unknown_scheme_spans_are_whole_and_atomic() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:auth_headers_extended")]
    )
    text = "Authorization: AbcdefGhijKlmnop token=SECRETALPHA"
    assert redactor.scrub(text) == "Authorization: ***"
    assert redactor.scrub(text) == tors.scrub_log_text(
        text, ["auth_headers_extended"]
    )
    assert redactor.find_spans(text) == [
        {"start": 15, "end": 49, "rule": "auth", "label": "auth"}
    ]
    assert redactor.scrub_report(text) == {
        "text": "Authorization: ***",
        "counts": {"auth": 1},
        "spans": [{"start": 15, "end": 49, "rule": "auth", "label": "auth"}],
    }
    marker = "Authorization: AbcdefGhijKlmnop ***"
    assert redactor.scrub(marker) == "Authorization: *** ***"
    assert redactor.find_spans(marker) == [
        {"start": 15, "end": 31, "rule": "auth", "label": "auth"}
    ]
    whole_exact = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "auth",
                "log:auth_headers_extended",
                allow_exact=["AbcdefGhijKlmnop token=SECRETALPHA"],
            )
        ]
    )
    assert whole_exact.scrub(text) == text
    assert whole_exact.find_spans(text) == []
    suffix_exact = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "auth",
                "log:auth_headers_extended",
                allow_exact=["token=SECRETALPHA"],
            )
        ]
    )
    assert suffix_exact.scrub(text) == "Authorization: ***"
    assert suffix_exact.find_spans(text) == [
        {"start": 15, "end": 49, "rule": "auth", "label": "auth"}
    ]
    default = tors.CompiledRedactor([tors.Rule.builtin("auth", "log:default")])
    folded_text = (
        "Authorization: Bearer abc\n"
        "X-Authorization: CustomSchemeSignature token=secret"
    )
    folded_want = "Authorization: Bearer ***\nX-Authorization: ***"
    assert default.scrub(folded_text) == folded_want
    assert default.scrub_folded(folded_text, mode="renderless") == folded_want
    assert default.scrub_folded(folded_want, mode="renderless") == folded_want
    nested = "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret"
    assert default.scrub(nested) == "Authorization: Bearer X-Authorization: ***"
    assert (
        default.scrub_folded(nested, mode="renderless")
        == "Authorization: Bearer X-Authorization: ***"
    )


def test_the_hawk_scheme_masks_through_every_compiled_auth_stage() -> None:
    text = "Authorization: Hawk mac=SECRETMARKER123"
    for builtin in (
        "log:auth_headers_extended",
        "log:auth_headers_strict",
        "log:all",
    ):
        redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", builtin)])
        assert redactor.scrub(text) == "Authorization: Hawk ***", builtin


def test_builtin_auth_headers_strict_resolves_one_credential_and_keeps_prose() -> None:
    """The strict builtin resolves one RFC 9110 credential, so diagnostic prose
    after it survives, the reported span covers only the credential, and an
    allowlisted value survives whole. A staged extended-then-strict redactor
    keeps the extended lane's own single-token span, which is why the staged
    output differs from the one-shot one on a nested scheme."""
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:auth_headers_strict")]
    )
    text = "Authorization: Bearer super-secret-jwt db connection dropped"
    assert redactor.scrub(text) == "Authorization: Bearer *** db connection dropped"
    assert redactor.scrub(text) == tors.scrub_log_text(text, ["auth_headers_strict"])
    assert redactor.find_spans(text) == [
        {"start": 22, "end": 38, "rule": "auth", "label": "auth"}
    ]

    allowlisted = "Authorization: Bearer public_tok db prose"
    allow = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "auth", "log:auth_headers_strict", allow_exact=["public_tok"]
            )
        ]
    )
    assert allow.scrub(allowlisted) is allowlisted
    assert allow.find_spans(allowlisted) == []

    staged = tors.CompiledRedactor(
        [
            tors.Rule.builtin("wide", "log:auth_headers_extended", stage=0),
            tors.Rule.builtin("narrow", "log:auth_headers_strict", stage=1),
        ]
    )
    assert staged.scrub(text) == "Authorization: Bearer *** db connection dropped"
    for case, one_shot, staged_out in (
        (
            "Authorization: Bearer Token status=500",
            "Authorization: Bearer ***",
            "Authorization: Bearer *** status=500",
        ),
        (
            "Authorization: Bearer Token mac=secret",
            "Authorization: Bearer ***",
            "Authorization: Bearer *** mac=secret",
        ),
        (
            "Authorization: Bearer Token Bearer: abcdef",
            "Authorization: Bearer *** abcdef",
            "Authorization: Bearer *** Bearer: abcdef",
        ),
    ):
        assert redactor.scrub(case) == one_shot, case
        assert staged.scrub(case) == staged_out, case
        # The extended stage owns the inner scheme token; the strict stage has
        # nothing left to mask in that already-masked value.
        assert [
            (span["start"], span["end"], span["rule"])
            for span in staged.find_spans(case)
        ] == [(22, 27, "wide")], case


def test_builtin_http_status_diagnostic_survives_literal_bearer_credential() -> None:
    text = "Authorization: Bearer super_secret_token_987654321 :: 401"
    expected_spans = [
        {"start": 22, "end": 50, "rule": "auth", "label": "auth"}
    ]
    for builtin in (
        "log:auth_headers",
        "log:auth_headers_extended",
        "log:auth_headers_strict",
        "log:all",
    ):
        redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", builtin)])
        out = redactor.scrub(text)
        assert out == "Authorization: Bearer *** :: 401", builtin
        assert redactor.find_spans(text) == expected_spans, builtin
        assert redactor.contains(text) is True, builtin
        assert redactor.matched_labels(text) == ["auth"], builtin
        assert redactor.scrub_report(text) == {
            "text": out,
            "counts": {"auth": 1},
            "spans": expected_spans,
        }, builtin
        custom = tors.CompiledRedactor(
            [tors.Rule.builtin("auth", builtin)], default_replace="[X]"
        )
        assert custom.scrub(text) == "Authorization: Bearer [X] :: 401", builtin
        assert custom.find_spans(text) == expected_spans, builtin
        already = "Authorization: Bearer *** :: 401"
        assert redactor.scrub(already) is already, builtin
        if builtin != "log:auth_headers":
            assert redactor.find_spans(already) == [], builtin


def test_scheme_collapsed_correlation_token_stays_borrowed_without_spans() -> None:
    token = "Bearer~2cfeea2142b1"
    text = f"Authorization: {token} :: 401"
    for builtin in ("log:auth_headers_strict", "log:all"):
        redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", builtin)])
        out = redactor.scrub(text)
        assert out is text, builtin
        assert redactor.find_spans(text) == [], builtin
        assert redactor.find_spans(text, resolve_overlaps=False) == [], builtin
        assert redactor.scrub_report(text) == {
            "text": text,
            "counts": {},
            "spans": [],
        }, builtin
        assert redactor.contains(text) is False, builtin
        assert redactor.matched_labels(text) == [], builtin
        assert redactor.scrub_folded(text, mode="nfkc_default_ignorable") == text
        assert redactor.find_spans_folded(text, mode="nfkc_default_ignorable") == []
        assert redactor.contains_folded(text, mode="nfkc_default_ignorable") is False
        custom = tors.CompiledRedactor(
            [tors.Rule.builtin("auth", builtin)], default_replace="[X]"
        )
        assert custom.scrub(text) is text, builtin
        assert custom.find_spans(text) == [], builtin
        allow = tors.CompiledRedactor(
            [tors.Rule.builtin("auth", builtin, allow_exact=[token])]
        )
        assert allow.scrub(text) is text, builtin
        assert allow.find_spans(text) == [], builtin
        limited = tors.CompiledRedactor(
            [tors.Rule.builtin("auth", builtin)], max_spans=0
        )
        assert limited.scrub(text) is text, builtin
        assert limited.find_spans(text) == [], builtin


@pytest.mark.parametrize("tail", [" rejected", " :: 401"], ids=["prose", "status"])
@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
def test_uri_query_scheme_correlation_clean_tails_emit_no_spans(
    tail: str, spec: str
) -> None:
    text = f"?authorization=Bearer~2cfeea2142b1{tail}"
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])

    assert redactor.scrub(text) is text
    assert redactor.find_spans(text) == []
    assert redactor.contains(text) is False
    assert redactor.scrub_report(text) == {"text": text, "counts": {}, "spans": []}


def test_scheme_collapsed_correlation_serialized_bare_frames_emit_no_spans() -> None:
    token = "Bearer~2cfeea2142b1"
    depth_one = json.dumps({"error": f"failed Authorization: {token} :: 401"})
    depth_two = json.dumps({"msg": depth_one})
    for text in (json.dumps({"msg": depth_one}), json.dumps({"msg": depth_two})):
        for builtin in ("log:auth_headers_strict", "log:all"):
            redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", builtin)])

            assert redactor.scrub(text) is text
            assert redactor.find_spans(text) == []
            assert redactor.contains(text) is False
            assert redactor.matched_labels(text) == []


def test_scheme_collapsed_correlation_companions_and_folded_raw_shadow() -> None:
    token = "Bearer~2cfeea2142b1"
    clean = f"Authorization: {token} :: 401"
    for rules in (
        [
            tors.Rule.builtin("legacy", "log:auth_headers"),
            tors.Rule.builtin("strict", "log:auth_headers_strict"),
        ],
        [
            tors.Rule.builtin("legacy", "log:auth_headers", stage=0),
            tors.Rule.builtin("strict", "log:auth_headers_strict", stage=1),
        ],
        [
            tors.Rule.builtin("strict", "log:auth_headers_strict", stage=1),
            tors.Rule.builtin("legacy", "log:auth_headers", stage=0),
        ],
        [
            tors.Rule.builtin(f"r{index}", f"log:{name}", stage=0)
            for index, name in enumerate(tors.LOG_RULES_ALL)
        ],
    ):
        redactor = tors.CompiledRedactor(rules)
        out = redactor.scrub(clean)
        assert out is clean, [rule["name"] for rule in rules]
        assert redactor.find_spans(clean) == [], [rule["name"] for rule in rules]

    obfuscated = "Authorization: Bearer\u200b~2cfeea2142b1 :: 401"
    all_redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:all")]
    )
    raw = all_redactor.scrub(obfuscated)
    folded = all_redactor.scrub_folded(
        obfuscated, mode="nfkc_default_ignorable"
    )
    assert raw == "Authorization: ***"
    assert folded == "Authorization: ***"
    assert all_redactor.scrub(raw) is raw
    assert all_redactor.scrub_folded(
        folded, mode="nfkc_default_ignorable"
    ) == folded
    assert all_redactor.find_spans(obfuscated) == [
        {"start": 15, "end": 42, "rule": "auth", "label": "auth"}
    ]
    assert all_redactor.find_spans_folded(
        obfuscated, mode="nfkc_default_ignorable"
    ) == [
        {"start": 15, "end": 42, "rule": "auth", "label": "auth"}
    ]


@pytest.mark.parametrize(
    ("text", "expected", "secret"),
    [
        (
            "?authorization=Bearer~2cfeea2142b1 :: 401SECRET",
            "?authorization=Bearer~2cfeea2142b1 ***",
            "401SECRET",
        ),
        (
            "?authorization=Bearer~2cfeea2142b1 Bearer secret_token_123456",
            "?authorization=Bearer~2cfeea2142b1 ***",
            "secret_token_123456",
        ),
        (
            "?authorization=AKIA~0123456789ab aws_secret",
            "?authorization=AKIA~0123456789ab ***",
            "aws_secret",
        ),
        (
            "?authorization=AKIA~0123456789ab, hunter2secret",
            "?authorization=AKIA~0123456789ab, ***",
            "hunter2secret",
        ),
        (
            "?api_key=github~0123456789ab trailing",
            "?api_key=github~0123456789ab ***",
            "trailing",
        ),
    ],
    ids=[
        "malformed-status",
        "nested-scheme",
        "non-scheme-prose",
        "non-scheme-record",
        "api-key-non-scheme",
    ],
)
def test_uri_query_correlation_guards_emit_compiled_suffix_spans(
    text: str, expected: str, secret: str
) -> None:
    specs = (
        ("log:api_key_headers", "log:all")
        if text.startswith("?api_key=")
        else ("log:auth_headers_strict", "log:all")
    )
    for spec in specs:
        redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])

        out = redactor.scrub(text)

        assert out == expected, spec
        assert secret not in out, spec
        start = text.index(secret)
        end = start + len(secret)
        assert any(
            span["start"] <= start and span["end"] >= end
            for span in redactor.find_spans(text)
        ), spec
        assert redactor.scrub(out) == out, spec


def test_builtin_uri_userinfo_passwordless_masks_a_colon_free_authority() -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("passwordless", "log:uri_userinfo_passwordless")]
    )

    text = "https://token@h postgres://worker@db:5432/p"
    masked = "https://***@h postgres://***@db:5432/p"
    assert redactor.scrub(text) == masked
    assert redactor.scrub(text) == tors.scrub_log_text(
        text, ["uri_userinfo_passwordless"]
    )
    report = redactor.scrub_report(text)
    assert [(span["start"], span["end"]) for span in report["spans"]] == [
        (8, 13),
        (27, 33),
    ]
    # The password rule owns every colon-bearing authority, and the full lane
    # keeps its wider verdict on the same text.
    for untouched in [
        "https://user:pass@host",
        "https://u:p@ss@host",
        "https://@host",
        "https://example.com:8080/api",
    ]:
        assert redactor.scrub(untouched) is untouched, untouched
        assert redactor.find_spans(untouched) == [], untouched
    narrow = tors.CompiledRedactor([tors.Rule.builtin("userinfo", "log:uri_userinfo")])
    assert narrow.scrub("https://token@host") == "https://token@host"


_COMPOSITE_LOG_TEXT = st.lists(
    st.sampled_from(
        [
            "Authorization: Bearer ",
            "Bearer ",
            "bearer ",
            "BEARER ",
            "Basic ",
            "Token ",
            "ab1234",
            "ab123",
            "abc.def",
            "abCdef",
            "secretword",
            "status-secret",
            "a123456789012345",
            "***",
            "https://token@h",
            "postgres://u:pw@h",
            " ",
            "\t",
            "\n",
            ":",
            "=",
            ",",
            "'",
            '"',
            '\\"',
            "access_token",
            "password",
            "realm",
            "dG9rZW4",
            '="x"',
            '= "x"',
            '" next',
            "é",
            "\u093e",
        ]
    ),
    max_size=16,
)


@given(_COMPOSITE_LOG_TEXT)
@settings(max_examples=100, deadline=None)
def test_log_builtins_match_the_scrub_chain_on_composite_text(
    pieces: list[str],
) -> None:
    # Nested schemes and rejected prefixes exercise the redactor's overlap
    # resolution, not just the scanners' isolated headline shapes.
    text = "".join(pieces)
    bearer_redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("bearer", "log:bare_bearer")]
    )
    userinfo_redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("userinfo_full", "log:uri_userinfo_full")]
    )
    auth_redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:auth_headers")]
    )
    auth_bearer_redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("bearer", "log:bare_bearer"),
        ]
    )
    for rules, redactor in (
        (["bare_bearer"], bearer_redactor),
        (["uri_userinfo_full"], userinfo_redactor),
        (["auth_headers", "bare_bearer"], auth_bearer_redactor),
    ):
        assert redactor.scrub(text) == tors.scrub_log_text(text, rules), rules

    # Across this generated agreement class, the three-rule composite redactor
    # matches `scrub_log_text`, stays idempotent on both surfaces, and covers
    # every single-rule span monotonically.
    composite_rules = ["uri_userinfo_full", "auth_headers", "bare_bearer"]
    composite_redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin("userinfo_full", "log:uri_userinfo_full"),
            tors.Rule.builtin("auth", "log:auth_headers"),
            tors.Rule.builtin("bearer", "log:bare_bearer"),
        ]
    )
    redactor_out = composite_redactor.scrub(text)
    chain_out = tors.scrub_log_text(text, composite_rules)
    assert redactor_out == chain_out, text
    assert composite_redactor.scrub(redactor_out) == redactor_out
    assert tors.scrub_log_text(chain_out, composite_rules) == chain_out

    composite_spans = [
        (span["start"], span["end"]) for span in composite_redactor.find_spans(text)
    ]
    for single_name, single_redactor in (
        ("bare_bearer", bearer_redactor),
        ("uri_userinfo_full", userinfo_redactor),
        ("auth_headers", auth_redactor),
    ):
        for span in single_redactor.find_spans(text):
            s, e = span["start"], span["end"]
            assert any(rs <= s and e <= re for rs, re in composite_spans), (
                single_name,
                (s, e),
                composite_spans,
                text,
            )


@pytest.mark.parametrize(
    "allow_exact",
    [(), ("status-secret", "ab1234")],
    ids=["unfiltered", "with-exemptions"],
)
@given(pieces=_COMPOSITE_LOG_TEXT)
@settings(max_examples=100, deadline=None)
def test_log_all_preset_matches_its_expanded_builtin_rules(
    pieces: list[str], allow_exact: tuple[str, ...]
) -> None:
    """The fused preset and its individual rules resolve the same spans."""
    text = "".join(pieces)
    preset = tors.CompiledRedactor(
        [tors.Rule.builtin("family", "log:all", allow_exact=allow_exact)]
    )
    expanded = tors.CompiledRedactor(
        [
            tors.Rule.builtin(name, f"log:{name}", allow_exact=allow_exact)
            for name in tors.LOG_RULES_ALL
        ]
    )

    assert preset.scrub(text) == expanded.scrub(text), text
    preset_spans = preset.find_spans(text)
    expanded_spans = expanded.find_spans(text)
    assert [(s["start"], s["end"]) for s in preset_spans] == [
        (s["start"], s["end"]) for s in expanded_spans
    ], text


@pytest.mark.parametrize(
    "text",
    [
        "'Authorization: Bearer 'Authorization: Bearer ",
        "'Authorization: Bearer 'Authorization: Bearer Authorization: Bearer '",
        "'Authorization: Bearer 'Bearer Authorization: Bearer ",
        "'Authorization: Bearer 'Authorization: Bearer '",
        "'Authorization: Bearer 'Authorization: Bearer 'ab1234",
        "'Authorization: Bearer 'Authorization: Bearer 'Bearer ",
        "Authorization: Bearer ,Authorization: Bearer ",
        "Authorization: Bearer ***Authorization: Bearer ",
        'Authorization: Bearer éAuthorization: Bearer Authorization: Bearer " next" next',
    ],
)
def test_log_all_preset_matches_expanded_on_adjacent_quoted_empty_bearer_frames(
    text: str,
) -> None:
    preset = tors.CompiledRedactor([tors.Rule.builtin("family", "log:all")])
    expanded = tors.CompiledRedactor(
        [tors.Rule.builtin(name, f"log:{name}") for name in tors.LOG_RULES_ALL]
    )

    assert [(s["start"], s["end"]) for s in preset.find_spans(text)] == [
        (s["start"], s["end"]) for s in expanded.find_spans(text)
    ]
    preset_out = preset.scrub(text)
    assert preset_out == expanded.scrub(text)
    assert preset.scrub(preset_out) == preset_out
    assert expanded.scrub(preset_out) == preset_out


@pytest.mark.parametrize(
    "text",
    [
        "'Authorization: Bearer 'Authorization: Bearer ",
        "'Authorization: Bearer 'Authorization: Bearer '",
        "'Authorization: Bearer 'Authorization: Bearer 'Authorization: Bearer ",
        "Authorization: Bearer ,Authorization: Bearer ",
        "Authorization: Bearer ***Authorization: Bearer ",
    ],
)
def test_standalone_auth_headers_adjacent_empty_frames_are_fixed_points(
    text: str,
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", "log:auth_headers")])

    assert redactor.scrub(text) == text
    assert redactor.scrub(redactor.scrub(text)) == text
    assert tors.scrub_log_text(text, ["auth_headers"]) == text

"""Builtin presets, the rule budget, and the fail-closed allowlist lanes.

A builtin preset invokes each namespace atomically, redacts its whole family
as one rule, and counts once against the rule budget. The strict, API-key, and
log lanes each carry their own allowlists: an allowlisted or validator-rejected
high-priority candidate can never suppress a secret it overlaps — a
prefix-exempt list splits every separator the walk crossed without exposing a
secret the plain lane masks.
"""

from __future__ import annotations

import functools

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import tors
from redactor_support import (
    _PRESERVED_PREFIX_SEMICOLON_LED_CASES,
    _PRESERVED_PREFIX_SEMICOLON_LED_IDS,
)


def test_builtin_rule_invokes_each_namespace_atomically() -> None:
    log = tors.CompiledRedactor([{"kind": "builtin", "name": "u", "builtin": "log:uri_userinfo"}])
    assert log.scrub("postgres://u:pw@h/db") == "postgres://u:***@h/db"
    secret = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "sg", "builtin": "secret:sendgrid_key"}]
    )
    key = "SG." + "B" * 22 + "." + "C" * 43
    assert secret.scrub(f"key={key}") == "key=***"
    pii = tors.CompiledRedactor(
        [{"kind": "builtin", "name": "email", "builtin": "pii:contact_email"}]
    )
    assert pii.scrub("mail a@b.com now") == "mail *** now"
    # Every documented namespace rule name is accepted.
    for name in tors.LOG_RULES_ALL:
        tors.CompiledRedactor([{"kind": "builtin", "name": "x", "builtin": f"log:{name}"}])
    for name in tors.SECRET_RULES_ALL:
        tors.CompiledRedactor([{"kind": "builtin", "name": "x", "builtin": f"secret:{name}"}])
    for name in tors.PII_RULES_ALL:
        tors.CompiledRedactor([{"kind": "builtin", "name": "x", "builtin": f"pii:{name}"}])
    with pytest.raises(ValueError, match="builtin"):
        tors.CompiledRedactor([{"kind": "builtin", "name": "x", "builtin": "log:nope"}])
    with pytest.raises(ValueError, match="builtin"):
        tors.CompiledRedactor([{"kind": "builtin", "name": "x", "builtin": "nope:x"}])


@pytest.mark.parametrize(
    ("spec", "text", "expected"),
    [
        ("log:default", "https://u:pw@h?token=x", "https://u:***@h?token=***"),
        ("log:all", "Bearer status-secret", "Bearer ***"),
        ("secret:default", "key AKIAABCDEFGHIJKLMNOP", "key ***"),
        (
            "secret:all",
            "commit 0123456789abcdef0123456789abcdef01234567",
            "commit ***",
        ),
        ("pii:default", "mail a@b.co now", "mail *** now"),
        ("pii:structured", "card 4111111111111111", "card ***"),
        ("pii:all", "mail a@b.co card 4111111111111111", "mail *** card ***"),
    ],
)
def test_builtin_presets_redact_their_family_as_one_rule(
    spec: str, text: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("family", spec, label="family label")]
    )
    # A preset is ONE rule against the rule budget, and every match carries its
    # caller-supplied identity.
    assert len(redactor) == 1
    report = redactor.scrub_report(text)
    assert report["text"] == expected
    assert report["counts"] == {"family": len(report["spans"])}
    assert all(
        span["rule"] == "family" and span["label"] == "family label"
        for span in report["spans"]
    )


def test_a_builtin_preset_counts_once_against_the_rule_budget() -> None:
    # A preset is one rule, so the 256-rule budget is measured in selected
    # families, not in the rules each family expands to.
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin(f"r{index}", "log:default") for index in range(256)]
    )
    assert len(redactor) == 256
    with pytest.raises(ValueError, match="at most 256"):
        tors.CompiledRedactor(
            [tors.Rule.builtin(f"r{index}", "log:default") for index in range(257)]
        )


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
@pytest.mark.parametrize(
    ("text", "expected", "spans"),
    [
        # A whole comma-OWS list is one credential, so the trailing logfmt
        # field survives one span.
        ("x-api-key: k1, k2 request_id=abc", "x-api-key: *** request_id=abc", [(11, 17)]),
        # An empty element and an already-redacted prefix stay, and only the
        # unredacted element masks.
        ("x-api-key: ***, , k2", "x-api-key: ***, , ***", [(18, 20)]),
        # A compact second comma keeps the original pre-comma span geometry.
        ("x-api-key: k1, , request_id=abc", "x-api-key: ***, request_id=abc", [(11, 15)]),
    ],
)
def test_a_compiled_api_key_lane_masks_a_comma_ows_list(
    spec: str, text: str, expected: str, spans: list[tuple[int, int]]
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("keys", spec)])
    reported = [
        {"start": start, "end": end, "rule": "keys", "label": "keys"}
        for start, end in spans
    ]
    assert redactor.scrub(text) == expected
    assert redactor.find_spans(text) == reported
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"keys": len(spans)},
        "spans": reported,
    }
    # The compiled lane leaves its own output alone, so a second pass is a no-op.
    assert redactor.scrub(expected) == expected
    assert redactor.find_spans(expected) == []


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
@pytest.mark.parametrize(
    ("text", "expected", "start", "end"),
    [
        (
            "x-api-key: public-abc, private-secret request_id=abc",
            "x-api-key: public-abc, *** request_id=abc",
            23,
            37,
        ),
        (
            "x-api-key: public-abc, , ***, private-secret request_id=abc",
            "x-api-key: public-abc, , ***, *** request_id=abc",
            30,
            44,
        ),
        (
            "x-api-key: public-a, public-b, private-secret request_id=abc",
            "x-api-key: public-a, public-b, *** request_id=abc",
            31,
            45,
        ),
        (
            "x-api-key: public-a, *** , private-secret request_id=abc",
            "x-api-key: public-a, *** , *** request_id=abc",
            27,
            41,
        ),
    ],
)
def test_an_api_key_prefix_allowlist_does_not_exempt_later_list_elements(
    spec: str, text: str, expected: str, start: int, end: int
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", spec, allow_prefixes=["public-"])]
    )
    reported = [{"start": start, "end": end, "rule": "keys", "label": "keys"}]

    assert redactor.scrub(text) == expected
    assert redactor.contains(text) is True
    assert redactor.find_spans(text) == reported
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"keys": 1},
        "spans": reported,
    }
    assert redactor.scrub(expected) == expected
    assert redactor.contains(expected) is False


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
def test_an_api_key_allowlist_preserves_an_escaped_comma_inside_an_element(spec: str) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", spec, allow_prefixes=["public-"])]
    )
    text = r"x-api-key: public-a\,private-secret request_id=abc"

    assert redactor.scrub(text) == text
    assert redactor.contains(text) is False
    assert redactor.find_spans(text) == []


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
def test_an_api_key_exact_allowlist_stays_atomic_while_prefixes_split_elements(
    spec: str,
) -> None:
    text = "x-api-key: public-abc, private-secret request_id=abc"

    # Whole-list allow_exact stays atomic, even when allow_prefixes also matches.
    for allow_prefixes in ([], ["public-"]):
        atomic = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "keys",
                    spec,
                    allow_exact=["public-abc, private-secret"],
                    allow_prefixes=allow_prefixes,
                )
            ]
        )
        assert atomic.scrub(text) == text
        assert atomic.contains(text) is False
        assert atomic.find_spans(text) == []

    # A single-element allow_exact does not match the whole list, so the list masks whole.
    single = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", spec, allow_exact=["public-abc"])]
    )
    assert single.scrub(text) == "x-api-key: *** request_id=abc"
    assert single.find_spans(text) == [
        {"start": 11, "end": 37, "rule": "keys", "label": "keys"}
    ]

    # Mixed allow_prefixes + allow_exact exempts matching elements and counts each survivor.
    mixed = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                spec,
                allow_prefixes=["public-"],
                allow_exact=["also-ok"],
            )
        ]
    )
    mixed_text = "x-api-key: public-abc, also-ok, secret-1, secret-2 request_id=abc"
    assert mixed.scrub(mixed_text) == (
        "x-api-key: public-abc, also-ok, ***, *** request_id=abc"
    )
    assert mixed.scrub_report(mixed_text)["counts"] == {"keys": 2}
    tight = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                spec,
                allow_prefixes=["public-"],
                allow_exact=["also-ok"],
            )
        ],
        max_spans=1,
    )
    with pytest.raises(ValueError, match="max_spans"):
        tight.scrub(mixed_text)


def test_log_all_still_masks_a_nested_secret_token_inside_an_exact_exempt_api_key_list() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "keys",
                "log:all",
                allow_exact=["public-abc, AKIAIOSFODNN7EXAMPLE"],
            )
        ]
    )
    text = "x-api-key: public-abc, AKIAIOSFODNN7EXAMPLE request_id=abc"
    assert redactor.scrub(text) == "x-api-key: public-abc, *** request_id=abc"
    assert redactor.find_spans(text) == [
        {"start": 23, "end": 43, "rule": "keys", "label": "keys"}
    ]


@pytest.mark.parametrize("spec", ["log:api_key_headers", "log:all"])
@pytest.mark.parametrize(
    "text",
    [
        'x-api-key: "public-a, private-secret"',
        r'x-api-key: \"public-a, private-secret\"',
        "curl -H 'x-api-key: public-a, private-secret'",
    ],
    ids=["quoted", "escaped-quoted", "wrapper-quoted"],
)
def test_an_api_key_allowlist_preserves_a_comma_inside_a_quoted_value(
    spec: str, text: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", spec, allow_prefixes=["public-"])]
    )

    assert redactor.scrub(text) == text
    assert redactor.contains(text) is False
    assert redactor.find_spans(text) == []


def test_quoted_and_mixed_strict_header_lists_mask_atomically() -> None:
    cases = (
        (
            "log:api_key_headers",
            'x-api-key: "KEY_ONE", "KEY_TWO"',
            "x-api-key: ***",
        ),
        (
            "log:api_key_headers",
            'x-api-key: k1, "k2", k3',
            "x-api-key: ***",
        ),
        (
            "log:api_key_headers",
            'x-api-key: k1, " status=SECRET',
            "x-api-key: ***",
        ),
        (
            "log:api_key_headers",
            "curl -H 'x-api-key: \"k1\"x" + "\\" * 2 + "'SECRET",
            "curl -H 'x-api-key: ***",
        ),
        (
            "log:api_key_headers",
            'x-api-key: "***", "KEY_TWO"',
            'x-api-key: "***", ***',
        ),
        (
            "log:api_key_headers",
            "curl -H 'x-api-key: \"KEY_ONE\", \"KEY_TWO\"' https://x",
            "curl -H 'x-api-key: ***' https://x",
        ),
        (
            "log:auth_headers_strict",
            'Authorization: "KEY_ONE", "KEY_TWO"',
            "Authorization: ***",
        ),
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme k1, "k2"',
            "Authorization: ***",
        ),
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme k1, " status=SECRET',
            "Authorization: ***",
        ),
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme k1, "next": "safe"}',
            'Authorization: ***, "next": "safe"}',
        ),
    )
    for spec, text, expected in cases:
        redactor = tors.CompiledRedactor([tors.Rule.builtin("cred", spec)])
        assert redactor.scrub(text) == expected, (spec, text)
        assert redactor.scrub(expected) == expected, (spec, expected)
        assert redactor.find_spans(expected) == []


def test_mixed_list_allowlists_split_only_bare_led_values() -> None:
    keys = tors.CompiledRedactor(
        [tors.Rule.builtin("keys", "log:api_key_headers", allow_prefixes=["public-"])]
    )
    assert keys.scrub('x-api-key: "public-a", "secret-b"') == "x-api-key: ***"
    assert keys.scrub('x-api-key: "public-a"') == 'x-api-key: "public-a"'
    assert keys.scrub('x-api-key: "public-a", "secret,b"') == "x-api-key: ***"
    assert (
        keys.scrub('x-api-key: public-a, "secret-b"')
        == 'x-api-key: public-a, ***'
    )
    assert (
        keys.scrub('x-api-key: public-a, "secret,b", tail')
        == 'x-api-key: public-a, ***, ***'
    )


def test_quoted_list_output_has_no_second_pass_spans() -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("cred", "log:all")])
    text = 'x-api-key: "KEY_ONE", access_token=tok'
    expected = 'x-api-key: "***", access_token=***'

    assert redactor.scrub(text) == expected
    assert redactor.scrub(expected) == expected
    assert redactor.find_spans(expected) == []


@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
@pytest.mark.parametrize(
    ("text", "allow_prefixes", "expected", "start", "end"),
    [
        (
            "Authorization: CustomScheme public-a, secret-b",
            ["CustomScheme public-"],
            "Authorization: CustomScheme public-a, ***",
            38,
            46,
        ),
        (
            "Authorization: CustomScheme public-a, token=secret",
            ["CustomScheme public-"],
            "Authorization: CustomScheme public-a, ***",
            38,
            50,
        ),
        (
            "Authorization: public-a, secret-b",
            ["public-"],
            "Authorization: public-a, ***",
            25,
            33,
        ),
    ],
    ids=["unknown-scheme-element", "unknown-scheme-param-element", "scheme-less"],
)
def test_a_strict_auth_prefix_allowlist_does_not_exempt_later_list_elements(
    spec: str,
    text: str,
    allow_prefixes: list[str],
    expected: str,
    start: int,
    end: int,
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", spec, allow_prefixes=allow_prefixes)]
    )
    reported = [{"start": start, "end": end, "rule": "auth", "label": "auth"}]

    assert redactor.scrub(text) == expected
    assert redactor.contains(text) is True
    assert redactor.find_spans(text) == reported
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"auth": 1},
        "spans": reported,
    }
    # The exemption survives the second round, so the lane is a fixed point.
    assert redactor.scrub(expected) == expected
    assert redactor.contains(expected) is False
    assert redactor.find_spans(expected) == []


@pytest.mark.parametrize(
    ("spec", "text", "prefix", "expected", "spans"),
    [
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme pub-a"x,SECRETM7RK"z, tail',
            "CustomScheme pub",
            'Authorization: CustomScheme pub-a"x,***, ***',
            [(36, 48), (50, 54)],
        ),
        (
            "log:all",
            'Authorization: CustomScheme pub-a"x,SECRETM7RK"z, tail',
            "CustomScheme pub",
            'Authorization: CustomScheme pub-a"x,***, ***',
            [(36, 48), (50, 54)],
        ),
        (
            "log:auth_headers_strict",
            r'Authorization: CustomScheme pub-a\"x,SECRETM7RK\"z, tail',
            "CustomScheme pub",
            r'Authorization: CustomScheme pub-a\"x,***, ***',
            [(37, 50), (52, 56)],
        ),
        (
            "log:all",
            r'Authorization: CustomScheme pub-a\"x,SECRETM7RK\"z, tail',
            "CustomScheme pub",
            r'Authorization: CustomScheme pub-a\"x,***, ***',
            [(37, 50), (52, 56)],
        ),
        (
            "log:api_key_headers",
            r'x-api-key: pub-a\"x,SECRETM7RK\"z, tail',
            "pub",
            r'x-api-key: pub-a\"x,***, ***',
            [(20, 33), (35, 39)],
        ),
        (
            "log:all",
            r'x-api-key: pub-a\"x,SECRETM7RK\"z, tail',
            "pub",
            r'x-api-key: pub-a\"x,***, ***',
            [(20, 33), (35, 39)],
        ),
    ],
    ids=[
        "strict-glued-literal-quote",
        "all-glued-literal-quote",
        "strict-glued-escaped-quote",
        "all-glued-escaped-quote",
        "api-key-escaped-quote",
        "all-api-key-escaped-quote",
    ],
)
def test_a_prefix_exempt_list_splits_every_separator_the_walk_crossed(
    spec: str,
    text: str,
    prefix: str,
    expected: str,
    spans: list[tuple[int, int]],
) -> None:
    plain = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])
    assert "SECRETM7RK" not in plain.scrub(text)

    exempting = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", spec, allow_prefixes=[prefix])]
    )
    reported = [
        {"start": start, "end": end, "rule": "auth", "label": "auth"}
        for start, end in spans
    ]

    assert exempting.scrub(text) == expected
    assert "SECRETM7RK" not in exempting.scrub(text)
    assert exempting.find_spans(text) == reported
    assert exempting.scrub_report(text) == {
        "text": expected,
        "counts": {"auth": len(spans)},
        "spans": reported,
    }
    assert exempting.scrub(expected) == expected
    assert exempting.contains(expected) is False
    assert exempting.find_spans(expected) == []


@functools.cache
def _compiled_allowlist_pair(
    spec: str, prefix: str
) -> tuple[tors.CompiledRedactor, tors.CompiledRedactor]:
    return (
        tors.CompiledRedactor([tors.Rule.builtin("auth", spec)]),
        tors.CompiledRedactor([tors.Rule.builtin("auth", spec, allow_prefixes=[prefix])]),
    )


_PREFIX_LIST_SHAPES = st.sampled_from(
    [
        (
            "log:auth_headers_strict",
            "Authorization: ",
            "CustomScheme public-",
            "CustomScheme public-a",
        ),
        (
            "log:all",
            "Authorization: ",
            "CustomScheme public-",
            "CustomScheme public-a",
        ),
        ("log:auth_headers_strict", "Authorization: ", "public-", "public-a"),
        ("log:all", "Authorization: ", "public-", "public-a"),
        ("log:api_key_headers", "x-api-key: ", "public-", "public-a"),
        ("log:all", "x-api-key: ", "public-", "public-a"),
        (
            "log:auth_headers_strict",
            "authorization=",
            "CustomScheme public-",
            "CustomScheme public-a",
        ),
        ("log:api_key_headers", "x_api_key=", "public-", "public-a"),
    ]
)


@given(
    shape=_PREFIX_LIST_SHAPES,
    lead_glue=st.sampled_from(
        ("", "x", '"x', r'\"x', "'x", ")x", "]x", "&x", ";x", "==", "==x", r"\,x")
    ),
    sep=st.sampled_from((",", ", ", ",\t", ",, ", ", , ")),
    mid_glue=st.sampled_from(
        (
            "",
            "token=",
            'token="a,b",',
            'token="a,b", ',
            "k2=v2, ",
            "abc==, ",
            '"',
            r'\"',
            ")",
            "]",
            "&",
            ";",
        )
    ),
    secret=st.text(
        alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        min_size=2,
        max_size=8,
    ).map("SECRETM7RK".__add__),
    tail=st.sampled_from(
        (
            "",
            " request_id=abc",
            '"',
            r'\"',
            ")",
            "]",
            "&next=1",
            "; next=1",
            ', "OTHER"',
            " abc==",
        )
    ),
)
@settings(max_examples=200, deadline=None)
def test_a_prefix_exempt_list_never_exposes_a_secret_the_plain_lane_masks(
    shape: tuple[str, str, str, str],
    lead_glue: str,
    sep: str,
    mid_glue: str,
    secret: str,
    tail: str,
) -> None:
    spec, header, prefix, lead = shape
    text = f"{header}{lead}{lead_glue}{sep}{mid_glue}{secret}{tail}"
    plain, exempting = _compiled_allowlist_pair(spec, prefix)

    plain_out = plain.scrub(text)
    out = exempting.scrub(text)
    spans = exempting.find_spans(text)
    report = exempting.scrub_report(text)

    assert report["text"] == out
    assert report["spans"] == spans
    assert report["counts"] == ({"auth": len(spans)} if spans else {})
    assert exempting.contains(text) is bool(spans)
    assert exempting.scrub(out) == out
    assert exempting.find_spans(out) == []
    assert exempting.contains(out) is False
    if secret not in plain_out:
        assert secret not in out, (spec, text, out)


@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
@pytest.mark.parametrize(
    ("text", "expected", "end_marker"),
    [
        (
            "Authorization: CustomScheme k1, k2=v2 request_id=abc",
            "Authorization: *** request_id=abc",
            " request_id=abc",
        ),
        (
            "Authorization: CustomScheme k2=v2, k3=v3 request_id=abc",
            "Authorization: *** request_id=abc",
            " request_id=abc",
        ),
        (
            "Authorization: CustomScheme k1, k2=v2, secret request_id=abc",
            "Authorization: ***",
            None,
        ),
        (
            "Authorization: CustomScheme k2=v2, secret request_id=abc",
            "Authorization: ***",
            None,
        ),
        (
            "Authorization: CustomScheme k1, k2=v2, abc== request_id=abc",
            "Authorization: ***",
            None,
        ),
        (
            "Authorization: CustomScheme k2=v2, abc== request_id=abc",
            "Authorization: ***",
            None,
        ),
        (
            "Authorization: CustomScheme k2=v2, abc= request_id=abc",
            "Authorization: ***",
            None,
        ),
    ],
    ids=[
        "valid-direct-comma-param",
        "valid-parameter-list",
        "direct-comma-transition-malformed",
        "parameter-led-list-malformed",
        "direct-comma-padding-malformed",
        "parameter-led-padding-malformed",
        "parameter-led-single-padding-malformed",
    ],
)
def test_a_strict_auth_param_list_preserves_trailing_logfmt(
    spec: str, text: str, expected: str, end_marker: str | None
) -> None:
    redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])
    end = text.index(end_marker) if end_marker is not None else len(text)
    spans = [
        {
            "start": len("Authorization: "),
            "end": end,
            "rule": "auth",
            "label": "auth",
        }
    ]

    assert redactor.scrub(text) == expected
    assert redactor.find_spans(text) == spans
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"auth": 1},
        "spans": spans,
    }
    assert redactor.scrub(expected) == expected
    assert redactor.find_spans(expected) == []


@pytest.mark.parametrize(
    ("text", "expected_strict", "expected_all"),
    [
        (
            'Authorization: CustomScheme id=1, "ZK9SECRETZK9"',
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            'Authorization: Signature keyId="abc", "ZK9SECRETZK9"',
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            'Authorization: CustomScheme id="abc", ) ZK9SECRETZK9',
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            'authorization=CustomScheme id=1, "ZK9SECRETZK9"',
            "authorization=***",
            "authorization=***",
        ),
        (
            r'Authorization: CustomScheme id=1, \"ZK9SECRETZK9\"',
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            r'Authorization: CustomScheme id=1, \\" ZK9SECRETZK9"',
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme id=1, &ZK9SECRETZK9",
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme id=1,) ZK9SECRETZK9",
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            'Authorization: CustomScheme id=1," ZK9SECRETZK9"',
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme id=1,; ZK9SECRETZK9",
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme id=1, \u00a0ZK9SECRETZK9",
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            'Authorization: CustomScheme id=1, , "ZK9SECRETZK9"',
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            'Authorization: CustomScheme id=1, k2, "ZK9SECRETZK9"',
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            'Authorization: CustomScheme id=1, [a, "ZK9SECRETZK9"]',
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme id=1, k2; ZK9SECRETZK9",
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            "authorization=CustomScheme id=1, &next=1",
            "authorization=***&next=1",
            "authorization=***&next=1",
        ),
        (
            "Authorization: CustomScheme id=1, Cookie: sid=1",
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme id=1, |Cookie: sid=1",
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme id=1, -----BEGIN RSA PRIVATE KEY-----\nMIIB",
            "Authorization: ***\nMIIB",
            "Authorization: ***",
        ),
    ],
    ids=[
        "quoted-secret-after-param",
        "signature-quoted-secret-after-param",
        "closer-secret-after-param",
        "query-quoted-secret-after-param",
        "escaped-quote-secret-after-param",
        "escaped-backslash-quote-secret-after-param",
        "colon-amp-secret-after-param",
        "compact-closer-secret-after-param",
        "compact-quote-secret-after-param",
        "compact-semicolon-secret-after-param",
        "nbsp-secret-after-param",
        "empty-comma-quoted-secret-after-param",
        "bare-then-quoted-secret-after-param",
        "bracket-list-secret-after-param",
        "semicolon-secret-after-param",
        "query-amp-fail-closed",
        "cookie-anchor-fail-closed",
        "pipe-cookie-anchor-fail-closed",
        "pem-anchor-fail-closed",
    ],
)
def test_a_strict_auth_param_list_fails_closed_on_malformed_comma_tails(
    text: str, expected_strict: str, expected_all: str
) -> None:
    for spec, expected in (
        ("log:auth_headers_strict", expected_strict),
        ("log:all", expected_all),
    ):
        redactor = tors.CompiledRedactor([tors.Rule.builtin("auth", spec)])
        report = redactor.scrub_report(text)
        assert report["text"] == expected
        assert redactor.scrub(text) == expected
        assert report["spans"] == redactor.find_spans(text)
        assert report["counts"] == {"auth": len(report["spans"])}
        assert redactor.scrub(expected) == expected
        assert redactor.find_spans(expected) == []


@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
def test_a_strict_auth_allowlist_leaves_a_quoted_value_and_param_list_whole(
    spec: str,
) -> None:
    # A comma inside a quoted value is value content, so the whole value masks
    # and a prefix exemption never splits it.
    quoted = 'Authorization: CustomScheme "public-a, secret-b"'
    prefix = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", spec, allow_prefixes=["CustomScheme public-"])]
    )
    assert prefix.scrub(quoted) == "Authorization: ***"
    assert prefix.find_spans(quoted) == [
        {"start": 15, "end": 48, "rule": "auth", "label": "auth"}
    ]

    # A `#auth-param` list is one structured credential, so a prefix exemption
    # that matches it covers the whole value and never takes it apart. Under
    # `log:all`, an exempt strict candidate falls back to the non-strict
    # credential-only span, whose subject excludes the scheme word.
    params = "Authorization: CustomScheme public-a=1, secret-b=2"
    if spec == "log:all":
        assert prefix.scrub(params) == "Authorization: CustomScheme ***"
        assert prefix.contains(params) is True
        assert prefix.find_spans(params) == [
            {"start": 28, "end": 50, "rule": "auth", "label": "auth"}
        ]
    else:
        assert prefix.scrub(params) == params
        assert prefix.contains(params) is False
        assert prefix.find_spans(params) == []

    # A whole-credential exemption is atomic in both spellings, even when a
    # prefix entry also matches.
    for allow_prefixes in ([], ["CustomScheme public-"]):
        exact = tors.CompiledRedactor(
            [
                tors.Rule.builtin(
                    "auth",
                    spec,
                    allow_exact=["CustomScheme public-a, secret-b"],
                    allow_prefixes=allow_prefixes,
                )
            ]
        )
        text = "Authorization: CustomScheme public-a, secret-b"
        if spec == "log:all":
            assert exact.scrub(text) == "Authorization: CustomScheme ***"
            assert exact.contains(text) is True
            assert exact.find_spans(text) == [
                {"start": 28, "end": 46, "rule": "auth", "label": "auth"}
            ]
        else:
            assert exact.scrub(text) == text
            assert exact.contains(text) is False
            assert exact.find_spans(text) == []


@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
def test_a_strict_auth_query_allowlist_splits_list_elements(spec: str) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", spec, allow_prefixes=["safe_"])]
    )
    for text, expected in (
        ("?Authorization=safe_1, SECRETVALUE", "?Authorization=safe_1, ***"),
        (
            "X-Api-Key=k1&Authorization=safe_1, SECRETVALUE",
            (
                "X-Api-Key=***&Authorization=safe_1, ***"
                if spec == "log:all"
                else "X-Api-Key=k1&Authorization=safe_1, ***"
            ),
        ),
    ):
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected


@pytest.mark.parametrize("spec", ["log:auth_headers_strict", "log:all"])
def test_a_strict_auth_allowlist_judges_and_counts_each_list_element(spec: str) -> None:
    rule = tors.Rule.builtin(
        "auth",
        spec,
        allow_prefixes=["CustomScheme public-"],
        allow_exact=["also-ok"],
    )
    redactor = tors.CompiledRedactor([rule])
    text = (
        "Authorization: CustomScheme public-a, also-ok, secret-1, secret-2 request_id=abc"
    )
    expected = "Authorization: CustomScheme public-a, also-ok, ***, *** request_id=abc"
    reported = [
        {"start": 47, "end": 55, "rule": "auth", "label": "auth"},
        {"start": 57, "end": 65, "rule": "auth", "label": "auth"},
    ]

    assert redactor.scrub(text) == expected
    assert redactor.find_spans(text) == reported
    assert redactor.scrub_report(text) == {
        "text": expected,
        "counts": {"auth": 2},
        "spans": reported,
    }
    assert redactor.scrub(expected) == expected

    with pytest.raises(ValueError, match="max_spans"):
        tors.CompiledRedactor([rule], max_spans=1).scrub(text)


@pytest.mark.parametrize(
    ("spec", "text", "allow_prefix"),
    [
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme "public-a, secret-b"',
            'CustomScheme "public-',
        ),
        (
            "log:auth_headers_strict",
            'Authorization: CustomScheme "public-a", secret-b',
            'CustomScheme "public-',
        ),
        (
            "log:auth_headers_strict",
            "Authorization: CustomScheme )public-a, secret-b",
            "CustomScheme )public-",
        ),
        (
            "log:api_key_headers",
            "x-api-key: )public-a, secret-b",
            ")public-",
        ),
        (
            "log:api_key_headers",
            "x-api-key: ;public-a, secret-b",
            ";public-",
        ),
        (
            "log:auth_headers_strict",
            "Authorization: ;public-a, secret-b",
            ";public-",
        ),
        (
            "log:auth_headers_strict",
            "Authorization: CustomScheme ;public-a, secret-b",
            "CustomScheme ;public-",
        ),
        *_PRESERVED_PREFIX_SEMICOLON_LED_CASES,
    ],
    ids=[
        "quoted-value",
        "quote-led-value",
        "closer-led-auth-value",
        "closer-led-api-key",
        "semicolon-led-api-key",
        "semicolon-led-auth-value",
        "semicolon-led-scheme-value",
        *_PRESERVED_PREFIX_SEMICOLON_LED_IDS,
    ],
)
def test_frame_led_credentials_stay_atomic_under_a_matching_prefix_allowlist(
    spec: str, text: str, allow_prefix: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("credential", spec, allow_prefixes=[allow_prefix])]
    )

    assert redactor.scrub(text) == text
    assert redactor.contains(text) is False
    assert redactor.find_spans(text) == []


@pytest.mark.parametrize(
    ("spec", "text", "allow_prefix", "expected"),
    [
        (
            "log:api_key_headers",
            "x-api-key: public-a, secret-b",
            "public-",
            "x-api-key: public-a, ***",
        ),
        (
            "log:auth_headers_strict",
            "Authorization: public-a, secret-b",
            "public-",
            "Authorization: public-a, ***",
        ),
    ],
    ids=["api-key", "auth-value"],
)
def test_non_frame_led_lists_still_split_under_a_matching_prefix_allowlist(
    spec: str, text: str, allow_prefix: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("credential", spec, allow_prefixes=[allow_prefix])]
    )

    assert redactor.scrub(text) == expected
    assert redactor.scrub(expected) == expected
    secret_start = text.index("secret-b")
    assert [
        (span["start"], span["end"]) for span in redactor.find_spans(text)
    ] == [(secret_start, secret_start + len("secret-b"))]


@pytest.mark.parametrize(
    ("text", "allow_prefix", "expected"),
    [
        (
            "Authorization: CustomScheme public-a,token=secret",
            "CustomScheme public-",
            "Authorization: CustomScheme public-a,***",
        ),
        (
            'Authorization: CustomScheme public-a,token="secret,with,commas",other=secret',
            "CustomScheme public-",
            "Authorization: CustomScheme public-a,***,***",
        ),
        (
            r'Authorization: CustomScheme public-\"a,b\", secret',
            "CustomScheme public-",
            r'Authorization: CustomScheme public-\"a,***, ***',
        ),
        (
            'Authorization: CustomScheme public-"a,b, secret',
            "CustomScheme public-",
            'Authorization: CustomScheme public-"a,***, ***',
        ),
        (
            r'Authorization: CustomScheme \"public-a", secret-b',
            r'CustomScheme \"public-',
            r'Authorization: CustomScheme \"public-a", secret-b',
        ),
        (
            'Authorization: "public-a",secret-b',
            "public-",
            "Authorization: ***",
        ),
        (
            "Authorization: )public-a,secret-b",
            ")public-",
            "Authorization: )public-a,secret-b",
        ),
        (
            r"Authorization: CustomScheme public-a\,private, secret",
            "CustomScheme public-",
            r"Authorization: CustomScheme public-a\,private, ***",
        ),
        (
            'Authorization: CustomScheme public-"a, secret-b"',
            "CustomScheme public-",
            'Authorization: CustomScheme public-"a, ***"',
        ),
        (
            'Authorization: CustomScheme public-"a, secret-b status=200 "',
            "CustomScheme public-",
            'Authorization: CustomScheme public-"a, *** status=200 "',
        ),
        (
            r'Authorization: CustomScheme public-\"a, secret-b status=200 "',
            "CustomScheme public-",
            r'Authorization: CustomScheme public-\"a, *** status=200 "',
        ),
        (
            'Authorization: public-a"x,token="a,b", SECRETM7RK00',
            "public-",
            'Authorization: public-a"x,***, ***',
        ),
    ],
    ids=[
        "compact-param",
        "quoted-param-commas",
        "escaped-quoted-region",
        "unclosed-quote",
        "escaped-quote-led-atomic",
        "scheme-less-quote-led-atomic",
        "scheme-less-closer-led-atomic",
        "escaped-comma",
        "quote-closes-at-the-list-span",
        "quote-closes-after-the-list-span",
        "escaped-quote-desynchronizes-after-the-list-span",
        "scheme-less-mid-value-quote-preserves-fixed-point",
    ],
)
def test_strict_auth_allowlist_preserves_list_boundaries(
    text: str, allow_prefix: str, expected: str
) -> None:
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:auth_headers_strict", allow_prefixes=[allow_prefix])]
    )

    assert redactor.scrub(text) == expected
    assert redactor.scrub(expected) == expected


def test_log_all_still_masks_a_nested_secret_token_inside_an_exact_exempt_strict_list() -> None:
    redactor = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "auth",
                "log:all",
                allow_exact=["CustomScheme public-a, AKIAIOSFODNN7EXAMPLE"],
            )
        ]
    )
    text = "Authorization: CustomScheme public-a, AKIAIOSFODNN7EXAMPLE request_id=abc"
    assert redactor.scrub(text) == "Authorization: CustomScheme *** request_id=abc"
    assert redactor.find_spans(text) == [
        {"start": 28, "end": 58, "rule": "auth", "label": "auth"}
    ]


def test_the_strict_and_api_key_lanes_expose_independent_allowlists() -> None:
    # Each new lane is its own `log:` builtin over its own scanner, so a caller
    # can exempt one header value without exempting a neighbouring one.
    strict = tors.CompiledRedactor(
        [tors.Rule.builtin("auth", "log:auth_headers_strict", allow_exact=["public_tok"])]
    )
    text = "Authorization: public_tok\nAuthorization: private_tok"
    assert strict.scrub(text) == "Authorization: public_tok\nAuthorization: ***"

    keys = tors.CompiledRedactor(
        [tors.Rule.builtin("key", "log:api_key_headers", allow_prefixes=["public-"])]
    )
    keyed = "x-api-key: public-abc123\nx-api-key: secret-abc123"
    assert keys.scrub(keyed) == "x-api-key: public-abc123\nx-api-key: ***"

    bearer = tors.CompiledRedactor(
        [tors.Rule.builtin("bearer", "log:bare_bearer_strict", allow_exact=["1234567890"])]
    )
    assert (
        bearer.scrub("Bearer 1234567890 Bearer 0987654321")
        == "Bearer 1234567890 Bearer ***"
    )

    # An allowlist on one lane never exempts another lane's span.
    both = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "auth", "log:auth_headers_strict", allow_exact=["public_tok"]
            ),
            tors.Rule.builtin("key", "log:api_key_headers"),
        ]
    )
    assert both.scrub("x-api-key: public_tok") == "x-api-key: ***"


def test_builtin_preset_allowlists_and_refusals() -> None:
    exempting = tors.CompiledRedactor(
        [tors.Rule.builtin("bearer", "log:all", allow_prefixes=["public-"])]
    )
    assert (
        exempting.scrub(
            "Bearer public-token-1234567890 Bearer secret-token-1234567890"
        )
        == "Bearer public-token-1234567890 Bearer ***"
    )
    folded = tors.CompiledRedactor(
        [
            tors.Rule.builtin(
                "bearer",
                "log:all",
                allow_exact=["TRUSTED-token-1234567890"],
                allow_case_insensitive=True,
            )
        ]
    )
    assert (
        folded.scrub("Bearer trusted-token-1234567890")
        == "Bearer trusted-token-1234567890"
    )
    # Every invented alias is refused, and the message names the accepted set.
    for alias in (
        "log:none",
        "secret:none",
        "pii:none",
        "default",
        "all",
        "log:structured",
        "secret:structured",
    ):
        with pytest.raises(ValueError) as exc_info:
            tors.CompiledRedactor([tors.Rule.builtin("x", alias)])
        message = str(exc_info.value)
        for preset in (
            "log:default",
            "log:all",
            "secret:default",
            "secret:all",
            "pii:default",
            "pii:structured",
            "pii:all",
        ):
            assert preset in message, (alias, preset, message)
    # A builtin still refuses a validator and a capture-only replacement.
    with pytest.raises(ValueError, match="validator"):
        tors.CompiledRedactor(
            [
                {
                    "kind": "builtin",
                    "name": "x",
                    "builtin": "log:all",
                    "validator": "has_digit",
                }
            ]
        )
    with pytest.raises(ValueError, match="mask_capture"):
        tors.CompiledRedactor(
            [tors.Rule.builtin("x", "log:all", replace=tors.Replace.mask_capture())]
        )


def test_an_exempt_longer_card_does_not_hide_a_shorter_valid_card() -> None:
    text = "4111 1111 1111 1111 003"
    redactor = tors.CompiledRedactor(
        [tors.Rule.builtin("family", "pii:structured", allow_exact=[text])]
    )

    assert redactor.scrub(text) == "*** 003"
    assert redactor.find_spans(text) == [
        {"start": 0, "end": 19, "rule": "family", "label": "family"}
    ]
    assert redactor.contains(text) is True


def test_log_preset_scans_once_where_the_chain_iterates() -> None:
    # The preset scans the original text once, so the userinfo mask and the
    # escaped-newline DETAIL deletion are two adjacent spans and each gets its
    # own replacement; `scrub_log_text` masks the userinfo first and its next
    # round deletes the remainder. `docs/api.md` documents the divergence.
    redactor = tors.CompiledRedactor([tors.Rule.builtin("family", "log:all")])
    divergent = "https://u:p@h\\nDETAIL:secret"
    assert redactor.scrub(divergent) == "https://******"
    assert tors.scrub_log_text(divergent, rules="all") == "https://***"

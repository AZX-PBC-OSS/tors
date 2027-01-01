"""Serialized JSON and repr header arrays in log text.

Pinned by observable output: the protocol, API-key, and extended-auth
lanes reach credential elements nested inside ``json.dumps`` and repr
containers at depth, masking credentials while valid siblings and nested
containers survive; escaped tabs, quotes, and astral offsets project onto
the original code points; unknown schemes and partial credentials fail
closed over the remainder; malformed containers fail closed; a behavior
table pins each lane and serializer combination; and no-edit inputs stay
borrowed.
"""

from __future__ import annotations

import ast
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from scrub_support import API_KEY, AUTH, AUTH_EXTENDED, AUTH_STRICT, COOKIE
from tors import CompiledRedactor, Rule, scrub_log_text

_JSON_HEADER_ARRAY_LANES = (
    ("cookie_headers", ("set-cookie", "cookie"), "session={secret}; Path=/"),
    (
        "api_key_headers",
        (
            "x-goog-api-key",
            "x_goog_api_key",
            "x-api-key",
            "x_api_key",
            "api-key",
            "api_key",
        ),
        "{secret}",
    ),
    (
        "auth_headers",
        ("proxy-authorization", "proxy_authorization", "authorization"),
        "Bearer {secret}",
    ),
    (
        "auth_headers_extended",
        ("proxy-authorization", "proxy_authorization", "authorization"),
        "Bearer {secret}",
    ),
    (
        "auth_headers_strict",
        ("proxy-authorization", "proxy_authorization", "authorization"),
        "Bearer {secret}",
    ),
)


def test_serialized_header_arrays_mask_every_header_lane_and_serializer() -> None:
    for lane, headers, template in _JSON_HEADER_ARRAY_LANES:
        for header in headers:
            if lane == "auth_headers_strict":
                elements = ["Bearer SECRETALPHA", "Custom SECRETBETA"]
                expected_elements = ["Bearer ***", "***"]
            elif lane == "cookie_headers":
                elements = [
                    template.format(secret="SECRETALPHA"),
                    template.format(secret="SECRETBETA"),
                ]
                expected_elements = ["***", "***"]
            else:
                elements = [
                    template.format(secret="SECRETALPHA"),
                    template.format(secret="SECRETBETA"),
                ]
                expected_elements = [
                    template.format(secret="***"),
                    template.format(secret="***"),
                ]
            obj = {header: elements, "user": "ada"}
            expected_obj = {header: expected_elements, "user": "ada"}
            pretty = json.dumps(obj, indent=2)
            serializers = [
                ("compact", json.dumps(obj)),
                ("pretty_lf", pretty),
                ("pretty_crlf", pretty.replace("\n", "\r\n")),
                ("depth1", json.dumps(json.dumps(obj))),
                ("mixed", json.dumps(repr(json.dumps(obj)))),
                ("repr_dumps", repr(json.dumps(obj))),
                ("depth2", repr({"payload": json.dumps(obj, indent=2)})),
                ("repr", repr(obj)),
            ]
            redactor = CompiledRedactor(
                [Rule.builtin(lane, f"log:{lane}")]
            )
            for serializer, text in serializers:
                out = scrub_log_text(text, [lane])
                expected_text = (
                    text.replace(elements[0], expected_elements[0])
                    .replace(elements[1], expected_elements[1])
                )
                assert out == expected_text, (lane, header, serializer, text)
                assert "SECRETALPHA" not in out
                assert "SECRETBETA" not in out
                assert scrub_log_text(out, [lane]) == out
                if serializer in ("compact", "pretty_lf", "pretty_crlf"):
                    assert json.loads(out) == expected_obj
                elif serializer == "depth1":
                    assert json.loads(json.loads(out)) == expected_obj
                elif serializer == "mixed":
                    assert json.loads(ast.literal_eval(json.loads(out))) == expected_obj
                elif serializer == "repr_dumps":
                    assert json.loads(ast.literal_eval(out)) == expected_obj
                elif serializer == "depth2":
                    assert (
                        json.loads(ast.literal_eval(out)["payload"]) == expected_obj
                    )
                else:
                    assert ast.literal_eval(out) == expected_obj
                assert redactor.scrub(text) == out
                assert redactor.find_spans(out) == []


def test_serialized_auth_array_partial_credential_fails_closed_over_remainder() -> None:
    text = (
        '{"authorization": ["Bearer SECRETONE, '
        'Authorization: Bearer SECRETTWO"], "user": "ada"}'
    )
    expected = '{"authorization": ["Bearer ***"], "user": "ada"}'
    expected_obj = {"authorization": ["Bearer ***"], "user": "ada"}
    cases = (
        (AUTH, CompiledRedactor([Rule.builtin("auth", "log:auth_headers")])),
        (None, CompiledRedactor([Rule.builtin("default", "log:default")])),
    )
    for rules, redactor in cases:
        out = scrub_log_text(text, rules)
        assert out == expected
        assert "SECRETONE" not in out
        assert "SECRETTWO" not in out
        assert json.loads(out) == expected_obj
        assert scrub_log_text(out, rules) == out
        assert redactor.scrub(text) == out
        assert redactor.scrub(out) == out
        assert redactor.find_spans(out) == []


@pytest.mark.parametrize(
    "lane",
    ["auth_headers", "auth_headers_extended", "auth_headers_strict"],
)
@pytest.mark.parametrize("serializer", ["compact", "depth1", "repr_dumps", "mixed"])
def test_serialized_auth_arrays_mask_credentials_after_escaped_tabs(
    lane: str, serializer: str
) -> None:
    credential = "Bearer\tSECRETMARK42"
    masked = "Bearer\t***"
    obj = {"authorization": [credential], "user": "ada"}
    expected_obj = {"authorization": [masked], "user": "ada"}
    if serializer == "compact":
        text = json.dumps(obj)
        expected = json.dumps(expected_obj)
    elif serializer == "depth1":
        text = json.dumps(json.dumps(obj))
        expected = json.dumps(json.dumps(expected_obj))
    elif serializer == "repr_dumps":
        text = repr(json.dumps(obj))
        expected = repr(json.dumps(expected_obj))
    else:
        text = json.dumps(repr(json.dumps(obj)))
        expected = json.dumps(repr(json.dumps(expected_obj)))
    redactor = CompiledRedactor([Rule.builtin(lane, f"log:{lane}")])

    out = scrub_log_text(text, [lane])

    assert out == expected
    assert "SECRETMARK42" not in out
    assert redactor.scrub(text) == expected
    assert redactor.find_spans(out) == []
    assert scrub_log_text(out, [lane]) == out
    if serializer == "compact":
        assert json.loads(out) == expected_obj
    elif serializer == "depth1":
        assert json.loads(json.loads(out)) == expected_obj
    elif serializer == "repr_dumps":
        assert json.loads(ast.literal_eval(out)) == expected_obj
    else:
        assert json.loads(ast.literal_eval(json.loads(out))) == expected_obj


@pytest.mark.parametrize("serializer", ["compact", "depth1", "mixed"])
def test_serialized_extended_auth_array_masks_opaque_credential_before_escaped_tab(
    serializer: str,
) -> None:
    credential = "OPAQUESECRETMARK42\t"
    masked = "***\t"
    obj = {"authorization": [credential], "user": "ada"}
    expected_obj = {"authorization": [masked], "user": "ada"}
    if serializer == "compact":
        text = json.dumps(obj)
        expected = json.dumps(expected_obj)
    elif serializer == "depth1":
        text = json.dumps(json.dumps(obj))
        expected = json.dumps(json.dumps(expected_obj))
    else:
        text = json.dumps(repr(json.dumps(obj)))
        expected = json.dumps(repr(json.dumps(expected_obj)))
    redactor = CompiledRedactor(
        [Rule.builtin("auth", "log:auth_headers_extended")]
    )

    out = scrub_log_text(text, AUTH_EXTENDED)

    assert out == expected
    assert "OPAQUESECRETMARK42" not in out
    assert redactor.scrub(text) == expected
    assert redactor.find_spans(out) == []
    assert scrub_log_text(out, AUTH_EXTENDED) == out
    if serializer == "compact":
        assert json.loads(out) == expected_obj
    elif serializer == "depth1":
        assert json.loads(json.loads(out)) == expected_obj
    else:
        assert json.loads(ast.literal_eval(json.loads(out))) == expected_obj


@pytest.mark.parametrize(
    (
        "lane",
        "header",
        "inner_elements",
        "outer_element",
        "expected_inner_elements",
        "expected_outer",
    ),
    [
        (
            "cookie_headers",
            "cookie",
            [
                "a=INNER1234567890",
                "b=SECOND1234567890",
            ],
            "c=OUTER1234567890",
            ["***", "***"],
            "***",
        ),
        (
            "auth_headers",
            "authorization",
            [
                "inner: Authorization: Bearer INNER1234567890",
                "Bearer SECOND1234567890",
            ],
            "Bearer OUTER1234567890",
            [
                "inner: Authorization: Bearer ***",
                "Bearer ***",
            ],
            "Bearer ***",
        ),
        (
            "auth_headers_extended",
            "authorization",
            [
                "inner: Authorization: Bearer INNER1234567890",
                "Bearer SECOND1234567890",
            ],
            "Bearer OUTER1234567890",
            [
                "inner: Authorization: Bearer ***",
                "Bearer ***",
            ],
            "Bearer ***",
        ),
    ],
)
def test_depth_one_serialized_prose_arrays_mask_nested_header_elements(
    lane,
    header,
    inner_elements,
    outer_element,
    expected_inner_elements,
    expected_outer,
) -> None:
    inner = {header: inner_elements}
    obj = {
        header: [f"msg: {json.dumps(inner)}", outer_element],
        "user": "ada",
    }
    expected_inner = {header: expected_inner_elements}
    expected_obj = {
        header: [f"msg: {json.dumps(expected_inner)}", expected_outer],
        "user": "ada",
    }
    text = json.dumps(json.dumps(obj))
    expected = json.dumps(json.dumps(expected_obj))
    redactor = CompiledRedactor([Rule.builtin(lane, f"log:{lane}")])

    out = scrub_log_text(text, [lane])

    assert out == expected
    assert json.loads(json.loads(out)) == expected_obj
    assert "INNER1234567890" not in out
    assert "SECOND1234567890" not in out
    assert "OUTER1234567890" not in out
    assert scrub_log_text(out, [lane]) == out
    assert redactor.scrub(text) == expected
    assert redactor.scrub(out) == out

    # Each prose child must emit before the parent sibling that follows it,
    # including with a second prose child and another deferred parent sibling.
    child = {header: [inner_elements[0]]}
    second_child = {header: [inner_elements[1]]}
    parent = {
        header: [
            f"msg: {json.dumps(child)}",
            inner_elements[1],
            f"msg: {json.dumps(second_child)}",
            inner_elements[0],
        ],
    }
    nested_obj = {
        header: [f"msg: {json.dumps(parent)}", outer_element],
        "user": "ada",
    }
    expected_child = {header: [expected_inner_elements[0]]}
    expected_second_child = {header: [expected_inner_elements[1]]}
    expected_parent = {
        header: [
            f"msg: {json.dumps(expected_child)}",
            expected_inner_elements[1],
            f"msg: {json.dumps(expected_second_child)}",
            expected_inner_elements[0],
        ],
    }
    nested_expected_obj = {
        header: [
            f"msg: {json.dumps(expected_parent)}",
            expected_outer,
        ],
        "user": "ada",
    }
    nested_text = json.dumps(json.dumps(json.dumps(nested_obj)))
    nested_expected = json.dumps(json.dumps(json.dumps(nested_expected_obj)))
    nested_out = scrub_log_text(nested_text, [lane])

    assert nested_out == nested_expected
    assert json.loads(json.loads(json.loads(nested_out))) == nested_expected_obj
    for marker in ("INNER1234567890", "SECOND1234567890", "OUTER1234567890"):
        assert marker not in nested_out
    assert scrub_log_text(nested_out, [lane]) == nested_out
    assert redactor.scrub(nested_text) == nested_expected
    assert redactor.scrub(nested_out) == nested_out


@pytest.mark.parametrize(
    ("lane", "header", "template"),
    [
        (row[0], row[1][0], row[2])
        for row in _JSON_HEADER_ARRAY_LANES
        if row[0] in {"cookie_headers", "auth_headers", "auth_headers_extended"}
    ],
)
@pytest.mark.parametrize("depth", [2, 3])
@pytest.mark.parametrize("form", ["json", "repr", "repr_payload"])
@pytest.mark.parametrize(
    "secret",
    [
        'SECRETALPHA1234567890"]SECRETMARK',
        "SECRETALPHA1234567890'SECRETMARK",
    ],
    ids=["escaped-quote", "plain-apostrophe"],
)
def test_deep_serialized_prose_arrays_mask_escaped_credentials(
    lane: str, header: str, template: str, depth: int, form: str, secret: str
) -> None:
    inner = template.format(secret=secret)
    second = template.format(secret="SECOND1234567890")
    outer = template.format(secret="OUTER1234567890")
    if lane == "cookie_headers":
        expected_inner = expected_second = expected_outer = "***"
    else:
        inner = f"inner: Authorization: {inner}"
        expected_inner = "inner: Authorization: Bearer ***"
        expected_second = "Bearer ***"
        expected_outer = "Bearer ***"
    obj = {header: [f"msg: {json.dumps({header: [inner, second]})}", outer]}
    expected_obj = {
        header: [
            f"msg: {json.dumps({header: [expected_inner, expected_second]})}",
            expected_outer,
        ]
    }
    text = json.dumps(obj)
    expected = json.dumps(expected_obj)
    for _ in range(depth - 1):
        text = json.dumps(text)
        expected = json.dumps(expected)
    if form == "repr":
        text = repr(text)
        expected = repr(expected)
    elif form == "repr_payload":
        text = repr({"payload": text})
        expected = repr({"payload": expected})
    redactor = CompiledRedactor([Rule.builtin(lane, f"log:{lane}")])

    out = scrub_log_text(text, [lane])

    assert out == expected
    assert redactor.scrub(text) == expected
    assert scrub_log_text(out, [lane]) == out
    if form == "repr":
        decoded = ast.literal_eval(out)
    elif form == "repr_payload":
        decoded = ast.literal_eval(out)["payload"]
    else:
        decoded = out
    for _ in range(depth):
        decoded = json.loads(decoded)
    assert decoded == expected_obj
    for marker in ("SECRETALPHA", "SECRETMARK", "SECOND123", "OUTER123"):
        assert marker not in out


@pytest.mark.parametrize(
    (
        "lane",
        "header",
        "inner_elements",
        "outer_element",
        "expected_outer",
    ),
    [
        (
            "api_key_headers",
            "x-api-key",
            ["SECRETALPHA", "SECRETAPOST'ROPHE"],
            "SECRETOUTER",
            "***",
        ),
        (
            "auth_headers_strict",
            "authorization",
            ["Bearer SECRETALPHA", "Custom SECRETAPOST'ROPHE"],
            "Bearer SECRETOUTER",
            "Bearer ***",
        ),
    ],
)
def test_deep_serialized_prose_arrays_mask_non_reentry_lanes(
    lane,
    header,
    inner_elements,
    outer_element,
    expected_outer,
) -> None:
    inner = {header: inner_elements}
    obj = {
        header: [f"msg: {json.dumps(inner)}", outer_element],
        "user": "ada",
    }
    expected_obj = {header: ["***", expected_outer], "user": "ada"}
    compact = json.dumps(obj)
    text = json.dumps(json.dumps(compact))
    expected = json.dumps(json.dumps(json.dumps(expected_obj)))
    redactor = CompiledRedactor([Rule.builtin(lane, f"log:{lane}")])

    out = scrub_log_text(text, [lane])

    assert out == expected
    assert json.loads(json.loads(json.loads(out))) == expected_obj
    for secret in ("SECRETALPHA", "SECRETAPOST", "SECRETOUTER"):
        assert secret not in out
    assert scrub_log_text(out, [lane]) == out
    assert redactor.scrub(text) == expected


@pytest.mark.parametrize(
    ("lane", "header", "template"),
    [
        ("cookie_headers", "cookie", "session={secret}; Path=/"),
        ("auth_headers", "authorization", "Bearer {secret}"),
        ("auth_headers_extended", "authorization", "Bearer {secret}"),
    ],
)
@pytest.mark.parametrize(
    "secret",
    ["SECRETMARK42", "SECRETMARK42'SECRETTAIL", 'SECRETMARK42"]SECRETTAIL'],
    ids=["plain", "apostrophe-escape", "structural-suffix"],
)
def test_mixed_json_and_repr_serializers_reach_nested_header_arrays(
    lane: str, header: str, template: str, secret: str
) -> None:
    credential = template.format(secret=secret)
    masked = template.format(secret="***") if lane != "cookie_headers" else "***"
    inner = {header: [credential]}
    obj = {header: [f"msg: {json.dumps(inner)}", credential], "user": "ada"}
    expected_inner = {header: [masked]}
    expected_obj = {
        header: [f"msg: {json.dumps(expected_inner)}", masked],
        "user": "ada",
    }

    def serialize(value: object) -> str:
        return json.dumps(repr(json.dumps(value)))

    text = serialize(obj)
    expected = serialize(expected_obj)
    redactor = CompiledRedactor([Rule.builtin(lane, f"log:{lane}")])

    out = scrub_log_text(text, [lane])

    assert out == expected
    assert redactor.scrub(text) == expected
    assert scrub_log_text(out, [lane]) == out
    assert "SECRETMARK42" not in out
    assert "SECRETTAIL" not in out
    assert json.loads(ast.literal_eval(json.loads(out))) == expected_obj


def test_json_apostrophe_prose_does_not_change_array_escape_stride() -> None:
    obj = {"x-api-key": ["SECRETMARK42\\"], "user": "ada"}
    expected_obj = {"x-api-key": ["***"], "user": "ada"}
    text = json.dumps(f"'{json.dumps(obj)} it's'")
    expected = json.dumps(f"'{json.dumps(expected_obj)} it's'")
    redactor = CompiledRedactor([Rule.builtin("keys", "log:api_key_headers")])

    out = scrub_log_text(text, API_KEY)

    assert out == expected
    assert redactor.scrub(text) == expected
    assert scrub_log_text(out, API_KEY) == out
    assert redactor.find_spans(out) == []
    assert "SECRETMARK42" not in out
    assert json.loads(out) == f"'{json.dumps(expected_obj)} it's'"


@pytest.mark.parametrize("depth", [3, 4])
@pytest.mark.parametrize("form", ["json", "repr", "repr_payload"])
@pytest.mark.parametrize(
    ("lane", "header", "template"),
    [
        ("cookie_headers", "cookie", "session={secret}; Path=/"),
        ("auth_headers", "authorization", "Bearer {secret}"),
        ("auth_headers_extended", "authorization", "Bearer {secret}"),
    ],
)
def test_deep_serialized_prose_arrays_preserve_nested_containers(
    lane: str, header: str, template: str, form: str, depth: int
) -> None:
    secret = 'SECRETMARK42\\"\']SECRETTAIL'
    credential = template.format(secret=secret)
    masked = template.format(secret="***") if lane != "cookie_headers" else "***"
    inner = {header: [credential, credential]}
    expected_inner = {header: [masked, masked]}
    obj = {
        header: [
            f"msg: {json.dumps(inner)}",
            [credential, {"token": credential}],
            credential,
        ],
        "user": "ada",
    }
    expected_obj = {
        header: [
            f"msg: {json.dumps(expected_inner)}",
            ["***", {"token": "***"}],
            masked,
        ],
        "user": "ada",
    }
    text = json.dumps(obj)
    expected = json.dumps(expected_obj)
    for _ in range(depth):
        text = json.dumps(text)
        expected = json.dumps(expected)
    if form == "repr":
        text = repr(text)
        expected = repr(expected)
    elif form == "repr_payload":
        text = repr({"payload": text})
        expected = repr({"payload": expected})
    redactor = CompiledRedactor([Rule.builtin(lane, f"log:{lane}")])

    out = scrub_log_text(text, [lane])

    assert out == expected
    assert redactor.scrub(text) == expected
    assert scrub_log_text(out, [lane]) == out
    assert "SECRETMARK42" not in out
    assert "SECRETTAIL" not in out
    if form == "repr":
        decoded = ast.literal_eval(out)
    elif form == "repr_payload":
        decoded = ast.literal_eval(out)["payload"]
    else:
        decoded = out
    for _ in range(depth + 1):
        decoded = json.loads(decoded)
    assert decoded == expected_obj


@pytest.mark.parametrize("depth", [3, 4])
@pytest.mark.parametrize("form", ["json", "repr", "repr_payload"])
@pytest.mark.parametrize(
    ("lane", "header"),
    [("api_key_headers", "x-api-key"), ("auth_headers_strict", "authorization")],
)
def test_deep_serialized_header_arrays_preserve_nested_containers(
    lane: str, header: str, form: str, depth: int
) -> None:
    secret = 'SECRETMARK42\\"\']SECRETTAIL'
    obj = {
        header: [
            secret,
            [secret, {"token": secret, "preserved": "***"}],
            {"nested": [{"deep": secret}], "number": 123},
        ],
        "user": "ada",
    }
    expected_obj = {
        header: [
            "***",
            ["***", {"token": "***", "preserved": "***"}],
            {"nested": [{"deep": "***"}], "number": 123},
        ],
        "user": "ada",
    }
    text = json.dumps(obj)
    expected = json.dumps(expected_obj)
    for _ in range(depth):
        text = json.dumps(text)
        expected = json.dumps(expected)
    if form == "repr":
        text = repr(text)
        expected = repr(expected)
    elif form == "repr_payload":
        text = repr({"payload": text})
        expected = repr({"payload": expected})
    redactor = CompiledRedactor([Rule.builtin(lane, f"log:{lane}")])

    out = scrub_log_text(text, [lane])

    assert out == expected
    assert redactor.scrub(text) == expected
    assert redactor.find_spans(out) == []
    assert scrub_log_text(out, [lane]) == out
    assert "SECRETMARK42" not in out
    assert "SECRETTAIL" not in out
    if form == "repr":
        decoded = ast.literal_eval(out)
    elif form == "repr_payload":
        decoded = ast.literal_eval(out)["payload"]
    else:
        decoded = out
    for _ in range(depth + 1):
        decoded = json.loads(decoded)
    assert decoded == expected_obj


@pytest.mark.parametrize(
    ("lane", "header"),
    [("api_key_headers", "x-api-key"), ("auth_headers_strict", "authorization")],
)
def test_nested_repr_header_arrays_preserve_original_string_delimiters(
    lane: str, header: str
) -> None:
    secret = 'SECRETMARK42\\"\']SECRETTAIL'
    obj = {
        header: [secret, [{"token": secret}], "***"],
        "user": "ada",
    }
    text = repr(obj)
    original_repr = repr(secret)
    quote = original_repr[0]
    expected = text.replace(original_repr, f"{quote}***{quote}")
    redactor = CompiledRedactor([Rule.builtin(lane, f"log:{lane}")])

    out = scrub_log_text(text, [lane])

    assert out == expected
    assert redactor.scrub(text) == expected
    assert redactor.find_spans(out) == []
    assert scrub_log_text(out, [lane]) == out
    assert "SECRETMARK42" not in out
    assert "SECRETTAIL" not in out
    assert ast.literal_eval(out) == {
        header: ["***", [{"token": "***"}], "***"],
        "user": "ada",
    }


@pytest.mark.parametrize(
    ("text", "rules", "expected"),
    [
        (
            '{"x-api-key": ["TOPSECRET1231", "TOPSECRET1232"], "user": "ada"}',
            API_KEY,
            '{"x-api-key": ["***", "***"], "user": "ada"}',
        ),
        (
            '{"set-cookie": ["session=TOPSECRET123; Path=/"], "user": "ada"}',
            COOKIE,
            '{"set-cookie": ["***"], "user": "ada"}',
        ),
        (
            "{'set-cookie': ['session=TOPSECRET123; Path=/'], 'user': 'ada'}",
            COOKIE,
            "{'set-cookie': ['***'], 'user': 'ada'}",
        ),
        (
            '{"cookie": ["analytics", "session=SECRET"], "user": "ada"}',
            COOKIE,
            '{"cookie": ["analytics", "***"], "user": "ada"}',
        ),
        (
            '{"cookie": ["failed to parse Cookie: sid=SECRET", "a=1"]}',
            COOKIE,
            '{"cookie": ["failed to parse Cookie: ***", "***"]}',
        ),
        (
            '{"cookie": ["analytics", {"cookie": ["msg: Cookie: sid=SECRET"]}]}',
            COOKIE,
            '{"cookie": ["analytics", {"cookie": ["msg: Cookie: ***"]}]}',
        ),
        (
            r"""{"cookie": ["theme=\\"dark\\", \\"other\\""]}""",
            COOKIE,
            r"""{"cookie": ["***"]}""",
        ),
        (
            '{"authorization": ["Bearer A", "Bearer B"], "user": "ada"}',
            AUTH,
            '{"authorization": ["Bearer ***", "Bearer ***"], "user": "ada"}',
        ),
        (
            '{"authorization": ["Bearer t1", "Custom t2"], "user": "ada"}',
            AUTH_STRICT,
            '{"authorization": ["Bearer ***", "***"], "user": "ada"}',
        ),
        (
            '{"authorization": ["DPoP t1", "prose"], "user": "ada"}',
            AUTH_EXTENDED,
            '{"authorization": ["DPoP ***", "prose"], "user": "ada"}',
        ),
        (
            '{"authorization": ["msg: Authorization: Bearer SECRET", "Bearer OTHER"]}',
            AUTH,
            '{"authorization": ["msg: Authorization: Bearer ***", "Bearer ***"]}',
        ),
        (
            r'''{"authorization": ["msg: \"authorization\": ['''
            r'''\"inner: Authorization: Bearer S1\", \"Bearer S2\"]"'''
            r''', "Bearer S3"]}''',
            AUTH,
            r'''{"authorization": ["msg: \"authorization\": ['''
            r'''\"inner: Authorization: Bearer ***\", \"Bearer ***\"]"'''
            r''', "Bearer ***"]}''',
        ),
        (
            '{"x-api-key": [123, null, true, false, "secret"], "user": "ada"}',
            API_KEY,
            '{"x-api-key": [123, null, true, false, "***"], "user": "ada"}',
        ),
        (
            '{"x-api-key": [{"token": "x"}], "user": "ada"}',
            API_KEY,
            '{"x-api-key": [{"token": "***"}], "user": "ada"}',
        ),
        (
            '{"x-api-key": ["github~abc1234def56", "SECRET"], "user": "ada"}',
            API_KEY,
            '{"x-api-key": ["github~abc1234def56", "***"], "user": "ada"}',
        ),
        (
            '{"x-api-key": ["A", "B"',
            API_KEY,
            '{"x-api-key": ["***", "***"',
        ),
        (
            '{"x-api-key": ["A", "user": "ada"}',
            API_KEY,
            '{"x-api-key": ["***", "user": "ada"}',
        ),
        ('{"x-api-key": ["A"', API_KEY, '{"x-api-key": ["***"'),
        ('{"x-api-key": ["A",}', API_KEY, '{"x-api-key": ["***",}'),
        (
            '{"cookie": ["analytics", {"cookie": ["a=1"]}',
            COOKIE,
            '{"cookie": ["analytics", {"cookie": ***',
        ),
        (
            '{"authorization": ["Bearer Cookie: sid=SECRET"]}',
            None,
            '{"authorization": ["Bearer Cookie: ***"]}',
        ),
        (
            '{"authorization": ["Bearer Cookie: sid=SECRET"]}',
            "all",
            '{"authorization": ["Bearer ***"]}',
        ),
        (
            "map[Set-Cookie:[x=1]]",
            "all",
            "map[Set-Cookie:[x=1]]",
        ),
        # Explicit deferrals retain their legacy scalar results; the new
        # per-element array path must not claim these shapes.
        (
            "x-api-key: [k1]",
            API_KEY,
            "x-api-key: ***]",
        ),
        (
            "{'x-api-key': ('k1', 'k2')}",
            API_KEY,
            "{'x-api-key': ***)}",
        ),
        (
            '{"access_token": ["t1", "t2"]}',
            "all",
            '{"access_token": ***"t1", "t2"]}',
        ),
        (
            'pré 😀 {"x-api-key": ["😀SECRET1", "éSECRET2"], "user": "ada"}',
            API_KEY,
            'pré 😀 {"x-api-key": ["***", "***"], "user": "ada"}',
        ),
    ],
)
def test_serialized_header_array_behavior_table_rows(
    text: str, rules: list[str] | str | None, expected: str
) -> None:
    out = scrub_log_text(text, rules)
    assert out == expected
    assert scrub_log_text(out, rules) == out
    if rules is None:
        redactor = CompiledRedactor([Rule.builtin("all-default", "log:default")])
    elif rules == "all":
        redactor = CompiledRedactor([Rule.builtin("all", "log:all")])
    else:
        redactor = CompiledRedactor(
            [Rule.builtin(name, f"log:{name}") for name in rules]
        )
    reported = redactor.find_spans(out)
    if text != '{"authorization": ["msg: Authorization: Bearer ***"]}':
        assert reported == []


def test_serialized_header_array_unknown_scheme_credentials_mask_and_stay_fixed_point() -> None:
    text = '{"authorization": ["Bearer t1", "Custom t2"], "user": "ada"}'
    expected = '{"authorization": ["Bearer ***", "Custom ***"], "user": "ada"}'
    out = scrub_log_text(text, AUTH)
    assert out == expected
    assert scrub_log_text(out, AUTH) == out
    redactor = CompiledRedactor([Rule.builtin("auth", "log:auth_headers")])
    assert redactor.find_spans(out) == []


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('{"cookie": ["analytics", "functional"]}', '{"cookie": ["analytics", "functional"]}'),
        ('{"cookie": ["enabled"]}', '{"cookie": ["enabled"]}'),
        ('{"set-cookie": ["enabled"]}', '{"set-cookie": ["enabled"]}'),
        (
            '{"cookie": ["analytics", {"cookie": ["functional"]}]}',
            '{"cookie": ["analytics", {"cookie": ["functional"]}]}',
        ),
        ('{"authorization": ["Bearer ***"]}', '{"authorization": ["Bearer ***"]}'),
        ('{"x-api-key": []}', '{"x-api-key": []}'),
        (
            '{"x-api-key": ["***", "", "  "]}',
            '{"x-api-key": ["***", "", "  "]}',
        ),
        (
            '{"x-api-key": ["\\t", "\\n"]}',
            '{"x-api-key": ["\\t", "\\n"]}',
        ),
    ],
)
def test_serialized_header_array_no_edit_inputs_stay_borrowed(
    text: str, expected: str
) -> None:
    for rules in (API_KEY, COOKIE, AUTH, AUTH_EXTENDED, AUTH_STRICT, None, "all"):
        out = scrub_log_text(text, rules)
        assert out == expected
        assert out is text
        assert scrub_log_text(out, rules) == out


def test_serialized_header_array_astral_offsets_project_onto_original_code_points() -> None:
    text = 'pré 😀 {"x-api-key": ["😀SECRET1", "éSECRET2"], "user": "ada"}'
    redactor = CompiledRedactor([Rule.builtin("keys", "log:api_key_headers")])
    out = scrub_log_text(text, API_KEY)
    assert out == 'pré 😀 {"x-api-key": ["***", "***"], "user": "ada"}'
    assert "😀SECRET1" not in out
    assert "éSECRET2" not in out
    spans = redactor.find_spans(text)
    assert [text[span["start"] : span["end"]] for span in spans] == [
        "😀SECRET1",
        "éSECRET2",
    ]
    assert scrub_log_text(out, API_KEY) == out
    assert redactor.find_spans(out) == []


def test_serialized_header_arrays_mask_escaped_credential_content() -> None:
    secrets = [
        'SECRET"QUOTE',
        "SECRET'APOSTROPHE",
        "SECRET\\BACKSLASH",
        "SECRETTRAILING\\",
        'SECRETTRAILING"',
        '"]SECRETMARK',
        '"}SECRETMARK',
        ':"SECRETMARK',
        ',"SECRETMARK',
        'SECRETALPHA1234567890"]SECRETMARK',
        "SECRET\nLINE",
        "SECRET\rRETURN",
        "SECRET\tTAB",
        "SECRET😀UNICODE",
    ]

    def serialize(value: object) -> dict[str, str]:
        pretty = json.dumps(value, indent=2)
        pretty_crlf = pretty.replace("\n", "\r\n")
        return {
            "compact": json.dumps(value),
            "pretty": pretty,
            "pretty_crlf": pretty_crlf,
            "repr": repr(value),
            "depth1": json.dumps(json.dumps(value)),
            "depth1_crlf": json.dumps(json.dumps(value, indent=2).replace("\n", "\r\n")),
            "mixed": json.dumps(repr(json.dumps(value))),
            "repr_dumps": repr(json.dumps(value)),
            "depth2": repr({"payload": pretty}),
            "depth2_crlf": repr({"payload": pretty_crlf}),
        }

    for lane, headers, template in _JSON_HEADER_ARRAY_LANES:
        header = headers[0]
        obj = {
            header: [template.format(secret=secret) for secret in secrets],
            "user": "ada",
        }
        expected_elements = (
            ["***" for _ in secrets]
            if lane == "cookie_headers"
            else [template.format(secret="***") for _ in secrets]
        )
        expected_obj = {header: expected_elements, "user": "ada"}
        expected = serialize(expected_obj)
        redactor = CompiledRedactor([Rule.builtin(lane, f"log:{lane}")])
        for serializer, text in serialize(obj).items():
            out = scrub_log_text(text, [lane])
            expected_text = expected[serializer]
            if serializer == "repr":
                # Python repr chooses each string's quote from its content.
                # Masking must retain the original delimiter rather than
                # canonicalizing an apostrophe-bearing element to new quotes.
                expected_text = text
                for original, masked in zip(
                    obj[header], expected_elements, strict=True
                ):
                    original_repr = repr(original)
                    quote = original_repr[0]
                    assert quote in ("'", '"')
                    assert original_repr in expected_text
                    expected_text = expected_text.replace(
                        original_repr, f"{quote}{masked}{quote}", 1
                    )

            assert out == expected_text, (lane, serializer, text)
            assert redactor.scrub(text) == out
            assert scrub_log_text(out, [lane]) == out
            assert redactor.find_spans(out) == []
            for secret in secrets:
                assert secret not in out
            if serializer in ("compact", "pretty", "pretty_crlf"):
                decoded = json.loads(out)
            elif serializer == "repr":
                decoded = ast.literal_eval(out)
            elif serializer in ("depth1", "depth1_crlf"):
                decoded = json.loads(json.loads(out))
            elif serializer == "mixed":
                decoded = json.loads(ast.literal_eval(json.loads(out)))
            elif serializer == "repr_dumps":
                decoded = json.loads(ast.literal_eval(out))
            else:
                decoded = json.loads(ast.literal_eval(out)["payload"])
            assert decoded == expected_obj, (lane, serializer, text)


@given(
    prefix=st.text(
        alphabet=list("aZ09'\\\"]/}{[(),;:=😀é"), min_size=0, max_size=6
    ),
    suffix=st.text(
        alphabet=list("aZ09'\\\"]/}{[(),;:=😀é"), min_size=0, max_size=6
    ),
    serializer=st.sampled_from(
        [
            "compact",
            "pretty",
            "pretty_crlf",
            "repr",
            "depth1",
            "repr_dumps",
            "depth2",
        ]
    ),
    lane=st.sampled_from(_JSON_HEADER_ARRAY_LANES),
)
@settings(max_examples=120, deadline=None)
def test_serialized_array_credentials_stay_masked_across_escape_boundaries(
    prefix: str, suffix: str, serializer: str, lane
) -> None:
    lane_name, headers, template = lane
    secret = f"{prefix}SECRETMARK42{suffix}"
    element = template.format(secret=secret)
    masked = (
        "***"
        if lane_name == "cookie_headers"
        else template.format(secret="***")
    )
    header = headers[0]
    obj = {header: [element], "user": "ada"}
    expected_obj = {header: [masked], "user": "ada"}

    def serialize(value: object) -> str:
        pretty = json.dumps(value, indent=2)
        if serializer == "compact":
            return json.dumps(value)
        if serializer == "pretty":
            return pretty
        if serializer == "pretty_crlf":
            return pretty.replace("\n", "\r\n")
        if serializer == "repr":
            return repr(value)
        if serializer == "depth1":
            return json.dumps(json.dumps(value))
        if serializer == "repr_dumps":
            return repr(json.dumps(value))
        return repr({"payload": pretty})

    text = serialize(obj)
    expected = serialize(expected_obj)
    if serializer == "repr":
        original_repr = repr(element)
        quote = original_repr[0]
        expected = text.replace(original_repr, f"{quote}{masked}{quote}", 1)
    redactor = CompiledRedactor([Rule.builtin(lane_name, f"log:{lane_name}")])

    out = scrub_log_text(text, [lane_name])

    assert out == expected, (lane_name, serializer, text)
    assert "SECRETMARK42" not in out
    assert redactor.scrub(text) == out
    assert redactor.find_spans(out) == []
    assert scrub_log_text(out, [lane_name]) == out
    if serializer in ("compact", "pretty", "pretty_crlf"):
        decoded = json.loads(out)
    elif serializer == "repr":
        decoded = ast.literal_eval(out)
    elif serializer == "depth1":
        decoded = json.loads(json.loads(out))
    elif serializer == "repr_dumps":
        decoded = json.loads(ast.literal_eval(out))
    else:
        decoded = json.loads(ast.literal_eval(out)["payload"])
    assert decoded == expected_obj


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '{"x-api-key": [{"token": "SECRETALPHA" "SECRETBETA"}]}',
            '{"x-api-key": [{"token": "***" "***"}]}',
        ),
        (
            '{"x-api-key": [{"token" "SECRETALPHA"}]}',
            '{"x-api-key": [{"***" "***"}]}',
        ),
        (
            '{"x-api-key": [{SECRETALPHA}]}',
            '{"x-api-key": [{***}]}',
        ),
        (
            '{"x-api-key": [{"token": "SECRETALPHA"} "SECRETBETA"]}',
            '{"x-api-key": [{"token": "***"} ***]}',
        ),
    ],
)
def test_malformed_serialized_object_containers_fail_closed(
    text: str, expected: str
) -> None:
    for rules in (API_KEY, "all"):
        out = scrub_log_text(text, rules)
        assert out == expected
        assert "SECRETALPHA" not in out
        assert "SECRETBETA" not in out
        assert scrub_log_text(out, rules) == out
    redactor = CompiledRedactor([Rule.builtin("keys", "log:api_key_headers")])
    assert redactor.scrub(text) == expected
    assert redactor.find_spans(expected) == []


def test_repr_wrapped_auth_array_long_escaped_credentials_keep_json() -> None:
    secret = 'SECRETALPHA1234567890"]SECRETMARK'
    for element, masked in (
        (f"Bearer {secret}", "Bearer ***"),
        (f"msg: Authorization: Bearer {secret}", "msg: Authorization: Bearer ***"),
    ):
        obj = {"authorization": [element], "user": "ada"}
        expected_obj = {"authorization": [masked], "user": "ada"}
        redactor = CompiledRedactor(
            [Rule.builtin("auth", "log:auth_headers")]
        )
        for form in ("repr_dumps", "repr_payload"):
            text = (
                repr(json.dumps(obj))
                if form == "repr_dumps"
                else repr({"payload": json.dumps(obj)})
            )
            want = (
                repr(json.dumps(expected_obj))
                if form == "repr_dumps"
                else repr({"payload": json.dumps(expected_obj)})
            )

            out = scrub_log_text(text, AUTH)

            assert out == want
            assert "SECRETALPHA" not in out
            assert "SECRETMARK" not in out
            assert scrub_log_text(out, AUTH) == out
            assert redactor.scrub(text) == out
            if element.startswith("Bearer "):
                assert redactor.find_spans(out) == []
            value = ast.literal_eval(out)
            decoded = json.loads(
                value if isinstance(value, str) else value["payload"]
            )
            assert decoded == expected_obj


def test_malformed_serialized_strict_object_container_fails_closed() -> None:
    strict_text = '{"authorization": [{"token": "SECRETALPHA" "SECRETBETA"}]}'
    strict_expected = '{"authorization": [{"token": "***" "***"}]}'
    out = scrub_log_text(strict_text, AUTH_STRICT)
    assert out == strict_expected
    assert "SECRETALPHA" not in out
    assert "SECRETBETA" not in out
    assert scrub_log_text(strict_expected, AUTH_STRICT) == strict_expected


def test_serialized_array_prose_reentry_bounds_extended_siblings() -> None:
    obj = {
        "authorization": [
            "msg: Authorization: Bearer 'unclosed SECRETMARK42",
            "safe",
        ]
    }
    expected_obj = {
        "authorization": [
            "msg: Authorization: Bearer ***",
            "safe",
        ]
    }
    text = json.dumps(obj)
    expected = json.dumps(expected_obj)
    redactor = CompiledRedactor([Rule.builtin("ext", "log:auth_headers_extended")])

    out = scrub_log_text(text, AUTH_EXTENDED)

    assert out == expected
    assert "SECRETMARK42" not in out
    assert json.loads(out) == expected_obj
    assert redactor.scrub(text) == out
    assert scrub_log_text(out, AUTH_EXTENDED) == out


def test_serialized_array_prose_reentry_bounds_cookie_siblings() -> None:
    obj = {
        "cookie": [
            'msg: Cookie: a="SECRETMARK42\\',
            "safe",
        ]
    }
    expected_obj = {
        "cookie": [
            "msg: Cookie: ***",
            "safe",
        ]
    }
    text = json.dumps(obj)
    expected = json.dumps(expected_obj)
    redactor = CompiledRedactor([Rule.builtin("cookie", "log:cookie_headers")])

    out = scrub_log_text(text, COOKIE)

    assert out == expected
    assert "SECRETMARK42" not in out
    assert json.loads(out) == expected_obj
    assert redactor.scrub(text) == out
    assert scrub_log_text(out, COOKIE) == out


def test_auth_headers_extended_masks_escaped_quote_credentials_across_depths() -> None:
    redactor = CompiledRedactor([Rule.builtin("ext", "log:auth_headers_extended")])
    for quote in ('"', "'"):
        obj = {
            "authorization": [
                f"msg: Authorization: Bearer {quote}unclosed SECRETMARK42",
                "safe",
            ]
        }
        expected_obj = {
            "authorization": [
                "msg: Authorization: Bearer ***",
                "safe",
            ]
        }

        depth1_text = json.dumps(json.dumps(obj))
        depth1_expected = json.dumps(json.dumps(expected_obj))
        depth1_out = scrub_log_text(depth1_text, AUTH_EXTENDED)
        assert depth1_out == depth1_expected
        assert "SECRETMARK42" not in depth1_out
        assert json.loads(json.loads(depth1_out)) == expected_obj
        assert redactor.scrub(depth1_text) == depth1_out
        assert scrub_log_text(depth1_out, AUTH_EXTENDED) == depth1_out

        depth2_text = json.dumps(json.dumps(json.dumps(obj)))
        depth2_expected = json.dumps(json.dumps(json.dumps(expected_obj)))
        depth2_out = scrub_log_text(depth2_text, AUTH_EXTENDED)
        assert depth2_out == depth2_expected
        assert "SECRETMARK42" not in depth2_out
        assert json.loads(json.loads(json.loads(depth2_out))) == expected_obj
        assert redactor.scrub(depth2_text) == depth2_out
        assert scrub_log_text(depth2_out, AUTH_EXTENDED) == depth2_out

        scalar_text = 'Authorization: Bearer \\\\\\"unclosed SECRETMARK42'
        scalar_expected = "Authorization: Bearer ***"
        scalar_out = scrub_log_text(scalar_text, AUTH_EXTENDED)
        assert scalar_out == scalar_expected
        assert "SECRETMARK42" not in scalar_out
        assert redactor.scrub(scalar_text) == scalar_out
        assert redactor.find_spans(scalar_out) == []
        assert scrub_log_text(scalar_out, AUTH_EXTENDED) == scalar_out

        prefixed_cases = []
        for slashes in (1, 2, 3):
            escapes = "\\" * slashes
            prefixed_cases.append(
                f"Authorization: Bearer abc{escapes}{quote}SECRETMARK42 tail"
            )
        for prefixed_text in prefixed_cases:
            prefixed_out = scrub_log_text(prefixed_text, AUTH_EXTENDED)
            assert prefixed_out == "Authorization: Bearer ***"
            assert "SECRETMARK42" not in prefixed_out
            assert redactor.scrub(prefixed_text) == prefixed_out
            assert redactor.find_spans(prefixed_out) == []
            assert scrub_log_text(prefixed_out, AUTH_EXTENDED) == prefixed_out

        clean_closer_text = f"Authorization: Bearer abc\\{quote} safe"
        clean_closer_expected = f"Authorization: Bearer ***\\{quote} safe"
        clean_closer_out = scrub_log_text(clean_closer_text, AUTH_EXTENDED)
        assert clean_closer_out == clean_closer_expected
        assert redactor.scrub(clean_closer_text) == clean_closer_out
        assert scrub_log_text(clean_closer_out, AUTH_EXTENDED) == clean_closer_out

        prefixed_obj = {
            "authorization": [
                f"msg: Authorization: Bearer abc\\{quote}SECRETMARK42 tail",
                "safe",
            ]
        }
        prefixed_expected_obj = {
            "authorization": [
                "msg: Authorization: Bearer ***",
                "safe",
            ]
        }
        for depth in (0, 1, 2):
            prose_text = json.dumps(prefixed_obj)
            for _ in range(depth):
                prose_text = json.dumps(prose_text)
            prose_expected = json.dumps(prefixed_expected_obj)
            for _ in range(depth):
                prose_expected = json.dumps(prose_expected)
            prose_out = scrub_log_text(prose_text, AUTH_EXTENDED)
            assert prose_out == prose_expected
            assert "SECRETMARK42" not in prose_out
            assert redactor.scrub(prose_text) == prose_out
            assert scrub_log_text(prose_out, AUTH_EXTENDED) == prose_out

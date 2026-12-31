"""Strict auth and API-key punctuation-led, container-bracket, wrapper-empty,
and quoted-list behavioral tests for ``tors.scrub_log_text``.
"""

from __future__ import annotations

import collections.abc
import json
import subprocess
import sys

import pytest
from scrub_container_helpers import assert_serializer_sibling, serialize_container

from loop_harness import min_thread_cpu_pair_ms
from scrub_support import assert_fixed_point, assert_one_round_stable
from tors import (
    AUTH_HEADER_SCHEMES,
    LOG_RULES_ALL,
    LOG_RULES_DEFAULT,
    CompiledRedactor,
    Rule,
    scrub_log_text,
)

AUTH_EXTENDED = ["auth_headers_extended"]
AUTH_STRICT = ["auth_headers_strict"]
API_KEY = ["api_key_headers"]
_STRICT_ONE_SHOT = CompiledRedactor([Rule.builtin("strict", "log:auth_headers_strict")])


def _assert_anchor_fixed_point(
    text: str,
    rules: collections.abc.Sequence[str],
    expected: str,
    *,
    anchor: str | None = None,
    secrets: collections.abc.Sequence[str] = (),
) -> str:
    """Assert exact masking, model-free secret absence, anchor preservation,
    and two-call idempotency of the public call."""
    if len(rules) == 1:
        out = assert_one_round_stable(text, rules[0], expected=expected)
    else:
        out = assert_fixed_point(text, rules, expected)
    if anchor is not None:
        assert anchor in out, (text, rules, anchor)
    for secret in secrets:
        assert secret not in out, (text, rules, secret)
    return out


class TestPunctuationLedStrictValues:
    @staticmethod
    def _assert_no_edit(
        text: str, rules: collections.abc.Sequence[str]
    ) -> None:
        if len(rules) == 1:
            assert_one_round_stable(text, rules[0], expected=text)
        else:
            assert_fixed_point(text, rules, expected=text)

    def test_colon_glued_and_repeated_ampersand_prefixes_fail_closed(self) -> None:
        changed = [
            ("Authorization: &mac=TOPSECRET123", AUTH_STRICT, "Authorization: ***"),
            ("Authorization: &mac=TOPSECRET123", LOG_RULES_ALL, "Authorization: ***"),
            ("Authorization: &next=1", AUTH_STRICT, "Authorization: ***"),
            ("Authorization: &status=200", LOG_RULES_ALL, "Authorization: ***"),
            (
                "Authorization: &mac=TOPSECRET123&next=1",
                AUTH_STRICT,
                "Authorization: ***&next=1",
            ),
            (
                "Authorization: &mac=TOPSECRET123 status=200",
                LOG_RULES_ALL,
                "Authorization: *** status=200",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                LOG_RULES_DEFAULT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer \u00a0&mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: CustomScheme &mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme &mac=TOPSECRET123",
                LOG_RULES_ALL,
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme , "safe" mac=TOPSECRET123',
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                r'Authorization: CustomScheme , \"safe\" mac=TOPSECRET123',
                AUTH_STRICT,
                "Authorization: ***",
            ),
            ("Authorization: &&mac=TOPSECRET123", AUTH_STRICT, "Authorization: ***"),
            ("Authorization: &;mac=TOPSECRET123", LOG_RULES_ALL, "Authorization: ***"),
            ("Authorization: )&mac=TOPSECRET123", AUTH_STRICT, "Authorization: ***"),
            ("Authorization: ,&mac=TOPSECRET123", AUTH_STRICT, "Authorization: ***"),
            ("Authorization: , &mac=TOPSECRET123", LOG_RULES_ALL, "Authorization: ***"),
            (
                "Authorization: ; &mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "authorization=; TOPSECRET123",
                AUTH_STRICT,
                "authorization=***",
            ),
            (
                "authorization=; TOPSECRET123",
                LOG_RULES_ALL,
                "authorization=***",
            ),
            ("Authorization: && status=200", AUTH_STRICT, "Authorization: ***"),
            (
                "Authorization: Bearer ,&mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: opaque_tok&next=1",
                AUTH_STRICT,
                "Authorization: ***&next=1",
            ),
            ("x-api-key: &mac=TOPSECRET123", API_KEY, "x-api-key: ***"),
            ("x-api-key: &mac=TOPSECRET123", LOG_RULES_ALL, "x-api-key: ***"),
            (
                "x-api-key: , &mac=TOPSECRET123",
                API_KEY,
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1,&status=200",
                API_KEY,
                "x-api-key: ***,&status=200",
            ),
        ]
        for text, rules, expected in changed:
            _assert_anchor_fixed_point(
                text, rules, expected, secrets=("TOPSECRET123",)
            )
        # Resolved-prefix controls keep the trailing query field syntactically
        # outside the credential by design.
        for text, rules, expected in [
            (
                "Authorization: Bearer Token &next=1",
                AUTH_STRICT,
                "Authorization: Bearer *** &next=1",
            ),
            (
                "Authorization: Bearer Token &mac=TOPSECRET123",
                LOG_RULES_ALL,
                "Authorization: Bearer *** &mac=TOPSECRET123",
            ),
        ]:
            _assert_anchor_fixed_point(text, rules, expected)
        for text, rules in [
            ("Authorization: & status=200", AUTH_STRICT),
            ("Authorization: & next=1", LOG_RULES_ALL),
            ('Authorization: ""& status=200', AUTH_STRICT),
            ("Authorization: *** &mac=TOPSECRET123", AUTH_STRICT),
            ("authorization=&next=1", LOG_RULES_ALL),
            ("authorization=&mac=TOPSECRET123", LOG_RULES_ALL),
            ("authorization=&verbose", LOG_RULES_ALL),
            ('Authorization=""&next=1', LOG_RULES_ALL),
        ]:
            self._assert_no_edit(text, rules)

    def test_semicolon_query_field_residual_is_characterized(self) -> None:
        for text, rules, expected in [
            ("x-api-key: ;&next=1", API_KEY, "x-api-key: ***&next=1"),
            (
                "Authorization: ;&mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: ***&mac=TOPSECRET123",
            ),
            (
                "x-api-key: ;&mac=TOPSECRET123",
                API_KEY,
                "x-api-key: ***&mac=TOPSECRET123",
            ),
            (
                "Authorization: Bearer ;&mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: Bearer ***&mac=TOPSECRET123",
            ),
        ]:
            _assert_anchor_fixed_point(text, rules, expected)

    def test_container_brackets_distinguish_matched_openers_from_orphans(self) -> None:
        changed = [
            (
                "Proxy-Authorization: ] mac=TOPSECRET123",
                AUTH_STRICT,
                "Proxy-Authorization: ***",
            ),
            (
                "Proxy-Authorization: ] status=200",
                LOG_RULES_ALL,
                "Proxy-Authorization: ***",
            ),
            (
                "Proxy-Authorization: ] mac=TOPSECRET123 status=200",
                AUTH_STRICT,
                "Proxy-Authorization: *** status=200",
            ),
            ("Authorization: ) mac=TOPSECRET123", AUTH_STRICT, "Authorization: ***"),
            ("x-api-key: ] mac=TOPSECRET123", API_KEY, "x-api-key: ***"),
            ("x-api-key: ] status=200", API_KEY, "x-api-key: ***"),
            (
                "Authorization: Bearer ] mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: CustomScheme ] mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: ***",
            ),
            ("Authorization: , ] mac=TOPSECRET123", AUTH_STRICT, "Authorization: ***"),
            ("Authorization: ; ] mac=TOPSECRET123", LOG_RULES_ALL, "Authorization: ***"),
            (
                "Authorization: Bearer ; ] mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "[2026-12-18] Proxy-Authorization: ] mac=TOPSECRET123",
                AUTH_STRICT,
                "[2026-12-18] Proxy-Authorization: ***",
            ),
            (
                'error="expected [" Proxy-Authorization: ] mac=TOPSECRET123',
                AUTH_STRICT,
                'error="expected [" Proxy-Authorization: ***',
            ),
            (
                '{"note": "["} Authorization: ] mac=TOPSECRET123',
                AUTH_STRICT,
                '{"note": "["} Authorization: ***',
            ),
            (
                '{"msg": "error=\\"expected [\\" Proxy-Authorization: ] mac=TOPSECRET123"}',
                AUTH_STRICT,
                '{"msg": "error=\\"expected [\\" Proxy-Authorization: ***"}',
            ),
            (
                "path=/api/v1/[bad Proxy-Authorization: ] mac=TOPSECRET123",
                AUTH_STRICT,
                "path=/api/v1/[bad Proxy-Authorization: ***",
            ),
            (
                "if a < b then Authorization: > mac=TOPSECRET123",
                AUTH_STRICT,
                "if a < b then Authorization: ***",
            ),
            (
                "if a < b, Proxy-Authorization: > mac=TOPSECRET123",
                AUTH_STRICT,
                "if a < b, Proxy-Authorization: ***",
            ),
            (
                "note=(unclosed prose, Authorization: ) mac=TOPSECRET123",
                AUTH_STRICT,
                "note=(unclosed prose, Authorization: ***",
            ),
            (
                "log=[warn; Proxy-Authorization: ] mac=TOPSECRET123",
                AUTH_STRICT,
                "log=[warn; Proxy-Authorization: ***",
            ),
            (
                "log=[(ok); Proxy-Authorization: ] mac=TOPSECRET123",
                AUTH_STRICT,
                "log=[(ok); Proxy-Authorization: ***",
            ),
            ("(Authorization: )) status=200", AUTH_STRICT, "(Authorization: ***"),
            ("(Authorization: )) mac=TOPSECRET123", LOG_RULES_ALL, "(Authorization: ***"),
            (
                '(Authorization: ) "safe" ) mac=TOPSECRET123',
                AUTH_STRICT,
                "(Authorization: ***",
            ),
            (
                'Authorization: ) "safe" mac=TOPSECRET123',
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                'Authorization: && "safe" mac=TOPSECRET123',
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "Error(failed Authorization: ) status=200",
                AUTH_STRICT,
                "Error(failed Authorization: ***",
            ),
            (
                '[(Authorization: ), "safe" ] status=200',
                AUTH_STRICT,
                "[(Authorization: ***] status=200",
            ),
            (
                "[(Authorization: Bearer secret), (x-api-key: )] status=200",
                LOG_RULES_ALL,
                "[(Authorization: Bearer ***), (x-api-key: )] status=200",
            ),
            (
                "Authorization: Bearer Token ] status=200",
                AUTH_STRICT,
                "Authorization: Bearer *** ] status=200",
            ),
            (
                "(Authorization: ) Cookie: sid=1",
                AUTH_STRICT,
                "(Authorization: ***",
            ),
            (
                "(Authorization: ) Cookie: sid=1",
                LOG_RULES_ALL,
                "(Authorization: ) Cookie: ***",
            ),
        ]
        for text, rules, expected in changed:
            secrets = ("TOPSECRET123", "secret")
            _assert_anchor_fixed_point(text, rules, expected, secrets=secrets)
        for text, rules in [
            ("(Authorization: ) status=200", AUTH_STRICT),
            ("[Proxy-Authorization: ] status=200", AUTH_STRICT),
            ("[Proxy-Authorization: ] mac=TOPSECRET123", LOG_RULES_ALL),
            ("{Authorization: } status=200", AUTH_STRICT),
            ("<Authorization: > status=200", AUTH_STRICT),
            ("headers={Authorization: } status=200", AUTH_STRICT),
            ("((x-api-key: )) status=200", API_KEY),
            ("[(Authorization: )] status=200", AUTH_STRICT),
            ("can't (Authorization: ) status=200", AUTH_STRICT),
            ('{"msg": "(Authorization: ) status=200"}', AUTH_STRICT),
            (
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
                LOG_RULES_ALL,
            ),
            ("(Authorization: ))", AUTH_STRICT),
            ("Proxy-Authorization: ]", AUTH_STRICT),
            ("Error(failed Authorization: )", AUTH_STRICT),
        ]:
            self._assert_no_edit(text, rules)

    def test_container_bracket_state_is_independent_across_log_lines(self) -> None:
        lines = [
            "(Authorization: ) status=200",
            "Authorization: ) status=200",
            'error="expected [" Proxy-Authorization: ] status=200',
            "[Proxy-Authorization: ] status=200",
            "note=(unclosed prose, Authorization: ) status=200",
            "((x-api-key: )) status=200",
        ]
        expected = [
            "(Authorization: ) status=200",
            "Authorization: ***",
            'error="expected [" Proxy-Authorization: ***',
            "[Proxy-Authorization: ] status=200",
            "note=(unclosed prose, Authorization: ***",
            "((x-api-key: )) status=200",
        ]
        for newline in ("\n", "\r\n", "\r"):
            text = newline.join(lines)
            want = newline.join(expected)
            assert_one_round_stable(text, "log:all", expected=want)

    def test_known_scheme_leading_comma_and_empty_semicolon_routes(self) -> None:
        for scheme in AUTH_HEADER_SCHEMES:
            text = f"Authorization: {scheme} , TOPSECRET123"
            expected = f"Authorization: {scheme} ***"
            for rules in (AUTH_STRICT, LOG_RULES_ALL):
                _assert_anchor_fixed_point(
                    text, rules, expected, secrets=("TOPSECRET123",)
                )
        changed = [
            (
                "Authorization: Bearer , TOPSECRET123 status=200",
                AUTH_STRICT,
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: Bearer , TOPSECRET123 status=200",
                LOG_RULES_ALL,
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: Bearer , TOPSECRET123",
                LOG_RULES_DEFAULT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer \u00a0, TOPSECRET123",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: Authorization: Bearer , sk_live_S3CRETMARK",
                LOG_RULES_ALL,
                "x-api-key: Authorization: Bearer ***",
            ),
            (
                "x-api-key: Authorization: Bearer abc, sk_live_S3CRETMARK",
                LOG_RULES_ALL,
                "x-api-key: ***",
            ),
            (
                "Authorization: ; &mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ; TOPSECRET123",
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ; TOPSECRET123",
                LOG_RULES_ALL,
                "Authorization: ***",
            ),
            (
                "Authorization: ; ] mac=TOPSECRET123",
                LOG_RULES_ALL,
                "Authorization: ***",
            ),
            (
                "x-api-key: ; ) )SECRETMARK42",
                API_KEY,
                "x-api-key: ***",
            ),
        ]
        for text, rules, expected in changed:
            _assert_anchor_fixed_point(
                text,
                rules,
                expected,
                secrets=("TOPSECRET123", "S3CRETMARK", "SECRETMARK42"),
            )
        _assert_anchor_fixed_point(
            "Authorization: abc ; ; ;",
            AUTH_STRICT,
            "Authorization: ***;",
        )
        _assert_anchor_fixed_point(
            "Authorization: Bearer Token , TOPSECRET123",
            AUTH_STRICT,
            "Authorization: Bearer ***, TOPSECRET123",
        )
        _assert_anchor_fixed_point(
            'x-api-key: , "k2"',
            API_KEY,
            "x-api-key: ***",
        )
        for text, rules in [
            ("Authorization: Bearer ,", AUTH_STRICT),
            ("Authorization: Bearer , )", LOG_RULES_ALL),
            ("Authorization: Bearer , next=1", AUTH_STRICT),
            ("Authorization: ; status=200", AUTH_STRICT),
            ("Authorization: ;;", AUTH_STRICT),
            ("Authorization: ;;", LOG_RULES_ALL),
            ("x-api-key: ;;", API_KEY),
            ("x-api-key: ;;", LOG_RULES_ALL),
            ("Authorization: ;, status=200", LOG_RULES_ALL),
        ]:
            self._assert_no_edit(text, rules)

    def test_empty_wrapper_quotes_and_empty_quote_tails_fail_closed(self) -> None:
        changed = [
            (
                '{"msg": "Authorization: ""Zq9SecretMarker"}',
                AUTH_STRICT,
                '{"msg": "Authorization: ***"}',
            ),
            (
                '{"msg": "Authorization: ""Zq9SecretMarker"}',
                LOG_RULES_ALL,
                '{"msg": "Authorization: ***"}',
            ),
            (
                '{"msg": "Authorization: ""Zq9SecretMarker", "next": "safe"}',
                AUTH_STRICT,
                '{"msg": "Authorization: ***", "next": "safe"}',
            ),
            (
                'curl -H "Authorization: ""Zq9SecretMarker"',
                AUTH_STRICT,
                'curl -H "Authorization: ***"',
            ),
            (
                "curl -H 'Authorization: ''Zq9SecretMarker'",
                AUTH_STRICT,
                "curl -H 'Authorization: ***'",
            ),
            (
                '{"msg": "x-api-key: ""Zq9SecretMarker"}',
                API_KEY,
                '{"msg": "x-api-key: ***"}',
            ),
            (
                '{"msg": "x-api-key: ""Zq9SecretMarker"}',
                LOG_RULES_ALL,
                '{"msg": "x-api-key: ***"}',
            ),
            (
                '{"msg": "Authorization: ""&mac=TOPSECRET123"}',
                AUTH_STRICT,
                '{"msg": "Authorization: ***"}',
            ),
            (
                '{"msg": "Authorization: Bearer ""Zq9SecretMarker"}',
                AUTH_STRICT,
                '{"msg": "Authorization: Bearer ***"}',
            ),
            (
                '{"msg": "Authorization: Bearer ""Zq9SecretMarker"}',
                LOG_RULES_ALL,
                '{"msg": "Authorization: Bearer ***"}',
            ),
            (
                '{"msg": "Authorization: Bearer ""Zq9SecretMarker"}',
                LOG_RULES_DEFAULT,
                '{"msg": "Authorization: Bearer ***"}',
            ),
            (
                '{"msg": "Authorization: Bearer ""&mac=TOPSECRET123"}',
                AUTH_STRICT,
                '{"msg": "Authorization: Bearer ***"}',
            ),
            (
                'Authorization: ""&mac=TOPSECRET123',
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                'x-api-key: ""&mac=TOPSECRET123',
                API_KEY,
                "x-api-key: ***",
            ),
            (
                'Authorization: Bearer ""&mac=TOPSECRET123',
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: ) "" TOPSECRET123',
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                'x-api-key: ) "" TOPSECRET123',
                API_KEY,
                "x-api-key: ***",
            ),
            (
                'Authorization: Bearer ) "" TOPSECRET123',
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: ) "" status=200',
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                'Authorization: ) "" mac=TOPSECRET123',
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                'x-api-key: ) "" status=200',
                API_KEY,
                "x-api-key: ***",
            ),
            (
                'x-api-key: ) "" mac=TOPSECRET123',
                API_KEY,
                "x-api-key: ***",
            ),
            (
                'Authorization: *** "" TOPSECRET123',
                AUTH_STRICT,
                "Authorization: *** ***",
            ),
            (
                'x-api-key: *** "" TOPSECRET123',
                API_KEY,
                "x-api-key: *** ***",
            ),
            (
                'Authorization: CustomScheme "" TOPSECRET123',
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ) '' TOPSECRET123",
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "x-api-key: ] '' status=200",
                API_KEY,
                "x-api-key: ***",
            ),
            (
                'Authorization: Bearer ) \\"\\" TOPSECRET123',
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: CustomScheme \\"\\" TOPSECRET123',
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: *** '' TOPSECRET123",
                AUTH_STRICT,
                "Authorization: *** ***",
            ),
        ]
        for text, rules, expected in changed:
            _assert_anchor_fixed_point(
                text, rules, expected, secrets=("Zq9SecretMarker", "TOPSECRET123")
            )
        for text, rules in [
            ('{"msg": "Authorization: "}', AUTH_STRICT),
            ('{"msg": "Authorization: ", "next": "safe"}', AUTH_STRICT),
            ('{"msg": "Authorization: ""}', AUTH_STRICT),
            ('{"msg": "Authorization: Bearer "}', AUTH_STRICT),
            ('(Authorization: ) "" status=200', AUTH_STRICT),
            ('Authorization: ) ""', AUTH_STRICT),
            ('Authorization: *** "" status=200', AUTH_STRICT),
            ('Authorization: "" TOPSECRET123', AUTH_STRICT),
            ('Authorization: Bearer "" db prose', AUTH_STRICT),
            ("Authorization: Bearer '' db prose", AUTH_STRICT),
            ('Authorization: ""& status=200', AUTH_STRICT),
            ("(Authorization: ) '' status=200", AUTH_STRICT),
        ]:
            self._assert_no_edit(text, rules)

    def test_unknown_scheme_empty_quote_preserves_a_clean_field_boundary(self) -> None:
        for text, expected in [
            ('Authorization: CustomScheme ""', "Authorization: ***"),
            (
                'Authorization: CustomScheme "" status=200',
                "Authorization: *** status=200",
            ),
            (
                'Authorization: CustomScheme "" mac=TOPSECRET123',
                "Authorization: *** mac=TOPSECRET123",
            ),
        ]:
            _assert_anchor_fixed_point(text, AUTH_STRICT, expected)

    def test_empty_wrapper_glued_credentials_fail_closed_across_serializer_depths(self) -> None:
        for shape in ("raw", "repr", "repr_solo", "raw_array", "nested"):
            for header, rules, masked in (
                ("Authorization: ", AUTH_STRICT, "Authorization: ***"),
                ("Authorization: Bearer ", AUTH_STRICT, "Authorization: Bearer ***"),
                ("x-api-key: ", API_KEY, "x-api-key: ***"),
            ):
                text = serialize_container(f'{header}""Zq9SecretMarker', shape)
                expected = serialize_container(masked, shape)

                _assert_anchor_fixed_point(
                    text, rules, expected, secrets=("Zq9SecretMarker",)
                )

    def test_nested_escaped_empty_quote_bare_tail_fails_closed(self) -> None:
        empty_quote = "\\" * 6 + '"'
        for prefix, masked in (("Bearer ) ", "Bearer ***"), ("CustomScheme ", "***")):
            text = serialize_container(
                f"(Authorization: {prefix}{empty_quote}{empty_quote} TOPSECRET123",
                "repr",
            )
            expected = serialize_container(f"(Authorization: {masked}", "repr")

            _assert_anchor_fixed_point(
                text, AUTH_STRICT, expected, secrets=("TOPSECRET123",)
            )

    def test_serialized_empty_quote_known_scheme_prose_fails_closed(self) -> None:
        empty_quote = '\\"'
        for shape in ("raw", "repr", "repr_solo", "raw_array", "nested"):
            text = serialize_container(
                f"(Authorization: Bearer {empty_quote}{empty_quote} db prose",
                shape,
            )
            expected = serialize_container("(Authorization: Bearer ***", shape)

            _assert_anchor_fixed_point(text, AUTH_STRICT, expected)

    def test_serialized_empty_quote_known_scheme_glued_tail_fails_closed(self) -> None:
        empty_quote = '\\"'
        for shape in ("raw", "repr", "repr_solo", "raw_array", "nested"):
            text = serialize_container(
                f"(Authorization: Bearer {empty_quote}{empty_quote}TOPSECRET123",
                shape,
            )
            expected = serialize_container("(Authorization: Bearer ***", shape)

            _assert_anchor_fixed_point(
                text, AUTH_STRICT, expected, secrets=("TOPSECRET123",)
            )

    def test_unwrapped_deep_backslash_quote_credential_fails_closed(self) -> None:
        for slash_count in (3, 4, 6, 7):
            empty_quote = "\\" * slash_count + '"'
            text = f"Authorization: Bearer {empty_quote}{empty_quote} TOPSECRET123"

            _assert_anchor_fixed_point(
                text,
                AUTH_STRICT,
                "Authorization: Bearer ***",
                secrets=("TOPSECRET123",),
            )

        empty_quote = "\\" * 3 + '"'
        text = (
            f"Authorization: Bearer {empty_quote}{empty_quote} "
            'TOPSECRET123", "next": "safe"'
        )
        expected = 'Authorization: Bearer ***", "next": "safe"'
        _assert_anchor_fixed_point(
            text, AUTH_STRICT, expected, secrets=("TOPSECRET123",)
        )

    def test_empty_wrapper_known_scheme_tail_masks_in_standalone_strict_lane(self) -> None:
        for text, expected in [
            ('"Authorization: "Basic secret123', '"Authorization: "Basic ***'),
            ("'Authorization: 'Basic secret123", "'Authorization: 'Basic ***"),
            (
                '\\"Authorization: \\"Basic secret123',
                '\\"Authorization: \\"Basic ***',
            ),
        ]:
            _assert_anchor_fixed_point(
                text, AUTH_STRICT, expected, secrets=("secret123",)
            )

    def test_empty_wrapper_does_not_delegate_to_an_inactive_anchor_owner(self) -> None:
        for text, rules, expected in [
            (
                '{"msg": "Authorization: "Cookie: sid=secret123"}',
                AUTH_STRICT,
                '{"msg": "Authorization: ***"}',
            ),
            (
                "{'msg': 'Authorization: 'Cookie: sid=secret123'}",
                AUTH_STRICT,
                "{'msg': 'Authorization: ***'}",
            ),
            (
                '\\{"msg\\": \\"Authorization: \\"Cookie: sid=secret123\\"}',
                AUTH_STRICT,
                '\\{"msg\\": \\"Authorization: ***\\"}',
            ),
            (
                '{"msg": "x-api-key: "Cookie: sid=secret123"}',
                API_KEY,
                '{"msg": "x-api-key: ***"}',
            ),
        ]:
            _assert_anchor_fixed_point(
                text, rules, expected, secrets=("secret123",)
            )

        text = '{"msg": "Authorization: "Cookie: sid=secret123"}'
        _assert_anchor_fixed_point(
            text,
            LOG_RULES_ALL,
            '{"msg": "Authorization: "Cookie: ***"}',
            secrets=("secret123",),
        )

    def test_empty_wrapper_requires_complete_active_anchor_coverage(self) -> None:
        for prefix, expected in (
            ("Authorization: ", '{"msg": "Authorization: ***"}'),
            ("Authorization: Bearer ", '{"msg": "Authorization: Bearer ***"}'),
        ):
            text = (
                f'{{"msg": "{prefix}"'
                'access_token=secret123,TOPSECRET456"}'
            )
            _assert_anchor_fixed_point(
                text,
                LOG_RULES_ALL,
                expected,
                secrets=("secret123", "TOPSECRET456"),
            )

        text = (
            '{"msg": "Authorization: "Authorization: "'
            'access_token=secret123,TOPSECRET456"}'
        )
        _assert_anchor_fixed_point(
            text,
            LOG_RULES_ALL,
            '{"msg": "Authorization: ***"}',
            secrets=("secret123", "TOPSECRET456"),
        )

    def test_unclosed_empty_wrapper_nested_anchor_eof_and_eol_fixed_point(self) -> None:
        for text, expected in (
            (
                '"Authorization: "Authorization: Bearer SECRET123',
                '"Authorization: "Authorization: Bearer ***',
            ),
            (
                '"Authorization: "Authorization: Bearer SECRET123\nnext=1',
                '"Authorization: "Authorization: Bearer ***\nnext=1',
            ),
        ):
            for rules in (AUTH_STRICT, LOG_RULES_ALL):
                _assert_anchor_fixed_point(
                    text,
                    rules,
                    expected,
                    secrets=("SECRET123",),
                )

    def test_undoubled_empty_wrapper_and_tail_masks_across_serializer_depths(self) -> None:
        cases = [
            (
                '{"msg": "Authorization: "Basic secret123", "next": "safe"}',
                AUTH_STRICT,
                '{"msg": "Authorization: "Basic ***", "next": "safe"}',
            ),
            (
                '{"msg": "Authorization: "Zq9SecretMarker", "next": "safe"}',
                AUTH_STRICT,
                '{"msg": "Authorization: ***", "next": "safe"}',
            ),
            (
                '{"msg": "Authorization: "Zq9SecretMarker", "next": "safe"}',
                LOG_RULES_ALL,
                '{"msg": "Authorization: ***", "next": "safe"}',
            ),
            (
                '{"msg": "x-api-key: "Zq9SecretMarker", "next": "safe"}',
                API_KEY,
                '{"msg": "x-api-key: ***", "next": "safe"}',
            ),
            (
                '{"msg": "Authorization: Bearer "Zq9SecretMarker tail"}',
                AUTH_STRICT,
                '{"msg": "Authorization: Bearer ***"}',
            ),
            (
                '{"msg": "Authorization: Bearer "Zq9SecretMarker tail", "next": "safe"}',
                AUTH_STRICT,
                '{"msg": "Authorization: Bearer ***", "next": "safe"}',
            ),
            (
                '{"outer": "{\\"msg\\": \\"Authorization: \\"'
                'Zq9SecretMarker\\", \\"next\\": \\"safe\\"}"}',
                AUTH_STRICT,
                '{"outer": "{\\"msg\\": \\"Authorization: ***\\", '
                '\\"next\\": \\"safe\\"}"}',
            ),
            (
                '{"outer": "{\\"msg\\": \\"Authorization: \\"\\"'
                'Zq9SecretMarker\\", \\"next\\": \\"safe\\"}"}',
                AUTH_STRICT,
                '{"outer": "{\\"msg\\": \\"Authorization: ***\\", '
                '\\"next\\": \\"safe\\"}"}',
            ),
            (
                '{"outer": "{\\"msg\\": \\"Authorization: Bearer \\"'
                'Zq9SecretMarker tail\\", \\"next\\": \\"safe\\"}"}',
                AUTH_STRICT,
                '{"outer": "{\\"msg\\": \\"Authorization: Bearer ***\\", '
                '\\"next\\": \\"safe\\"}"}',
            ),
            (
                '{"msg": "Authorization: "CustomScheme &mac=TOPSECRET123", "next": "safe"}',
                AUTH_STRICT,
                '{"msg": "Authorization: ***", "next": "safe"}',
            ),
            (
                '{"outer": "{\\"msg\\": \\"Authorization: \\"CustomScheme &mac=TOPSECRET123\\", '
                '\\"next\\": \\"safe\\"}"}',
                AUTH_STRICT,
                '{"outer": "{\\"msg\\": \\"Authorization: ***\\", \\"next\\": \\"safe\\"}"}',
            ),
            (
                '{"msg": "Authorization: "CustomScheme ] mac=TOPSECRET123", "next": "safe"}',
                AUTH_STRICT,
                '{"msg": "Authorization: ***", "next": "safe"}',
            ),
            (
                '{"outer": "{\\"msg\\": \\"Authorization: \\"CustomScheme ] mac=TOPSECRET123\\", '
                '\\"next\\": \\"safe\\"}"}',
                AUTH_STRICT,
                '{"outer": "{\\"msg\\": \\"Authorization: ***\\", \\"next\\": \\"safe\\"}"}',
            ),
            (
                '{"msg": "Authorization: "CustomScheme ; &mac=TOPSECRET123", "next": "safe"}',
                AUTH_STRICT,
                '{"msg": "Authorization: ***", "next": "safe"}',
            ),
            (
                '{"outer": "{\\"msg\\": \\"Authorization: \\"CustomScheme ; &mac=TOPSECRET123\\", '
                '\\"next\\": \\"safe\\"}"}',
                AUTH_STRICT,
                '{"outer": "{\\"msg\\": \\"Authorization: ***\\", \\"next\\": \\"safe\\"}"}',
            ),
            (
                '{"msg": "Authorization: "CustomScheme "" TOPSECRET123", "next": "safe"}',
                AUTH_STRICT,
                '{"msg": "Authorization: ***", "next": "safe"}',
            ),
            (
                '{"outer": "{\\"msg\\": \\"Authorization: \\"CustomScheme \"\" TOPSECRET123\\", '
                '\\"next\\": \\"safe\\"}"}',
                AUTH_STRICT,
                '{"outer": "{\\"msg\\": \\"Authorization: ***\\", \\"next\\": \\"safe\\"}"}',
            ),
            (
                "{'msg': \\'Authorization: \\'Zq9SecretMarker\\', \\'next\\': \\'safe\\'}",
                AUTH_STRICT,
                "{'msg': \\'Authorization: ***\\', \\'next\\': \\'safe\\'}",
            ),
            (
                "{'msg': \\'Authorization: Bearer \\'Zq9SecretMarker tail\\', "
                "\\'next\\': \\'safe\\'}",
                AUTH_STRICT,
                "{'msg': \\'Authorization: Bearer ***\\', \\'next\\': \\'safe\\'}",
            ),
        ]
        for text, rules, expected in cases:
            _assert_anchor_fixed_point(
                text, rules, expected, secrets=("Zq9SecretMarker",)
            )

    def test_undoubled_empty_wrapper_glued_credentials_across_serializer_depths(self) -> None:
        for shape in ("raw", "repr", "repr_solo", "raw_array", "nested"):
            for header, rules, masked in (
                ("Authorization: ", AUTH_STRICT, "Authorization: ***"),
                ("Authorization: Bearer ", AUTH_STRICT, "Authorization: Bearer ***"),
                ("x-api-key: ", API_KEY, "x-api-key: ***"),
            ):
                text = serialize_container(f'{header}"Zq9SecretMarker', shape)
                # A singly escaped quote opens a value frame the strict lane
                # masks in place, preserving the opening quote; double-escaped
                # serializer depths keep the established whole-value mask.
                shaped_mask = (
                    f'{header}"***'
                    if shape in ("raw", "raw_array") and "Bearer" not in header
                    else masked
                )
                expected = serialize_container(shaped_mask, shape)

                _assert_anchor_fixed_point(
                    text, rules, expected, secrets=("Zq9SecretMarker",)
                )

        for shape in ("raw", "repr", "repr_solo", "raw_array", "nested"):
            text = serialize_container(
                'Authorization: Bearer "Zq9SecretMarker tail', shape
            )
            expected = serialize_container("Authorization: Bearer ***", shape)
            _assert_anchor_fixed_point(
                text, AUTH_STRICT, expected, secrets=("Zq9SecretMarker",)
            )

    def test_undoubled_empty_wrapper_glued_credentials_survive_deep_json_nesting(self) -> None:
        for header, rules, masked, tail in (
            ("Authorization: ", AUTH_STRICT, "Authorization: ***", ""),
            ("Authorization: Bearer ", AUTH_STRICT, "Authorization: Bearer ***", ""),
            ("x-api-key: ", API_KEY, "x-api-key: ***", ""),
            (
                "Authorization: Bearer ",
                AUTH_STRICT,
                "Authorization: Bearer ***",
                " tail",
            ),
        ):
            text = json.dumps(
                {"hdr": f'{header}"Zq9SecretMarker{tail}', "next": "safe"}
            )
            expected = json.dumps({"hdr": masked, "next": "safe"})
            for _ in range(3):
                text = json.dumps(text)
                expected = json.dumps(expected)
                _assert_anchor_fixed_point(
                    text, rules, expected, secrets=("Zq9SecretMarker",)
                )

    def test_deep_serializer_variants_preserve_siblings(self) -> None:
        secret = 'Zq9"Secret\\Marker'
        cases = [
            (f'Authorization: "{secret}', AUTH_STRICT, "Authorization: ***", (secret,)),
            (
                'Authorization: Bearer Token "Zq9SecretMarker',
                AUTH_STRICT,
                "Authorization: Bearer ***",
                ("Zq9SecretMarker",),
            ),
            (
                'Authorization: Bearer Token "Zq9SecretMarker tail',
                AUTH_STRICT,
                "Authorization: Bearer ***",
                ("Zq9SecretMarker",),
            ),
            (
                'Authorization: Bearer ) "" TOPSECRET123',
                AUTH_STRICT,
                "Authorization: Bearer ***",
                ("TOPSECRET123",),
            ),
            (
                'Authorization: ) "" TOPSECRET123',
                AUTH_STRICT,
                "Authorization: ***",
                ("TOPSECRET123",),
            ),
            (
                'x-api-key: ) "" TOPSECRET123',
                API_KEY,
                "x-api-key: ***",
                ("TOPSECRET123",),
            ),
            *[
                (
                    f'Authorization: "CustomScheme {tail}',
                    AUTH_STRICT,
                    "Authorization: ***",
                    ("TOPSECRET123",),
                )
                for tail in (
                    "&mac=TOPSECRET123",
                    "] mac=TOPSECRET123",
                    "; &mac=TOPSECRET123",
                    '"" TOPSECRET123',
                )
            ],
            (
                'Authorization: "Cookie: sid=secret123',
                AUTH_STRICT,
                "Authorization: ***",
                ("secret123",),
            ),
            (
                'x-api-key: "Cookie: sid=secret123',
                API_KEY,
                "x-api-key: ***",
                ("secret123",),
            ),
            (
                'Authorization: "Cookie: sid=secret123,TOPSECRET456',
                AUTH_STRICT,
                "Authorization: ***",
                ("secret123", "TOPSECRET456"),
            ),
            (
                'Authorization: "access_token=secret123,TOPSECRET456',
                LOG_RULES_ALL,
                "Authorization: ***",
                ("secret123", "TOPSECRET456"),
            ),
        ]
        for payload, rules, masked, secrets in cases:
            text = json.dumps({"hdr": payload, "next": "safe"})
            expected = json.dumps({"hdr": masked, "next": "safe"})
            for _ in range(5):
                text = json.dumps(text)
                expected = json.dumps(expected)
                _assert_anchor_fixed_point(text, rules, expected, secrets=secrets)

    def test_undoubled_single_quote_wrapper_preserves_curl_frame(self) -> None:
        for header, masked in (
            ("Authorization: ", "Authorization: ***"),
            ("Authorization: Bearer ", "Authorization: Bearer ***"),
        ):
            text = f"curl -H '{header}'Zq9SecretMarker' --next"
            expected = f"curl -H '{masked}' --next"
            _assert_anchor_fixed_point(
                text, AUTH_STRICT, expected, secrets=("Zq9SecretMarker",)
            )

    def test_standalone_closer_pair_pins_mask_without_all_preset(self) -> None:
        for text, rules, expected in [
            (
                "Authorization: Digest &&Zq9SecretMarker",
                AUTH_STRICT,
                "Authorization: Digest ***",
            ),
            (
                "Authorization: Hawk &:Zq9SecretMarker",
                AUTH_STRICT,
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 &;Zq9SecretMarker",
                AUTH_STRICT,
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                "Authorization: Digest ))Zq9SecretMarker",
                AUTH_STRICT,
                "Authorization: Digest ***",
            ),
            (
                "Authorization: CustomScheme &&Zq9SecretMarker",
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: &&Zq9SecretMarker",
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "x-api-key: &&Zq9SecretMarker",
                API_KEY,
                "x-api-key: ***",
            ),
            (
                "x-api-key: ))Zq9SecretMarker",
                API_KEY,
                "x-api-key: ***",
            ),
        ]:
            _assert_anchor_fixed_point(
                text, rules, expected, secrets=("Zq9SecretMarker",)
            )

    def test_unclosed_quote_state_reset_preserves_following_field_geometry(
        self,
    ) -> None:
        text = 'Authorization: tok& ",status=200'
        expected = "Authorization: ***"
        _assert_anchor_fixed_point(text, AUTH_STRICT, expected)

    def test_deep_semicolon_empty_quote_chain_runs_iteratively_without_recursion_error(
        self,
    ) -> None:
        for suffix in ("Z", ""):
            text = "Authorization: tok" + '; ""' * 300 + suffix
            _assert_anchor_fixed_point(text, AUTH_STRICT, "Authorization: ***")

    def test_enclosing_wrappers_stay_intact_across_wrapped_empty_pairs_and_glued_tails(
        self,
    ) -> None:
        curl_cases = [
            (
                "curl -H 'Authorization:\"\"&t=1;' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization:***' -X GET",
                ("t=1",),
            ),
            (
                "curl -H 'Authorization: \"Zq9Mark9\"'' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization: ***' -X GET",
                ("Zq9Mark9",),
            ),
            (
                "curl -H 'Authorization: \"Zq9Mark9\"' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization: \"***\"' -X GET",
                ("Zq9Mark9",),
            ),
            (
                'curl -H "Authorization: \'Zq9Mark9\'" -X GET',
                AUTH_STRICT,
                'curl -H "Authorization: \'***\'" -X GET',
                ("Zq9Mark9",),
            ),
            (
                "curl -H 'Authorization: \"\"' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization: \"\"' -X GET",
                (),
            ),
            (
                'curl -H "Authorization: \'\'" -X GET',
                AUTH_STRICT,
                'curl -H "Authorization: \'\'" -X GET',
                (),
            ),
            (
                "curl -H 'x-api-key:\"\"&t=1;' -X GET",
                API_KEY,
                "curl -H 'x-api-key:***' -X GET",
                ("t=1",),
            ),
            (
                "curl -H 'x-api-key: \"Zq9Mark9\"'' -X GET",
                API_KEY,
                "curl -H 'x-api-key: ***' -X GET",
                ("Zq9Mark9",),
            ),
            (
                "curl -H 'x-api-key: \"Zq9Mark9\"' -X GET",
                API_KEY,
                "curl -H 'x-api-key: \"***\"' -X GET",
                ("Zq9Mark9",),
            ),
            (
                'curl -H "x-api-key: \'Zq9Mark9\'" -X GET',
                API_KEY,
                'curl -H "x-api-key: \'***\'" -X GET',
                ("Zq9Mark9",),
            ),
            (
                "curl -H 'x-api-key: \"\"' -X GET",
                API_KEY,
                "curl -H 'x-api-key: \"\"' -X GET",
                (),
            ),
            (
                'curl -H "Authorization: "TOPSECRET123;" --next',
                AUTH_STRICT,
                'curl -H "Authorization: ***" --next',
                ("TOPSECRET123",),
            ),
            (
                "curl -H 'Authorization: 'TOPSECRET123;' --next",
                AUTH_STRICT,
                "curl -H 'Authorization: ***' --next",
                ("TOPSECRET123",),
            ),
            (
                'curl -H "Authorization: Bearer "TOPSECRET123;" --next',
                AUTH_STRICT,
                'curl -H "Authorization: Bearer ***" --next',
                ("TOPSECRET123",),
            ),
            (
                'curl -H "x-api-key: "TOPSECRET123;" --next',
                API_KEY,
                'curl -H "x-api-key: ***" --next',
                ("TOPSECRET123",),
            ),
            (
                "curl -H 'Authorization: CustomScheme \"\"Zq9SecretMarker;' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization: ***' -X GET",
                ("Zq9SecretMarker",),
            ),
        ]
        for text, rules, expected, secrets in curl_cases:
            out = _assert_anchor_fixed_point(text, rules, expected, secrets=secrets)
            if out == text:
                assert out is text

        json_cases = [
            (
                r'{"hdr": "curl -H \"Authorization: CustomScheme \"\"Zq9SecretMarker\"",'
                r' "next": "safe"}',
                AUTH_STRICT,
                r'{"hdr": "curl -H \"Authorization: ***\"", "next": "safe"}',
                ("Zq9SecretMarker",),
            ),
            (
                r'{"hdr": "curl -H \"Authorization: CustomScheme \'\'Zq9SecretMarker\"",'
                r' "next": "safe"}',
                AUTH_STRICT,
                r'{"hdr": "curl -H \"Authorization: ***\"", "next": "safe"}',
                ("Zq9SecretMarker",),
            ),
            (
                r'{"hdr": "curl -H \"Authorization: \"TOPSECRET123;\"", "next": "safe"}',
                AUTH_STRICT,
                r'{"hdr": "curl -H \"Authorization: ***\"", "next": "safe"}',
                ("TOPSECRET123",),
            ),
            (
                r'{"hdr": "curl -H \"Authorization: \"\"Zq9SecretMarker\"", "next": "safe"}',
                AUTH_STRICT,
                r'{"hdr": "curl -H \"Authorization: ***\"", "next": "safe"}',
                ("Zq9SecretMarker",),
            ),
            (
                r'{"hdr": "curl -H \"Authorization: Bearer \"\"Zq9SecretMarker\"", "next": "safe"}',
                AUTH_STRICT,
                r'{"hdr": "curl -H \"Authorization: Bearer ***\"", "next": "safe"}',
                ("Zq9SecretMarker",),
            ),
            (
                r'{"hdr": "curl -H \"Authorization: Bearer \"TOPSECRET123;\"", "next": "safe"}',
                AUTH_STRICT,
                r'{"hdr": "curl -H \"Authorization: Bearer ***\"", "next": "safe"}',
                ("TOPSECRET123",),
            ),
            (
                r'{"hdr": "curl -H \"x-api-key: \"\"Zq9SecretMarker\"", "next": "safe"}',
                API_KEY,
                r'{"hdr": "curl -H \"x-api-key: ***\"", "next": "safe"}',
                ("Zq9SecretMarker",),
            ),
        ]
        for text, rules, expected, secrets in json_cases:
            out = _assert_anchor_fixed_point(text, rules, expected, secrets=secrets)
            parsed = json.loads(out)
            assert parsed["next"] == "safe"

    def test_enclosing_wrappers_clamp_repeated_empty_quote_runs(self) -> None:
        cases = [
            (
                "curl -H 'Authorization:\"\"&\"\"&t=1;' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization:***' -X GET",
            ),
            (
                "curl -H 'Authorization: Bearer \"\"&\"\"&t=1;' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization: Bearer ***' -X GET",
            ),
            (
                "curl -H 'x-api-key:\"\"&\"\"&t=1;' -X GET",
                API_KEY,
                "curl -H 'x-api-key:***' -X GET",
            ),
            (
                'Authorization: ""&',
                AUTH_STRICT,
                'Authorization: ""&',
            ),
            (
                'Authorization: ""&""&',
                AUTH_STRICT,
                'Authorization: ""&""&',
            ),
            (
                "curl -H 'Authorization:\"\"&' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization:\"\"&' -X GET",
            ),
            (
                "curl -H 'Authorization:\"\"&\"\"&' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization:\"\"&\"\"&' -X GET",
            ),
            (
                'curl -H "Authorization: ""&" -X GET',
                AUTH_STRICT,
                'curl -H "Authorization: ""&" -X GET',
            ),
            (
                'curl -H "Authorization: ""&""&" -X GET',
                AUTH_STRICT,
                'curl -H "Authorization: ""&""&" -X GET',
            ),
            (
                'curl -H "Authorization: ""&""Zq9SecretMarker" -X GET',
                AUTH_STRICT,
                'curl -H "Authorization: ***" -X GET',
            ),
            (
                'curl -H "Authorization: Bearer ""&" -X GET',
                AUTH_STRICT,
                'curl -H "Authorization: Bearer ""&" -X GET',
            ),
            (
                'curl -H "x-api-key: ""&" -X GET',
                API_KEY,
                'curl -H "x-api-key: ""&" -X GET',
            ),
            (
                r'{"hdr": "curl -H \"Authorization: \"\"&\"", "next": "safe"}',
                AUTH_STRICT,
                r'{"hdr": "curl -H \"Authorization: \"\"&\"", "next": "safe"}',
            ),
            (
                r'{"hdr": "curl -H \"Authorization: CustomScheme \"\"&\"\"Zq9SecretMarker\"",'
                r' "next": "safe"}',
                AUTH_STRICT,
                r'{"hdr": "curl -H \"Authorization: ***\"", "next": "safe"}',
            ),
        ]
        for text, rules, expected in cases:
            out = _assert_anchor_fixed_point(
                text, rules, expected, secrets=("t=1", "Zq9SecretMarker")
            )
            one_shot = (
                _STRICT_ONE_SHOT
                if rules == AUTH_STRICT
                else CompiledRedactor([Rule.builtin("api_key", "log:api_key_headers")])
            )
            assert one_shot.scrub(text) == expected
            if text.startswith("{"):
                assert json.loads(out)["next"] == "safe"
            if out == text:
                assert out is text

    def test_repeated_empty_pairs_preserve_clean_fields_and_wrapper_boundaries(self) -> None:
        for text, rules, expected in [
            (
                'Authorization: Bearer tok&""&""&status=200',
                AUTH_STRICT,
                "Authorization: Bearer ***&status=200",
            ),
            (
                'Authorization: Bearer tok&""&""& status=200',
                AUTH_STRICT,
                "Authorization: Bearer ***& status=200",
            ),
            (
                'Authorization: CustomScheme tok&""&""&status=200',
                AUTH_STRICT,
                "Authorization: ***&status=200",
            ),
            (
                'x-api-key: tok&""&""&status=200',
                API_KEY,
                "x-api-key: ***&status=200",
            ),
            (
                '(Authorization: ) ""& status=200',
                AUTH_STRICT,
                '(Authorization: ) ""& status=200',
            ),
            (
                '(Authorization: ) ""&""&',
                AUTH_STRICT,
                '(Authorization: ) ""&""&',
            ),
            (
                '(Authorization: ) ""&""& status=200',
                AUTH_STRICT,
                '(Authorization: ***',
            ),
        ]:
            _assert_anchor_fixed_point(text, rules, expected)

        for shape in ("raw", "repr", "repr_solo", "raw_array", "nested"):
            for header, rules in (
                ("Authorization: ", AUTH_STRICT),
                ("Authorization: Bearer ", AUTH_STRICT),
                ("Authorization: CustomScheme ", AUTH_STRICT),
                ("x-api-key: ", API_KEY),
            ):
                for separator in ("&", "; ", ")"):
                    payload = f'{header}tok{separator}""{separator}""{separator}Zq9SecretMarker'
                    text = serialize_container(payload, shape)
                    out = assert_one_round_stable(text, rules[0])
                    assert "Zq9SecretMarker" not in out, (shape, payload, out)
                    assert_serializer_sibling(out, shape)

    def test_reclassified_wrapper_quoted_credentials_stay_clamped(self) -> None:
        for punctuation in ("&", ")", ",", ";"):
            text = (
                f'curl -H \'Authorization: "Bearer {punctuation}"Zq9SecretMarker"\' -X GET'
            )
            expected = "curl -H 'Authorization: ***' -X GET"
            _assert_anchor_fixed_point(
                text, AUTH_STRICT, expected, secrets=("Zq9SecretMarker",)
            )

        text = json.dumps(
            {
                "hdr": 'curl -H \'Authorization: "Bearer &"Zq9SecretMarker"\' -X GET',
                "next": "safe",
            }
        )
        expected = json.dumps(
            {"hdr": "curl -H 'Authorization: ***' -X GET", "next": "safe"}
        )
        assert json.loads(text)["next"] == "safe"
        out = _assert_anchor_fixed_point(
            text, AUTH_STRICT, expected, secrets=("Zq9SecretMarker",)
        )
        assert json.loads(out)["next"] == "safe"

        for header, rules in (
            ("Bearer", AUTH_STRICT),
            ("CustomScheme", AUTH_STRICT),
        ):
            for punctuation in ("&", ")", ",", ";"):
                payload = (
                    f'curl -H "Authorization: "{header}{punctuation}'
                    '"Zq9SecretMarker"" -X GET'
                )
                text = json.dumps({"hdr": payload, "next": "safe"})
                out = assert_one_round_stable(text, rules[0])
                assert "Zq9SecretMarker" not in out, (payload, out)
                assert json.loads(out)["next"] == "safe", (payload, out)
                assert "-X GET" in json.loads(out)["hdr"], (payload, out)

    def test_unclosed_inner_quotes_stop_at_enclosing_wrappers(self) -> None:
        for text, rules, expected in [
            (
                "curl -H 'Authorization: \"Zq9Mark9' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization: \"***' -X GET",
            ),
            (
                'curl -H "Authorization: \'Zq9Mark9" -X GET',
                AUTH_STRICT,
                'curl -H "Authorization: \'***" -X GET',
            ),
            (
                "curl -H 'Authorization: Bearer \"Zq9Mark9' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization: Bearer ***' -X GET",
            ),
            (
                "curl -H 'x-api-key: \"Zq9Mark9' -X GET",
                API_KEY,
                "curl -H 'x-api-key: \"***' -X GET",
            ),
            (
                "curl -H 'Authorization: Bearer \"Zq9Mark9' -X GET",
                AUTH_EXTENDED,
                "curl -H 'Authorization: Bearer ***' -X GET",
            ),
            (
                'curl -H "Authorization: "Bearer &\'Zq9Mark9" -X GET',
                AUTH_STRICT,
                'curl -H "Authorization: "Bearer ***" -X GET',
            ),
            (
                "curl -H 'Authorization: \"Bearer &Zq9Mark9' -X GET",
                AUTH_STRICT,
                "curl -H 'Authorization: \"Bearer ***' -X GET",
            ),
        ]:
            _assert_anchor_fixed_point(text, rules, expected, secrets=("Zq9Mark9",))

        payload = "curl -H 'Authorization: \"Zq9Mark9' -X GET"
        text = json.dumps({"hdr": payload, "next": "safe"})
        expected = json.dumps(
            {"hdr": "curl -H 'Authorization: \"***' -X GET", "next": "safe"}
        )
        out = _assert_anchor_fixed_point(
            text, AUTH_STRICT, expected, secrets=("Zq9Mark9",)
        )
        assert json.loads(out)["next"] == "safe"

        for payload, masked in (
            ("curl -H 'Authorization: \"Zq9Mark9' -X GET", "curl -H 'Authorization: ***' -X GET"),
            ('curl -H "Authorization: \'Zq9Mark9" -X GET', 'curl -H "Authorization: \'***" -X GET'),
        ):
            text = json.dumps({"hdr": payload, "next": "safe"})
            expected = json.dumps({"hdr": masked, "next": "safe"})
            for _ in range(3):
                text = json.dumps(text)
                expected = json.dumps(expected)
                out = _assert_anchor_fixed_point(
                    text, AUTH_STRICT, expected, secrets=("Zq9Mark9",)
                )
            for _ in range(4):
                out = json.loads(out)
            assert out["next"] == "safe"

    def test_nested_escaped_and_plain_wrappers_mask_quote_led_and_nested_header_values(
        self,
    ) -> None:
        # Nested JSON-in-JSON record carrying a quote-led curl Authorization
        # header: the enclosing-wrapper clamp must skip the value's own opener
        # at arbitrary backslash depth instead of collapsing the span to empty.
        nested_payload = (
            r'{"payload": "{\"hdr\": \"curl -H \\\"Authorization: '
            r'\\\"Zq9SecretMarker\\\"\", \"next\": \"safe\"}"}'
        )
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(nested_payload, rules)
            assert "Zq9SecretMarker" not in out, (rules, out)
            parsed_outer = json.loads(out)
            assert json.loads(parsed_outer["payload"])["next"] == "safe", (rules, out)
            assert scrub_log_text(out, rules) == out, (rules, out)

        # Repeated JSON serialization depths 1..3 for quote-led curl headers
        # (opaque and known-scheme) must mask the marker while keeping outer
        # JSON valid and siblings intact.
        for raw in (
            'curl -H "Authorization: "Zq9SecretMarker""',
            'curl -H "Authorization: Bearer "Zq9SecretMarker""',
        ):
            serialized = raw
            for depth in range(1, 4):
                serialized = json.dumps({"hdr": serialized, "next": "safe"})
                for rules in (AUTH_STRICT, LOG_RULES_ALL):
                    out = scrub_log_text(serialized, rules)
                    assert "Zq9SecretMarker" not in out, (raw, depth, rules, out)
                    parsed = json.loads(out)
                    assert parsed["next"] == "safe", (raw, depth, rules, out)
                    assert scrub_log_text(out, rules) == out, (raw, depth, rules, out)

        # Direct 3- and 5-backslash quote-led spellings across auth and API-key lanes.
        for text, rules, forbidden in (
            (
                r'\\\"Authorization: \\\"Zq9SecretMarker\\\"',
                AUTH_STRICT,
                ("Zq9SecretMarker",),
            ),
            (
                r'\\\\\"Authorization: \\\\\"Zq9SecretMarker\\\\\"',
                AUTH_STRICT,
                ("Zq9SecretMarker",),
            ),
            (
                r'\\\"Authorization: \\\"Zq9SecretMarker\\\" extra\\\"',
                AUTH_STRICT,
                ("Zq9SecretMarker", "extra"),
            ),
            (
                r'\\\"x-api-key: \\\"Zq9SecretMarker\\\"',
                API_KEY,
                ("Zq9SecretMarker",),
            ),
        ):
            out = scrub_log_text(text, rules)
            for marker in forbidden:
                assert marker not in out, (text, rules, out)
            assert scrub_log_text(out, rules) == out, (text, rules, out)

        # Plain wrapped nested-header curl shape must not truncate mid-credential.
        plain_nested = (
            'curl -H "Authorization: Authorization: Bearer , "Zq9SecretMarker" extra"'
        )
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(plain_nested, rules)
            assert "Zq9SecretMarker" not in out, (rules, out)
            assert "extra" not in out, (rules, out)
            assert out.startswith('curl -H "Authorization: '), (rules, out)
            assert out.endswith('"'), (rules, out)
            assert scrub_log_text(out, rules) == out, (rules, out)

    def test_nested_wrapper_closers_preserve_json_siblings(self) -> None:
        raw = 'curl -H "Authorization: "Zq9SecretMarker""'
        masked = 'curl -H "Authorization: ***"'
        for sibling in (
            200,
            True,
            None,
            [],
            {},
            ["safe"],
            {"safe": [1, False], "other": None},
            'safe"quoted',
            r"safe\path",
            "safe\\",
            r"unicode\u00e9",
            "line\nbreak",
        ):
            text = json.dumps({"hdr": raw, "next": sibling, "tail": "safe"})
            expected = json.dumps({"hdr": masked, "next": sibling, "tail": "safe"})
            for depth in range(1, 5):
                out = scrub_log_text(text, AUTH_STRICT)
                assert out == expected, (sibling, depth, text, out)
                assert _STRICT_ONE_SHOT.scrub(text) == expected
                assert json.loads(out)["next"] == sibling
                assert json.loads(out)["tail"] == "safe"
                assert scrub_log_text(out, AUTH_STRICT) == out
                text = json.dumps({"hdr": text, "next": sibling, "tail": "safe"})
                expected = json.dumps({"hdr": expected, "next": sibling, "tail": "safe"})

    def test_nested_wrapper_credentials_preserve_sibling_containers(self) -> None:
        first = 'curl -H "Authorization: "FirstSecretMarker""'
        second = 'curl -H "Authorization: "SecondSecretMarker""'
        masked = 'curl -H "Authorization: ***"'
        text = json.dumps({"hdr": [first, [second, 200], "tail"], "next": "safe"})
        expected = json.dumps(
            {"hdr": [masked, [masked, 200], "tail"], "next": "safe"}
        )

        for depth in range(1, 5):
            out = scrub_log_text(text, AUTH_STRICT)

            assert out == expected, (depth, text, out)
            assert _STRICT_ONE_SHOT.scrub(text) == expected
            assert scrub_log_text(out, AUTH_STRICT) == out
            text = json.dumps({"hdr": text, "next": "safe"})
            expected = json.dumps({"hdr": expected, "next": "safe"})

    def test_nested_wrapper_malformed_sibling_tail_fails_closed(self) -> None:
        raw = 'curl -H "Authorization: "Zq9SecretMarker""'
        valid = json.dumps({"hdr": raw, "next": 200})
        valid_string = json.dumps({"hdr": raw, "next": "safe"})
        malformed_string = valid_string.replace('"safe"', r'"\qextra_secret"')
        malformed_key = valid_string.replace('"next"', r'"\qextra_secret"')
        malformed_array = (
            '{"hdr":['
            + json.dumps(raw)
            + ',{"safe":1},200,extra_secret],"tail":"safe"}'
        )
        for malformed in (
            valid[:-1] + ",extra_secret}",
            valid + "extra_secret",
            valid[:-1] + '], "tail": "extra_secret"}',
            malformed_string,
            malformed_key,
            malformed_array,
        ):
            text = malformed
            for _ in range(2):
                text = json.dumps({"hdr": text, "safe": "visible"})

            out = scrub_log_text(text, AUTH_STRICT)

            assert "Zq9SecretMarker" not in out, out
            assert "extra_secret" not in out, out
            assert json.loads(out)["safe"] == "visible"
            assert _STRICT_ONE_SHOT.scrub(text) == out
            assert scrub_log_text(out, AUTH_STRICT) == out

    def test_nested_wrapper_malformed_repeated_credentials_fail_closed(self) -> None:
        first = 'curl -H "Authorization: "FirstSecretMarker""'
        second = 'curl -H "Authorization: "SecondSecretMarker""'
        text = (
            '{"hdr":['
            + json.dumps(first)
            + ',200,'
            + json.dumps(second)
            + ',{"safe":1},extra_secret],"tail":"safe"}'
        )
        for _ in range(2):
            text = json.dumps({"hdr": text, "safe": "visible"})

        out = scrub_log_text(text, AUTH_STRICT)
        compiled = _STRICT_ONE_SHOT.scrub(text)

        for scrubbed in (out, compiled):
            assert "FirstSecretMarker" not in scrubbed, scrubbed
            assert "SecondSecretMarker" not in scrubbed, scrubbed
            assert "extra_secret" not in scrubbed, scrubbed
            assert json.loads(scrubbed)["safe"] == "visible"
        assert scrub_log_text(out, AUTH_STRICT) == out
        assert scrub_log_text(compiled, AUTH_STRICT) == out

    def test_wrapped_inner_closer_shapes_mask_whole_and_stay_fixed_points(self) -> None:
        cases = (
            (
                'curl -H "Authorization: foo "Zq9Secret" extra"',
                AUTH_STRICT,
                'curl -H "Authorization: ***"',
                ("Zq9Secret", "extra"),
            ),
            (
                'curl -H "Authorization: Bearer foo "Zq9Secret" extra"',
                AUTH_STRICT,
                'curl -H "Authorization: Bearer ***"',
                ("Zq9Secret", "extra"),
            ),
            (
                'curl -H "Authorization: CustomScheme k1, "k2" extra"',
                AUTH_STRICT,
                'curl -H "Authorization: ***"',
                ("k1", "k2", "extra"),
            ),
            (
                'curl -H "Authorization: Bearer ""Zq9Secret" extra"',
                AUTH_STRICT,
                'curl -H "Authorization: Bearer ***"',
                ("Zq9Secret", "extra"),
            ),
            (
                'curl -H "Authorization: CustomScheme ""Zq9Secret" extra"',
                AUTH_STRICT,
                'curl -H "Authorization: ***"',
                ("Zq9Secret", "extra"),
            ),
            (
                'curl -H "Authorization: "x-api-key: "Zq9Secret" extra"',
                AUTH_STRICT,
                'curl -H "Authorization: ***"',
                ("Zq9Secret", "extra"),
            ),
            (
                'curl -H "Authorization: "Authorization: "Zq9Secret" extra"',
                AUTH_STRICT,
                'curl -H "Authorization: "Authorization: ***"',
                ("Zq9Secret", "extra"),
            ),
            (
                'curl -H "x-api-key: foo "Zq9Secret" extra"',
                API_KEY,
                'curl -H "x-api-key: ***"',
                ("Zq9Secret", "extra"),
            ),
            (
                r'\"Authorization: CustomScheme k1, \"k2\" Zq9Secret\"',
                AUTH_STRICT,
                r'\"Authorization: ***\"',
                ("k1", "k2", "Zq9Secret"),
            ),
            (
                r'\\\"Authorization: \\\"Zq9SecretMarker\\\" extra\\\"',
                AUTH_STRICT,
                r'\\\"Authorization: ***\\\"',
                ("Zq9SecretMarker", "extra"),
            ),
        )
        for text, rules, expected, secrets in cases:
            out = scrub_log_text(text, rules)
            assert out == expected, (text, rules, out)
            for secret in secrets:
                assert secret not in out, (text, rules, secret, out)
            assert scrub_log_text(out, rules) == out, (text, rules, out)
            redactor = (
                _STRICT_ONE_SHOT
                if rules == AUTH_STRICT
                else CompiledRedactor(
                    [Rule.builtin("api_key", "log:api_key_headers")]
                )
            )
            assert redactor.scrub(text) == expected, (text, rules)

    def test_quoted_lists_mask_across_serializer_depths(self) -> None:
        cases = (
            (API_KEY, 'x-api-key: "KEY_ONE", "KEY_TWO"', "x-api-key: ***"),
            (API_KEY, 'x-api-key: k1, "KEY_TWO"', "x-api-key: ***"),
            (API_KEY, r'x-api-key: "KEY_\"ONE", "KEY_TWO"', "x-api-key: ***"),
            (API_KEY, r'x-api-key: "KEY_ONE\\", "KEY_TWO"', "x-api-key: ***"),
            (API_KEY, r'x-api-key: k1, "KEY_\"TWO"', "x-api-key: ***"),
            # A same-quote JSON wrapper owns the whole quoted list, including
            # any marker-shaped elements, rather than reclassifying the inner
            # quotes as value-derived list frames.
            (API_KEY, 'x-api-key: "***", "KEY_TWO"', "x-api-key: ***"),
            (
                AUTH_STRICT,
                'Authorization: "KEY_ONE", "KEY_TWO"',
                "Authorization: ***",
            ),
            (
                AUTH_STRICT,
                'Authorization: CustomScheme k1, "KEY_TWO"',
                "Authorization: ***",
            ),
        )
        for rules, payload, expected_payload in cases:
            for shape in ("raw", "repr", "repr_solo", "raw_array", "nested"):
                text = serialize_container(payload, shape)
                shaped_expected = expected_payload
                if (
                    payload == 'x-api-key: "***", "KEY_TWO"'
                    and shape in ("raw", "raw_array")
                ):
                    shaped_expected = 'x-api-key: "***", ***'
                expected = serialize_container(shaped_expected, shape)
                out = _assert_anchor_fixed_point(
                    text,
                    rules,
                    expected,
                    secrets=("KEY_ONE", "KEY_TWO"),
                )
                assert_serializer_sibling(out, shape)

    def test_unknown_scheme_quoted_comma_list_fails_closed_over_trailing_credentials(
        self,
    ) -> None:
        cases = (
            (
                'Authorization: CustomScheme k1, "k2" extra_secret',
                "Authorization: ***",
                ("k1", "k2", "extra_secret"),
            ),
            (
                'authorization=CustomScheme k1, "k2" extra_secret&status=500',
                "authorization=***&status=500",
                ("k1", "k2", "extra_secret"),
            ),
            (
                r'{"d": "Authorization: CustomScheme k1, \"k2\" extra_secret"}',
                '{"d": "Authorization: ***"}',
                ("k1", "k2", "extra_secret"),
            ),
            (
                'Authorization: CustomScheme k1, "value"&status=200',
                "Authorization: ***&status=200",
                ("k1", "value"),
            ),
            (
                'Authorization: CustomScheme k1, "" Zq9Secret',
                "Authorization: ***",
                ("k1", "Zq9Secret"),
            ),
            (
                'Authorization: CustomScheme k1, "value"',
                "Authorization: ***",
                ("k1",),
            ),
        )
        for text, expected, secrets in cases:
            for rules in (AUTH_STRICT, LOG_RULES_ALL):
                out = scrub_log_text(text, rules)
                assert out == expected, (text, rules, out)
                for secret in secrets:
                    assert secret not in out, (text, rules, secret, out)
                assert scrub_log_text(out, rules) == out, (text, rules, out)

        escaped_wrapper = r'\"Authorization: CustomScheme k1, \"k2\" extra_secret\"'
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(escaped_wrapper, rules)
            for secret in ("k1", "k2", "extra_secret"):
                assert secret not in out, (escaped_wrapper, rules, secret, out)
            assert scrub_log_text(out, rules) == out, (escaped_wrapper, rules, out)

    def test_unknown_scheme_quoted_list_elements_mask_embedded_punctuation(self) -> None:
        cases = (
            (
                'Authorization: CustomScheme k1, "k2,still" extra_secret',
                "Authorization: ***",
                ("k1", "k2,still", "extra_secret"),
            ),
            (
                'Authorization: CustomScheme k1, "k2;still" extra_secret',
                "Authorization: ***",
                ("k1", "k2;still", "extra_secret"),
            ),
            (
                'Authorization: CustomScheme k1, "k2 status=200" extra_secret',
                "Authorization: ***",
                ("k1", "k2 status=200", "extra_secret"),
            ),
            (
                'authorization=CustomScheme k1, "k2&extra_secret"&status=500',
                "authorization=***&status=500",
                ("k1", "k2&extra_secret"),
            ),
            (
                r'Authorization: CustomScheme k1, \"k2,still\" extra_secret',
                "Authorization: ***",
                ("k1", "k2,still", "extra_secret"),
            ),
            (
                r'Authorization: CustomScheme k1, "k2\",still" extra_secret',
                "Authorization: ***",
                ("k1", 'k2\",still', "extra_secret"),
            ),
            (
                r'Authorization: CustomScheme k1, "k2\nstill" extra_secret',
                "Authorization: ***",
                ("k1", r"k2\nstill", "extra_secret"),
            ),
            (
                r'Authorization: CustomScheme k1, "k2\rstill" extra_secret',
                "Authorization: ***",
                ("k1", r"k2\rstill", "extra_secret"),
            ),
            (
                r'authorization=CustomScheme k1, "k2\nstill" extra_secret&status=500',
                "authorization=***&status=500",
                ("k1", r"k2\nstill", "extra_secret"),
            ),
        )
        for text, expected, secrets in cases:
            for rules in (AUTH_STRICT, LOG_RULES_ALL):
                out = scrub_log_text(text, rules)
                assert out == expected, (text, rules, out)
                for secret in secrets:
                    assert secret not in out, (text, rules, secret, out)
                assert scrub_log_text(out, rules) == out

        for shape in ("raw", "repr", "repr_solo", "raw_array", "nested"):
            text = serialize_container(
                'Authorization: CustomScheme k1, "k2,still" extra_secret', shape
            )
            expected = serialize_container("Authorization: ***", shape)
            out = scrub_log_text(text, AUTH_STRICT)
            assert out == expected, (shape, text, out)
            assert _STRICT_ONE_SHOT.scrub(text) == expected
            assert scrub_log_text(out, AUTH_STRICT) == out

    def test_api_key_quoted_list_elements_mask_literal_newline_escapes(self) -> None:
        cases = (
            (
                r'x-api-key: k1, "k2\nstill" extra_secret',
                "x-api-key: ***",
            ),
            (
                r'x-api-key=CustomScheme k1, "k2\rstill" extra_secret&status=500',
                "x-api-key=***&status=500",
            ),
            (
                r'x-api-key: k1, "k2\tAuthorization: still" extra_secret',
                "x-api-key: ***",
            ),
        )
        for text, expected in cases:
            for rules in (API_KEY, LOG_RULES_ALL):
                out = scrub_log_text(text, rules)
                assert out == expected, (text, rules, out)
                assert "extra_secret" not in out, (text, rules, out)
                assert scrub_log_text(out, rules) == out

    def test_following_quoted_value_angle_closer_preserves_clean_structural_tail(
        self,
    ) -> None:
        text = 'Authorization: Bearer tok; , ;, "k":"v"> status=200'
        expected = 'Authorization: Bearer ***; , ;, "k":"v"> status=200'

        _assert_anchor_fixed_point(text, AUTH_STRICT, expected)

    def test_deep_following_quoted_key_tail_chains_do_not_overflow_stack(
        self,
    ) -> None:
        # Execute in disposable child processes so stack exhaustion fails as a
        # clean assertion error instead of terminating the pytest runner.
        cases = (
            (
                "default_semicolon_quoted_key",
                "Authorization: Bearer tok; " + '";"k":"v", ' * 6000,
                None,
                "Authorization: Bearer ***",
            ),
            (
                "strict_semicolon_quoted_key",
                "Authorization: tok; " + '";"k":"v", ' * 6000,
                ["auth_headers_strict"],
                "Authorization: ***",
            ),
            (
                "api_key_semicolon_quoted_key",
                "x-api-key: tok; " + '";"k":"v", ' * 6000,
                ["api_key_headers"],
                "x-api-key: ***",
            ),
            (
                "all_semicolon_quoted_key",
                "Authorization: Bearer tok; " + '";"k":"v", ' * 6000,
                "all",
                "Authorization: Bearer ***",
            ),
            (
                "default_escaped_after_comma_quoted_key",
                "Authorization: Bearer tok; " + r', ;, \"k\":\"v\"' * 6000,
                None,
                "Authorization: Bearer ***",
            ),
        )
        child_code = (
            "import json, sys, tors\n"
            "rules = json.loads(sys.argv[1])\n"
            "text = sys.stdin.read()\n"
            "out = tors.scrub_log_text(text, rules=rules)\n"
            "sys.stdout.write(out)\n"
        )
        for label, payload, rules, expected_prefix in cases:
            proc = subprocess.run(
                [sys.executable, "-c", child_code, json.dumps(rules)],
                input=payload,
                text=True,
                capture_output=True,
                timeout=30,
            )
            assert proc.returncode == 0, (
                f"{label} crashed with returncode={proc.returncode}, "
                f"stderr={proc.stderr!r}"
            )
            assert proc.stdout.startswith(expected_prefix), (label, proc.stdout[:80])
            assert "tok" not in proc.stdout, label

    def test_unknown_scheme_mid_element_and_trailing_comma_quoted_lists_fail_closed(
        self,
    ) -> None:
        cases = (
            (
                'Authorization: CustomScheme k1, x "k2" TOPSECRET',
                "Authorization: ***",
                ("k1", "k2", "TOPSECRET"),
            ),
            (
                'Authorization: CustomScheme k1, x "k2" y TOPSECRET&status=200',
                "Authorization: ***&status=200",
                ("k1", "k2", "TOPSECRET"),
            ),
            (
                r'Authorization: CustomScheme k1, \\"k2\\" TOPSECRET',
                "Authorization: ***",
                ("k1", "k2", "TOPSECRET"),
            ),
            (
                r'Authorization: CustomScheme k1, \\\\"k2\\\\" TOPSECRET',
                "Authorization: ***",
                ("k1", "k2", "TOPSECRET"),
            ),
            (
                'Authorization: CustomScheme k1, "k2", SECRET',
                "Authorization: ***",
                ("k1", "k2", "SECRET"),
            ),
            (
                'Authorization: CustomScheme k1,"k2", SECRET',
                "Authorization: ***",
                ("k1", "k2", "SECRET"),
            ),
            (
                r'Authorization: CustomScheme k1, \"k2\", SECRET',
                "Authorization: ***",
                ("k1", "k2", "SECRET"),
            ),
            (
                r'Authorization: CustomScheme k1, \"\" TOPSECRET',
                "Authorization: ***",
                ("k1", "TOPSECRET"),
            ),
            (
                'Authorization: CustomScheme k1, "k2", token=SECRET',
                "Authorization: ***",
                ("k1", "k2", "SECRET"),
            ),
            (
                'authorization=CustomScheme k1, "k2", SECRET&status=200',
                "authorization=***&status=200",
                ("k1", "k2", "SECRET"),
            ),
            (
                'authorization=CustomScheme k1, x "k2" TOPSECRET&status=200',
                "authorization=***&status=200",
                ("k1", "k2", "TOPSECRET"),
            ),
            (
                'Authorization: CustomScheme k1, x "k2" status=200',
                "Authorization: *** status=200",
                ("k1", "k2"),
            ),
            (
                'Authorization: CustomScheme k1, x "k2"&status=200',
                "Authorization: ***&status=200",
                ("k1", "k2"),
            ),
            (
                'Authorization: CustomScheme k1, x "k2"',
                "Authorization: ***",
                ("k1", "k2"),
            ),
            (
                'Authorization: CustomScheme k1, "value"',
                "Authorization: ***",
                ("k1",),
            ),
            (
                r'Authorization: CustomScheme k1, \"value\"',
                "Authorization: ***",
                ("k1",),
            ),
            (
                'Authorization: CustomScheme k1, "next": "safe"}',
                'Authorization: ***, "next": "safe"}',
                ("k1",),
            ),
            (
                'Authorization: "KEY_ONE", "KEY_TWO"',
                "Authorization: ***",
                ("KEY_ONE", "KEY_TWO"),
            ),
            (
                'Authorization: k1, "k2"',
                "Authorization: ***",
                ("k1", "k2"),
            ),
            (
                'Authorization: CustomScheme k1, "k2"',
                "Authorization: ***",
                ("k1", "k2"),
            ),
            (
                'Authorization: CustomScheme "k1", "k2"',
                "Authorization: ***",
                ("k1", "k2"),
            ),
            (
                'Authorization: CustomScheme k1, "a status=SECRET"',
                "Authorization: ***",
                ("k1", "SECRET"),
            ),
            (
                'Authorization: CustomScheme k1, " status=SECRET',
                "Authorization: ***",
                ("k1", "SECRET"),
            ),
            (
                'authorization="KEY_ONE", "KEY_TWO"',
                "authorization=***",
                ("KEY_ONE", "KEY_TWO"),
            ),
            (
                'authorization=CustomScheme k1, "&SECRET"',
                "authorization=***",
                ("k1", "&SECRET"),
            ),
        )
        for text, expected, secrets in cases:
            for rules in (AUTH_STRICT, LOG_RULES_ALL):
                out = _assert_anchor_fixed_point(
                    text, rules, expected, secrets=secrets
                )
                assert out == expected
            assert _STRICT_ONE_SHOT.scrub(text) == expected

        for name in ("proxy-authorization", "proxy_authorization", "authorization"):
            for delimiter, expected in (
                (": ", f"{name}: ***"),
                ("=", f"{name}=***"),
            ):
                for payload in (
                    '"KEY_ONE", "KEY_TWO"',
                    'k1, "KEY_TWO"',
                    'CustomScheme k1, "KEY_TWO"',
                ):
                    text = f"{name}{delimiter}{payload}"
                    for rules in (AUTH_STRICT, LOG_RULES_ALL):
                        _assert_anchor_fixed_point(text, rules, expected)
                    assert _STRICT_ONE_SHOT.scrub(text) == expected

        wrapped_payloads = (
            (
                'Authorization: CustomScheme k1, x "k2" TOPSECRET',
                "Authorization: ***",
                ("k1", "k2", "TOPSECRET"),
            ),
            (
                'Authorization: CustomScheme k1, "k2", SECRET',
                "Authorization: ***",
                ("k1", "k2", "SECRET"),
            ),
            (
                r'Authorization: CustomScheme k1, \\"k2\\" TOPSECRET',
                "Authorization: ***",
                ("k1", "k2", "TOPSECRET"),
            ),
        )
        for payload, expected_payload, secrets in wrapped_payloads:
            for shape in ("raw", "repr", "repr_solo", "raw_array", "nested"):
                text = serialize_container(payload, shape)
                expected = serialize_container(expected_payload, shape)
                out = scrub_log_text(text, AUTH_STRICT)
                assert out == expected, (shape, text, out)
                for secret in secrets:
                    assert secret not in out, (shape, secret, out)
                assert _STRICT_ONE_SHOT.scrub(text) == expected
                assert scrub_log_text(out, AUTH_STRICT) == out
                assert_serializer_sibling(out, shape)

        allowlisted = CompiledRedactor(
            [
                Rule.builtin(
                    "auth",
                    "log:auth_headers_strict",
                    allow_prefixes=["CustomScheme public-"],
                )
            ]
        )
        for text in (
            r'Authorization: CustomScheme public-a, \"SECRET\" extra',
            'Authorization: CustomScheme public-a, "SECRET" extra',
            'Authorization: CustomScheme public-a, "SECRET", tail',
        ):
            out = allowlisted.scrub(text)
            assert "SECRET" not in out, (text, out)
            assert out.startswith("Authorization: CustomScheme public-a, ***"), (
                text,
                out,
            )
            assert allowlisted.scrub(out) == out

    def test_glued_quoted_headers_are_stack_safe_on_a_small_thread_stack(self) -> None:
        child = (
            "import json, sys, threading, tors\n"
            "spec = json.loads(sys.argv[1])\n"
            "text = spec['unit'] * spec['n']\n"
            "threading.stack_size(1 << 20)\n"
            "result = {}\n"
            "def work():\n"
            "    try:\n"
            "        if spec['compiled']:\n"
            "            r = tors.CompiledRedactor([tors.Rule.builtin('s', spec['rule'])])\n"
            "            result['out'] = r.scrub(text)\n"
            "        else:\n"
            "            result['out'] = tors.scrub_log_text(text, spec['rules'])\n"
            "    except BaseException as exc:\n"
            "        result['exc'] = f'{type(exc).__name__}: {exc}'\n"
            "thread = threading.Thread(target=work)\n"
            "thread.start()\n"
            "thread.join()\n"
            "assert result.get('out') == spec['expected'], result\n"
        )
        cases = (
            {
                "label": "strict_empty_quotes",
                "unit": 'Authorization: ""',
                "n": 1_000,
                "compiled": False,
                "rules": ["auth_headers_strict"],
                "expected": "Authorization: ***",
            },
            {
                "label": "all_empty_quotes",
                "unit": 'Authorization: ""',
                "n": 1_000,
                "compiled": False,
                "rules": list(LOG_RULES_ALL),
                "expected": "Authorization: ***",
            },
            {
                "label": "compiled_empty_quotes",
                "unit": 'Authorization: ""',
                "n": 1_000,
                "compiled": True,
                "rule": "log:auth_headers_strict",
                "expected": "Authorization: ***",
            },
            {
                "label": "escaped_empty_quotes",
                "unit": r'Authorization: \"\"',
                "n": 1_000,
                "compiled": False,
                "rules": ["auth_headers_strict"],
                "expected": "Authorization: ***",
            },
            {
                "label": "api_key_empty_quotes",
                "unit": 'x-api-key: ""',
                "n": 1_000,
                "compiled": False,
                "rules": ["api_key_headers"],
                "expected": "x-api-key: ***",
            },
            {
                "label": "strict_nonempty_quotes",
                "unit": 'Authorization: "x"',
                "n": 1_000,
                "compiled": False,
                "rules": ["auth_headers_strict"],
                "expected": 'Authorization: "***"Authorization: ***"',
            },
        )
        for spec in cases:
            proc = subprocess.run(
                [sys.executable, "-c", child, json.dumps(spec)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert proc.returncode == 0, (
                f"{spec['label']} overflowed or failed: "
                f"rc={proc.returncode} stderr={proc.stderr[-300:]!r}"
            )

    @pytest.mark.timing
    def test_glued_quoted_headers_scale_linearly(self) -> None:
        cases = (
            ("strict_empty_quotes", 'Authorization: ""', AUTH_STRICT, "Authorization: ***"),
            ("escaped_empty_quotes", r'Authorization: \"\"', AUTH_STRICT, "Authorization: ***"),
            ("api_key_empty_quotes", 'x-api-key: ""', API_KEY, "x-api-key: ***"),
            (
                "strict_nonempty_quotes",
                'Authorization: "x"',
                AUTH_STRICT,
                'Authorization: "***"Authorization: ***"',
            ),
        )
        for label, unit, rules, expected in cases:
            small_text = unit * 2_000
            large_text = unit * 8_000
            assert scrub_log_text(small_text, rules) == expected, label
            assert scrub_log_text(large_text, rules) == expected, label
            small_ms, large_ms = min_thread_cpu_pair_ms(
                lambda text=small_text, r=rules: scrub_log_text(text, r),
                lambda text=large_text, r=rules: scrub_log_text(text, r),
            )
            ratio = large_ms / small_ms
            assert ratio <= 9.0, (
                f"{label} grew {ratio:.2f}x CPU on 4x input "
                f"({small_ms:.3f} ms -> {large_ms:.3f} ms; quadratic is ~16x)"
            )

    @pytest.mark.parametrize(
        ("text", "selection", "anchor", "forbidden", "expected"),
        [
            (
                "Authorization: , &mac=TOPSECRET123",
                "log:all",
                "Authorization: ",
                ("TOPSECRET123",),
                "Authorization: ***",
            ),
            (
                "Authorization: ; &mac=TOPSECRET123",
                "auth_headers_strict",
                "Authorization: ",
                ("TOPSECRET123",),
                "Authorization: ***",
            ),
            (
                "Authorization: ; TOPSECRET123",
                "auth_headers_strict",
                "Authorization: ",
                ("TOPSECRET123",),
                "Authorization: ***",
            ),
            (
                "Authorization: ; TOPSECRET123",
                "log:all",
                "Authorization: ",
                ("TOPSECRET123",),
                "Authorization: ***",
            ),
            (
                "authorization=; TOPSECRET123",
                "auth_headers_strict",
                "authorization=",
                ("TOPSECRET123",),
                "authorization=***",
            ),
            (
                "authorization=; TOPSECRET123",
                "log:all",
                "authorization=",
                ("TOPSECRET123",),
                "authorization=***",
            ),
            (
                "x-api-key: , &mac=TOPSECRET123",
                "api_key_headers",
                "x-api-key: ",
                ("TOPSECRET123",),
                "x-api-key: ***",
            ),
            (
                "Authorization: ) mac=TOPSECRET123",
                "auth_headers_strict",
                "Authorization: ",
                ("TOPSECRET123",),
                "Authorization: ***",
            ),
            (
                "[2026-12-18] Proxy-Authorization: ] mac=TOPSECRET123",
                "auth_headers_strict",
                "[2026-12-18] Proxy-Authorization: ",
                ("TOPSECRET123",),
                "[2026-12-18] Proxy-Authorization: ***",
            ),
            (
                '[{"note": "["} Authorization: ] mac=TOPSECRET123',
                "log:all",
                '[{"note": "["} Authorization: ',
                ("TOPSECRET123",),
                "[{\"note\": \"[\"} Authorization: ***",
            ),
            (
                '{"msg": "error=\\"expected [\\" Proxy-Authorization: ] mac=TOPSECRET123"}',
                "auth_headers_strict",
                "Proxy-Authorization: ",
                ("TOPSECRET123",),
                "{\"msg\": \"error=\\\"expected [\\\" Proxy-Authorization: ***\"}",
            ),
            (
                "path=/api/v1/[bad Proxy-Authorization: ] mac=TOPSECRET123",
                "auth_headers_strict",
                "path=/api/v1/[bad Proxy-Authorization: ",
                ("TOPSECRET123",),
                "path=/api/v1/[bad Proxy-Authorization: ***",
            ),
            (
                "if a < b, Proxy-Authorization: > mac=TOPSECRET123",
                "auth_headers_strict",
                "if a < b, Proxy-Authorization: ",
                ("TOPSECRET123",),
                "if a < b, Proxy-Authorization: ***",
            ),
            (
                "log=[(ok); Proxy-Authorization: ] mac=TOPSECRET123",
                "log:all",
                "log=[(ok); Proxy-Authorization: ",
                ("TOPSECRET123",),
                "log=[(ok); Proxy-Authorization: ***",
            ),
            (
                "(Authorization: )) status=200",
                "auth_headers_strict",
                "(Authorization: ",
                ("status=200",),
                "(Authorization: ***",
            ),
            (
                '(Authorization: ) "safe" ) mac=TOPSECRET123',
                "auth_headers_strict",
                "(Authorization: ",
                ("safe", "TOPSECRET123"),
                "(Authorization: ***",
            ),
            (
                'Authorization: ) "safe" mac=TOPSECRET123',
                "auth_headers_strict",
                "Authorization: ",
                ("safe", "TOPSECRET123"),
                "Authorization: ***",
            ),
            (
                'Authorization: && "safe" mac=TOPSECRET123',
                "auth_headers_strict",
                "Authorization: ",
                ("safe", "TOPSECRET123"),
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme , "safe" mac=TOPSECRET123',
                "auth_headers_strict",
                "Authorization: ",
                ("safe", "TOPSECRET123"),
                "Authorization: ***",
            ),
            (
                r'Authorization: CustomScheme , \"safe\" mac=TOPSECRET123',
                "auth_headers_strict",
                "Authorization: ",
                ("safe", "TOPSECRET123"),
                "Authorization: ***",
            ),
            (
                "Authorization: Bearer \u00a0&mac=TOPSECRET123",
                "auth_headers_strict",
                "Authorization: Bearer ",
                ("TOPSECRET123",),
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer \u00a0, TOPSECRET123",
                "auth_headers_strict",
                "Authorization: Bearer ",
                ("TOPSECRET123",),
                "Authorization: Bearer ***",
            ),
            (
                '[(Authorization: ), "safe" ] status=200',
                "auth_headers_strict",
                "[(Authorization: ",
                ("safe",),
                "[(Authorization: ***] status=200",
            ),
            (
                "Error(failed Authorization: ) status=200",
                "auth_headers_strict",
                "Error(failed Authorization: ",
                ("status=200",),
                "Error(failed Authorization: ***",
            ),
            (
                "[(Authorization: Bearer secret), (x-api-key: )] status=200",
                "log:all",
                "[(Authorization: Bearer ",
                ("secret",),
                "[(Authorization: Bearer ***), (x-api-key: )] status=200",
            ),
            (
                "Authorization: Bearer , TOPSECRET123",
                "log:all",
                "Authorization: Bearer ",
                ("TOPSECRET123",),
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: Authorization: Bearer , sk_live_S3CRETMARK",
                "log:all",
                "x-api-key: Authorization: Bearer ",
                ("S3CRETMARK",),
                "x-api-key: Authorization: Bearer ***",
            ),
            (
                'curl -H "Authorization: ""Zq9SecretMarker"',
                "auth_headers_strict",
                'curl -H "Authorization: ',
                ("Zq9SecretMarker",),
                "curl -H \"Authorization: ***\"",
            ),
            (
                "curl -H 'Authorization: ''Zq9SecretMarker'",
                "auth_headers_strict",
                "curl -H 'Authorization: ",
                ("Zq9SecretMarker",),
                "curl -H 'Authorization: ***'",
            ),
            (
                '{"msg": "x-api-key: ""Zq9SecretMarker"}',
                "log:all",
                '{"msg": "x-api-key: ',
                ("Zq9SecretMarker",),
                "{\"msg\": \"x-api-key: ***\"}",
            ),
            (
                '{"msg": "Authorization: Bearer ""Zq9SecretMarker"}',
                "log:all",
                '{"msg": "Authorization: Bearer ',
                ("Zq9SecretMarker",),
                "{\"msg\": \"Authorization: Bearer ***\"}",
            ),
            (
                '{"msg": "Authorization: Bearer ""&mac=TOPSECRET123"}',
                "auth_headers_strict",
                '{"msg": "Authorization: Bearer ',
                ("TOPSECRET123",),
                "{\"msg\": \"Authorization: Bearer ***\"}",
            ),
            (
                'Authorization: ""&mac=TOPSECRET123',
                "auth_headers_strict",
                "Authorization: ",
                ("TOPSECRET123",),
                "Authorization: ***",
            ),
            (
                'Authorization: Bearer ""&mac=TOPSECRET123',
                "auth_headers_strict",
                "Authorization: Bearer ",
                ("TOPSECRET123",),
                "Authorization: Bearer ***",
            ),
            (
                'x-api-key: ) "" TOPSECRET123',
                "api_key_headers",
                "x-api-key: ",
                ("TOPSECRET123",),
                "x-api-key: ***",
            ),
            (
                'Authorization: Bearer ) "" TOPSECRET123',
                "auth_headers_strict",
                "Authorization: Bearer ",
                ("TOPSECRET123",),
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: ) "" mac=TOPSECRET123',
                "auth_headers_strict",
                "Authorization: ",
                ("TOPSECRET123",),
                "Authorization: ***",
            ),
            (
                'x-api-key: ) "" status=200',
                "api_key_headers",
                "x-api-key: ",
                ("status=200",),
                "x-api-key: ***",
            ),
            (
                'x-api-key: ) "" mac=TOPSECRET123',
                "api_key_headers",
                "x-api-key: ",
                ("TOPSECRET123",),
                "x-api-key: ***",
            ),
            (
                '{"msg": "Authorization: ""&mac=TOPSECRET123"}',
                "auth_headers_strict",
                '{"msg": "Authorization: ',
                ("TOPSECRET123",),
                "{\"msg\": \"Authorization: ***\"}",
            ),
            (
                "Authorization: Digest &&Zq9SecretMarker",
                "auth_headers_strict",
                "Authorization: Digest ",
                ("Zq9SecretMarker",),
                "Authorization: Digest ***",
            ),
            (
                "Authorization: Hawk &:Zq9SecretMarker",
                "auth_headers_strict",
                "Authorization: Hawk ",
                ("Zq9SecretMarker",),
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 &;Zq9SecretMarker",
                "auth_headers_strict",
                "Authorization: AWS4-HMAC-SHA256 ",
                ("Zq9SecretMarker",),
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                "Authorization: Digest ))Zq9SecretMarker",
                "auth_headers_strict",
                "Authorization: Digest ",
                ("Zq9SecretMarker",),
                "Authorization: Digest ***",
            ),
            (
                "Authorization: CustomScheme &&Zq9SecretMarker",
                "auth_headers_strict",
                "Authorization: ",
                ("Zq9SecretMarker",),
                "Authorization: ***",
            ),
            (
                "Authorization: &&Zq9SecretMarker",
                "auth_headers_strict",
                "Authorization: ",
                ("Zq9SecretMarker",),
                "Authorization: ***",
            ),
            (
                "x-api-key: &&Zq9SecretMarker",
                "api_key_headers",
                "x-api-key: ",
                ("Zq9SecretMarker",),
                "x-api-key: ***",
            ),
            (
                "x-api-key: ))Zq9SecretMarker",
                "api_key_headers",
                "x-api-key: ",
                ("Zq9SecretMarker",),
                "x-api-key: ***",
            ),
        ],
    )
    def test_punctuation_led_strict_grammar_claims_preserve_frames(
        self,
        text: str,
        selection: str,
        anchor: str,
        forbidden: tuple[str, ...],
        expected: str,
    ) -> None:
        out = assert_one_round_stable(text, selection, expected=expected)
        assert out == expected, (text, selection, expected, out)
        assert out != text, (text, selection)
        assert anchor in out, (text, selection, anchor)
        for marker in forbidden:
            assert marker not in out, (text, selection, marker, out)

    @pytest.mark.parametrize(
        ("text", "selection"),
        [
            ("[(Authorization: Bearer ), (x-api-key: )] status=200", "log:all"),
            ("Authorization: ;, status=200", "log:all"),
            ("x-api-key: ;;", "api_key_headers"),
        ],
    )
    def test_punctuation_led_strict_grammar_clean_frames_stay_unchanged(
        self, text: str, selection: str
    ) -> None:
        assert_one_round_stable(text, selection, expected=text)

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                "GET https://x?api_key=S\\trejected",
                API_KEY,
                "GET https://x?api_key=***\\trejected",
            ),
            (
                "GET https://x?api_key=S\trejected",
                API_KEY,
                "GET https://x?api_key=***\trejected",
            ),
            (
                "GET https://x?api_key=S\u00a0rejected",
                API_KEY,
                "GET https://x?api_key=***\u00a0rejected",
            ),
            (
                "GET https://x?api_key=S\\\\trejected",
                API_KEY,
                "GET https://x?api_key=***",
            ),
            (
                'GET https://x?api_key=abc"def" rejected',
                API_KEY,
                "GET https://x?api_key=*** rejected",
            ),
            (
                "GET https://x?api_key=abc)def123 rejected",
                API_KEY,
                "GET https://x?api_key=*** rejected",
            ),
            (
                "?api_key=)secret rejected",
                API_KEY,
                "?api_key=*** rejected",
            ),
            (
                "?api_key=;secret rejected",
                API_KEY,
                "?api_key=*** rejected",
            ),
            (
                "?api_key=***,secret rejected",
                API_KEY,
                "?api_key=***,*** rejected",
            ),
            (
                "?api_key=***;secret rejected",
                API_KEY,
                "?api_key=***;*** rejected",
            ),
            (
                "?api_key=***)secret rejected",
                API_KEY,
                "?api_key=***)*** rejected",
            ),
            (
                '?api_key=***"secret" rejected',
                API_KEY,
                "?api_key=*** rejected",
            ),
            (
                '?api_key="tok_secret"SECRETMARK rejected',
                API_KEY,
                "?api_key=*** rejected",
            ),
            (
                '?api_key="a&token=secret" rejected',
                LOG_RULES_ALL,
                '?api_key="***" rejected',
            ),
            (
                '{"url":"https://x?api_key=abc;password=secret", "status": 401}',
                LOG_RULES_ALL,
                '{"url":"https://x?api_key=***", "status": 401}',
            ),
            (
                "curl -H 'GET https://x?api_key=tok_secret' https://y",
                LOG_RULES_ALL,
                "curl -H 'GET https://x?api_key=***' https://y",
            ),
            (
                "?api_key=*** rejected",
                API_KEY,
                "?api_key=*** rejected",
            ),
            (
                "?api_key=*** &&Zq9SecretMarker",
                API_KEY,
                "?api_key=*** &&Zq9SecretMarker",
            ),
        ],
    )
    def test_uri_query_punctuation_and_wrapper_boundaries(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        _assert_anchor_fixed_point(
            text,
            rules,
            expected,
            secrets=("tok_secret", "SECRETMARK", "password=secret"),
        )
        if text.startswith("{"):
            assert json.loads(scrub_log_text(text, rules)) == json.loads(expected)

    def test_scheme_collapsed_correlation_status_and_colon_tails(
        self,
    ) -> None:
        strict = AUTH_STRICT
        all_rules = list(LOG_RULES_ALL)
        token = "Bearer~2cfeea2142b1"
        clean_tails = [
            " :: 401",
            " :: 401 Unauthorized",
            " :: 401, retrying",
            " :: 401; retrying",
            " :: 401 (Unauthorized)",
            ' :: 401 "Unauthorized"',
            " :: 401 :: 502",
            " :: status=401",
        ]
        malformed_tails = [
            " ::401",
            " : 401",
            " ::: 401",
            " :: 099",
            " :: 999",
            " :: 401SECRET",
            " :: 4010",
            " :: SECRETMARK42",
            ' :: "SECRETMARK42"',
            " : ) )SECRETMARK42",
            " :&&SECRETMARK42",
            " :: 401 : ) )SECRETMARK42",
            " :: 401)SECRETMARK42",
            ' :: 401"SECRETMARK42',
        ]
        for rules in (strict, all_rules):
            for tail in clean_tails:
                text = f"Authorization: {token}{tail}"
                _assert_anchor_fixed_point(text, rules, text)
            for tail in malformed_tails:
                text = f"Authorization: {token}{tail}"
                _assert_anchor_fixed_point(
                    text,
                    rules,
                    f"Authorization: {token} ***",
                    secrets=("SECRETMARK42",),
                )
            for tail in ("::401", "secret", r"\trejected"):
                text = f"Authorization: {token}{tail}"
                _assert_anchor_fixed_point(
                    text, rules, "Authorization: ***", secrets=("SECRETMARK42",)
                )
        for text, rules, expected in [
            (
                "Authorization: Bearer : ) )SECRETMARK42",
                all_rules,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer :&&SECRETMARK42",
                all_rules,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer : ]SECRETMARK42",
                all_rules,
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: : ) )SECRETMARK42",
                API_KEY,
                "x-api-key: ***",
            ),
            (
                f"Authorization: {token}",
                strict,
                f"Authorization: {token}",
            ),
            (
                "Authorization: Bearer super_secret_token_987654321 :: 401",
                strict,
                "Authorization: Bearer *** :: 401",
            ),
            (
                "Authorization: Bearer super_secret_token_987654321 :: 401",
                all_rules,
                "Authorization: Bearer *** :: 401",
            ),
        ]:
            _assert_anchor_fixed_point(
                text, rules, expected, secrets=("SECRETMARK42",)
            )

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                "Authorization: Bearer abcdef123456 ApiKey SECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456 ApiKey SECRETMARK42",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456 :: 401 ApiKey SECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 prose Token SECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "GET https://x?authorization=Bearer abcdef123456 prose Bearer SECRETMARK42",
                AUTH_STRICT,
                "GET https://x?authorization=Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456 Bearer SECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456 Token SECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456 Basic SECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
        ],
        ids=[
            "bare-nested-apikey-strict",
            "bare-nested-apikey-all",
            "status-nested-apikey-strict",
            "correlation-prose-token-strict",
            "query-prose-bearer-strict",
            "bare-nested-bearer-strict",
            "bare-nested-token-strict",
            "bare-nested-basic-strict",
        ],
    )
    def test_nested_known_scheme_after_whitespace_and_status_tails_fails_closed(
        self, text: str, rules: collections.abc.Sequence[str], expected: str
    ) -> None:
        _assert_anchor_fixed_point(text, rules, expected, secrets=("SECRETMARK42",))

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                'Authorization: Bearer abcdef123456 :: 401 "ApiKey SECRETMARK42"',
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer abcdef123456 :: 401 "ApiKey SECRETMARK42"',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer~2cfeea2142b1 :: 401, "ApiKey SECRETMARK42"',
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                'Authorization: Bearer~2cfeea2142b1 :: 401, "ApiKey SECRETMARK42"',
                LOG_RULES_ALL,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
        ],
        ids=[
            "bare-status-quoted-apikey-strict",
            "bare-status-quoted-apikey-all",
            "correlation-status-quoted-apikey-strict",
            "correlation-status-quoted-apikey-all",
        ],
    )
    def test_quoted_credential_after_http_status_fails_closed(
        self, text: str, rules: collections.abc.Sequence[str], expected: str
    ) -> None:
        _assert_anchor_fixed_point(text, rules, expected, secrets=("SECRETMARK42",))

    def test_redacted_scheme_quote_after_http_status_stays_a_clean_diagnostic(
        self,
    ) -> None:
        text = 'Authorization: Bearer abcdef123456 :: 401 "Bearer ***"'
        expected = 'Authorization: Bearer *** :: 401 "Bearer ***"'

        _assert_anchor_fixed_point(text, AUTH_STRICT, expected)

    def test_nested_object_array_element_with_sibling_survives_depth_two_serialization(
        self,
    ) -> None:
        inner = json.dumps(
            [{"hdr": "Authorization: Bearer tokSecretMarker", "x": 1}],
            separators=(",", ":"),
        )
        depth1 = json.dumps({"p": inner}, separators=(",", ":"))
        depth2 = json.dumps({"outer": depth1}, separators=(",", ":"))
        expected_inner = json.dumps(
            [{"hdr": "Authorization: Bearer ***", "x": 1}],
            separators=(",", ":"),
        )
        expected = json.dumps(
            {"outer": json.dumps({"p": expected_inner}, separators=(",", ":"))},
            separators=(",", ":"),
        )

        out = scrub_log_text(depth2, AUTH_STRICT)

        assert out == expected
        assert "tokSecretMarker" not in out
        assert json.loads(json.loads(json.loads(out)["outer"])["p"]) == [
            {"hdr": "Authorization: Bearer ***", "x": 1}
        ]
        assert scrub_log_text(out, AUTH_STRICT) == out

    @pytest.mark.parametrize(
        "text",
        [
            r'{"hdr":["curl -H \"Authorization: \"Bearer tokSecretMarker1\"\""],"next":"safe"}',
            r'{"hdr":["x Authorization: Bearer \"tokSecretMarker1\"\""],"next":"safe"}',
            r'{"hdr":["x Authorization: Bearer \"tokSecretMarker1\""],"next":"safe"}',
        ],
        ids=[
            "shell-wrapper-reclassified-escaped-quotes",
            "bare-header-escaped-double-close",
            "bare-header-escaped-single-close",
        ],
    )
    def test_single_element_array_escaped_shell_wrapper_preserves_json_sibling(
        self, text: str
    ) -> None:
        out = scrub_log_text(text, AUTH_STRICT)

        parsed = json.loads(out)
        assert parsed["next"] == "safe"
        assert "tokSecretMarker1" not in out
        assert scrub_log_text(out, AUTH_STRICT) == out

    def test_escaped_shell_wrapper_preserves_trailing_wrapper_content(self) -> None:
        text = (
            r'{"hdr":["curl -H \"Authorization: \"Bearer tokSecretMarker1\"\" '
            r'https://x"],"next":"safe"}'
        )
        expected = (
            r'{"hdr":["curl -H \"Authorization: \"Bearer ***\" '
            r'https://x"],"next":"safe"}'
        )

        out = scrub_log_text(text, AUTH_STRICT)

        assert out == expected
        assert "tokSecretMarker1" not in out
        assert json.loads(out)["next"] == "safe"
        assert scrub_log_text(out, AUTH_STRICT) == out

    @pytest.mark.parametrize(
        "text",
        [
            r'{"hdr":["x Authorization: Bearer \"tokSecretMarker1\"\""],"next":"safe" SECRETMARK}',
            r'{"hdr":["x Authorization: Bearer \"tokSecretMarker1\"\""]SECRETMARK}',
        ],
        ids=["malformed-record-tail", "glued-container-tail"],
    )
    def test_escaped_shell_wrapper_rejects_credential_after_close(self, text: str) -> None:
        out = scrub_log_text(text, AUTH_STRICT)

        assert "tokSecretMarker1" not in out
        assert "SECRETMARK" not in out
        assert scrub_log_text(out, AUTH_STRICT) == out

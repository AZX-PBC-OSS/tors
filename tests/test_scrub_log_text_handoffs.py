"""Active-owner anchor handoff and representation-container scrubbing tests."""

from __future__ import annotations

import ast
import json

import pytest
from scrub_container_helpers import assert_serializer_sibling, serialize_container

import reference
from reference import reference_scrub_log_text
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
COOKIE = ["cookie_headers"]
OAUTH = ["oauth_tokens"]


class TestReprEscapedContainers:
    @staticmethod
    def _serialize(value: str, shape: str, key: str = "hdr") -> str:
        return serialize_container(value, shape, key)

    @staticmethod
    def _assert_shape_sibling(masked: str, shape: str, key: str = "hdr") -> None:
        assert_serializer_sibling(masked, shape, key)

    @pytest.mark.parametrize("shape", ["raw", "repr", "repr_solo", "raw_array"])
    @pytest.mark.parametrize(
        ("key", "value", "expected_value"),
        [
            (
                "hdr",
                'Authorization: CustomScheme token="raw-secret"',
                "Authorization: ***",
            ),
            (
                "hdr",
                'Authorization: CustomScheme token="raw-secret',
                "Authorization: ***",
            ),
            (
                "hdr",
                'Proxy-Authorization: CustomScheme token="raw-secret"',
                "Proxy-Authorization: ***",
            ),
            (
                "hdr",
                'proxy_authorization: CustomScheme token="raw-secret"',
                "proxy_authorization: ***",
            ),
            (
                "hdr",
                'Authorization: Bearer token="raw-secret"',
                "Authorization: Bearer ***",
            ),
            (
                "hdr",
                'Authorization: CustomScheme "h\\u00e9llo secret"',
                "Authorization: ***",
            ),
            (
                "hdr",
                'Authorization: CustomScheme "\\',
                "Authorization: ***",
            ),
            (
                "hdr",
                'Authorization: CustomScheme token="a"b" secret2',
                "Authorization: ***",
            ),
            (
                "hdr",
                'Authorization: CustomScheme (token="a") secret2',
                "Authorization: ***",
            ),
            (
                "hdr",
                'Authorization: CustomScheme {token="a"} secret2',
                "Authorization: ***",
            ),
            (
                "hdr",
                'Authorization: CustomScheme token="a"&secret2="val"',
                "Authorization: ***",
            ),
            (
                "hdr",
                'Authorization: Digest username="alice", response="raw-secret"',
                "Authorization: Digest ***",
            ),
            (
                "hdr",
                'Authorization: CustomScheme token="a\\"b", c="raw-secret"',
                "Authorization: ***",
            ),
            (
                "hdr",
                'Authorization: CustomScheme token=""',
                "Authorization: ***",
            ),
            ("hdr", 'x-api-key: token="raw-secret"', "x-api-key: ***"),
            ("hdr", 'Cookie: sid="raw-secret"', "Cookie: ***"),
            (
                "hdr",
                'Cookie: sid="raw-secret"; HttpOnly; auth="secret2"',
                "Cookie: ***",
            ),
            (
                "msg",
                'hdr Cookie: sid="a", b="raw-secret"',
                "hdr Cookie: ***",
            ),
            ("hdr", 'access_token="raw-secret"', "access_token=***"),
            ("access_token", '"raw-secret"', "***"),
            (
                "msg",
                'failed Authorization: CustomScheme token="raw-secret"',
                "failed Authorization: ***",
            ),
            (
                "msg",
                'failed Authorization: Digest username="alice", response="raw-secret"',
                "failed Authorization: Digest ***",
            ),
            (
                "msg",
                'failed Authorization: Bearer "raw-secret"',
                "failed Authorization: Bearer ***",
            ),
        ],
    )
    def test_repr_escaped_containers_preserve_frames_and_siblings(
        self, shape: str, key: str, value: str, expected_value: str
    ) -> None:
        text = self._serialize(value, shape, key)
        expected = self._serialize(expected_value, shape, key)
        masked = scrub_log_text(text, LOG_RULES_ALL)
        if shape in ("raw", "raw_array") and value == 'access_token="raw-secret"':
            expected = self._serialize('access_token="***"', shape, key)
        assert masked == expected, (shape, text)
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        for marker in ("raw-secret", "secret2"):
            assert marker not in masked
        assert scrub_log_text(masked, LOG_RULES_ALL) == masked
        self._assert_shape_sibling(masked, shape, key)


    @pytest.mark.parametrize("shape", ["repr", "repr_solo"])
    @pytest.mark.parametrize(
        "value",
        [
            'failed Authorization: CustomScheme token="raw-secret',
            'failed Authorization: CustomScheme token="a\\',
        ],
    )
    def test_unclosed_bare_frame_repr_values_preserve_the_outer_sibling(
        self, shape: str, value: str
    ) -> None:
        # Single-escape raw frames keep their malformed fail-closed contract;
        # these vectors exercise the distinct double-escaped repr frame.
        text = self._serialize(value, shape, "msg")
        expected = self._serialize("failed Authorization: ***", shape, "msg")

        masked = scrub_log_text(text, LOG_RULES_ALL)

        assert masked == expected
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        assert "raw-secret" not in masked
        assert scrub_log_text(masked, LOG_RULES_ALL) == masked
        self._assert_shape_sibling(masked, shape, "msg")

    @pytest.mark.parametrize("shape", ["raw", "raw_array"])
    @pytest.mark.parametrize(
        ("value", "expected_value"),
        [
            (
                'access_token="a", "sibling": "safe", "c": "raw-secret"',
                'access_token="***"',
            ),
            (
                'access_token="a", "key": "bad\\qraw-secret"',
                'access_token="***"',
            ),
            (
                'access_token="a", "key": "bad\x01raw-secret"',
                'access_token="***"',
            ),
            ('access_token="a", "key": raw-secret', 'access_token="***'),
            ('access_token="a" raw-secret', 'access_token="***'),
            ('access_token="a"}raw-secret', 'access_token="***'),
            ('access_token="a"]raw-secret', 'access_token="***'),
            ('access_token="a")raw-secret', 'access_token="***'),
            (
                'access_token="a", status=200, c="raw-secret"',
                'access_token="***"',
            ),
            (
                'access_token="a", true, SECRET2',
                'access_token="***',
            ),
            (
                'access_token="a", true, 3, SECRET2',
                'access_token="***',
            ),
            (
                'access_token="a", true, status=200, c="raw-secret"',
                'access_token="***"',
            ),
            (
                'access_token="a", true, status=200 raw-secret',
                'access_token="***',
            ),
            (
                'access_token="a", true&c="raw-secret"',
                'access_token="***"',
            ),
            (
                'access_token="a", true&next=1',
                'access_token="***", true&next=1',
            ),
            (
                'access_token="a", true& c="raw-secret"',
                'access_token="***"',
            ),
            (
                'access_token="a", true& next=1',
                'access_token="***", true& next=1',
            ),
            (
                'access_token="a", true}&c="raw-secret"',
                'access_token="***"',
            ),
            (
                'access_token="a", true, status=200&c="raw-secret"',
                'access_token="***"',
            ),
            (
                'access_token="a", true, status=200&next=1',
                'access_token="***", true, status=200&next=1',
            ),
            (
                'access_token="a", true, status=200& c="raw-secret"',
                'access_token="***"',
            ),
            (
                'access_token="a", true, status=200',
                'access_token="***", true, status=200',
            ),
            (
                'access_token="a", true, status=200, next=1',
                'access_token="***", true, status=200, next=1',
            ),
            (
                'access_token="a", true, 3',
                'access_token="***", true, 3',
            ),
            (
                'access_token="a", {"next": "safe"}, ["nested"]',
                'access_token="***", {"next": "safe"}, ["nested"]',
            ),
            (
                'access_token="a", "safe", true',
                'access_token="***", "safe", true',
            ),
            (
                'access_token="a", ["nested"], true',
                'access_token="***", ["nested"], true',
            ),
            (
                'access_token="a" status=200 raw-secret',
                'access_token="***',
            ),
            (
                'access_token="a" status=200',
                'access_token="***" status=200',
            ),
            (
                'access_token="a"} status=200',
                'access_token="***"} status=200',
            ),
            (
                'access_token="a"}]} status=200',
                'access_token="***"}]} status=200',
            ),
            (
                'access_token="a", status=200',
                'access_token="***", status=200',
            ),
        ],
    )
    def test_raw_embedded_oauth_values_distinguish_content_from_clean_suffixes(
        self, shape: str, value: str, expected_value: str
    ) -> None:
        text = self._serialize(value, shape)
        expected = self._serialize(expected_value, shape)

        masked = scrub_log_text(text, OAUTH)

        assert masked == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert "raw-secret" not in masked
        assert scrub_log_text(masked, OAUTH) == masked
        redactor = CompiledRedactor([Rule.builtin("oauth", "log:oauth_tokens")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub_report(text)["text"] == expected
        assert redactor.scrub(expected) == expected
        self._assert_shape_sibling(masked, shape)

    @pytest.mark.parametrize("control", ["\x00", "\x01", "\x08", "\x0b", "\x0c", "\x1f", "\t"])
    def test_unwrapped_escaped_oauth_rejects_control_bytes_in_json_string_siblings(
        self, control: str
    ) -> None:
        text = f'access_token=\\"a\\", "{control}SECRET2"'
        expected = 'access_token=\\"***"'

        masked = scrub_log_text(text, OAUTH)

        assert masked == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert "SECRET2" not in masked
        assert scrub_log_text(masked, OAUTH) == masked

    @pytest.mark.parametrize("escape", ["\\q", "\\x", "\\u00ZZ", "\\u123"])
    def test_unwrapped_escaped_oauth_rejects_invalid_json_string_escapes(
        self, escape: str
    ) -> None:
        text = f'access_token=\\"a\\", "bad{escape}SECRET2"'
        expected = 'access_token=\\"***"'

        masked = scrub_log_text(text, OAUTH)

        assert masked == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert "SECRET2" not in masked
        assert scrub_log_text(masked, OAUTH) == masked

    @pytest.mark.parametrize("escape", ["\\t", "\\n", "\\u0001"])
    def test_unwrapped_escaped_oauth_preserves_escaped_controls_in_json_strings(
        self, escape: str
    ) -> None:
        text = f'access_token=\\"a\\", "safe{escape}value"'
        expected = f'access_token=\\"***\\", "safe{escape}value"'

        masked = scrub_log_text(text, OAUTH)

        assert masked == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert scrub_log_text(masked, OAUTH) == masked

    @pytest.mark.parametrize("escape", ["\\x01", "\\U00000001", "\\101", "\\/"])
    def test_unwrapped_escaped_oauth_preserves_python_repr_string_escapes(
        self, escape: str
    ) -> None:
        text = f"access_token=\\\"a\\\", 'safe{escape}value'"
        expected = f"access_token=\\\"***\\\", 'safe{escape}value'"

        masked = scrub_log_text(text, OAUTH)

        assert masked == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert scrub_log_text(masked, OAUTH) == masked

    @pytest.mark.parametrize("control", ["\x00", "\x01", "\x08", "\x0b", "\x0c", "\x1f", "\t"])
    def test_unwrapped_escaped_oauth_rejects_control_bytes_in_json_member_names(
        self, control: str
    ) -> None:
        text = f'access_token=\\"a\\", "bad{control}SECRET2": true'
        expected = 'access_token=\\"***'

        masked = scrub_log_text(text, OAUTH)

        assert masked == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert "SECRET2" not in masked
        assert scrub_log_text(masked, OAUTH) == masked

    @pytest.mark.parametrize("shape", ["raw", "raw_array"])
    @pytest.mark.parametrize(
        "suffix",
        [
            "}raw-secret",
            "]raw-secret",
            ")raw-secret",
            ">raw-secret",
            "|raw-secret",
            "/raw-secret",
            ":raw-secret",
            "=raw-secret",
            ",raw-secret",
            ";raw-secret",
            "&raw-secret",
            " raw-secret",
            "\traw-secret",
            "\\raw-secret",
            "'raw-secret",
            '"raw-secret',
            "{raw-secret",
            "[raw-secret",
        ],
    )
    def test_raw_embedded_oauth_value_masks_every_dirty_post_quote_suffix(
        self, shape: str, suffix: str
    ) -> None:
        text = self._serialize(f'access_token="a"{suffix}', shape)

        masked = scrub_log_text(text, OAUTH)

        assert "raw-secret" not in masked
        assert reference_scrub_log_text(text, OAUTH) == masked
        assert scrub_log_text(masked, OAUTH) == masked
        redactor = CompiledRedactor([Rule.builtin("oauth", "log:oauth_tokens")])
        assert redactor.scrub(text) == masked
        assert redactor.scrub(masked) == masked
        self._assert_shape_sibling(masked, shape)

    @pytest.mark.parametrize("depth", [1, 2], ids=["json", "double-encoded-json"])
    @pytest.mark.parametrize(
        ("value", "expected_value"),
        [
            ('access_token="a" raw-secret', 'access_token="***'),
            ('access_token="a" raw-secret\\', 'access_token="***'),
            ('access_token="a" raw-secret\\\\', 'access_token="***'),
            ('access_token="a"}raw-secret', 'access_token="***'),
            ('access_token="a" status=200', 'access_token="***" status=200'),
        ],
    )
    def test_top_level_json_string_survives_oauth_suffixes(
        self, depth: int, value: str, expected_value: str
    ) -> None:
        text = value
        expected = expected_value
        for _ in range(depth):
            text = json.dumps(text)
            expected = json.dumps(expected)

        masked = scrub_log_text(text, OAUTH)

        assert masked == expected
        decoded = masked
        for _ in range(depth):
            decoded = json.loads(decoded)
        assert decoded == expected_value
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert scrub_log_text(masked, OAUTH) == masked
        redactor = CompiledRedactor([Rule.builtin("oauth", "log:oauth_tokens")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected


    @pytest.mark.parametrize("closer", ["}", "]", ")"])
    def test_unwrapped_escaped_oauth_value_masks_glued_structural_suffix(
        self, closer: str
    ) -> None:
        text = f'access_token=\\"a\\"{closer}raw-secret'
        expected = 'access_token=\\"***'

        assert scrub_log_text(text, OAUTH) == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        redactor = CompiledRedactor([Rule.builtin("oauth", "log:oauth_tokens")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected
        assert redactor.scrub_folded(
            f"\u200b{text}", mode="nfkc_default_ignorable"
        ) == f"\u200b{expected}"

        outer_text = f'x-api-key: {text}'
        outer_rules = API_KEY + OAUTH
        assert scrub_log_text(outer_text, outer_rules) == "x-api-key: ***"
        assert reference_scrub_log_text(outer_text, outer_rules) == "x-api-key: ***"
        outer_redactor = CompiledRedactor(
            [
                Rule.builtin("api_key", "log:api_key_headers"),
                Rule.builtin("oauth", "log:oauth_tokens"),
            ]
        )
        assert outer_redactor.scrub_folded(
            f"\u200b{outer_text}", mode="nfkc_default_ignorable"
        ) == "\u200bx-api-key: ***"

    @pytest.mark.parametrize("shape", ["raw", "raw_array"])
    @pytest.mark.parametrize(
        "value",
        [
            'x-api-key: access_token="a", status=200, c="raw-secret"',
            'x-api-key: access_token="a", "sibling": "safe", "c": "raw-secret"',
            'x-api-key: access_token="a" raw-secret',
            'x-api-key: access_token="a"}raw-secret',
            'x-api-key: access_token="a"]raw-secret',
            'x-api-key: access_token="a")raw-secret',
        ],
    )
    def test_raw_embedded_dirty_oauth_handoff_fails_closed(
        self, shape: str, value: str
    ) -> None:
        text = self._serialize(value, shape)
        expected = self._serialize("x-api-key: ***", shape)
        rules = API_KEY + OAUTH

        masked = scrub_log_text(text, rules)

        assert masked == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert "raw-secret" not in masked
        assert scrub_log_text(masked, rules) == masked
        redactor = CompiledRedactor(
            [
                Rule.builtin("api_key", "log:api_key_headers"),
                Rule.builtin("oauth", "log:oauth_tokens"),
            ]
        )
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected
        self._assert_shape_sibling(masked, shape)

    def test_escaped_oauth_value_preserves_following_quoted_record(self) -> None:
        text = r'\"access_token\": \"x\\\\y\" \"next\": \"safe\"'
        expected = r'\"access_token\": \"***\" \"next\": \"safe\"'

        assert scrub_log_text(text, OAUTH) == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        redactor = CompiledRedactor([Rule.builtin("oauth", "log:oauth_tokens")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected


    @pytest.mark.parametrize("shape", ["raw", "raw_array"])
    @pytest.mark.parametrize(
        ("rules", "value", "expected_value"),
        [
            (
                AUTH_STRICT,
                'Authorization: CustomScheme token="a", true, SECRET2',
                "Authorization: ***",
            ),
            (
                AUTH_EXTENDED,
                'Authorization: Digest username="a", true, SECRET2',
                "Authorization: Digest ***",
            ),
            (API_KEY, 'x-api-key: "a", true, SECRET2', "x-api-key: ***"),
            (COOKIE, 'Cookie: sid="a", true, SECRET2', "Cookie: ***"),
        ],
    )
    def test_direct_lanes_reject_malformed_scalar_sibling_sequences(
        self, shape: str, rules: list[str], value: str, expected_value: str
    ) -> None:
        text = self._serialize(value, shape)
        expected = self._serialize(expected_value, shape)

        masked = scrub_log_text(text, rules)

        assert masked == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert "SECRET2" not in masked
        assert scrub_log_text(masked, rules) == masked
        self._assert_shape_sibling(masked, shape)

    @pytest.mark.parametrize(
        "shape", ["raw", "repr", "repr_solo", "nested", "raw_array"]
    )
    @pytest.mark.parametrize(
        ("value", "expected_value"),
        [
            (
                'hdr Cookie: theme="dark", session=SECRETVALUE',
                "hdr Cookie: ***",
            ),
            (
                'hdr Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE',
                "hdr Cookie: ***",
            ),
            (
                'hdr Cookie: theme="a\\\\", session=SECRETVALUE',
                "hdr Cookie: ***",
            ),
            (
                'hdr Cookie: a="foo\', bar", b=SECRETVALUE',
                "hdr Cookie: ***",
            ),
            (
                'hdr Cookie: a="foo\\"bar", b=SECRETVALUE',
                "hdr Cookie: ***",
            ),
            (
                'hdr Cookie: theme=\'unclosed, session=SECRETVALUE',
                "hdr Cookie: ***",
            ),
            (
                'said "hello, hdr Cookie: theme="dark", "user": "ada", session=SECRETVALUE',
                'said "hello, hdr Cookie: ***',
            ),
            (
                'say, "hello, hdr Cookie: theme="dark", "user": "SECRETVALUE"',
                'say, "hello, hdr Cookie: ***',
            ),
            (
                '"hello, hdr Cookie: theme="dark", "user": "SECRETVALUE"',
                '"hello, hdr Cookie: ***',
            ),
        ],
    )
    def test_comma_joined_quoted_cookie_values_preserve_serialized_siblings(
        self, shape: str, value: str, expected_value: str
    ) -> None:
        text = self._serialize(value, shape)
        expected = self._serialize(expected_value, shape)

        masked = scrub_log_text(text, COOKIE)

        assert masked == expected
        assert reference_scrub_log_text(text, COOKIE) == expected
        assert "SECRETVALUE" not in masked
        assert "opaque_cookie_val" not in masked
        assert scrub_log_text(masked, COOKIE) == masked
        compiled = CompiledRedactor([Rule.builtin("cookie", "log:cookie_headers")])
        assert compiled.scrub(text) == expected
        assert compiled.scrub(expected) == expected
        self._assert_shape_sibling(masked, shape)

    @pytest.mark.parametrize(
        "shape", ["raw", "nested", "nested_double", "repr", "repr_double"]
    )
    def test_repeated_quoted_cookie_values_keep_serializer_boundaries(
        self, shape: str
    ) -> None:
        values = [
            'hdr Cookie: theme="dark", "user": "ada", session=SECRETVALUE',
            'hdr Cookie: theme="dark", session=OTHERSECRET',
            'hdr Cookie: theme=",0,", session=THIRDSECRET',
        ]
        expected_values = ["hdr Cookie: ***", "hdr Cookie: ***", "hdr Cookie: ***"]
        if shape == "raw":
            text = json.dumps(values)
            expected = json.dumps(expected_values)
        else:
            depth = 2 if shape.endswith("_double") else 1
            payload = values
            expected_payload = expected_values
            for _ in range(depth):
                payload = json.dumps(payload)
                expected_payload = json.dumps(expected_payload)
            if shape.startswith("nested"):
                text = json.dumps({"payload": payload})
                expected = json.dumps({"payload": expected_payload})
            else:
                text = repr({"payload": payload})
                expected = repr({"payload": expected_payload})

        masked = scrub_log_text(text, COOKIE)
        compiled = CompiledRedactor([Rule.builtin("cookie", "log:cookie_headers")])
        compiled_masked = compiled.scrub(text)

        assert reference_scrub_log_text(text, COOKIE) == expected
        assert masked == expected, (text, masked, compiled_masked, expected)
        assert "SECRETVALUE" not in masked
        assert "OTHERSECRET" not in masked
        assert "THIRDSECRET" not in masked
        assert scrub_log_text(masked, COOKIE) == masked
        assert compiled_masked == expected
        assert compiled.find_spans(expected) == []

    @pytest.mark.parametrize("outer_format", ["json", "repr"])
    def test_malformed_nested_cookie_array_fails_closed(
        self, outer_format: str
    ) -> None:
        inner = '["hdr Cookie: theme=\\"dark\\", session=SECRETVALUE", "safe", SECRET2]'
        text = json.dumps(json.dumps(inner))
        if outer_format == "repr":
            text = repr(text)
        masked = scrub_log_text(text, COOKIE)

        assert reference_scrub_log_text(text, COOKIE) == masked
        assert "SECRETVALUE" not in masked
        assert "SECRET2" not in masked
        if outer_format == "repr":
            assert isinstance(ast.literal_eval(masked), str)
        else:
            assert isinstance(json.loads(masked), str)
        assert scrub_log_text(masked, COOKIE) == masked
        compiled = CompiledRedactor([Rule.builtin("cookie", "log:cookie_headers")])
        assert compiled.scrub(text) == masked
        assert compiled.find_spans(masked) == []

    @pytest.mark.parametrize("depth", [1, 2], ids=["json", "double-encoded-json"])
    @pytest.mark.parametrize("outer_format", ["json", "repr"])
    @pytest.mark.parametrize(
        "value",
        [
            'hdr Cookie: theme="dark", session=SECRETVALUE',
            'hdr Cookie: a="foo\\"bar", b=SECRETVALUE',
            "hdr Cookie: a=\"foo', bar\", b=SECRETVALUE",
            'hdr Cookie: theme="a\\\\", session=SECRETVALUE',
            "hdr Cookie: name=O'Brien, session=SECRETVALUE",
            "hdr Cookie: theme='unclosed, session=SECRETVALUE",
        ],
    )
    def test_nested_json_string_cookie_value_preserves_the_outer_frame(
        self, depth: int, outer_format: str, value: str
    ) -> None:
        text: object = {"msg": value, "next": 'say "hello"'}
        expected: object = {"msg": "hdr Cookie: ***", "next": 'say "hello"'}
        for _ in range(depth):
            text = json.dumps(text)
            expected = json.dumps(expected)
        if outer_format == "repr":
            text = repr(text)
            expected = repr(expected)

        masked = scrub_log_text(text, COOKIE)
        compiled = CompiledRedactor([Rule.builtin("cookie", "log:cookie_headers")])
        assert masked == expected, (text, masked, expected, compiled.find_spans(text))
        assert reference_scrub_log_text(text, COOKIE) == expected
        assert "SECRETVALUE" not in masked
        decoded = ast.literal_eval(masked) if outer_format == "repr" else masked
        for _ in range(depth):
            decoded = json.loads(decoded)
        assert decoded == {"msg": "hdr Cookie: ***", "next": 'say "hello"'}
        assert scrub_log_text(masked, COOKIE) == masked
        assert compiled.scrub(text) == expected
        assert compiled.find_spans(expected) == []

    def test_cookie_backslash_runs_keep_nested_serializer_boundaries(self) -> None:
        for slashes in range(9):
            value = (
                'hdr Cookie: theme="a'
                + "\\" * slashes
                + '", session=SECRETVALUE'
            )
            for depth in range(3):
                for outer_format in ("json", "repr"):
                    text: object = {"msg": value, "next": "safe"}
                    expected: object = {"msg": "hdr Cookie: ***", "next": "safe"}
                    for _ in range(depth + 1):
                        text = json.dumps(text)
                        expected = json.dumps(expected)
                    if outer_format == "repr":
                        text = repr(text)
                        expected = repr(expected)

                    masked = scrub_log_text(text, COOKIE)

                    assert masked == expected, (slashes, depth, outer_format, text)
                    assert reference_scrub_log_text(text, COOKIE) == expected
                    assert "SECRETVALUE" not in masked
                    assert scrub_log_text(masked, COOKIE) == masked
                    decoded = ast.literal_eval(masked) if outer_format == "repr" else masked
                    for _ in range(depth + 1):
                        decoded = json.loads(decoded)
                    assert decoded == {"msg": "hdr Cookie: ***", "next": "safe"}

    @pytest.mark.parametrize(
        "value",
        [
            'hdr Cookie: theme=dark", session=SECRETVALUE',
            'hdr Cookie: theme=\'dark", "user": "SECRETVALUE"',
            'hdr Cookie: theme=dark\\", "user": "SECRETVALUE"',
            'hdr Cookie: a=\'foo", "user": "ada"\', b=SECRETVALUE',
        ],
    )
    def test_repr_cookie_content_quote_does_not_expose_a_comma_joined_value(
        self, value: str
    ) -> None:
        text = repr({"msg": value, "next": "safe"})
        expected = repr({"msg": "hdr Cookie: ***", "next": "safe"})

        masked = scrub_log_text(text, COOKIE)

        assert masked == expected
        assert reference_scrub_log_text(text, COOKIE) == expected
        assert "SECRETVALUE" not in masked
        assert ast.literal_eval(masked) == {"msg": "hdr Cookie: ***", "next": "safe"}
        assert scrub_log_text(masked, COOKIE) == masked
        compiled = CompiledRedactor([Rule.builtin("cookie", "log:cookie_headers")])
        assert compiled.scrub(text) == expected
        assert compiled.find_spans(expected) == []

    def test_mixed_serializer_depths_keep_independent_cookie_frames(self) -> None:
        first = 'hdr Cookie: theme="dark", session=FIRSTSECRET'
        second = 'hdr Cookie: theme="dark", session=SECONDSECRET'
        text = json.dumps(
            {
                "deep": json.dumps({"msg": first, "next": "safe"}),
                "flat": second,
            }
        )
        expected = json.dumps(
            {
                "deep": json.dumps({"msg": "hdr Cookie: ***", "next": "safe"}),
                "flat": "hdr Cookie: ***",
            }
        )

        masked = scrub_log_text(text, COOKIE)

        assert masked == expected
        assert reference_scrub_log_text(text, COOKIE) == expected
        assert "FIRSTSECRET" not in masked
        assert "SECONDSECRET" not in masked
        outer = json.loads(masked)
        assert json.loads(outer["deep"])["next"] == "safe"
        assert outer["flat"] == "hdr Cookie: ***"
        assert scrub_log_text(masked, COOKIE) == masked
        compiled = CompiledRedactor([Rule.builtin("cookie", "log:cookie_headers")])
        assert compiled.scrub(text) == expected
        assert compiled.find_spans(expected) == []

    @pytest.mark.parametrize("shape", ["raw", "repr", "repr_solo", "raw_array"])
    @pytest.mark.parametrize(
        ("rules", "value", "expected_value"),
        [
            (
                AUTH_STRICT,
                'Authorization: CustomScheme token="raw-secret", "fake": "tail-secret',
                "Authorization: ***",
            ),
            (
                AUTH_EXTENDED,
                'Authorization: Digest username="alice", '
                'response="raw-secret\\", "fake": "tail-secret',
                "Authorization: Digest ***",
            ),
            (
                API_KEY,
                'x-api-key: "raw-secret", status=200, "fake": "tail-secret',
                "x-api-key: ***",
            ),
            (
                COOKIE,
                'Cookie: sid="raw-secret"; status=200; auth="tail-secret',
                "Cookie: ***",
            ),
            (
                OAUTH,
                'access_token="raw-secret", "fake": "tail-secret',
                "access_token=***",
            ),
        ],
    )
    def test_unterminated_values_with_sibling_shaped_content_fail_closed(
        self, shape: str, rules: list[str], value: str, expected_value: str
    ) -> None:
        text = self._serialize(value, shape)
        expected = self._serialize(expected_value, shape)
        if shape in ("raw", "raw_array") and rules == OAUTH:
            expected = self._serialize('access_token="***', shape)

        masked = scrub_log_text(text, rules)

        assert masked == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert "raw-secret" not in masked
        assert "tail-secret" not in masked
        assert scrub_log_text(masked, rules) == masked
        self._assert_shape_sibling(masked, shape)


    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                '{"hdr": "Authorization: foo\\\\", "next": "safe"}',
                '{"hdr": "Authorization: ***", "next": "safe"}',
            ),
            (
                '{"hdr":"Authorization: foo\\\\","next":"safe"}',
                '{"hdr":"Authorization: ***","next":"safe"}',
            ),
            (
                '{"Authorization": "foo\\\\", "next": "safe"}',
                '{"Authorization": "***", "next": "safe"}',
            ),
            (
                '{"Authorization": "foo\\\\"}',
                '{"Authorization": "***"}',
            ),
            (
                '"Authorization: foo\\\\" status=200',
                '"Authorization: ***" status=200',
            ),
            (
                '{"msg":"hdr Cookie: sid=abc\\\\","level":"INFO"}',
                '{"msg":"hdr Cookie: ***","level":"INFO"}',
            ),
            (
                '"access_token": "secret\\\\""',
                '"access_token": "***""',
            ),
            (
                '"client_assertion": "\\u005aabc\\\\\\\\""',
                '"client_assertion": "***""',
            ),
            (
                r'{\"Cookie\": \"sid=\\\"raw-secret\\\"\"}',
                r'{\"Cookie\": \"***\"}',
            ),
            (
                'Authorization=CustomScheme token=\\\"a&b\\"&next=1',
                "Authorization=***&next=1",
            ),
            (
                'Authorization: Digest username=\\\"abcdef", realm=\\\"x\\"',
                "Authorization: Digest ***",
            ),
        ],
    )
    def test_nested_escape_and_unicode_vectors_mask_cleanly(
        self, text: str, expected: str
    ) -> None:
        unknown_scheme_vector = (
            text == 'Authorization=CustomScheme token=\\\"a&b\\"&next=1'
        )
        for rules in (AUTH_STRICT, AUTH_EXTENDED, COOKIE, OAUTH, LOG_RULES_ALL):
            masked = scrub_log_text(text, rules)
            if unknown_scheme_vector and rules == AUTH_EXTENDED:
                assert masked == "Authorization=CustomScheme ***&next=1", text
                assert scrub_log_text(masked, rules) == masked
                assert "a&b" not in masked
                continue
            assert masked == reference_scrub_log_text(text, rules), (rules, text)
            assert scrub_log_text(masked, rules) == masked
            if rules == LOG_RULES_ALL:
                assert masked == expected, text
                for marker in ("raw-secret", "secret2"):
                    assert marker not in masked, (text, masked)


    @pytest.mark.parametrize(
        ("rules", "value"),
        [
            (AUTH_STRICT, 'Authorization: CustomScheme token="raw-secret"'),
            (
                AUTH_EXTENDED,
                'Authorization: Digest username="alice", response="raw-secret"',
            ),
            (API_KEY, 'x-api-key: token="raw-secret"'),
            (COOKIE, 'Cookie: sid="raw-secret"; HttpOnly; auth="secret2"'),
            (OAUTH, 'access_token="raw-secret"'),
        ],
    )
    def test_each_header_and_oauth_lane_masks_repr_escaped_values(
        self, rules: list[str], value: str
    ) -> None:
        text = self._serialize(value, "repr")
        masked = scrub_log_text(text, rules)
        assert reference_scrub_log_text(text, rules) == masked
        assert "raw-secret" not in masked
        assert "secret2" not in masked
        assert scrub_log_text(masked, rules) == masked
        self._assert_shape_sibling(masked, "repr")


    @pytest.mark.parametrize(
        ("rules", "value", "expected_value"),
        [
            (
                AUTH_STRICT,
                'Authorization: CustomScheme token="a", "sibling": "safe", "c": "raw-secret"',
                "Authorization: ***",
            ),
            (
                AUTH_EXTENDED,
                'Authorization: Digest username="a", "sibling": "safe", "response": "raw-secret"',
                "Authorization: Digest ***",
            ),
            (
                API_KEY,
                'x-api-key: "a", "sibling": "safe", "c": "raw-secret"',
                "x-api-key: ***",
            ),
            (
                COOKIE,
                'Cookie: sid="a", "sibling": "safe", "c": "raw-secret"',
                "Cookie: ***",
            ),
            (
                OAUTH,
                'access_token="a", "sibling": "safe", "c": "raw-secret"',
                "access_token=***",
            ),
            (
                OAUTH,
                'access_token="a\\", "sibling": "safe", "c": "raw-secret"',
                "access_token=***",
            ),
            (OAUTH, 'access_token="a"b" raw-secret', "access_token=***"),
            (OAUTH, 'access_token="a" raw-secret', "access_token=***"),
            (OAUTH, 'access_token="a"; raw-secret', "access_token=***"),
            (OAUTH, 'access_token="a"&secret2="raw-secret"', "access_token=***"),
            (
                OAUTH,
                'access_token="a", status=200, c="raw-secret"',
                "access_token=***",
            ),
        ],
    )
    def test_sibling_shaped_credential_content_does_not_close_the_outer_container(
        self, rules: list[str], value: str, expected_value: str
    ) -> None:
        text = self._serialize(value, "repr")
        expected = self._serialize(expected_value, "repr")

        masked = scrub_log_text(text, rules)

        assert masked == expected
        assert "raw-secret" not in masked
        assert scrub_log_text(masked, rules) == masked
        self._assert_shape_sibling(masked, "repr")


    @pytest.mark.parametrize(
        "shape", ["raw", "repr", "repr_solo", "raw_array", "nested"]
    )
    @pytest.mark.parametrize(
        "value",
        [
            '"a", "sibling": "safe", "c": "raw-secret"',
            '"a\\", "sibling": "safe", "c": "raw-secret"',
            '"a\\"b", "sibling": "safe", "c": "raw-secret"',
            '"a"b" raw-secret',
            '{"a": "x"}, "c": "raw-secret"',
        ],
    )
    def test_direct_oauth_json_values_do_not_close_on_credential_content(
        self, shape: str, value: str
    ) -> None:
        text = self._serialize(value, shape, "access_token")
        expected = self._serialize("***", shape, "access_token")

        masked = scrub_log_text(text, OAUTH)

        assert masked == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert "raw-secret" not in masked
        assert scrub_log_text(masked, OAUTH) == masked
        self._assert_shape_sibling(masked, shape, "access_token")

    @pytest.mark.parametrize(
        "shape", ["raw", "repr", "repr_solo", "raw_array", "nested"]
    )
    def test_unquoted_oauth_trailing_backslashes_mask_content_and_preserve_frame(
        self, shape: str
    ) -> None:
        text = self._serialize("access_token=raw-secret\\", shape)
        expected = self._serialize("access_token=***", shape)

        masked = scrub_log_text(text, OAUTH)

        assert masked == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert "raw-secret" not in masked
        assert scrub_log_text(masked, OAUTH) == masked
        self._assert_shape_sibling(masked, shape)


    @pytest.mark.parametrize("rules", [OAUTH, LOG_RULES_ALL])
    @pytest.mark.parametrize(
        "value",
        [
            'access_token="top-secret"',
            r'access_token="top-secret\"x"',
            r'access_token="top-secret\\"',
            'access_token="a", "sibling": "safe", "c": "top-secret"',
            'access_token="a"b" top-secret"',
            'access_token="a"&secret2="top-secret"',
            'access_token="a", status=200, c="top-secret"',
            'access_token="a" status=200 top-secret"',
        ],
    )
    def test_nested_embedded_oauth_quoted_value_masks_whole(
        self, rules: list[str], value: str
    ) -> None:
        text = self._serialize(value, "nested")
        expected = self._serialize('access_token="***"', "nested")

        masked = scrub_log_text(text, rules)

        assert reference_scrub_log_text(text, rules) == masked
        assert masked == expected
        assert "top-secret" not in masked
        assert scrub_log_text(masked, rules) == masked
        self._assert_shape_sibling(masked, "nested")

    @pytest.mark.parametrize("rules", [OAUTH, LOG_RULES_ALL])
    @pytest.mark.parametrize(
        "suffix",
        [" status=200", "&next=1", ", status=200", "; status=200", "\\", "\\\\"],
    )
    def test_nested_embedded_oauth_quoted_value_preserves_clean_suffix(
        self, rules: list[str], suffix: str
    ) -> None:
        text = self._serialize(f'access_token="top-secret"{suffix}', "nested")
        expected = self._serialize(f'access_token="***"{suffix}', "nested")

        masked = scrub_log_text(text, rules)

        assert reference_scrub_log_text(text, rules) == masked
        assert masked == expected
        assert scrub_log_text(masked, rules) == masked
        self._assert_shape_sibling(masked, "nested")

    @pytest.mark.parametrize("rules", [OAUTH, LOG_RULES_ALL])
    def test_nested_embedded_prefixed_oauth_quoted_value_masks_whole(
        self, rules: list[str]
    ) -> None:
        text = self._serialize('failed access_token="top-secret"', "nested")
        expected = self._serialize('failed access_token="***"', "nested")

        masked = scrub_log_text(text, rules)

        assert reference_scrub_log_text(text, rules) == masked
        assert masked == expected
        assert "top-secret" not in masked
        assert scrub_log_text(masked, rules) == masked
        self._assert_shape_sibling(masked, "nested")


    @pytest.mark.parametrize("rules", [OAUTH, LOG_RULES_ALL])
    @pytest.mark.parametrize("trailing_backslashes", range(3))
    @pytest.mark.parametrize("backslashes", range(19))
    def test_double_escaped_oauth_trailing_backslashes_preserve_the_outer_frame(
        self, rules: list[str], backslashes: int, trailing_backslashes: int
    ) -> None:
        value = (
            'access_token="raw-secret'
            + "\\" * backslashes
            + '"'
            + "\\" * trailing_backslashes
        )
        text = self._serialize(value, "repr")
        expected = self._serialize("access_token=***", "repr")

        masked = scrub_log_text(text, rules)

        assert masked == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert scrub_log_text(masked, rules) == masked

    @pytest.mark.parametrize(
        "suffix", [" status=200 raw-secret", ", status=200, raw-secret", ' "raw-secret"']
    )
    def test_unframed_double_escaped_oauth_ambiguous_suffix_fails_closed(
        self, suffix: str
    ) -> None:
        text = f'access_token=\\\\"a\\\\"{suffix}'

        masked = scrub_log_text(text, OAUTH)

        assert masked == "access_token=***"
        assert reference_scrub_log_text(text, OAUTH) == "access_token=***"
        assert scrub_log_text(masked, OAUTH) == masked

    @pytest.mark.parametrize("quote", ['"', "'"])
    @pytest.mark.parametrize(
        "separator", ["&next=1", ", status=200", " status=200", "; status=200"]
    )
    def test_double_escaped_oauth_values_preserve_clean_suffixes(
        self, quote: str, separator: str
    ) -> None:
        text = f"access_token=\\\\{quote}raw-secret\\\\{quote}{separator}"
        expected = f"access_token=***{separator}"

        masked = scrub_log_text(text, OAUTH)

        assert masked == expected
        assert reference_scrub_log_text(text, OAUTH) == expected
        assert scrub_log_text(masked, OAUTH) == masked

    def test_compiled_redactor_masks_repr_escaped_header(self) -> None:
        value = 'Authorization: CustomScheme token="raw-secret"'
        text = self._serialize(value, "repr")
        expected = self._serialize("Authorization: ***", "repr")
        redactor = CompiledRedactor([Rule.builtin("strict", "log:auth_headers_strict")])
        assert redactor.scrub(text) == expected
        assert redactor.contains(text)
        assert redactor.matched_labels(text)
        assert scrub_log_text(text, AUTH_STRICT) == expected

    @pytest.mark.parametrize(
        ("rules", "value", "expected_value"),
        [
            (
                API_KEY + OAUTH,
                'x-api-key: client_assertion:"SECRETMARK42" status=200',
                "x-api-key: client_assertion:*** status=200",
            ),
            (
                API_KEY + OAUTH,
                'x-api-key: client_assertion:\\"SECRETMARK42\\" status=200',
                "x-api-key: client_assertion:*** status=200",
            ),
            (
                API_KEY,
                'x-api-key=client_assertion:"SECRETMARK42"&next=1',
                "x-api-key=***",
            ),
            (
                API_KEY,
                'x-api-key=client_assertion:\\"SECRETMARK42\\"&next=1',
                "x-api-key=***",
            ),
        ],
    )
    def test_repr_escaped_nested_oauth_frames_preserve_json_siblings(
        self, rules: list[str], value: str, expected_value: str
    ) -> None:
        text = repr({"payload": json.dumps({"msg": value, "next": "safe"})})
        expected = repr(
            {"payload": json.dumps({"msg": expected_value, "next": "safe"})}
        )

        masked = scrub_log_text(text, rules)

        assert masked == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert "SECRETMARK" not in masked
        assert scrub_log_text(masked, rules) == masked
        outer = ast.literal_eval(masked)
        assert json.loads(outer["payload"])["next"] == "safe"


class TestActiveOwnerAnchorHandoffs:
    @staticmethod
    def _assert_compiled_fixed_point(
        text: str, rules: list[str], expected: str
    ) -> None:
        redactor = CompiledRedactor(
            [Rule.builtin(f"r{index}", f"log:{name}") for index, name in enumerate(rules)]
        )
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected
        folded = redactor.scrub_folded(text, mode="nfkc_default_ignorable")
        assert folded == expected
        assert redactor.scrub_folded(folded, mode="nfkc_default_ignorable") == expected

    @staticmethod
    def _assert_fixed_point(text: str, rules: list[str], expected: str) -> None:
        for scrub in (scrub_log_text, reference_scrub_log_text):
            got = scrub(text, rules)
            assert got == expected, (scrub.__name__, rules, text)
            assert scrub(got, rules) == got, (scrub.__name__, rules, got)
        assert reference.reference_scrub_log_text_once(text, rules) == expected, (
            rules,
            text,
        )

    def test_punctuation_led_handoffs_match_compiled_redactor(self) -> None:
        for text, rules, expected in [
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer &mac=TOPSECRET123",
                list(LOG_RULES_ALL),
                "Authorization: Bearer ***",
            ),
            (
                'error="expected [" Proxy-Authorization: ] mac=TOPSECRET123',
                AUTH_STRICT,
                'error="expected [" Proxy-Authorization: ***',
            ),
            (
                '{"note": "["} Authorization: ] mac=TOPSECRET123',
                list(LOG_RULES_ALL),
                '{"note": "["} Authorization: ***',
            ),
            (
                "[2026-12-18] Proxy-Authorization: ] mac=TOPSECRET123",
                AUTH_STRICT,
                "[2026-12-18] Proxy-Authorization: ***",
            ),
            (
                "path=/api/v1/[bad Proxy-Authorization: ] mac=TOPSECRET123",
                list(LOG_RULES_ALL),
                "path=/api/v1/[bad Proxy-Authorization: ***",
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
                list(LOG_RULES_ALL),
                "log=[warn; Proxy-Authorization: ***",
            ),
            (
                "log=[(ok); Proxy-Authorization: ] mac=TOPSECRET123",
                AUTH_STRICT,
                "log=[(ok); Proxy-Authorization: ***",
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
                list(LOG_RULES_ALL),
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
            ),
            (
                "[(Authorization: Bearer secret), (x-api-key: )] status=200",
                list(LOG_RULES_ALL),
                "[(Authorization: Bearer ***), (x-api-key: )] status=200",
            ),
            (
                "(Authorization: ) Cookie: sid=1",
                AUTH_STRICT,
                "(Authorization: ***",
            ),
            (
                "(Authorization: ) Cookie: sid=1",
                list(LOG_RULES_ALL),
                "(Authorization: ) Cookie: ***",
            ),
            (
                "x-api-key: Authorization: Bearer , sk_live_S3CRETMARK",
                list(LOG_RULES_ALL),
                "x-api-key: Authorization: Bearer ***",
            ),
            (
                "x-api-key: Authorization: Bearer abc, sk_live_S3CRETMARK",
                list(LOG_RULES_ALL),
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer , TOPSECRET123 status=200",
                AUTH_STRICT,
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: ; TOPSECRET123",
                AUTH_STRICT,
                "Authorization: ***",
            ),
            (
                "Authorization: ; TOPSECRET123",
                list(LOG_RULES_ALL),
                "Authorization: ***",
            ),
            (
                "authorization=; TOPSECRET123",
                AUTH_STRICT,
                "authorization=***",
            ),
            (
                "authorization=; TOPSECRET123",
                list(LOG_RULES_ALL),
                "authorization=***",
            ),
        ]:
            self._assert_fixed_point(text, rules, expected)
            self._assert_compiled_fixed_point(text, rules, expected)

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("x-api-key: access_token=secret123", "x-api-key: access_token=***"),
            ("x-api-key: access_token=prefix secret123", "x-api-key: ***"),
            ("x-api-key: refresh_token=tok1 tok2", "x-api-key: ***"),
            ("x-api-key: access_token: prefix secret123", "x-api-key: ***"),
            ('x-api-key: access_token="tok1 secret2"', "x-api-key: ***"),
            ('x-api-key: access_token="tok1" secret2', "x-api-key: ***"),
            ('x-api-key: access_token=\\"tok1\\" secret2', "x-api-key: ***"),
            ("x-api-key: access_token=tok1, k2", "x-api-key: ***"),
            ("x-api-key: access_token=tok1,k2", "x-api-key: ***"),
            ("x-api-key: access_token=tok1;secret2", "x-api-key: ***"),
            ('x-api-key: access_token=tok1"secret2', "x-api-key: ***"),
            ("x-api-key: access_token=, secret123", "x-api-key: ***"),
            ("x-api-key: k1, access_token=prefix secret123", "x-api-key: ***"),
            ("x-api-key: k1 access_token=prefix secret123", "x-api-key: ***"),
            ("x-api-key: k1|access_token=prefix secret123", "x-api-key: ***"),
            ("x-api-key: access_token=t1 refresh_token=t2 secret3", "x-api-key: ***"),
            (
                "x-api-key: access_token=t1 refresh_token=t2 request failed",
                "x-api-key: ***",
            ),
            (
                "x-api-key: access_token=t1;refresh_token=t2 secret3",
                "x-api-key: ***",
            ),
            ("x-api-key: access_token=tok&secret2", "x-api-key: ***"),
            (
                "x-api-key: access_token=tok&status=200",
                "x-api-key: access_token=***&status=200",
            ),
            (
                "x-api-key: access_token=tok&refresh_token=tok2",
                "x-api-key: access_token=***&refresh_token=***",
            ),
            (
                "x_api_key=access_token=tok&next=1",
                "x_api_key=access_token=***&next=1",
            ),
            ('x-api-key: access_token="secret123"', 'x-api-key: access_token="***"'),
            (
                "x-api-key: access_token=secret123 status=200",
                "x-api-key: access_token=*** status=200",
            ),
            (
                "x-api-key: access_token=secret123, status=200",
                "x-api-key: access_token=***, status=200",
            ),
            (
                "x-api-key: access_token=t1 refresh_token=t2",
                "x-api-key: access_token=*** refresh_token=***",
            ),
            (
                "x-api-key: access_token=t1 Cookie: sid=secret2",
                "x-api-key: access_token=*** Cookie: ***",
            ),
            (
                '{"msg": "x-api-key: access_token=secret123", "next": "safe"}',
                '{"msg": "x-api-key: access_token=***", "next": "safe"}',
            ),
            ("Authorization: opaque_tok&next=1", "Authorization: ***&next=1"),
            ("Authorization: CustomScheme abc&", "Authorization: ***&"),
            ("Authorization: access_token=prefix secret123", "Authorization: ***"),
            ("Authorization: access_token: prefix secret123", "Authorization: ***"),
            (
                "Authorization: Bearer access_token=prefix secret123",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer access_token=prefix",
                "Authorization: Bearer access_token=***",
            ),
            (
                "Authorization: CustomScheme access_token=prefix secret123",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme access_token=secret",
                "Authorization: *** access_token=***",
            ),
            (
                "Authorization: opaque_tok|access_token=tok1 tok2",
                "Authorization: ***",
            ),
            (
                "Authorization: opaque_tok|access_token=tok",
                "Authorization: ***|access_token=***",
            ),
            ('x-api-key: Cookie: "sid=tok1" secret2', "x-api-key: ***"),
            ('Authorization: Cookie: "sid=tok1" secret2', "Authorization: ***"),
            ('x-api-key: Cookie: "sid=tok1", k2', "x-api-key: ***"),
            ('Authorization: Cookie: \\"sid=tok1\\" secret2', "Authorization: ***"),
            ('x-api-key: Cookie: "sid=a" access_token=b c', "x-api-key: ***"),
            ('x-api-key: Cookie: "sid=tok1"', 'x-api-key: Cookie: "***"'),
            (
                'Authorization: Cookie: "sid=tok1" status=200',
                'Authorization: Cookie: "***" status=200',
            ),
            (
                'x-api-key: Cookie: "sid=a" access_token=b',
                'x-api-key: Cookie: "***" access_token=***',
            ),
            ("x-api-key: Cookie: sid=secret123", "x-api-key: Cookie: ***"),
            (
                'x-api-key: Cookie: theme="dark", session=SECRETVALUE',
                "x-api-key: Cookie: ***",
            ),
            (
                "x-api-key: Authorization: Custom secret123",
                "x-api-key: Authorization: ***",
            ),
            ("Authorization: x-api-key: secret123", "Authorization: x-api-key: ***"),
            (
                "Authorization: Cookie: sid=secret123",
                "Authorization: Cookie: ***",
            ),
        ],
    )
    def test_coverage_complete_handoffs_under_log_all(
        self, text: str, expected: str
    ) -> None:
        self._assert_fixed_point(text, list(LOG_RULES_ALL), expected)
        assert "secret" not in scrub_log_text(text, LOG_RULES_ALL)

    @pytest.mark.parametrize("separator", [", ", "; ", " ", "|", "&"])
    def test_escaped_oauth_value_preserves_clean_anchor_chain(
        self, separator: str
    ) -> None:
        text = rf'x-api-key: access_token=\"tok1\"{separator}refresh_token=tok2'
        expected = rf'x-api-key: access_token=\"***\"{separator}refresh_token=***'
        self._assert_fixed_point(text, OAUTH, expected)
        rules = API_KEY + OAUTH

        self._assert_fixed_point(text, rules, expected)
        self._assert_compiled_fixed_point(text, rules, expected)

    @pytest.mark.parametrize("separator", [", ", "; ", " ", "|", "&"])
    def test_double_escaped_oauth_value_preserves_clean_anchor_chain(
        self, separator: str
    ) -> None:
        text = rf'x-api-key: access_token=\\"tok1\\"{separator}refresh_token=tok2'
        expected = rf'x-api-key: access_token=***{separator}refresh_token=***'
        self._assert_fixed_point(text, OAUTH, expected)
        rules = API_KEY + OAUTH

        self._assert_fixed_point(text, rules, expected)
        self._assert_compiled_fixed_point(text, rules, expected)

    @pytest.mark.parametrize(
        ("outer", "inner", "expected_inner"),
        [
            (
                "x-api-key",
                'access_token="tok1"',
                'access_token="***"',
            ),
            ("x-api-key", 'Cookie: "sid=tok1"', 'Cookie: "***"'),
            ("Authorization", 'x-api-key: "tok1"', 'x-api-key: "***"'),
            ("Authorization", "x-api-key: tok1", "x-api-key: ***"),
            (
                "x-api-key",
                "Authorization: Bearer tok1",
                "Authorization: Bearer ***",
            ),
        ],
        ids=["oauth", "cookie", "api-key-quoted", "api-key-bare", "strict-auth"],
    )
    @pytest.mark.parametrize(
        "sibling",
        [
            3,
            "safe",
            True,
            None,
            [],
            {},
            ["nested"],
            {"next": "safe"},
            {"next": ["safe", {"a": 1}]},
        ],
        ids=[
            "number",
            "string",
            "boolean",
            "null",
            "empty-array",
            "empty-object",
            "nested-array",
            "object",
            "nested-object",
        ],
    )
    @pytest.mark.parametrize(
        "separators", [(", ", ": "), (",", ":")], ids=["spaced", "compact"]
    )
    def test_clean_handoff_before_json_array_sibling_preserves_anchor_and_sibling(
        self,
        outer: str,
        inner: str,
        expected_inner: str,
        sibling: object,
        separators: tuple[str, str],
    ) -> None:
        text = json.dumps([f"{outer}: {inner}", sibling], separators=separators)
        expected = json.dumps([f"{outer}: {expected_inner}", sibling], separators=separators)

        rules = list(LOG_RULES_ALL)
        self._assert_fixed_point(text, rules, expected)
        self._assert_compiled_fixed_point(text, rules, expected)
        assert json.loads(scrub_log_text(text, LOG_RULES_ALL))[1] == sibling

    def test_clean_strict_handoff_inside_json_array_with_only_owning_lanes(self) -> None:
        text = json.dumps(["x-api-key: Authorization: Bearer tok1", 3])
        expected = json.dumps(["x-api-key: Authorization: Bearer ***", 3])
        rules = ["api_key_headers", "auth_headers_strict"]

        self._assert_fixed_point(text, rules, expected)
        self._assert_compiled_fixed_point(text, rules, expected)

    @pytest.mark.parametrize(
        ("rules", "text", "expected"),
        [
            (
                ["api_key_headers"],
                "x-api-key: Authorization: Custom secret123",
                "x-api-key: ***",
            ),
            (
                [
                    "api_key_headers",
                    "oauth_tokens",
                    "auth_headers",
                    "auth_headers_extended",
                ],
                "x-api-key: Authorization: Bearer secret123",
                "x-api-key: ***",
            ),
            (
                ["api_key_headers", "cookie_headers"],
                "x-api-key: Cookie: sid=secret123",
                "x-api-key: Cookie: ***",
            ),
            (
                ["api_key_headers", "auth_headers_strict"],
                "x-api-key: Authorization: Bearer secret123",
                "x-api-key: Authorization: Bearer ***",
            ),
            (
                ["auth_headers_strict"],
                "x-api-key: Cookie: sid=secret123",
                "x-api-key: Cookie: sid=secret123",
            ),
            (
                ["auth_headers_strict"],
                "Authorization: Cookie: sid=secret123",
                "Authorization: ***",
            ),
            (
                ["auth_headers_strict"],
                "Authorization: Authorization: Bearer tok",
                "Authorization: Authorization: Bearer ***",
            ),
            (
                ["auth_headers_strict", "cookie_headers"],
                "Authorization: Cookie: sid=secret123",
                "Authorization: Cookie: ***",
            ),
        ],
    )
    def test_active_owner_gating_matrix(
        self, rules: list[str], text: str, expected: str
    ) -> None:
        self._assert_fixed_point(text, rules, expected)

    @pytest.mark.parametrize("separator", [" ", ","])
    def test_known_scheme_credential_stops_before_following_header_with_prose(
        self, separator: str
    ) -> None:
        text = (
            f"Authorization: Bearer abc{separator}"
            "Proxy-Authorization: Basic xyz https://u@h0.internal/p"
        )
        expected = (
            f"Authorization: Bearer ***{separator}"
            "Proxy-Authorization: Basic *** https://u@h0.internal/p"
        )
        self._assert_fixed_point(text, AUTH_STRICT, expected)
        self._assert_fixed_point(
            text,
            list(LOG_RULES_ALL),
            expected.replace("https://u@", "https://***@"),
        )

    def test_back_to_back_empty_auth_anchors_preserve_after_value_fixed_point(
        self,
    ) -> None:
        for text in (
            "Authorization: " * 3,
            'Authorization: "" Authorization: ""',
            'Authorization: Authorization: ""',
        ):
            self._assert_fixed_point(text, AUTH_STRICT, text)
        self._assert_fixed_point(
            "Authorization: Authorization: Bearer tok1",
            AUTH_STRICT,
            "Authorization: Authorization: Bearer ***",
        )

    def test_every_anchor_spelling_gates_the_same(self) -> None:
        for name in reference._API_KEY_HEADER_NAMES:
            self._assert_fixed_point(
                f"{name}: secret123", ["api_key_headers"], f"{name}: ***"
            )
            self._assert_fixed_point(
                f"Authorization: {name}: secret123",
                ["auth_headers_strict"],
                "Authorization: ***",
            )
            self._assert_fixed_point(
                f"Authorization: {name}: secret123",
                ["auth_headers_strict", "api_key_headers"],
                f"Authorization: {name}: ***",
            )
        for name in reference._OAUTH_KEY_NAMES:
            self._assert_fixed_point(
                f"Authorization: {name}=secret",
                ["auth_headers_strict"],
                "Authorization: ***",
            )
            self._assert_fixed_point(
                f"Authorization: {name}=secret",
                ["auth_headers_strict", "oauth_tokens"],
                f"Authorization: {name}=***",
            )
        for name in reference._AUTH_HEADER_NAMES:
            self._assert_fixed_point(
                f"{name}: secret123",
                ["auth_headers_strict"],
                f"{name}: ***",
            )
            self._assert_fixed_point(
                f"x-api-key: {name}: secret123",
                ["api_key_headers"],
                "x-api-key: ***",
            )
            self._assert_fixed_point(
                f"x-api-key: {name}: secret123",
                ["api_key_headers", "auth_headers_strict"],
                f"x-api-key: {name}: ***",
            )

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: Bearer access_token=tok db connection dropped",
                "Authorization: Bearer *** db connection dropped",
            ),
            (
                "Authorization: Bearer x-api-key:tok request failed",
                "Authorization: Bearer *** request failed",
            ),
            (
                "Authorization: Bearer access_token=tok",
                "Authorization: Bearer access_token=***",
            ),
            (
                "Authorization: Bearer Cookie: sid=secret123",
                "Authorization: Bearer Cookie: ***",
            ),
        ],
    )
    def test_non_strict_default_preserves_prose(self, text: str, expected: str) -> None:
        self._assert_fixed_point(text, list(LOG_RULES_DEFAULT), expected)

    @pytest.mark.parametrize("comma", [",", ", "], ids=["compact", "ows"])
    @pytest.mark.parametrize(
        "tail",
        [
            '"next": "safe" SECRET2',
            '"next": SECRET2',
            "true, SECRET2",
            '"next": "safe", SECRET2',
            '["safe"], SECRET2',
            '{"next": "safe"}, SECRET2',
        ],
        ids=[
            "quoted",
            "unquoted",
            "scalar-sibling",
            "quoted-sibling",
            "array-sibling",
            "object-sibling",
        ],
    )
    def test_malformed_handoff_sibling_tail_fails_closed(
        self, comma: str, tail: str
    ) -> None:
        text = 'x-api-key: access_token="tok1\\\\"' + comma + tail

        got = scrub_log_text(text, LOG_RULES_ALL)

        assert got == "x-api-key: ***"
        assert "SECRET2" not in got
        assert got == reference_scrub_log_text(text, LOG_RULES_ALL)
        assert scrub_log_text(got, LOG_RULES_ALL) == got
        self._assert_compiled_fixed_point(text, list(LOG_RULES_ALL), "x-api-key: ***")

    @pytest.mark.parametrize("comma", [",", ", "], ids=["compact", "ows"])
    def test_complete_handoff_sibling_sequence_preserves_tail(self, comma: str) -> None:
        text = 'x-api-key: access_token="tok1\\\\"' + comma + "true, 3]"
        expected = 'x-api-key: access_token="***"' + comma + "true, 3]"

        self._assert_fixed_point(text, list(LOG_RULES_ALL), expected)
        self._assert_compiled_fixed_point(text, list(LOG_RULES_ALL), expected)

    @pytest.mark.parametrize("shape", ["raw", "nested", "repr"])
    @pytest.mark.parametrize("member_key", ["\\", '\":', '\\\":'])
    def test_backslash_member_names_survive_strict_sibling_parsing(
        self, shape: str, member_key: str
    ) -> None:
        def encode(header: str) -> str:
            array = json.dumps([header, {"": {member_key: None}}])
            if shape == "raw":
                return array
            if shape == "nested":
                return json.dumps({"payload": array})
            return repr({"payload": array})

        text = encode("Authorization: SECRETMARK42\\")
        expected = encode("Authorization: ***")

        masked = scrub_log_text(text, AUTH_STRICT)

        assert reference_scrub_log_text(text, AUTH_STRICT) == expected
        assert masked == expected
        assert scrub_log_text(masked, AUTH_STRICT) == masked

    def test_repr_array_sibling_containing_single_quote_survives(self) -> None:
        text = repr({"payload": json.dumps(["Authorization: SECRETMARK42\\", "'"])})
        expected = repr({"payload": json.dumps(["Authorization: ***", "'"])})

        masked = scrub_log_text(text, AUTH_STRICT)

        assert reference_scrub_log_text(text, AUTH_STRICT) == expected
        assert masked == expected
        assert scrub_log_text(masked, AUTH_STRICT) == masked

    def test_complete_handoff_sibling_sequence_preserves_enclosing_quote_logfmt(
        self,
    ) -> None:
        text = "['x-api-key: access_token=\"tok1\\\\\", true]' status=200"
        expected = "['x-api-key: access_token=\"***\", true]' status=200"

        self._assert_fixed_point(text, list(LOG_RULES_ALL), expected)
        self._assert_compiled_fixed_point(text, list(LOG_RULES_ALL), expected)

    def test_enclosing_quote_glued_field_shaped_tail_is_masked(self) -> None:
        text = 'x-api-key: access_token="tok1\\\\", true]\'SECRET2=200'

        got = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRET2" not in got
        assert got == reference_scrub_log_text(text, LOG_RULES_ALL)
        assert scrub_log_text(got, LOG_RULES_ALL) == got
        self._assert_compiled_fixed_point(text, list(LOG_RULES_ALL), got)

    @pytest.mark.parametrize(
        "sibling",
        ["3", '"safe"', "true", "null", "[]", "{}", '["nested"]', '{"next": "safe"}'],
        ids=[
            "number",
            "string",
            "boolean",
            "null",
            "empty-array",
            "empty-object",
            "nested-array",
            "object",
        ],
    )
    @pytest.mark.parametrize(
        "closer",
        ["}", "]", "]',"],
        ids=["object", "array", "array-enclosing-quote"],
    )
    def test_malformed_array_sibling_closer_tail_is_masked(
        self, sibling: str, closer: str
    ) -> None:
        text = 'x-api-key: access_token="tok1\\\\"' + f", {sibling}{closer}SECRET2"

        got = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRET2" not in got
        assert got == reference_scrub_log_text(text, LOG_RULES_ALL)
        assert scrub_log_text(got, LOG_RULES_ALL) == got
        self._assert_compiled_fixed_point(text, list(LOG_RULES_ALL), got)

    @pytest.mark.parametrize("outer", ["x-api-key", "Authorization"])
    @pytest.mark.parametrize("separator", [" ", ", "])
    @pytest.mark.parametrize(
        "inner",
        [
            "access_token=tok",
            'access_token="tok"',
            'Cookie: "sid=tok"',
            "Authorization: Bearer tok",
        ],
    )
    def test_handoff_logfmt_prefix_does_not_hide_a_dirty_tail(
        self, outer: str, separator: str, inner: str
    ) -> None:
        text = f'{outer}: {inner}{separator}status=200, c="raw-secret"'

        got = scrub_log_text(text, LOG_RULES_ALL)

        assert got == f"{outer}: ***"
        assert "raw-secret" not in got
        assert got == reference_scrub_log_text(text, LOG_RULES_ALL)
        assert scrub_log_text(got, LOG_RULES_ALL) == got
        self._assert_compiled_fixed_point(text, list(LOG_RULES_ALL), got)
        if outer == "x-api-key":
            redactor = CompiledRedactor([Rule.builtin("all", "log:all")])
            folded_text = text.replace("x-api-key", "x-api-\u200bkey")
            assert redactor.scrub_folded(
                folded_text, mode="nfkc_default_ignorable"
            ) == "x-api-\u200bkey: ***"

    @pytest.mark.parametrize("separator", [" ", ", "])
    def test_handoff_preserves_a_clean_multi_field_tail_and_anchor_chain(
        self, separator: str
    ) -> None:
        text = (
            "x-api-key: access_token=tok"
            f"{separator}status=200, next=1 refresh_token=tok2"
        )
        expected = (
            "x-api-key: access_token=***"
            f"{separator}status=200, next=1 refresh_token=***"
        )

        self._assert_fixed_point(text, API_KEY + OAUTH, expected)
        self._assert_compiled_fixed_point(text, API_KEY + OAUTH, expected)

    def test_deep_logfmt_tail_stays_iterative(self) -> None:
        fields = 4_000
        text = (
            "x-api-key: access_token=tok"
            + ' status=200"' * fields
            + " status=200"
        )
        expected = (
            "x-api-key: access_token=***"
            + ' status=200"' * fields
            + " status=200"
        )

        self._assert_fixed_point(text, API_KEY + OAUTH, expected)
        self._assert_compiled_fixed_point(text, API_KEY + OAUTH, expected)

    def test_memoized_flood_shapes_fail_closed(self) -> None:
        flood = "x-api-key: " + "access_token=a|" * 64 + " secret"
        assert scrub_log_text(flood, ["api_key_headers", "oauth_tokens"]) == "x-api-key: ***"
        nested = "x-api-key: " + "access_token=" * 64 + "tok"
        assert (
            scrub_log_text(nested, ["api_key_headers", "oauth_tokens"])
            == "x-api-key: access_token=***"
        )
        chain = "x-api-key: " + "access_token=t;" * 64 + " secret"
        assert scrub_log_text(chain, ["api_key_headers", "oauth_tokens"]) == "x-api-key: ***"

    @pytest.mark.parametrize(
        ("unit", "suffix"),
        [('access_token="a"}', " secret"), ('access_token=a"&', "secret")],
        ids=["closer", "quote-ampersand"],
    )
    @pytest.mark.parametrize("hops", [1, 2, 3, 400], ids=["one", "two", "three", "deep"])
    def test_structural_handoff_chain_stays_iterative_and_fails_closed(
        self, unit: str, suffix: str, hops: int
    ) -> None:
        text = "x-api-key: " + unit * hops + suffix
        rules = ["api_key_headers", "oauth_tokens"]

        assert reference_scrub_log_text(text, rules) == "x-api-key: ***"
        masked = scrub_log_text(text, rules)
        assert masked == "x-api-key: ***"
        assert scrub_log_text(masked, rules) is masked
        assert reference_scrub_log_text(masked, rules) == masked

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: Bearer secret&status=200",
                "Authorization: Bearer ***&status=200",
            ),
            (
                'Authorization: Bearer "secret"&status=200',
                "Authorization: Bearer ***&status=200",
            ),
        ],
        ids=["bare", "quoted"],
    )
    def test_known_scheme_non_query_ampersand_preserves_a_logfmt_sibling(
        self, text: str, expected: str
    ) -> None:
        rules = ["auth_headers_strict"]

        assert scrub_log_text(text, rules) == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert scrub_log_text(expected, rules) is expected

    @pytest.mark.parametrize("shape", ["raw", "json", "repr"])
    def test_quoted_oauth_then_cookie_chain_preserves_container(
        self, shape: str
    ) -> None:
        value = "x-api-key: client_assertion:'SECRETMARK42' Cookie: sid=SECRETMARK43"
        expected_value = "x-api-key: client_assertion:'***' Cookie: ***"
        if shape == "raw":
            text = value
            expected = expected_value
        else:
            record = {"msg": value, "next": "safe"}
            expected_record = {"msg": expected_value, "next": "safe"}
            if shape == "json":
                text = json.dumps(record)
                expected = json.dumps(expected_record)
            else:
                text = repr({"payload": json.dumps(record)})
                expected = repr({"payload": json.dumps(expected_record)})
        rules = API_KEY + OAUTH + COOKIE

        got = scrub_log_text(text, rules)

        assert got == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert scrub_log_text(got, rules) == got
        redactor = CompiledRedactor(
            [Rule.builtin(name, f"log:{name}") for name in rules]
        )
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected
        if shape == "json":
            assert json.loads(got)["next"] == "safe"
        elif shape == "repr":
            outer = ast.literal_eval(got)
            assert json.loads(outer["payload"])["next"] == "safe"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: &api_key=secret1 secret2",
                "Authorization: ***",
            ),
            (
                "x-api-key: k1&api_key=secret1 secret2",
                "x-api-key: ***",
            ),
            (
                "Authorization: Bearer tok&api_key=secret1 secret2",
                "Authorization: Bearer ***",
            ),
            (
                "x-api-key: k1&authorization=secret1 secret2",
                "x-api-key: ***&authorization=***",
            ),
            (
                "x-api-key: k1&api_key=secret1 status=200",
                "x-api-key: ***&api_key=*** status=200",
            ),
            (
                "x-api-key: k1, api_key=secret1 secret2",
                "x-api-key: ***, api_key=***",
            ),
        ],
        ids=[
            "authorization-nested-api-key",
            "api-key-nested-api-key-rejects",
            "bearer-nested-api-key",
            "api-key-nested-authorization",
            "api-key-query-sibling-status",
            "api-key-flattened-comma",
        ],
    )
    def test_uri_query_header_handoffs_match_the_cache_free_oracle(
        self, text: str, expected: str
    ) -> None:
        self._assert_fixed_point(text, list(LOG_RULES_ALL), expected)
        assert "secret1" not in scrub_log_text(text, LOG_RULES_ALL)
        assert "secret2" not in scrub_log_text(text, LOG_RULES_ALL)

    def test_scheme_collapsed_correlation_anchor_handoffs_match_oracle(self) -> None:
        token = "Bearer~2cfeea2142b1"
        cases = [
            (
                f"Authorization: {token} Cookie: sid=secret123",
                AUTH_STRICT,
                f"Authorization: {token} ***",
            ),
            (
                f"Authorization: {token} Cookie: sid=secret123",
                list(LOG_RULES_ALL),
                f"Authorization: {token} Cookie: ***",
            ),
            (
                f"Authorization: {token} Cookie: sid=secret123",
                AUTH_STRICT + COOKIE,
                f"Authorization: {token} Cookie: ***",
            ),
            (
                f"Authorization: {token} x-api-key: secret123",
                AUTH_STRICT,
                f"Authorization: {token} ***",
            ),
            (
                f"Authorization: {token} x-api-key: secret123",
                list(LOG_RULES_ALL),
                f"Authorization: {token} x-api-key: ***",
            ),
            (
                f"Authorization: {token} x-api-key: secret123",
                AUTH_STRICT + API_KEY,
                f"Authorization: {token} x-api-key: ***",
            ),
        ]
        for text, rules, expected in cases:
            self._assert_fixed_point(text, rules, expected)
            assert "secret123" not in scrub_log_text(text, rules)
        for text, rules, expected in cases:
            self._assert_compiled_fixed_point(text, rules, expected)

    @pytest.mark.parametrize("shape", ["raw", "repr", "repr_solo", "raw_array"])
    @pytest.mark.parametrize(
        ("rules", "spec"),
        [(AUTH_STRICT, "log:auth_headers_strict"), (list(LOG_RULES_ALL), "log:all")],
        ids=["strict", "all"],
    )
    def test_scheme_collapsed_correlation_clean_payload_survives_wrapped_containers(
        self, shape: str, rules: list[str], spec: str
    ) -> None:
        value = "Authorization: Bearer~2cfeea2142b1"
        text = serialize_container(value, shape)

        out = scrub_log_text(text, rules)

        assert out is text
        assert reference_scrub_log_text(text, rules) == text
        redactor = CompiledRedactor([Rule.builtin("auth", spec)])
        assert redactor.scrub(text) == text
        assert_serializer_sibling(out, shape, require_mask=False)

    @pytest.mark.parametrize("shape", ["raw", "repr", "repr_solo", "raw_array"])
    @pytest.mark.parametrize(
        ("rules", "spec"),
        [(AUTH_STRICT, "log:auth_headers_strict"), (list(LOG_RULES_ALL), "log:all")],
        ids=["strict", "all"],
    )
    def test_scheme_collapsed_correlation_wrapped_diagnostics_fail_closed(
        self, shape: str, rules: list[str], spec: str
    ) -> None:
        value = "Proxy-Authorization: BEARER~2cfeea2142b1 :: 401 Unauthorized"
        expected = serialize_container("Proxy-Authorization: ***", shape)
        text = serialize_container(value, shape)

        out = scrub_log_text(text, rules)

        assert out == expected
        assert "2cfeea2142b1" not in out
        assert reference_scrub_log_text(text, rules) == expected
        assert reference.reference_scrub_log_text_once(text, rules) == expected
        assert scrub_log_text(out, rules) == out
        redactor = CompiledRedactor([Rule.builtin("auth", spec)])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out
        assert_serializer_sibling(out, shape)


class TestCloserAndQuoteLedStrictFrames:
    """Independent literal and secret-absence vectors for closer-led and
    quote-led credentials across strict, API-key, preset, and composed
    redactor lanes, paired with genuine empty outer-frame controls."""

    @pytest.mark.parametrize(
        ("text", "rules", "expected", "secret"),
        [
            (
                "Authorization: Bearer }]abcdef123456",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "abcdef123456",
            ),
            (
                "Authorization: Bearer }]abcdef123456",
                AUTH_STRICT,
                "Authorization: Bearer ***",
                "abcdef123456",
            ),
            (
                "Authorization: Basic }]dXNlcjpwYXNz",
                LOG_RULES_ALL,
                "Authorization: Basic ***",
                "dXNlcjpwYXNz",
            ),
            (
                "x-api-key: )]sk-live-1",
                API_KEY,
                "x-api-key: ***",
                "sk-live-1",
            ),
            (
                "x-api-key: )]sk-live-1",
                LOG_RULES_ALL,
                "x-api-key: ***",
                "sk-live-1",
            ),
            (
                "Authorization: Bearer ),secret",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: Bearer ) }abcdef123456",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "abcdef123456",
            ),
            (
                'Authorization: Bearer }"secret',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                'Authorization: Bearer ", }secret',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: Bearer Token )]secret",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: CustomScheme )]secret",
                LOG_RULES_ALL,
                "Authorization: ***",
                "secret",
            ),
            (
                "x-api-key: &]secret",
                API_KEY,
                "x-api-key: ***",
                "secret",
            ),
            (
                "Authorization: Bearer ) , secret",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: Bearer ) ; secret",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: Bearer ) ) secret",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: Bearer ) } abcdef123456",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "abcdef123456",
            ),
            (
                'Authorization: Bearer \\", }secret',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                'Authorization: Bearer \\\\", }secret',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: Bearer '',secret",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: Bearer &]secret",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "x-api-key: k1 )]sk-live-1",
                API_KEY,
                "x-api-key: ***",
                "sk-live-1",
            ),
            (
                'x-api-key: """',
                API_KEY,
                "x-api-key: ***",
                '"',
            ),
            (
                'x-api-key: """ secret',
                API_KEY,
                "x-api-key: ***",
                "secret",
            ),
            (
                'x-api-key: \\\\" secret1234567890',
                API_KEY,
                "x-api-key: ***",
                "secret1234567890",
            ),
            (
                'x-api-key: ""secret, k3',
                API_KEY,
                "x-api-key: ***",
                "secret",
            ),
            (
                'Authorization: ""secret, k3',
                AUTH_STRICT,
                "Authorization: ***",
                "secret",
            ),
            (
                'x-api-key: ""secret, next=1',
                API_KEY,
                "x-api-key: ***, next=1",
                "secret",
            ),
            (
                'x-api-key: *** ",secret',
                API_KEY,
                "x-api-key: *** ***",
                "secret",
            ),
            (
                'Authorization: Bearer ), "secret"',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                'Authorization: Bearer ), "next": "unclosed',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "unclosed",
            ),
            (
                'Authorization: Bearer ) "next": 1',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "next",
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )] trailing",
                LOG_RULES_ALL,
                "[(Authorization: Bearer ), (x-api-key: ***",
                "trailing",
            ),
            (
                "Authorization: Bearer , )SECRETMARK42",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer ,&SECRETMARK42",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer ; ) )SECRETMARK42",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer : ) )SECRETMARK42",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer :&&SECRETMARK42",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                'Authorization: Bearer "" )SECRETMARK42',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer abcdef123456, )SECRETMARK42",
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                'Authorization: Bearer "token" )SECRETMARK42',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: , & )SECRETMARK42",
                AUTH_STRICT,
                "Authorization: ***",
                "SECRETMARK42",
            ),
            (
                "x-api-key: , ) )SECRETMARK42",
                API_KEY,
                "x-api-key: ***",
                "SECRETMARK42",
            ),
            (
                'x-api-key: , \\"SECRETMARK42',
                API_KEY,
                "x-api-key: ***",
                "SECRETMARK42",
            ),
            (
                "x-api-key: ; ) )SECRETMARK42",
                API_KEY,
                "x-api-key: ***",
                "SECRETMARK42",
            ),
            (
                "x-api-key: : ) )SECRETMARK42",
                API_KEY,
                "x-api-key: ***",
                "SECRETMARK42",
            ),
            (
                'Authorization: Bearer ) "safe" "SECRETMARK42',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                'Authorization: Bearer ) "safe" ""SECRETMARK42',
                LOG_RULES_ALL,
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                'x-api-key: ) "safe" ""SECRETMARK42',
                API_KEY,
                "x-api-key: ***",
                "SECRETMARK42",
            ),
        ],
        ids=[
            "bearer-closer-run-all",
            "bearer-closer-run-strict",
            "basic-closer-run-all",
            "api-key-closer-run-standalone",
            "api-key-closer-run-all",
            "bearer-closer-comma-glued",
            "bearer-spaced-closer-glued",
            "bearer-closer-quote-glued",
            "bearer-unclosed-quote-spaced-closer",
            "bearer-nested-scheme-closer-run",
            "unknown-scheme-closer-run",
            "api-key-ampersand-closer-glued",
            "bearer-spaced-comma-secret",
            "bearer-spaced-semicolon-secret",
            "bearer-spaced-closer-secret",
            "bearer-spaced-closer-and-content",
            "bearer-escaped-unclosed-quote-tail",
            "bearer-double-escaped-unclosed-quote-tail",
            "bearer-empty-quote-comma-glued",
            "bearer-ampersand-closer-glued",
            "api-key-midvalue-closer-run",
            "api-key-triple-quote-lone",
            "api-key-triple-quote-secret",
            "api-key-double-escaped-unclosed-quote-content",
            "api-key-empty-quote-glued-list-tail",
            "auth-empty-quote-glued-list-tail",
            "api-key-empty-quote-glued-field-tail",
            "api-key-preserved-prefix-comma-quote",
            "bearer-sibling-key-secret-value",
            "bearer-sibling-key-unclosed-value",
            "bearer-spaced-quoted-key-no-comma",
            "empty-frame-chain-trailing-content",
            "bearer-record-comma-spaced-closer",
            "bearer-record-comma-compact-ampersand",
            "bearer-record-semicolon-multiple-closers",
            "bearer-record-colon-multiple-closers",
            "bearer-colon-double-ampersand",
            "bearer-empty-quote-spaced-closer",
            "bearer-token-record-comma-closer",
            "bearer-quoted-token-spaced-closer",
            "auth-record-comma-ampersand-closer",
            "api-key-record-comma-multiple-closers",
            "api-key-record-comma-escaped-quote",
            "api-key-record-semicolon-multiple-closers",
            "api-key-record-colon-multiple-closers",
            "bearer-closed-quote-then-unclosed-credential",
            "bearer-closed-quote-then-empty-glued-credential",
            "api-key-closed-quote-then-empty-glued-credential",
        ],
    )
    def test_closer_led_credentials_fail_closed(
        self, text: str, rules: list[str] | tuple[str, ...], expected: str, secret: str
    ) -> None:
        got = scrub_log_text(text, rules)
        assert got == expected
        assert secret not in got
        assert scrub_log_text(got, rules) == got
        assert reference_scrub_log_text(text, rules) == expected

    @pytest.mark.parametrize(
        ("text", "expected", "secret"),
        [
            (
                "Authorization: Bearer }]abcdef123456",
                "Authorization: Bearer ***",
                "abcdef123456",
            ),
            (
                "Authorization: Basic }]dXNlcjpwYXNz",
                "Authorization: Basic ***",
                "dXNlcjpwYXNz",
            ),
            (
                "Authorization: Bearer ),secret",
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: Bearer ) }abcdef123456",
                "Authorization: Bearer ***",
                "abcdef123456",
            ),
            (
                'Authorization: Bearer ) "secret"',
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                'Authorization: Bearer }"secret',
                "Authorization: Bearer ***",
                "secret",
            ),
            ('Authorization: ""secret', "Authorization: ***", "secret"),
            (
                'Authorization: Bearer ", }secret',
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: Bearer Token )]secret",
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                'Authorization: Bearer "",SECRETMARK42',
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer , )SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer ,&SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer ; ) )SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer : ) )SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                'Authorization: Bearer "" )SECRETMARK42',
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer abcdef123456, )SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                'Authorization: Bearer "token" )SECRETMARK42',
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer abcdef123456, db prose",
                "Authorization: Bearer ***, db prose",
                "abcdef123456",
            ),
            (
                'Authorization: Bearer ) "safe" "SECRETMARK42',
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                'Authorization: Bearer ) "safe" ""SECRETMARK42',
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                'authorization=""raw-secret&status=200',
                "authorization=***&status=200",
                "raw-secret",
            ),
            (
                'proxy_authorization: ""raw-secret',
                "proxy_authorization: ***",
                "raw-secret",
            ),
            (
                'Proxy-Authorization=Bearer "raw-secret"&status=200',
                "Proxy-Authorization=Bearer ***&status=200",
                "raw-secret",
            ),
            (
                'Authorization=Bearer token="raw-secret"&status=200',
                "Authorization=Bearer ***&status=200",
                "raw-secret",
            ),
            (
                "Authorization: Bearer ''raw-secret",
                "Authorization: Bearer ***",
                "raw-secret",
            ),
            (
                'Authorization: Bearer \\"raw-secret\\"',
                "Authorization: Bearer ***",
                "raw-secret",
            ),
            (
                'Authorization: Bearer \\\\"raw-secret\\\\"',
                "Authorization: Bearer ***",
                "raw-secret",
            ),
            (
                'Bearer abcdef1234567890"raw-secret',
                "Bearer ***",
                "raw-secret",
            ),
            ("Bearer abcdef1234567890,raw-secret", "Bearer ***", "raw-secret"),
            (
                "Bearer abcdef1234567890 db connection dropped",
                "Bearer *** db connection dropped",
                "abcdef1234567890",
            ),
            (
                "Authorization: Bearer abcdef123456,raw-secret",
                "Authorization: Bearer ***",
                "raw-secret",
            ),
            (
                "Authorization: Bearer abcdef123456;raw-secret",
                "Authorization: Bearer ***",
                "raw-secret",
            ),
            (
                'Authorization: Bearer abcdef123456"raw-secret',
                "Authorization: Bearer ***",
                "raw-secret",
            ),
            (
                "Authorization: Bearer abcdef123456\\secret",
                "Authorization: Bearer ***",
                "secret",
            ),
            (
                "Authorization: Bearer abcdef123456, status=200",
                "Authorization: Bearer ***, status=200",
                "abcdef123456",
            ),
            (
                "Authorization: Bearer abcdef123456; status=200",
                "Authorization: Bearer ***; status=200",
                "abcdef123456",
            ),
        ],
        ids=[
            "bearer-closer-run",
            "basic-closer-run",
            "bearer-closer-comma-glued",
            "bearer-spaced-closer-glued",
            "bearer-spaced-closer-quoted",
            "bearer-closer-quote-glued",
            "auth-empty-quote-glued",
            "bearer-unclosed-quote-spaced-closer",
            "bearer-nested-scheme-closer-run",
            "bearer-empty-quote-compact-comma-secret",
            "bearer-record-comma-spaced-closer",
            "bearer-record-comma-compact-ampersand",
            "bearer-record-semicolon-multiple-closers",
            "bearer-record-colon-multiple-closers",
            "bearer-empty-quote-spaced-closer",
            "bearer-token-record-comma-closer",
            "bearer-quoted-token-spaced-closer",
            "bearer-clean-comma-trailing-prose",
            "bearer-closed-quote-then-unclosed-credential",
            "bearer-closed-quote-then-empty-glued-credential",
            "logfmt-scheme-less-empty-quote-glued",
            "proxy-scheme-less-empty-quote-glued",
            "proxy-logfmt-quoted-credential",
            "logfmt-malformed-quoted-param",
            "bearer-single-empty-quote-glued",
            "bearer-escaped-quoted-credential",
            "bearer-double-escaped-quoted-credential",
            "standalone-quote-glued-tail",
            "standalone-comma-glued-tail",
            "standalone-trailing-prose",
            "header-compact-comma-tail",
            "header-compact-semicolon-tail",
            "header-quote-glued-tail",
            "header-backslash-glued-tail",
            "header-clean-comma-record-tail",
            "header-clean-semicolon-record-tail",
        ],
    )
    def test_default_lane_does_not_expose_original_auth_credentials(
        self, text: str, expected: str, secret: str
    ) -> None:
        got = scrub_log_text(text, LOG_RULES_DEFAULT)

        assert got == expected
        assert secret not in got
        assert scrub_log_text(got, LOG_RULES_DEFAULT) == got
        assert reference_scrub_log_text(text, LOG_RULES_DEFAULT) == expected

        redactor = CompiledRedactor([Rule.builtin("default", "log:default")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected
        folded = text.replace("Authorization", "Authoriz\u200bation")
        folded_out = redactor.scrub_folded(folded, mode="nfkc_default_ignorable")
        assert secret not in folded_out
        assert "***" in folded_out
        assert (
            redactor.scrub_folded(folded_out, mode="nfkc_default_ignorable")
            == folded_out
        )

    @pytest.mark.parametrize("shape", ["raw", "repr", "repr_solo", "raw_array"])
    @pytest.mark.parametrize(
        ("value", "expected_value"),
        [
            (
                'Authorization: Bearer token="raw-secret"',
                "Authorization: Bearer ***",
            ),
            ('Authorization: ""raw-secret', "Authorization: ***"),
        ],
        ids=["malformed-quoted-param", "scheme-less-empty-quote-glued"],
    )
    def test_default_lane_escaped_containers_preserve_siblings(
        self, shape: str, value: str, expected_value: str
    ) -> None:
        text = serialize_container(value, shape)
        expected = serialize_container(expected_value, shape)

        got = scrub_log_text(text, LOG_RULES_DEFAULT)

        assert got == expected
        assert "raw-secret" not in got
        assert scrub_log_text(got, LOG_RULES_DEFAULT) == got
        assert reference_scrub_log_text(text, LOG_RULES_DEFAULT) == expected
        assert_serializer_sibling(got, shape)

    @pytest.mark.parametrize(
        ("text", "rules", "prefix", "secret"),
        [
            (
                'Authorization: Bearer ) "secret"',
                LOG_RULES_ALL,
                "Authorization: Bearer ",
                "secret",
            ),
            (
                'x-api-key: ""secret',
                API_KEY,
                "x-api-key: ",
                "secret",
            ),
            (
                'x-api-key: ""secret',
                LOG_RULES_ALL,
                "x-api-key: ",
                "secret",
            ),
            (
                'Authorization: ""secret',
                AUTH_STRICT,
                "Authorization: ",
                "secret",
            ),
            (
                'Authorization: ""secret',
                LOG_RULES_ALL,
                "Authorization: ",
                "secret",
            ),
            (
                'x-api-key: *** ""secret',
                API_KEY,
                "x-api-key: *** ",
                "secret",
            ),
            (
                'Authorization: *** ""secret',
                AUTH_STRICT,
                "Authorization: *** ",
                "secret",
            ),
            (
                'Authorization: Bearer ) " secret"',
                LOG_RULES_ALL,
                "Authorization: Bearer ",
                "secret",
            ),
            (
                "x-api-key: ''secret",
                API_KEY,
                "x-api-key: ",
                "secret",
            ),
            (
                "Authorization: ''secret",
                AUTH_STRICT,
                "Authorization: ",
                "secret",
            ),
            (
                'x-api-key: \\"\\"secret',
                API_KEY,
                "x-api-key: ",
                "secret",
            ),
            (
                'x-api-key: """secret',
                API_KEY,
                "x-api-key: ",
                "secret",
            ),
        ],
        ids=[
            "bearer-spaced-closer-quoted",
            "api-key-empty-quote-glued-standalone",
            "api-key-empty-quote-glued-all",
            "auth-empty-quote-glued-strict",
            "auth-empty-quote-glued-all",
            "api-key-preserved-prefix-empty-quote-glued",
            "auth-preserved-prefix-empty-quote-glued",
            "bearer-spaced-quoted-space-secret",
            "api-key-single-quote-glued",
            "auth-single-quote-glued",
            "api-key-escaped-empty-quote-glued",
            "api-key-triple-quote-glued",
        ],
    )
    def test_quote_led_glued_credentials_fail_closed(
        self, text: str, rules: list[str] | tuple[str, ...], prefix: str, secret: str
    ) -> None:
        got = scrub_log_text(text, rules)
        assert got == f"{prefix}***"
        assert got.startswith(prefix)
        assert secret not in got
        assert scrub_log_text(got, rules) == got
        assert reference_scrub_log_text(text, rules) == got

    @pytest.mark.parametrize(
        ("text", "secret"),
        [
            ("Authorization: Bearer }]abcdef123456", "abcdef123456"),
            ("Authorization: Basic }]dXNlcjpwYXNz", "dXNlcjpwYXNz"),
            ("x-api-key: )]sk-live-1", "sk-live-1"),
            ("Authorization: Bearer ),secret", "secret"),
            ("Authorization: Bearer ) }abcdef123456", "abcdef123456"),
            ('Authorization: Bearer ) "secret"', "secret"),
            ('Authorization: Bearer }"secret', "secret"),
            ('x-api-key: ""secret', "secret"),
            ('Authorization: ""secret', "secret"),
            ("Authorization: Bearer ) ; secret", "secret"),
            ("Authorization: Bearer &]secret", "secret"),
            ("x-api-key: k1 )]sk-live-1", "sk-live-1"),
            ('x-api-key: ""secret, k3', "secret"),
            ('Authorization: Bearer ), "secret"', "secret"),
            ("[(Authorization: Bearer ), (x-api-key: )] trailing", "trailing"),
        ],
    )
    def test_compiled_redactor_presets_and_composed_builtins_mask_closer_and_quote_led_secrets(
        self, text: str, secret: str
    ) -> None:
        preset = CompiledRedactor([Rule.builtin("all", "log:all")])
        composed = CompiledRedactor(
            [
                Rule.builtin("auth", "log:auth_headers"),
                Rule.builtin("auth_ext", "log:auth_headers_extended"),
                Rule.builtin("auth_strict", "log:auth_headers_strict"),
                Rule.builtin("api_key", "log:api_key_headers"),
                Rule.builtin("cookie", "log:cookie_headers"),
                Rule.builtin("oauth", "log:oauth_tokens"),
            ]
        )
        staged = [
            CompiledRedactor(
                [
                    Rule.builtin("auth", "log:auth_headers", stage=auth_stage),
                    Rule.builtin("auth_ext", "log:auth_headers_extended", stage=auth_stage),
                    Rule.builtin("auth_strict", "log:auth_headers_strict", stage=auth_stage),
                    Rule.builtin("api_key", "log:api_key_headers", stage=key_stage),
                    Rule.builtin("cookie", "log:cookie_headers", stage=key_stage),
                    Rule.builtin("oauth", "log:oauth_tokens", stage=key_stage),
                ]
            )
            for auth_stage, key_stage in ((0, 1), (1, 0))
        ]

        for redactor in (preset, composed, *staged):
            got = redactor.scrub(text)
            assert secret not in got
            assert "***" in got
            assert redactor.scrub(got) == got
            folded = text.replace("api-key", "api-\u200bkey").replace(
                "Authorization", "Authoriz\u200bation"
            )
            got_folded = redactor.scrub_folded(
                folded, mode="nfkc_default_ignorable"
            )
            assert secret not in got_folded
            assert "***" in got_folded
            assert (
                redactor.scrub_folded(got_folded, mode="nfkc_default_ignorable")
                == got_folded
            )

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("(Authorization: Bearer )", "(Authorization: Bearer )"),
            ("((Authorization: Bearer ))", "((Authorization: Bearer ))"),
            (
                '{"msg": "Authorization: Bearer "}',
                '{"msg": "Authorization: Bearer "}',
            ),
            ("(Authorization: ) Cookie: sid=1", "(Authorization: ) Cookie: ***"),
            ('{"x-api-key": ""}', '{"x-api-key": ""}'),
            (
                '{"Authorization": "", "next": "safe"}',
                '{"Authorization": "", "next": "safe"}',
            ),
            (
                'Authorization: Bearer ), "next": 1',
                'Authorization: Bearer ), "next": 1',
            ),
            (
                'Authorization: Bearer ), "next": "safe"',
                'Authorization: Bearer ), "next": "safe"',
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )]",
                "[(Authorization: Bearer ), (x-api-key: )]",
            ),
            (
                "[(Authorization: Bearer ), (Authorization: Bearer ), "
                "(Authorization: Bearer )]",
                "[(Authorization: Bearer ), (Authorization: Bearer ), "
                "(Authorization: Bearer )]",
            ),
            (
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
                "[(Authorization: Bearer ), (x-api-key: )] status=200",
            ),
            (
                '{"k": "v", "msg": "(Authorization: Bearer )", "next": "safe"}',
                '{"k": "v", "msg": "(Authorization: Bearer )", "next": "safe"}',
            ),
            ("Authorization: Bearer , )", "Authorization: Bearer , )"),
            ("x-api-key: , request_id=abc", "x-api-key: , request_id=abc"),
            ("x-api-key: , , ", "x-api-key: , , "),
            ('x-api-key: , "k2"', 'x-api-key: ***'),
            ("x-api-key: k1, )", "x-api-key: ***, )"),
            ("x-api-key: k1,&status=200", "x-api-key: ***,&status=200"),
            (
                "Authorization=Bearer abcdef123456,&status=200",
                "Authorization=Bearer ***,&status=200",
            ),
            ('Authorization: Bearer "" )', 'Authorization: Bearer "" )'),
            ('x-api-key: "" )', 'x-api-key: "" )'),
            (
                "Authorization: Bearer abcdef123456 )",
                "Authorization: Bearer *** )",
            ),
        ],
    )
    def test_genuine_empty_outer_frames_stay_intact_under_all(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, LOG_RULES_ALL) == expected
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == expected
        redactor = CompiledRedactor([Rule.builtin("all", "log:all")])
        assert redactor.scrub(text) == expected

    @pytest.mark.parametrize(
        ("text", "secret", "sibling", "rules"),
        [
            (
                "Authorization: Bearer ,Bearer token=SECRETMARK99",
                "SECRETMARK99",
                None,
                LOG_RULES_DEFAULT,
            ),
            (
                "Authorization: Bearer abc,Bearer token=SECRETMARK99",
                "SECRETMARK99",
                None,
                ["auth_headers"],
            ),
            (
                "Authorization: Bearer ;Bearer token=SECRETMARK99",
                "SECRETMARK99",
                None,
                LOG_RULES_DEFAULT,
            ),
            (
                "Authorization: Bearer ,Bearer SESSION=SECRET",
                "SECRET",
                None,
                LOG_RULES_DEFAULT,
            ),
            (
                "Authorization: Bearer ,Bearer SECRET=200",
                "SECRET",
                None,
                LOG_RULES_DEFAULT,
            ),
            (
                "Authorization: Bearer ,Bearer token=SECRETMARK99 status=200",
                "SECRETMARK99",
                "status=200",
                AUTH_STRICT,
            ),
            (
                "Authorization: Bearer ,Bearer token=SECRETMARK99 status=200",
                "SECRETMARK99",
                "status=200",
                LOG_RULES_ALL,
            ),
            (
                "Authorization: Bearer )Bearer token=SECRETMARK99 status=200",
                "SECRETMARK99",
                "status=200",
                LOG_RULES_DEFAULT,
            ),
            (
                "Authorization: Bearer ,Baſic token=dXNlcjpwYXNz",
                "dXNlcjpwYXNz",
                None,
                LOG_RULES_DEFAULT,
            ),
            (
                "Authorization: Bearer ,Baſic token=dXNlcjpwYXNz",
                "dXNlcjpwYXNz",
                None,
                AUTH_STRICT,
            ),
        ],
    )
    def test_punctuated_nested_scheme_credentials_do_not_leak(
        self,
        text: str,
        secret: str,
        sibling: str | None,
        rules: list[str] | tuple[str, ...],
    ) -> None:
        got = scrub_log_text(text, rules)
        assert secret not in got
        assert "***" in got
        assert scrub_log_text(got, rules) == got
        assert reference_scrub_log_text(text, rules) == got
        if sibling is not None:
            assert sibling in got
        if rules == LOG_RULES_ALL:
            redactor = CompiledRedactor([Rule.builtin("all", "log:all")])
            compiled = redactor.scrub(text)
            assert secret not in compiled
            assert redactor.scrub(compiled) == compiled
            if sibling is not None:
                assert sibling in compiled

    @pytest.mark.parametrize(
        ("text", "expected", "secret"),
        [
            (
                "Authorization: Bearer /Token token=SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer /Token token=SECRETMARK42 status=200",
                "Authorization: Bearer *** status=200",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer /Bearer SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer (Ba\u017fic token=SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer |Bearer SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer ,Token token=SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer foo/Token token=SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                'Authorization: Bearer abc"/Token token=SECRETMARK42',
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                r"Authorization: Bearer abc\/Token token=SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                'Authorization: Bearer "Token token=SECRETMARK42',
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer ;Token token=SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer )Token token=SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer ,,Token token=SECRETMARK42",
                "Authorization: Bearer ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer abc,Token token=SECRETMARK42 status=200",
                "Authorization: Bearer *** status=200",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer abc)Token token=SECRETMARK42 status=200",
                "Authorization: Bearer *** status=200",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer foo;Token token=SECRETMARK42 status=200",
                "Authorization: Bearer *** status=200",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer abc,def,Token token=SECRETMARK42 status=200",
                "Authorization: Bearer *** status=200",
                "SECRETMARK42",
            ),
            (
                "Authorization: Bearer (Bearer ab1234)",
                "Authorization: Bearer ***)",
                "ab1234",
            ),
            (
                "Authorization=Bearer /Token token=SECRETMARK42&next=1",
                "Authorization=Bearer ***&next=1",
                "SECRETMARK42",
            ),
        ],
    )
    @pytest.mark.parametrize(
        "rules",
        [AUTH_STRICT, AUTH_EXTENDED, LOG_RULES_ALL],
        ids=["strict", "extended", "all"],
    )
    def test_punctuated_nested_scheme_strict_extended_and_all_exact_outputs(
        self,
        text: str,
        expected: str,
        secret: str,
        rules: list[str] | tuple[str, ...],
    ) -> None:
        got = scrub_log_text(text, rules)
        assert got == expected
        assert secret not in got
        assert scrub_log_text(got, rules) == got
        assert reference_scrub_log_text(text, rules) == got
        if rules == LOG_RULES_ALL:
            redactor = CompiledRedactor([Rule.builtin("all", "log:all")])
            compiled = redactor.scrub(text)
            assert compiled == expected
            assert secret not in compiled
            assert redactor.scrub(compiled) == compiled

    @pytest.mark.parametrize("inner_scheme", AUTH_HEADER_SCHEMES)
    @pytest.mark.parametrize("prefix", ["/", ","], ids=["token-separator", "stop-punctuation"])
    @pytest.mark.parametrize(
        "rules",
        [AUTH_STRICT, AUTH_EXTENDED, LOG_RULES_ALL],
        ids=["strict", "extended", "all"],
    )
    def test_every_known_scheme_masks_after_token_and_stop_punctuation(
        self,
        inner_scheme: str,
        prefix: str,
        rules: list[str] | tuple[str, ...],
    ) -> None:
        text = (
            f"Authorization: Bearer {prefix}{inner_scheme} "
            "token=SECRETMARK42 status=200"
        )
        expected = "Authorization: Bearer *** status=200"

        got = scrub_log_text(text, rules)

        assert got == expected
        assert reference_scrub_log_text(text, rules) == got
        assert scrub_log_text(got, rules) == got

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("Authorization: Bearer , )", "Authorization: Bearer , )"),
            (
                'Authorization: Bearer "secret"',
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abc, next",
                "Authorization: Bearer ***, next",
            ),
            ("Authorization: Bearer abc, )", "Authorization: Bearer ***, )"),
            (
                "Authorization: Bearer abc) status=200",
                "Authorization: Bearer ***) status=200",
            ),
            (
                "Authorization: Bearer ,notascheme value",
                "Authorization: Bearer ,notascheme value",
            ),
        ],
    )
    def test_extended_single_token_punctuation_boundaries_stay_intact(
        self, text: str, expected: str
    ) -> None:
        got = scrub_log_text(text, AUTH_EXTENDED)
        assert got == expected
        assert scrub_log_text(got, AUTH_EXTENDED) == got
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == got

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                "Authorization: Bearer /Token Cookie: sid=SECRETMARK42",
                ["auth_headers_extended", "cookie_headers"],
                "Authorization: Bearer *** Cookie: ***",
            ),
            (
                "Authorization: Bearer /Token Cookie: sid=SECRETMARK42",
                ["auth_headers_strict", "cookie_headers"],
                "Authorization: Bearer *** Cookie: ***",
            ),
            (
                "Authorization: Bearer /Token access_token=SECRETMARK42",
                ["auth_headers_strict", "oauth_tokens"],
                "Authorization: Bearer *** access_token=***",
            ),
            (
                "Authorization: Bearer /Token Cookie: sid=SECRETMARK42",
                LOG_RULES_ALL,
                "Authorization: Bearer *** Cookie: ***",
            ),
        ],
    )
    def test_punctuated_nested_scheme_respects_active_anchor_handoffs(
        self, text: str, rules: list[str] | tuple[str, ...], expected: str
    ) -> None:
        got = scrub_log_text(text, rules)
        assert got == expected
        assert "SECRETMARK42" not in got
        assert scrub_log_text(got, rules) == got
        assert reference_scrub_log_text(text, rules) == got

    @pytest.mark.parametrize(
        "builtin",
        ["log:default", "log:auth_headers_strict", "log:all"],
    )
    def test_punctuated_unicode_folded_nested_scheme_masks_in_one_pass(
        self, builtin: str
    ) -> None:
        text = "Authorization: Bearer ,Baſic token=dXNlcjpwYXNz status=200"
        redactor = CompiledRedactor([Rule.builtin("r", builtin)])

        got = redactor.scrub(text)

        assert got == "Authorization: Bearer *** status=200"
        assert redactor.scrub(got) == got

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                "Authorization: Bearer Authorization: a Authorization: Bearer ",
                AUTH_STRICT,
                "Authorization: Bearer Authorization: ***",
            ),
            (
                "Authorization: Bearer Authorization: a Authorization: Bearer ",
                LOG_RULES_ALL,
                "Authorization: Bearer Authorization: ***",
            ),
            (
                "Authorization: Bearer )Authorization: a Authorization: Bearer ",
                AUTH_STRICT,
                "Authorization: Bearer )Authorization: ***",
            ),
            (
                r'x-api-key: access_token=\"a\" bad, access_token=\"b\"',
                [*API_KEY, *OAUTH],
                r'x-api-key: ***, access_token=\"***\"',
            ),
        ],
    )
    def test_nested_anchors_do_not_inherit_outer_span_cache_verdict(
        self, text: str, rules: list[str] | tuple[str, ...], expected: str
    ) -> None:
        got = scrub_log_text(text, rules)
        assert got == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert scrub_log_text(got, rules) == got

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                (
                    "Authorization: Bearer Authorization: Bearer Token "
                    'Cookie: sid=SECRETMARK42 "dirty'
                ),
                "Authorization: Bearer ***",
            ),
            (
                (
                    "Authorization: Bearer Authorization: Bearer Token "
                    "Cookie: sid=SECRETMARK42 status=200"
                ),
                "Authorization: Bearer Authorization: Bearer *** Cookie: ***",
            ),
        ],
        ids=["dirty-tail", "clean-logfmt-tail"],
    )
    def test_nested_owner_reserved_anchor_tail_boundaries(
        self, text: str, expected: str
    ) -> None:
        got = scrub_log_text(text, LOG_RULES_ALL)
        assert got == expected
        assert "SECRETMARK42" not in got
        assert reference_scrub_log_text(text, LOG_RULES_ALL) == got
        assert scrub_log_text(got, LOG_RULES_ALL) == got

    @pytest.mark.parametrize(
        ("text", "rules", "secret"),
        [
            ('x-api-key: "abc"SECRETMARK99', API_KEY, "SECRETMARK99"),
            ('x-api-key: "abc"SECRETMARK99', LOG_RULES_ALL, "SECRETMARK99"),
            ('Authorization: "abc"SECRETMARK99', AUTH_STRICT, "SECRETMARK99"),
            ('Authorization: "abc"SECRETMARK99', LOG_RULES_ALL, "SECRETMARK99"),
            ('x-api-key: "Authorization: "Basic secret123', API_KEY, "secret123"),
            (
                'Authorization: "Bearer abc"SECRETMARK99',
                AUTH_STRICT,
                "SECRETMARK99",
            ),
            (
                'Authorization: "Bearer abc"SECRETMARK99',
                LOG_RULES_ALL,
                "SECRETMARK99",
            ),
            (
                'Authorization: "Bearer "SECRETMARK99',
                AUTH_STRICT,
                "SECRETMARK99",
            ),
            (
                'Authorization: "Bearer "SECRETMARK99',
                LOG_RULES_ALL,
                "SECRETMARK99",
            ),
        ],
    )
    def test_non_empty_quoted_opaque_values_with_glued_suffix_fail_closed(
        self, text: str, rules: list[str] | tuple[str, ...], secret: str
    ) -> None:
        got = scrub_log_text(text, rules)
        assert secret not in got
        assert "***" in got
        assert scrub_log_text(got, rules) == got
        assert reference_scrub_log_text(text, rules) == got

    @pytest.mark.parametrize("rules", [LOG_RULES_DEFAULT, ["auth_headers"]])
    @pytest.mark.parametrize(
        ("text", "parser", "expected_next"),
        [
            (
                '{"msg": "Authorization: Bearer \'secret\'", "next": "safe"}',
                "json",
                "safe",
            ),
            (
                '{"msg": "Authorization: Bearer \'Authorization: Bearer \'", '
                '"next": "safe"}',
                "json",
                "safe",
            ),
            (
                '{"msg": "Authorization: Bearer \'\'", "next": "safe"}',
                "json",
                "safe",
            ),
            (
                "{'msg': 'Authorization: Bearer \"secret\"', 'next': 'safe'}",
                "repr",
                "safe",
            ),
        ],
    )
    def test_legacy_fail_closed_preserves_json_and_repr_wrapper_quotes(
        self,
        rules: list[str] | tuple[str, ...],
        text: str,
        parser: str,
        expected_next: str,
    ) -> None:
        got = scrub_log_text(text, rules)
        assert reference_scrub_log_text(text, rules) == got
        assert scrub_log_text(got, rules) == got
        parsed = json.loads(got) if parser == "json" else ast.literal_eval(got)
        assert parsed["next"] == expected_next
        assert "secret" not in parsed["msg"]

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: '']Authorization=Bearer ",
                "Authorization: ***Authorization=Bearer ",
            ),
            (
                "Authorization: '']x-proxy_authorization: Bearer ",
                "Authorization: ***",
            ),
            (
                "Authorization=Bearer ;Authorization=Bearer ",
                "Authorization=Bearer ;Authorization=Bearer ",
            ),
            (
                "'Authorization=Bearer 'Authorization=Bearer ",
                "'Authorization=Bearer 'Authorization=Bearer ",
            ),
        ],
    )
    def test_legacy_empty_header_boundary_and_equals_frame_parity(
        self, text: str, expected: str
    ) -> None:
        got = scrub_log_text(text)
        assert got == expected
        assert reference_scrub_log_text(text) == expected
        assert scrub_log_text(got) == got

    @pytest.mark.parametrize(
        "header",
        ["Authorization: ", "Proxy-Authorization: ", "Authorization="],
    )
    def test_escaped_oauth_value_delegates_only_to_capable_auth_owners(
        self, header: str
    ) -> None:
        """An escaped OAuth value must fail closed before an auth header anchor
        when no active lane can cover a bare scheme-less value."""
        secret = "SECRETMARK99"
        text = f'access_token=\\"tok\\" {header}{secret}'

        assert secret not in scrub_log_text(text, OAUTH)
        for rules in (
            "default",
            list(LOG_RULES_DEFAULT),
            ["oauth_tokens", "auth_headers"],
            ["oauth_tokens", "auth_headers_extended"],
        ):
            out = scrub_log_text(text, rules)
            assert secret not in out, (rules, out)
            assert scrub_log_text(out, rules) == out

        compiled_default = CompiledRedactor([Rule.builtin("default", "log:default")])
        compiled_out = compiled_default.scrub(text)
        assert secret not in compiled_out
        assert compiled_default.scrub(compiled_out) == compiled_out

        strict_out = scrub_log_text(text, ["oauth_tokens", "auth_headers_strict"])
        assert secret not in strict_out
        assert strict_out.endswith(f"{header}***")

    def test_strict_handoff_closer_quote_slash_tails_preserve_trailing_prose(
        self,
    ) -> None:
        """A closer+quote+space+slash tail is clean outer-quote trailing prose
        and matches the oracle across standalone and compiled scans."""
        for text, expected in (
            ('Authorization: x-api-key:SECRET)" /', 'Authorization: ***" /'),
            (
                'Authorization: x-api-key:SECRET)" /health',
                'Authorization: ***" /health',
            ),
            (
                'Authorization: x-api-key:SECRET)" /SECRETMARK42',
                'Authorization: ***" /SECRETMARK42',
            ),
            (
                "Authorization: x-api-key:SECRET)\" \\t' SECRETMARK42",
                "Authorization: ***' SECRETMARK42",
            ),
            (
                "Authorization: x-api-key:SECRET)\" /' SECRETMARK42",
                "Authorization: ***\" /' SECRETMARK42",
            ),
        ):
            assert scrub_log_text(text, AUTH_STRICT) == expected
            assert reference_scrub_log_text(text, AUTH_STRICT) == expected
            assert scrub_log_text(expected, AUTH_STRICT) == expected
            for builtin in ("log:auth_headers_strict", "log:all"):
                compiled = CompiledRedactor([Rule.builtin("strict", builtin)])
                out = compiled.scrub(text)
                assert out == expected
                assert compiled.scrub(out) == out

    @pytest.mark.parametrize("quote", ['"', "'"])
    def test_escaped_oauth_rejects_incomplete_bare_cookie_owner_tail(
        self, quote: str
    ) -> None:
        """A quoted cookie-pair value does not prove coverage of a compact
        comma suffix when the outer Cookie frame is otherwise bare."""
        text = (
            f'access_token=\\"tok\\" Cookie: sid={quote}abc{quote},SECRETMARK99'
        )

        for rules in (
            OAUTH,
            [*OAUTH, *COOKIE],
            list(LOG_RULES_DEFAULT),
            list(LOG_RULES_ALL),
        ):
            out = scrub_log_text(text, rules)
            assert "SECRETMARK99" not in out, (rules, out)
            assert reference_scrub_log_text(text, rules) == out
            assert scrub_log_text(out, rules) == out

        rules = [*OAUTH, *COOKIE]
        redactor = CompiledRedactor(
            [Rule.builtin(name, f"log:{name}") for name in rules]
        )
        compiled_out = redactor.scrub(text)
        assert "SECRETMARK99" not in compiled_out
        assert redactor.scrub(compiled_out) == compiled_out

    @pytest.mark.parametrize(
        ("following", "owner_rules"),
        [
            ('x-api-key: \\"abc\\"', API_KEY),
            ('Cookie: sid=\"abc\"', COOKIE),
        ],
        ids=["api-key", "cookie"],
    )
    def test_escaped_oauth_delegation_requires_complete_owner_coverage(
        self, following: str, owner_rules: list[str]
    ) -> None:
        """An active owner that closes after partial coverage must not let the
        OAuth lane stop before an uncovered credential suffix."""
        secret = "SECRETMARK99"
        text = f'access_token=\\"tok\\" {following} {secret}'

        for rules in (OAUTH, [*OAUTH, *owner_rules]):
            out = scrub_log_text(text, rules)
            assert secret not in out, (rules, out)
            assert scrub_log_text(out, rules) == out
            assert reference_scrub_log_text(text, rules) == out

    @pytest.mark.parametrize(
        ("text", "rules", "expected", "secret"),
        [
            (
                "Authorization: x-api-key:SECRET)\"&' SECRETMARK42",
                AUTH_STRICT,
                "Authorization: ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: x-api-key:SECRET)\"&' SECRETMARK42",
                LOG_RULES_ALL,
                "Authorization: ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: x-api-key:SECRET}\"&' SECRETMARK42",
                AUTH_STRICT,
                "Authorization: ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: x-api-key:SECRET]\"&' SECRETMARK42",
                LOG_RULES_ALL,
                "Authorization: ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: x-api-key:SECRET\\\"&' SECRETMARK42",
                AUTH_STRICT,
                "Authorization: ***",
                "SECRETMARK42",
            ),
            (
                "Authorization: x-api-key:SECRET)\"&' status=200",
                AUTH_STRICT,
                "Authorization: ***",
                "SECRET",
            ),
            (
                'Authorization: x-api-key:SECRET)" /',
                AUTH_STRICT,
                'Authorization: ***" /',
                "SECRET",
            ),
        ],
    )
    def test_strict_handoff_closer_quote_tails_fail_closed_and_match_oracle(
        self,
        text: str,
        rules: list[str] | tuple[str, ...],
        expected: str,
        secret: str,
    ) -> None:
        """Handoff tail transitions must only jump to proven anchors, failing
        closed on malformed closer+quote+ampersand tails and preserving clean
        trailing prose."""
        got = scrub_log_text(text, rules)
        assert got == expected
        assert secret not in got
        assert scrub_log_text(got, rules) == got
        assert reference_scrub_log_text(text, rules) == expected

        builtin = "log:all" if rules is LOG_RULES_ALL else "log:auth_headers_strict"
        compiled = CompiledRedactor([Rule.builtin("strict", builtin)])
        compiled_out = compiled.scrub(text)
        assert compiled_out == expected
        assert compiled.scrub(compiled_out) == compiled_out

    @pytest.mark.parametrize(
        "text",
        [
            "Basic SECRETMARK99=Authorization=]",
            "Basic SECRETMARK99=Authorization=x",
        ],
    )
    def test_standalone_scheme_preserves_credential_prefix_when_anchor_clamps_it(
        self, text: str
    ) -> None:
        """Clamping a standalone scheme token before an active anchor must not
        make a superset rule selection expose a credential prefix that default
        masks."""
        secret = "SECRETMARK99"
        default_out = scrub_log_text(text, list(LOG_RULES_DEFAULT))
        assert secret not in default_out

        for rules in (list(LOG_RULES_ALL), ["auth_headers", "auth_headers_strict"]):
            out = scrub_log_text(text, rules)
            assert secret not in out, (rules, out)
            assert scrub_log_text(out, rules) == out
            assert reference_scrub_log_text(text, rules) == out

    @pytest.mark.parametrize(
        ("text", "default_expected", "all_expected"),
        [
            (
                "Basic f99=Authorization: Bearer abcdef1234567890",
                "Basic ***=Authorization: Bearer ***",
                "Basic ***=Authorization: Bearer ***",
            ),
            (
                "Basic SECRETMARKAA=Authorization=12345678901234",
                "Basic ***",
                "Basic ***=Authorization=***",
            ),
            (
                "Basic foo Authorization: 1234567890123456",
                "Basic foo Authorization: 1234567890123456",
                "Basic foo Authorization: ***",
            ),
            (
                "Basic foo=Authorization: Bearer abcdef1234567890",
                "Basic foo=Authorization: Bearer ***",
                "Basic foo=Authorization: Bearer ***",
            ),
            (
                "Basic ***=Authorization=12345678901234",
                "Basic ***",
                "Basic ***=Authorization=***",
            ),
        ],
        ids=[
            "glued-digit-prefix",
            "digits-in-following-anchor",
            "space-separated-prose",
            "digit-free-glued-prose",
            "redacted-prefix-fixed-point",
        ],
    )
    def test_standalone_scheme_clamp_preserves_monotonicity_and_prose(
        self, text: str, default_expected: str, all_expected: str
    ) -> None:
        """The unclamped guard covers glued credentials without consuming
        digit-free prose or remasking an already-redacted prefix."""
        for rules, expected in (
            (list(LOG_RULES_DEFAULT), default_expected),
            (list(LOG_RULES_ALL), all_expected),
        ):
            out = scrub_log_text(text, rules)
            assert out == expected
            assert reference_scrub_log_text(text, rules) == expected
            assert scrub_log_text(out, rules) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "Authorization: SECRETMARK99=X-Authorization: tok",
            "Authorization: SECRETMARK99=access_token=tok",
            "Authorization: SECRETMARK99=Authorization=x",
        ],
    )
    def test_extended_opaque_prefix_guard_preserves_superset_monotonicity(
        self, text: str
    ) -> None:
        """The extended opaque prefix guard must never expose a prefix that a
        superset selection masks."""
        assert scrub_log_text(text, AUTH_EXTENDED) == text
        for rules in (
            [*AUTH_EXTENDED, *OAUTH],
            list(LOG_RULES_DEFAULT),
            list(LOG_RULES_ALL),
        ):
            out = scrub_log_text(text, rules)
            assert reference_scrub_log_text(text, rules) == out
            assert scrub_log_text(out, rules) == out
        assert "SECRETMARK99" not in scrub_log_text(text, list(LOG_RULES_ALL))

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                'Authorization: Bearer "super-secret-jwt"',
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer 'super-secret-jwt'",
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer \"super-secret-jwt\"',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "super-secret-jwt" status=200',
                "Authorization: Bearer *** status=200",
            ),
            (
                'Authorization: Digest "super-secret-jwt"',
                "Authorization: Digest ***",
            ),
            (
                'Authorization: Bearer ""',
                'Authorization: Bearer ""',
            ),
        ],
    )
    def test_extended_auth_masks_known_scheme_quoted_credentials(
        self, text: str, expected: str
    ) -> None:
        """Extended auth masks quoted credentials after a known scheme through
        both standalone scrub_log_text and compiled log:auth_headers_extended."""
        got = scrub_log_text(text, AUTH_EXTENDED)
        assert got == expected
        assert "super-secret-jwt" not in got
        assert scrub_log_text(got, AUTH_EXTENDED) == got
        assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected

        compiled = CompiledRedactor([Rule.builtin("ext", "log:auth_headers_extended")])
        compiled_out = compiled.scrub(text)
        assert compiled_out == expected
        assert compiled.scrub(compiled_out) == compiled_out

    @pytest.mark.parametrize("scheme", AUTH_HEADER_SCHEMES)
    def test_extended_auth_masks_every_known_scheme_quote_encoding(
        self, scheme: str
    ) -> None:
        """Every known scheme uses the same plain, escaped, and double-escaped
        quoted credential grammar in the extended lane."""
        secret = "super-secret-jwt"
        for opener, closer in (
            ('"', '"'),
            ("'", "'"),
            (r'\"', r'\"'),
            (r"\'", r"\'"),
            (r'\\"', r'\\"'),
            (r"\\'", r"\\'"),
        ):
            text = f"Authorization: {scheme} {opener}{secret}{closer}"
            expected = f"Authorization: {scheme} ***"

            out = scrub_log_text(text, AUTH_EXTENDED)

            assert out == expected, (scheme, opener, out)
            assert reference_scrub_log_text(text, AUTH_EXTENDED) == expected
            assert scrub_log_text(out, AUTH_EXTENDED) == out

    @pytest.mark.parametrize("auth_rule", ["auth_headers", "auth_headers_extended"])
    def test_escaped_oauth_auth_owner_covers_marker_prefixed_credential(
        self, auth_rule: str
    ) -> None:
        text = 'access_token=\\"tok\\" Authorization: Bearer ***SECRETMARK99 status=200'
        rules = [*OAUTH, auth_rule]
        expected = 'access_token=\\"***\\" Authorization: Bearer *** status=200'

        out = scrub_log_text(text, rules)

        assert out == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert scrub_log_text(out, rules) == out
        redactor = CompiledRedactor(
            [Rule.builtin(name, f"log:{name}") for name in rules]
        )
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected

    def test_escaped_oauth_legacy_owner_covers_redacted_list_prefix(self) -> None:
        text = 'access_token=\\"tok\\" Authorization: Bearer ***,SECRETMARK99 status=200'
        rules = [*OAUTH, "auth_headers"]
        expected = 'access_token=\\"***\\" Authorization: Bearer *** status=200'

        out = scrub_log_text(text, rules)

        assert out == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert scrub_log_text(out, rules) == out
        redactor = CompiledRedactor(
            [Rule.builtin(name, f"log:{name}") for name in rules]
        )
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected

    @pytest.mark.parametrize("auth_rule", ["auth_headers", "auth_headers_extended"])
    @pytest.mark.parametrize(
        ("following", "expected"),
        [
            (
                'Authorization: Bearer "SECRETMARK43"',
                'Authorization: Bearer ***',
            ),
            (
                "Authorization: Bearer tok,Authorization: Bearer SECRETMARK43",
                "Authorization: Bearer ***,Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***,refresh_token=SECRETMARK43",
                "Authorization: Bearer ***,refresh_token=***",
            ),
            (
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
        ],
        ids=["quoted", "auth-chain", "redacted-oauth-chain", "redacted"],
    )
    def test_escaped_oauth_delegates_through_complete_auth_owner_chains(
        self, auth_rule: str, following: str, expected: str
    ) -> None:
        """Legacy and extended owners preserve escaped OAuth closers only when
        their complete value and every following owner chain are covered."""
        text = f'access_token=\\"tok\\" {following}'
        rules = [*OAUTH, auth_rule]
        expected = f'access_token=\\"***\\" {expected}'

        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK43" not in out
        assert reference_scrub_log_text(text, rules) == expected
        assert scrub_log_text(out, rules) == out
        redactor = CompiledRedactor(
            [Rule.builtin(name, f"log:{name}") for name in rules]
        )
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected

    @pytest.mark.parametrize(
        "separator", [",", ";", " ", "&", "|", "/", ")", "]", "}"]
    )
    @pytest.mark.parametrize(
        "auth_rule",
        ["auth_headers", "auth_headers_extended", "auth_headers_strict"],
    )
    def test_escaped_oauth_auth_owner_chains_respect_tail_separators(
        self, auth_rule: str, separator: str
    ) -> None:
        """Quoted auth owners close at their frame boundary and delegate the
        next OAuth owner across every supported separator class."""
        following = f'Authorization: Bearer "tok"{separator}refresh_token=SECRETMARK43'
        text = f'access_token=\\"tok\\" {following}'
        rules = [*OAUTH, auth_rule]
        expected = (
            f'access_token=\\"***\\" '
            f"Authorization: Bearer ***{separator}refresh_token=***"
        )

        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK43" not in out
        assert reference_scrub_log_text(text, rules) == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        "separator", [",", ";", " ", "&", "|", "/", ")", "]", "}"]
    )
    def test_escaped_oauth_redacted_api_key_owner_preserves_tail_separators(
        self, separator: str
    ) -> None:
        """An already-redacted API-key value still owns its fixed-point frame
        before every accepted OAuth handoff separator class."""
        text = (
            f'access_token=\\"tok\\" x-api-key: ***{separator}'
            "refresh_token=SECRETMARK43"
        )
        rules = [*OAUTH, *API_KEY]
        expected = (
            f'access_token=\\"***\\" x-api-key: ***{separator}refresh_token=***'
        )

        out = scrub_log_text(text, rules)

        assert out == expected
        assert reference_scrub_log_text(text, rules) == expected
        assert scrub_log_text(out, rules) == out
        redactor = CompiledRedactor(
            [Rule.builtin(name, f"log:{name}") for name in rules]
        )
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected

    @pytest.mark.parametrize("auth_rule", ["auth_headers", "auth_headers_extended"])
    @pytest.mark.parametrize(
        "following",
        [
            'Authorization: Bearer "tok" SECRETMARK43',
            "Authorization: Bearer *** SECRETMARK43",
            "Authorization: Bearer tok,Authorization: SECRETMARK43",
        ],
        ids=["quoted-dirty-tail", "redacted-dirty-tail", "uncovered-chain-tail"],
    )
    def test_escaped_oauth_rejects_incomplete_auth_owner_chains(
        self, auth_rule: str, following: str
    ) -> None:
        """A redacted or valid prefix does not prove coverage of a dirty tail
        or of a later scheme-less header that these lanes cannot own."""
        text = f'access_token=\\"tok\\" {following}'
        rules = [*OAUTH, auth_rule]

        for selected in (OAUTH, rules):
            out = scrub_log_text(text, selected)
            assert "SECRETMARK43" not in out, (selected, out)
            assert reference_scrub_log_text(text, selected) == out
            assert scrub_log_text(out, selected) == out


@pytest.mark.parametrize(
    ("text", "rules", "expected"),
    [
        (
            '{"cookie": ["analytics", {"cookie": ["msg: Cookie: sid=SECRET"]}]}',
            COOKIE,
            '{"cookie": ["analytics", {"cookie": ["msg: Cookie: ***"]}]}',
        ),
        (
            '{"cookie": ["analytics", {"cookie": ["a=1"]}]}',
            COOKIE,
            '{"cookie": ["analytics", {"cookie": ["***"]}]}',
        ),
        (
            '{"cookie": ["analytics", {"cookie": ["a=1"]}',
            COOKIE,
            '{"cookie": ["analytics", {"cookie": ***',
        ),
        (
            '{"cookie": [{"cookie": ["a=1"]}',
            COOKIE,
            '{"cookie": [{"cookie": ***',
        ),
        (
            '{"cookie": [{"cookie": []}',
            COOKIE,
            '{"cookie": [{"cookie": ***',
        ),
        (
            '{"authorization": ["analytics", {"authorization": ["Bearer SECRET"]}',
            AUTH_EXTENDED,
            '{"authorization": ["analytics", {"authorization": ***',
        ),
        (
            '{"authorization": [{"authorization": ["Bearer SECRET"]}',
            AUTH_EXTENDED,
            '{"authorization": [{"authorization": ***',
        ),
        (
            '{"authorization": ["msg: \\"authorization\\": ['
            '\\"inner: Authorization: Bearer S1\\", \\"Bearer S2\\"]", '
            '"Bearer S3"]}',
            ["auth_headers"],
            '{"authorization": ["msg: \\"authorization\\": ['
            '\\"inner: Authorization: Bearer ***\\", \\"Bearer ***\\"]", '
            '"Bearer ***"]}',
        ),
        (
            '{"x-api-key": ["a", "authorization": ["a", "x"]]}',
            API_KEY,
            '{"x-api-key": ["***", "authorization": ["a", "x"]]}',
        ),
        (
            '{"authorization": ["Bearer Cookie: sid=SECRET"]}',
            [*["auth_headers"], *["cookie_headers"]],
            '{"authorization": ["Bearer Cookie: ***"]}',
        ),
        (
            '{"authorization": ["Bearer Cookie: sid=SECRET"]}',
            [*AUTH_EXTENDED, *["cookie_headers"]],
            '{"authorization": ["Bearer Cookie: ***"]}',
        ),
    ],
)
def test_serialized_header_array_nested_reentry_and_watermark_collisions(
    text: str, rules: list[str], expected: str
) -> None:
    out = scrub_log_text(text, rules)
    assert out == expected
    assert "SECRET" not in out
    assert reference_scrub_log_text(text, rules) == out
    assert scrub_log_text(out, rules) == out
    redactor = CompiledRedactor(
        [Rule.builtin(name, f"log:{name}") for name in rules]
    )
    assert redactor.scrub(text) == expected
    if text.startswith('{"cookie": ["analytics", {"cookie": ["a=1"]}'):
        assert redactor.find_spans(expected) == []
        return
    assert redactor.find_spans(out) == []
    try:
        parsed_expected = json.loads(expected)
    except json.JSONDecodeError:
        return
    assert json.loads(out) == parsed_expected


@pytest.mark.parametrize(
    ("header", "rules", "element"),
    [
        ("cookie", COOKIE, "a=1"),
        ("authorization", AUTH_EXTENDED, "Bearer SECRET"),
    ],
    ids=["cookie", "extended-auth"],
)
def test_unclosed_nested_array_collisions_cover_deep_serializer_frames(
    header: str, rules: list[str], element: str
) -> None:
    text = f'{{"{header}": [{{"{header}": ["{element}"]}}'
    expected = f'{{"{header}": [{{"{header}": ***'
    redactor = CompiledRedactor(
        [Rule.builtin(name, f"log:{name}") for name in rules]
    )

    for _depth in (1, 2):
        text = json.dumps(text)
        # The unclosed root's fail-closed collision includes the serializer
        # quote at its scan end, just as it includes inner structural closers.
        expected = json.dumps(expected)[:-1]

        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRET" not in out
        assert reference_scrub_log_text(text, rules) == out
        assert redactor.scrub(text) == out
        assert scrub_log_text(out, rules) == out


def test_nested_auth_array_prose_bounds_survive_long_escaped_credentials() -> None:
    secret = 'SECRETALPHA1234567890"]SECRETMARK'
    inner = {
        "authorization": [
            f"inner: Authorization: Bearer {secret}",
            "Bearer SECRETBETA1234567890",
        ]
    }
    obj = {
        "authorization": [
            f"msg: {json.dumps(inner)}",
            "Bearer SECRETGAMMA1234567890",
        ],
        "user": "ada",
    }
    expected_inner = {
        "authorization": [
            "inner: Authorization: Bearer ***",
            "Bearer ***",
        ]
    }
    expected_obj = {
        "authorization": [
            f"msg: {json.dumps(expected_inner)}",
            "Bearer ***",
        ],
        "user": "ada",
    }
    text = json.dumps(obj)
    expected = json.dumps(expected_obj)
    redactor = CompiledRedactor([Rule.builtin("auth", "log:auth_headers")])

    out = scrub_log_text(text, ["auth_headers"])

    assert out == expected
    assert reference_scrub_log_text(text, ["auth_headers"]) == expected
    assert redactor.scrub(text) == expected
    assert scrub_log_text(out, ["auth_headers"]) == out
    assert json.loads(out) == expected_obj
    assert secret not in out
    assert "SECRETBETA" not in out
    assert "SECRETGAMMA" not in out


def test_serialized_header_array_owner_clamping_preserves_cookie_handoff() -> None:
    text = '{"authorization": ["Bearer Cookie: sid=SECRET"]}'
    assert (
        scrub_log_text(text, ["auth_headers", "cookie_headers"])
        == '{"authorization": ["Bearer Cookie: ***"]}'
    )
    assert (
        scrub_log_text(text, ["auth_headers_extended", "cookie_headers"])
        == '{"authorization": ["Bearer Cookie: ***"]}'
    )
    assert (
        scrub_log_text(text, ["auth_headers_strict"])
        == '{"authorization": ["Bearer ***"]}'
    )
    assert scrub_log_text(text, LOG_RULES_DEFAULT) == '{"authorization": ["Bearer Cookie: ***"]}'
    assert scrub_log_text(text, LOG_RULES_ALL) == '{"authorization": ["Bearer ***"]}'
    assert reference_scrub_log_text(text, LOG_RULES_ALL) == scrub_log_text(
        text, LOG_RULES_ALL
    )

"""The ``cookie_headers``, ``oauth_tokens``, ``jwt_tokens``, and
``presigned_url_sigs`` protocol credential lanes plus the opt-in
``pem_key_truncated`` lane in log text.

Pinned by observable output: Cookie and Set-Cookie headers masked whole
with the header frame kept across spellings, attribute lists, and JSON
or repr framings; OAuth token parameters masked in query strings and
bearer frames; JWT credentials masked with the token frame kept; AWS
presigned-URL signature query parameters masked while the URL survives;
and a truncated PEM key body spliced to ``***``, each pinned
literally, as fixed points, and across rule-set compositions with
GIL-free subprocess checks.

Documented literal by literal:

- auth_headers / cookie_headers / oauth_tokens / jwt_tokens /
  presigned_url_sigs: the five protocol credential shapes. Each preserves the
  non-secret frame (header name, scheme, key, delimiter) and masks only the
  value; ``auth_headers`` runs before ``cookie_headers`` and ``jwt_tokens`` so
  ``Authorization: Bearer eyJ...`` keeps its frame, and ``cookie_headers``
  masks cookie values whole before ``api_key_headers``, ``oauth_tokens``,
  ``jwt_tokens``, conninfo, and ``secret_tokens``.

- secret_tokens / pem_key_truncated: the high-precision secret grammars
  (``SECRET_RULES_DEFAULT``, no bare 40-hex git SHAs) plus the opt-in
  truncated-PEM lane, spliced to ``***`` in ONE unified scan.
"""

from __future__ import annotations

import ast
import json

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from loop_harness import run_in_fresh_interpreter
from scrub_support import (
    API_KEY,
    AWS_TOKEN,
    COOKIE,
    JWT,
    JWT_TOKEN,
    OAUTH,
    PRESIGNED,
    SLACK_TOKEN,
    assert_one_round_stable,
)
from tors import LOG_RULES_ALL, CompiledRedactor, Rule, scrub_log_text


class TestCookieHeaders:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("Cookie: sid=abc; theme=dark", "Cookie: ***"),
            (
                'Set-Cookie: sid="abc"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly',
                "Set-Cookie: ***",
            ),
            ("cookie: __Host-sid=xyz; a=1", "cookie: ***"),
            ("SET-COOKIE: __Secure-token=123; Path=/", "SET-COOKIE: ***"),
            ("Cookie: empty=; sid=secret", "Cookie: ***"),
            ("Cookie: $Version=1; a~b+c=val", "Cookie: ***"),
            ('{"Cookie": "sid=abc; b=2", "other": "ok"}', '{"Cookie": "***", "other": "ok"}'),
            ('{"set-cookie": "sid=abc"}', '{"set-cookie": "***"}'),
            ('{"Cookie": "sid=\\"abc\\"; Path=/"}', '{"Cookie": "***"}'),
            ("{'Cookie': 'sid=abc; b=2', 'ok': 1}", "{'Cookie': '***', 'ok': 1}"),
            (
                r'\"Cookie\": \"sid=abc; b=2\"',
                r'\"Cookie\": \"***\"',
            ),
            (
                r"\'Set-Cookie\': \'sid=abc; Path=/\'",
                r"\'Set-Cookie\': \'***\'",
            ),
            (
                "curl -H 'Cookie: sid=\"abc\"; b=2' https://example.com",
                "curl -H 'Cookie: ***' https://example.com",
            ),
            ("Error('Cookie: sid=abc')", "Error('Cookie: ***')"),
            (
                "Cookie: a=1; b=2\r\nNext-Header: ok",
                "Cookie: ***\r\nNext-Header: ok",
            ),
            (
                "Set-Cookie: a=1\nCookie: b=2\nHost: example.com",
                "Set-Cookie: ***\nCookie: ***\nHost: example.com",
            ),
            (
                r"'Host: a\r\nCookie: sid=abc\r\nUA: b'",
                r"'Host: a\r\nCookie: ***\r\nUA: b'",
            ),
            (
                r"Cookie: sid=abc\nNext-Header: ok",
                r"Cookie: ***\nNext-Header: ok",
            ),
            # Unclosed quote fails closed to EOL without crossing a real newline.
            (
                '"Cookie": "sid=unterminated\nNext: ok',
                '"Cookie": "***\nNext: ok',
            ),
        ],
    )
    def test_cookie_headers_mask_entire_value_across_framings(
        self, text: str, expected: str
    ) -> None:
        masked = scrub_log_text(text, COOKIE)
        assert masked == expected, text
        # Strict 1-round fixed point: re-scrubbing returns the original object.
        assert scrub_log_text(masked, COOKIE) is masked, masked

    def test_bare_cookie_parenthesis_quote_requires_a_complete_repr_tail(self) -> None:
        text = "Cookie: sid=abc')secret"

        assert scrub_log_text(text, COOKIE) == "Cookie: ***"

    @pytest.mark.parametrize(
        ("text", "expected", "secret"),
        [
            ('Cookie: theme="dark", session=SECRETVALUE', "Cookie: ***", "SECRETVALUE"),
            ('Cookie: theme="dark", session="SECRETVALUE"', "Cookie: ***", "SECRETVALUE"),
            (
                'Cookie: theme="dark", "session=SECRETVALUE"',
                "Cookie: ***",
                "SECRETVALUE",
            ),
            ('Cookie: a="1", b="SECRET", c=SECRET2', "Cookie: ***", "SECRET2"),
            ('Cookie: a="", b=SECRET', "Cookie: ***", "SECRET"),
            ("Cookie: a=\"foo', bar\", b=SECRET", "Cookie: ***", "SECRET"),
            (
                'Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE',
                "Cookie: ***",
                "opaque_cookie_val",
            ),
            ('Cookie: theme="dark", "other"', "Cookie: ***", "dark"),
            ('Cookie: theme="dark", status=500', "Cookie: ***", "dark"),
            ('Cookie: theme="a\\\\", session=SECRET', "Cookie: ***", "SECRET"),
            ('Cookie: theme="a\\\\", "other"', "Cookie: ***", "dark"),
            (
                'Cookie: theme="dark", "user": "ada"',
                'Cookie: ***, "user": "ada"',
                "dark",
            ),
            (
                'Cookie: theme="a\\\\", "user": "ada"',
                'Cookie: ***, "user": "ada"',
                "theme",
            ),
            (
                'Cookie: theme="dark"\r\nHost: example.com',
                "Cookie: ***\r\nHost: example.com",
                "dark",
            ),
            (
                'Cookie: theme="a\\\\"\r\nHost: example.com',
                "Cookie: ***\r\nHost: example.com",
                "dark",
            ),
            (
                'Cookie: theme="dark"\nNext: ok',
                "Cookie: ***\nNext: ok",
                "dark",
            ),
            ('Set-Cookie: a="1", b="SECRET"; Path=/', "Set-Cookie: ***", "SECRET"),
            (
                '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}',
                '{"msg": "hdr Cookie: ***", "user": "ada"}',
                "SECRET",
            ),
            (
                "{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}",
                "{'msg': 'hdr Cookie: ***', 'user': 'ada'}",
                "SECRET",
            ),
            (
                '{"msg": "hdr Cookie: theme=\'unclosed", "user": "ada"}',
                '{"msg": "hdr Cookie: ***", "user": "ada"}',
                "dark",
            ),
            (
                '["req Cookie: sid=abc", "other"]',
                '["req Cookie: ***", "other"]',
                "abc",
            ),
            (
                '["req Cookie: theme=\'dark\'", "other"]',
                '["req Cookie: ***", "other"]',
                "dark",
            ),
            (
                '["req Cookie: name=O\'Brien", "other"]',
                '["req Cookie: ***", "other"]',
                "Brien",
            ),
            (
                r'["hdr Cookie: sid=foo\\", "safe"]',
                r'["hdr Cookie: ***", "safe"]',
                "foo",
            ),
            (
                r'{"msg":"hdr Cookie: sid=abc\\","level":"INFO"}',
                r'{"msg":"hdr Cookie: ***","level":"INFO"}',
                "abc",
            ),
            (
                'msg="hdr Cookie: sid=abc", status=500',
                'msg="hdr Cookie: ***", status=500',
                "abc",
            ),
            ('Cookie: "theme=dark", status=500', 'Cookie: "***", status=500', None),
            (
                "Error('hdr Cookie: theme=\"dark\"')",
                "Error('hdr Cookie: ***')",
                "dark",
            ),
            ('log(Cookie: theme="dark")', "log(Cookie: ***)", "dark"),
            (
                "Cookie: theme='a\", \"session=SECRETVALUE\"",
                "Cookie: ***",
                "SECRETVALUE",
            ),
            (
                'msg="x" Cookie: theme=\'a", "session=SECRETVALUE"',
                'msg="x" Cookie: ***',
                "SECRETVALUE",
            ),
            ("Cookie: sid=abc')secret", "Cookie: ***", "secret"),
            ('Cookie: theme="dark")secret', "Cookie: ***", "secret"),
            (
                r'''{'payload': '{"msg": "hdr Cookie: theme=\\"dark\\", session=SECRET''',
                r'''{'payload': '{"msg": "hdr Cookie: ***''',
                "SECRET",
            ),
            ('Cookie: theme="dark"; session=SECRETVALUE', "Cookie: ***", "SECRETVALUE"),
        ],
    )
    def test_comma_joined_quoted_cookie_values_mask_to_record_boundaries(
        self, text: str, expected: str, secret: str | None
    ) -> None:
        masked = scrub_log_text(text, COOKIE)
        assert masked == expected, text
        if secret is not None:
            assert secret not in masked, (text, masked)
        assert scrub_log_text(masked, COOKIE) is masked, masked

    @example(theme=",0,", serializer="repr_dumps", leading_pair=True)
    @given(
        theme=st.text(
            alphabet=list("aZ09'\\\"]/}{[(),;:=😀é"), min_size=0, max_size=12
        ),
        serializer=st.sampled_from(["compact", "depth1", "repr_dumps", "depth2"]),
        leading_pair=st.booleans(),
    )
    @settings(max_examples=120, deadline=None)
    def test_quoted_cookie_content_stays_inside_serialized_record_frames(
        self, theme: str, serializer: str, leading_pair: bool
    ) -> None:
        prefix = 'a="1", ' if leading_pair else ""
        obj = {
            "msg": f"Cookie: {prefix}theme={json.dumps(theme)}, session=SECRETMARK42",
            "user": "ada",
        }
        expected_obj = {"msg": "Cookie: ***", "user": "ada"}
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
            text = repr({"payload": json.dumps(obj)})
            expected = repr({"payload": json.dumps(expected_obj)})

        out = scrub_log_text(text, COOKIE)

        assert out == expected, (serializer, text)
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, COOKIE) == out
        if serializer == "compact":
            assert json.loads(out) == expected_obj
        elif serializer == "depth1":
            assert json.loads(json.loads(out)) == expected_obj
        elif serializer == "repr_dumps":
            assert json.loads(ast.literal_eval(out)) == expected_obj
        else:
            assert json.loads(ast.literal_eval(out)["payload"]) == expected_obj

    @pytest.mark.parametrize(
        "text",
        [
            "cookie: chocolate chip",
            "No cookie: retrying",
            "baked a cookie: delicious",
            '{"cookie": "enabled"}',
            "accept_cookie: true",
            "accept_cookie: sid=abc",
            "my-cookie: sid=abc",
            "X-Cookie: sid=abc",
            "X-Set-Cookie: sid=abc",
            "Cookie2: sid=abc",
            "Cookie: ***",
            "Set-Cookie: ***",
            '{"Cookie": "***"}',
            "Cookie:\nsid=abc",
            "Cookie\n: sid=abc",
            "Cookie: =emptyname",
        ],
    )
    def test_prose_non_cookie_headers_and_masked_values_stay_identity(self, text: str) -> None:
        assert scrub_log_text(text, COOKIE) is text, text

    def test_cookie_headers_run_before_oauth_jwt_conninfo_and_secrets_in_default_chain(
        self,
    ) -> None:
        text = (
            f"Authorization: Bearer short\r\n"
            f"Cookie: sid={JWT_TOKEN}; access_token=tok123; "
            f"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\r\n"
            f"Host: api.example.com"
        )
        expected = (
            "Authorization: Bearer ***\r\n"
            "Cookie: ***\r\n"
            "Host: api.example.com"
        )
        assert scrub_log_text(text) == expected

    @pytest.mark.parametrize(
        ("text", "expected", "parsed_expected"),
        [
            (
                '{"msg":"request had cookie: sid=abc","level":"INFO","request_id":"r1"}',
                '{"msg":"request had cookie: ***","level":"INFO","request_id":"r1"}',
                {"msg": "request had cookie: ***", "level": "INFO", "request_id": "r1"},
            ),
            (
                '{"ts":"2026-06-01T00:00:00Z",'
                '"msg":"inbound headers: Cookie: sid=abc; theme=dark",'
                '"level":"INFO","request_id":"r1"}',
                '{"ts":"2026-06-01T00:00:00Z",'
                '"msg":"inbound headers: Cookie: ***",'
                '"level":"INFO","request_id":"r1"}',
                {
                    "ts": "2026-06-01T00:00:00Z",
                    "msg": "inbound headers: Cookie: ***",
                    "level": "INFO",
                    "request_id": "r1",
                },
            ),
            (
                r'{"msg":"Cookie: sid=\"abc\"; theme=dark","level":"INFO"}',
                '{"msg":"Cookie: ***","level":"INFO"}',
                {"msg": "Cookie: ***", "level": "INFO"},
            ),
            (
                r'{"msg":"hdr Cookie: sid=\"abc\"; theme=dark","level":"INFO"}',
                '{"msg":"hdr Cookie: ***","level":"INFO"}',
                {"msg": "hdr Cookie: ***", "level": "INFO"},
            ),
            (
                r'{"msg":"hdr Cookie: sid=abc\\","level":"INFO"}',
                '{"msg":"hdr Cookie: ***","level":"INFO"}',
                {"msg": "hdr Cookie: ***", "level": "INFO"},
            ),
            (
                '{"msg":"Cookie: sid=abc"}',
                '{"msg":"Cookie: ***"}',
                {"msg": "Cookie: ***"},
            ),
            (
                '{"msg":"req Cookie: sid=abc"}',
                '{"msg":"req Cookie: ***"}',
                {"msg": "req Cookie: ***"},
            ),
            (
                '["Cookie: sid=abc", "other"]',
                '["Cookie: ***", "other"]',
                ["Cookie: ***", "other"],
            ),
            (
                '["req Cookie: sid=abc", "other"]',
                '["req Cookie: ***", "other"]',
                ["req Cookie: ***", "other"],
            ),
            (
                '["req Cookie: sid=abc"]',
                '["req Cookie: ***"]',
                ["req Cookie: ***"],
            ),
            (
                '{"msg": "hdr Cookie: sid=abc" }',
                '{"msg": "hdr Cookie: ***" }',
                {"msg": "hdr Cookie: ***"},
            ),
            (
                '{"msg": "hdr Cookie: sid=abc"  ,"level":"INFO"}',
                '{"msg": "hdr Cookie: ***"  ,"level":"INFO"}',
                {"msg": "hdr Cookie: ***", "level": "INFO"},
            ),
            (
                '{\n  "msg": "hdr Cookie: sid=abc"\n}',
                '{\n  "msg": "hdr Cookie: ***"\n}',
                {"msg": "hdr Cookie: ***"},
            ),
            (
                '{\r\n  "msg": "hdr Cookie: sid=abc"  \r\n}',
                '{\r\n  "msg": "hdr Cookie: ***"  \r\n}',
                {"msg": "hdr Cookie: ***"},
            ),
            (
                r'{"msg":"req Cookie: sid=abc\nNext: ok","level":"INFO"}',
                r'{"msg":"req Cookie: ***\nNext: ok","level":"INFO"}',
                {"msg": "req Cookie: ***\nNext: ok", "level": "INFO"},
            ),
            (
                '{"msg": "hdr Cookie: theme=\'dark\', session=SECRET", "user": "ada"}',
                '{"msg": "hdr Cookie: ***", "user": "ada"}',
                {"msg": "hdr Cookie: ***", "user": "ada"},
            ),
            (
                '{"msg": "hdr Cookie: theme=\'unclosed", "user": "ada"}',
                '{"msg": "hdr Cookie: ***", "user": "ada"}',
                {"msg": "hdr Cookie: ***", "user": "ada"},
            ),
            (
                '["req Cookie: theme=\'dark\'", "other"]',
                '["req Cookie: ***", "other"]',
                ["req Cookie: ***", "other"],
            ),
            (
                '["req Cookie: name=O\'Brien", "other"]',
                '["req Cookie: ***", "other"]',
                ["req Cookie: ***", "other"],
            ),
            (
                '["req Cookie: theme=\'unclosed", "other"]',
                '["req Cookie: ***", "other"]',
                ["req Cookie: ***", "other"],
            ),
            (
                r'["hdr Cookie: sid=foo\\", "safe"]',
                r'["hdr Cookie: ***", "safe"]',
                ["hdr Cookie: ***", "safe"],
            ),
        ],
    )
    def test_cookie_headers_preserve_json_records(
        self, text: str, expected: str, parsed_expected: object
    ) -> None:
        for rules in (COOKIE, None):
            masked = scrub_log_text(text, rules)
            assert masked == expected, (rules, text)
            assert json.loads(masked) == parsed_expected, masked
            assert scrub_log_text(masked, COOKIE) is masked, masked

    def test_cookie_headers_preserve_python_repr_records(self) -> None:
        text = "{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}"
        expected = "{'msg': 'hdr Cookie: ***', 'user': 'ada'}"

        masked = scrub_log_text(text, COOKIE)

        assert masked == expected
        assert ast.literal_eval(masked) == {"msg": "hdr Cookie: ***", "user": "ada"}
        assert scrub_log_text(masked, COOKIE) is masked

    def test_cookie_headers_preserve_jsonl_python_repr_and_raw_bare_fail_closed(self) -> None:
        jsonl = (
            '{"msg":"request had cookie: sid=abc","level":"INFO","request_id":"r1"}\n'
            '{"ts":"2026-06-01T00:00:00Z",'
            '"msg":"inbound headers: Cookie: sid=abc; theme=dark",'
            '"level":"INFO","request_id":"r2"}'
        )
        scrubbed_jsonl = scrub_log_text(jsonl)
        parsed_lines = [json.loads(line) for line in scrubbed_jsonl.splitlines()]
        assert parsed_lines == [
            {"msg": "request had cookie: ***", "level": "INFO", "request_id": "r1"},
            {
                "ts": "2026-06-01T00:00:00Z",
                "msg": "inbound headers: Cookie: ***",
                "level": "INFO",
                "request_id": "r2",
            },
        ]

        for text, expected in [
            (
                "{'msg': 'Cookie: sid=abc', 'level': 'INFO'}",
                "{'msg': 'Cookie: ***', 'level': 'INFO'}",
            ),
            (
                "{'msg': 'req Cookie: sid=abc', 'level': 'INFO'}",
                "{'msg': 'req Cookie: ***', 'level': 'INFO'}",
            ),
            (
                r'{"msg": "curl -H \"Cookie: sid=abc\" https://api.example.com/v1", "status": 401}',
                r'{"msg": "curl -H \"Cookie: ***\" https://api.example.com/v1", "status": 401}',
            ),
            (
                r'{"msg": "curl -H \'Cookie: sid=abc\' https://api.example.com/v1"}',
                r'{"msg": "curl -H \'Cookie: ***\' https://api.example.com/v1"}',
            ),
            (
                r'\\"Cookie: sid=abc" trailing',
                r'\\"Cookie: ***" trailing',
            ),
            (
                r'{\"msg\":\"Cookie: sid=abc\",\"level\":\"INFO\"}',
                r'{\"msg\":\"Cookie: ***\",\"level\":\"INFO\"}',
            ),
            ('Cookie: sid="abc"; theme=dark', "Cookie: ***"),
            ('Cookie: sid=abc; raw="unterminated', "Cookie: ***"),
            (r"Cookie: sid=abc\rNext: ok", r"Cookie: ***\rNext: ok"),
            # Documented fail-closed boundaries: bare headers inside
            # double-escaped strings or mid-field space-separated logfmt
            # consume through EOL/EOF rather than guessing a delimiter.
            (
                r'{\"msg\":\"hdr Cookie: sid=abc\",\"level\":\"INFO\"}',
                r'{\"msg\":\"hdr Cookie: ***',
            ),
            (
                'level=info msg="hdr Cookie: sid=abc" request_id=r1',
                'level=info msg="hdr Cookie: ***',
            ),
        ]:
            assert scrub_log_text(text, COOKIE) == expected, text
            assert scrub_log_text(text) == expected, text
            assert scrub_log_text(text, LOG_RULES_ALL) == expected, text

    def test_a_whole_value_that_is_one_correlation_token_is_preserved(self) -> None:
        # The entire cookie value is already redacted, so it stays.
        text = "Cookie: _gitlab_session=~0123456789ab"
        assert scrub_log_text(text, COOKIE) is text
        # A value holding a token AND other material is still masked whole,
        # which is the composite-container rule.
        for masked in (
            "Cookie: _gitlab_session=~0123456789ab; Path=/",
            f"Cookie: sid={AWS_TOKEN}",
            f"Cookie: sid=real; AccountKey={AWS_TOKEN}",
        ):
            assert scrub_log_text(masked, COOKIE) == "Cookie: ***", masked

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                json.dumps({"hdr": 'Cookie:"sid=secret123"'}),
                json.dumps({"hdr": "Cookie:***"}),
            ),
            (
                json.dumps(
                    {"hdr": 'Cookie: "sid=secret123" extra=leak', "next": "safe"}
                ),
                json.dumps({"hdr": "Cookie: ***", "next": "safe"}),
            ),
            (
                repr(
                    {
                        "payload": json.dumps(
                            {"hdr": 'Cookie: "sid=secret123"', "next": "safe"}
                        )
                    }
                ),
                repr(
                    {"payload": json.dumps({"hdr": "Cookie: ***", "next": "safe"})}
                ),
            ),
            (
                "{'hdr': 'Cookie:\\'sid=secret123\\''}",
                "{'hdr': 'Cookie:***'}",
            ),
        ],
    )
    def test_plain_wrapped_and_repr_double_escaped_inner_quotes_mask_whole(
        self, text: str, expected: str
    ) -> None:
        for rules in (COOKIE, LOG_RULES_ALL):
            got = scrub_log_text(text, rules)
            assert got == expected
            assert "secret123" not in got
            assert "extra=leak" not in got
            assert scrub_log_text(got, rules) == got

    @pytest.mark.parametrize(
        "text",
        [
            'Authorization: Bearer Cookie: sid="s1" Cookie: sid=s2',
            r'Authorization: Bearer Cookie: sid=\"s1\" Cookie: sid=s2',
            r'Cookie: sid=a\\\\b\", "k": "v" Cookie: sid=s2',
            r'Authorization: Bearer Cookie: sid=a\\\\b\", "k": "v" Cookie: sid=s2',
            r'Authorization: Bearer Cookie: sid=\\\"s1\\" Cookie: sid=s2',
            'Authorization: Bearer Cookie: ***"post" Cookie: sid=s2',
            'Authorization: Bearer Cookie:"sid=secret123" Cookie: sid=s2',
            r'Authorization: Bearer Cookie: ***\"post\" Cookie: sid=s2',
            (
                '"req Authorization: Bearer Cookie: sid=s0 {\\"log\\": '
                '\\"req Authorization: Bearer Cookie: sid=s1\\", \\"ok\\": 1} tail"'
            ),
            '{"body": "{\\"log\\": \\"req Cookie: sid=s1 \\", \\"ok\\": 1}"}',
        ],
        ids=[
            "inner-quote",
            "escaped-inner-quote",
            "escaped-quote-run-cutoff",
            "auth-escaped-quote-run-cutoff",
            "multi-backslash-inner-quote",
            "non-delimiter-quote-start",
            "quoted-value-after-colon",
            "escaped-non-delimiter-quote-start",
            "outer-bare-nested-encoded-frame",
            "encoded-frame-nested-cookie",
        ],
    )
    def test_bare_cookie_line_tail_memo_boundaries_mask_whole_and_stay_fixed(
        self, text: str
    ) -> None:
        for rules in (COOKIE, LOG_RULES_ALL, ["auth_headers_strict", "cookie_headers"]):
            got = scrub_log_text(text, rules)
            for secret in ("s0", "s1", "s2", "secret123"):
                assert secret not in got, (text, rules, secret)
            assert "Cookie" in got, (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)
        assert_one_round_stable(text, "cookie_headers")

    def test_compiled_redactor_cookie_allowlist_preserves_later_auth_redaction(
        self,
    ) -> None:
        redactor = CompiledRedactor(
            [
                Rule.builtin("auth", "log:auth_headers_strict"),
                Rule.builtin(
                    "cookie", "log:cookie_headers", allow_prefixes=("sid=s1",)
                ),
            ]
        )
        text = (
            "Authorization: Bearer Cookie: sid=s1 "
            "Authorization: Bearer secret123 "
            "Authorization: Bearer other456"
        )
        expected = (
            "Authorization: Bearer Cookie: sid=s1 "
            "Authorization: Bearer *** "
            "Authorization: Bearer ***"
        )

        out = redactor.scrub(text)

        assert out == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize(
        "unit",
        [
            '"req Authorization: Bearer Cookie: sid=s0" ',
            '"req Authorization: Bearer Cookie: ***" ',
            r'Authorization: Bearer Cookie: sid=\"s1 ',
            (
                r'Authorization: Bearer Cookie: sid=\"s1 '
                r'Authorization: Bearer Cookie: sid=s2\" '
            ),
            r'Authorization: Bearer Cookie: ***\"post\" Cookie: sid=s2 ',
        ],
        ids=[
            "outer-quoted",
            "already-masked-outer-quoted",
            "unbalanced-escaped-quote",
            "cross-header-escaped-quote",
            "masked-interior-start",
        ],
    )
    @pytest.mark.parametrize("count", [1, 2, 3], ids=["once", "twice", "thrice"])
    def test_repeated_stateful_bare_cookie_shapes_mask_whole_and_stay_fixed(
        self, unit: str, count: int
    ) -> None:
        text = unit * count
        for rules in (COOKIE, LOG_RULES_ALL, ["auth_headers_strict", "cookie_headers"]):
            got = scrub_log_text(text, rules)
            assert "sid=s" not in got, (text, rules)
            assert "Authorization" in got, (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)
        assert_one_round_stable(text, "cookie_headers")

    @pytest.mark.parametrize(
        "unit",
        [
            '"Authorization: Bearer ""SECRETMARK" ',
            '"Authorization: Bearer "":: 401 SECRETMARK" ',
            '"Authorization: x ""! SECRETMARK" ',
            '"Authorization: x ""SECRETMARK !" ',
            '"Authorization: x ""SECRETMARK y" ',
            '"Authorization: x ""SECRETMARK ! " ',
            '"x-api-key: "":: 401 SECRETMARK" ',
        ],
        ids=[
            "empty-quote-space",
            "empty-quote-status-colon",
            "unknown-scheme-empty-quote-tail",
            "unknown-scheme-empty-quote-spaced-punctuation",
            "unknown-scheme-empty-quote-spaced-word",
            "unknown-scheme-empty-quote-double-spaced-tail",
            "api-key-empty-quote-status-colon",
        ],
    )
    @pytest.mark.parametrize("count", [1, 2, 3], ids=["once", "twice", "thrice"])
    def test_repeated_outer_quoted_empty_credential_shapes_stay_fixed(
        self, unit: str, count: int
    ) -> None:
        text = unit * count
        rule_sets: tuple[str | list[str], ...] = (
            LOG_RULES_ALL,
            ["auth_headers_strict", "cookie_headers"],
            ["api_key_headers"],
        )
        for rules in rule_sets:
            got = scrub_log_text(text, rules)
            owns_header = (
                "x-api-key" in unit and rules in (LOG_RULES_ALL, ["api_key_headers"])
            ) or ("Authorization" in unit and rules != ["api_key_headers"])
            if owns_header:
                assert "SECRETMARK" not in got, (text, rules)
                assert "***" in got, (text, rules)
            else:
                assert got == text, (text, rules)
            assert "Authorization" in got or "x-api-key" in got, (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)
        selection = (
            "log:api_key_headers" if "x-api-key" in unit else "log:auth_headers_strict"
        )
        assert_one_round_stable(text, selection)

    def test_strict_tail_landing_quote_rejection_pins_literal_outputs(self) -> None:
        cases = [
            (
                '"Authorization: Bearer "":: 401 " ',
                '"Authorization: Bearer x: \'unclosed"',
                LOG_RULES_ALL,
                '"Authorization: Bearer ***"Authorization: Bearer ***"',
            ),
            (
                '"Authorization: Bearer "":: 401 " ',
                '"Authorization: Bearer x: \'closed\'"',
                LOG_RULES_ALL,
                '"Authorization: Bearer ***"Authorization: Bearer ***'
                '"Authorization: Bearer ***"',
            ),
            (
                '"x-api-key: "":: 401 " ',
                '"x-api-key: x: \'unclosed"',
                ["api_key_headers"],
                '"x-api-key: ***"x-api-key: ***"',
            ),
            (
                '"x-api-key: "":: 401 " ',
                '"x-api-key: x: \'closed\'"',
                ["api_key_headers"],
                '"x-api-key: ***"x-api-key: ***"x-api-key: ***"',
            ),
        ]
        rule_sets: tuple[str | list[str], ...] = (
            LOG_RULES_ALL,
            ["auth_headers_strict", "cookie_headers"],
            ["api_key_headers"],
        )
        for prefix_unit, tail, expected_rules, expected in cases:
            text = prefix_unit * 2 + tail
            for rules in rule_sets:
                if rules == ["api_key_headers"] and expected_rules == LOG_RULES_ALL:
                    expected_for_rules = text
                elif (
                    rules == ["auth_headers_strict", "cookie_headers"]
                    and expected_rules == ["api_key_headers"]
                ):
                    expected_for_rules = text
                else:
                    expected_for_rules = expected
                got = scrub_log_text(text, rules)
                assert got == expected_for_rules, (text, rules)
                assert scrub_log_text(got, rules) == got, (text, rules)
        # Three identical prefixes let a later scan store a rejected landing
        # that an earlier scan reuses from the cached strict-tail slot,
        # replaying the rejection at a position ahead of the splice.
        replay_text = (
            '"x-api-key: "":: 401 " ' * 3 + '"x-api-key: x: \'unclosed"'
        )
        replay_expected = '"x-api-key: ***"x-api-key: ***"'
        for rules in (LOG_RULES_ALL, ["api_key_headers"]):
            got = scrub_log_text(replay_text, rules)
            assert got == replay_expected, rules
            assert scrub_log_text(got, rules) == got, rules

    @pytest.mark.parametrize(
        "unit",
        [
            r'Cookie: sid=a\\\\b\", "k": "v" Cookie: sid=s2 ',
            r'Authorization: Bearer Cookie: sid=a\\\\b\", "k": "v" Cookie: sid=s2 ',
            r'Authorization: Bearer Cookie: sid=\\\"s1\\" Cookie: sid=s2 ',
            'Authorization: Bearer Cookie: ***"post" Cookie: sid=s2 ',
            r'Authorization: Bearer Cookie: ***\"post\" Cookie: sid=s2 ',
            'Authorization: Bearer Cookie:"sid=secret123" Cookie: sid=s2 ',
        ],
        ids=[
            "escaped-quote-run-cutoff",
            "auth-escaped-quote-run-cutoff",
            "multi-backslash-inner-quote",
            "non-delimiter-quote-start",
            "escaped-non-delimiter-quote-start",
            "quoted-value-after-colon",
        ],
    )
    @pytest.mark.parametrize("count", [1, 2, 3], ids=["once", "twice", "thrice"])
    def test_repeated_bare_cookie_stateful_boundaries_mask_whole_and_stay_fixed(
        self, unit: str, count: int
    ) -> None:
        text = unit * count
        for rules in (COOKIE, LOG_RULES_ALL, ["auth_headers_strict", "cookie_headers"]):
            got = scrub_log_text(text, rules)
            assert "sid=s" not in got, (text, rules)
            assert "Cookie" in got, (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)
        assert_one_round_stable(text, "cookie_headers")

    def test_compiled_redactor_repeated_stateful_cookie_allowlist_preserves_later_auth_redaction(
        self,
    ) -> None:
        redactor = CompiledRedactor(
            [
                Rule.builtin("auth", "log:auth_headers_strict"),
                Rule.builtin(
                    "cookie", "log:cookie_headers", allow_prefixes=("sid=s1",)
                ),
            ]
        )
        for unit in (
            "Authorization: Bearer Cookie: sid=s1 ",
            '"req Authorization: Bearer Cookie: sid=s1" ',
            r'Authorization: Bearer Cookie: ***\"post\" Cookie: sid=s1 ',
        ):
            text = unit * 3 + "Authorization: Bearer secret123"
            out = redactor.scrub(text)
            assert out == unit * 3 + "Authorization: Bearer ***", out
            assert out.count("Cookie: sid=s1") == 3, out
            assert redactor.scrub(out) == out, out


class TestOauthTokens:
    @pytest.mark.parametrize(
        "key",
        [
            "access_token",
            "refresh_token",
            "id_token",
            "accessToken",
            "refreshToken",
            "idToken",
            "client_secret",
            "client_assertion",
            "clientSecret",
            "clientAssertion",
        ],
    )
    def test_every_key_spelling_masks_under_every_delimiter(self, key: str) -> None:
        for text, expected in [
            (f"?{key}=tok123&x=1", f"?{key}=***&x=1"),
            (f"&{key}=tok123", f"&{key}=***"),
            (f"{key}=tok123", f"{key}=***"),
            (f"{key}: tok123", f"{key}: ***"),
            (f'"{key}": "tok123"', f'"{key}": "***"'),
            (f"'{key}': 'tok123'", f"'{key}': '***'"),
            (f'\\"{key}\\": \\"tok123\\"', f'\\"{key}\\": \\"***\\"'),
        ]:
            assert scrub_log_text(text, OAUTH) == expected, text

        uppercase = key.upper()
        assert scrub_log_text(f"?{uppercase}=tok123", OAUTH) == f"?{uppercase}=***"

    def test_keys_are_case_insensitive(self) -> None:
        assert scrub_log_text("?ACCESS_TOKEN=x1", OAUTH) == "?ACCESS_TOKEN=***"

    def test_the_value_stops_at_the_query_separator(self) -> None:
        assert scrub_log_text("?access_token=a1&next=2", OAUTH) == (
            "?access_token=***&next=2"
        )

    def test_a_word_char_before_the_key_is_not_an_anchor(self) -> None:
        for text in [
            "?xaccess_token=v",
            "xaccess_token=v",
            "my_access_token: ok",
            "?xclient_secret=v",
            "xclientAssertion=v",
            r"Request(headers='ok\\naccess_token: ok')",
            r"Request(headers='ok\\raccess_token: ok')",
            r"Request(headers='ok\\taccess_token: ok')",
        ]:
            assert scrub_log_text(text, OAUTH) is text, text
            assert scrub_log_text(text) is text, text
            assert scrub_log_text(text, LOG_RULES_ALL) is text, text

    @pytest.mark.parametrize(
        ("text", "expected_default", "expected_all"),
        [
            (
                r"Request(headers='Cookie: sid=1\naccess_token: SECRETMARK42')",
                r"Request(headers='Cookie: ***')",
                r"Request(headers='Cookie: ***')",
            ),
            (
                r"Request(headers='Cookie: sid=1\raccess_token: SECRETMARK42')",
                r"Request(headers='Cookie: ***')",
                r"Request(headers='Cookie: ***')",
            ),
            (
                r"Request(headers='ok\taccess_token: SECRETMARK42')",
                r"Request(headers='ok\taccess_token: ***')",
                r"Request(headers='ok\taccess_token: ***')",
            ),
            (
                r"Authorization: opaque_tok\taccess_token: SECRETMARK42",
                r"Authorization: opaque_tok\taccess_token: ***",
                r"Authorization: ***\taccess_token: ***",
            ),
        ],
        ids=["escaped-lf", "escaped-cr", "escaped-tab", "strict-anchor-tab"],
    )
    def test_escaped_line_breaks_and_tabs_open_an_oauth_key_boundary(
        self, text: str, expected_default: str, expected_all: str
    ) -> None:
        assert scrub_log_text(text) == expected_default, text
        assert scrub_log_text(text, LOG_RULES_ALL) == expected_all, text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # A JSON escape at the value head no longer stops the scan.
            ('"access_token": "\\u005asecret123"', '"access_token": "***"'),
            (
                '"access_token": "abc\\/def\\u002fghi"',
                '"access_token": "***"',
            ),
            # An escaped backslash is content, so a value ending in one still
            # closes at the quote that follows it.
            ('"access_token": "secret\\\\"', '"access_token": "***"'),
            # The escaped-JSON closing quote ends the value BEFORE its
            # backslash, so the framing survives.
            (
                '\\"access_token\\": \\"secret\\"',
                '\\"access_token\\": \\"***\\"',
            ),
            (
                "\\'refresh_token\\': \\'abc\\/def\\'",
                "\\'refresh_token\\': \\'***\\'",
            ),
            # Unquoted values consume escapes and still stop at an unescaped
            # query separator.
            (
                "access_token=abc\\/def\\u002fghi&expires_in=3600",
                "access_token=***&expires_in=3600",
            ),
            (
                "client_secret=\\u005aabc\\\\&scope=read",
                "client_secret=***&scope=read",
            ),
            ("'refresh_token': '\\u005asecret123'", "'refresh_token': '***'"),
            ("access_token=abc\\édef&x=1", "access_token=***&x=1"),
            (
                r'\"access_token\": \"secret\\\"}',
                r'\"access_token\": \"***\"}',
            ),
        ],
    )
    def test_backslash_escaped_values_mask_whole(self, text: str, expected: str) -> None:
        assert scrub_log_text(text, OAUTH) == expected, text

    @pytest.mark.parametrize(
        "following",
        [
            "Cookie: sid=SECRETMARK43",
            "x-api-key: SECRETMARK43",
            "Authorization: Bearer SECRETMARK43",
        ],
        ids=["cookie", "api-key", "authorization"],
    )
    def test_standalone_escaped_value_fails_closed_over_a_foreign_anchor(
        self, following: str
    ) -> None:
        text = rf'access_token=\"SECRETMARK42\" {following}'

        got = scrub_log_text(text, OAUTH)

        assert got == r'access_token=\"***'
        assert "SECRETMARK42" not in got
        assert "SECRETMARK43" not in got
        assert scrub_log_text(got, OAUTH) == got
        redactor = CompiledRedactor([Rule.builtin("oauth", "log:oauth_tokens")])
        assert redactor.scrub(text) == got
        assert redactor.scrub(got) == got

    @pytest.mark.parametrize(
        ("following", "rules"),
        [
            ("Cookie: sid=SECRETMARK43", [*OAUTH, *API_KEY]),
            ("x-api-key: SECRETMARK43", [*OAUTH, *COOKIE]),
        ],
        ids=["cookie-without-cookie-owner", "api-key-without-api-key-owner"],
    )
    def test_escaped_value_does_not_delegate_to_an_inactive_foreign_owner(
        self, following: str, rules: list[str]
    ) -> None:
        text = rf'access_token=\"SECRETMARK42\" {following}'

        got = scrub_log_text(text, rules)

        assert got == r'access_token=\"***'
        assert "SECRETMARK42" not in got
        assert "SECRETMARK43" not in got
        assert scrub_log_text(got, rules) == got
        redactor = CompiledRedactor(
            [Rule.builtin(name, f"log:{name}") for name in rules]
        )
        assert redactor.scrub(text) == got
        assert redactor.scrub(got) == got

    @pytest.mark.parametrize(
        "auth_rule",
        ["auth_headers", "auth_headers_extended", "auth_headers_strict"],
        ids=["basic", "extended", "strict"],
    )
    def test_escaped_value_delegates_to_each_active_auth_header_lane(
        self, auth_rule: str
    ) -> None:
        text = r'access_token=\"SECRETMARK42\" Authorization: Bearer SECRETMARK43'
        rules = [*OAUTH, auth_rule]
        expected = r'access_token=\"***\" Authorization: Bearer ***'

        got = scrub_log_text(text, rules)

        assert got == expected
        assert scrub_log_text(got, rules) == got
        redactor = CompiledRedactor(
            [Rule.builtin(name, f"log:{name}") for name in rules]
        )
        assert redactor.scrub(text) == expected
        assert redactor.scrub(expected) == expected
        for oauth_stage, auth_stage in ((0, 1), (1, 0)):
            staged = CompiledRedactor(
                [
                    Rule.builtin("oauth", "log:oauth_tokens", stage=oauth_stage),
                    Rule.builtin("auth", f"log:{auth_rule}", stage=auth_stage),
                ]
            )
            assert staged.scrub(text) == expected
            assert staged.scrub(expected) == expected

    def test_default_chain_uses_the_new_names_and_escape_scanner(self) -> None:
        text = (
            '{"client_secret": "\\u005asecret123", '
            '"clientAssertion": "abc\\/def\\u002fghi"}'
        )
        expected = '{"client_secret": "***", "clientAssertion": "***"}'

        assert scrub_log_text(text) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ('"client_secret": "se\\"cret"', '"client_secret": "***"'),
            ("'access_token': 'se\\'cret'", "'access_token': '***'"),
            ('"client_secret": "\\"secret"', '"client_secret": "***"'),
            (
                r'\"client_secret\": \"se\\\"cret\"',
                r'\"client_secret\": \"***\"',
            ),
            (
                r'\"client_secret\": \"\\\"secret\"',
                r'\"client_secret\": \"***\"',
            ),
            (
                r"\'client_secret\': \'se\\\'cret\'",
                r"\'client_secret\': \'***\'",
            ),
            (
                r'\"client_secret\": \"secret\\\"\"',
                r'\"client_secret\": \"***\"',
            ),
            (
                r'\"client_secret\": \"se\\\"}cret\"}',
                r'\"client_secret\": \"***\"}',
            ),
            (
                r'\"client_secret\": \"\\\"]secret\"}',
                r'\"client_secret\": \"***\"}',
            ),
        ],
        ids=[
            "json-inner-quote",
            "repr-inner-quote",
            "json-leading-quote",
            "escaped-json-inner-quote",
            "escaped-json-leading-quote",
            "escaped-repr-inner-quote",
            "escaped-json-trailing-inner-quote",
            "escaped-json-inner-quote-before-brace",
            "escaped-json-leading-quote-before-bracket",
        ],
    )
    def test_escaped_quotes_inside_quoted_values_mask_whole(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, OAUTH) == expected
        assert scrub_log_text(text) == expected

    @pytest.mark.parametrize("secret", ['se"}cret', '"]secret'])
    def test_double_encoded_json_secrets_with_structural_content_mask_whole(
        self, secret: str
    ) -> None:
        text = json.dumps(json.dumps({"client_secret": secret}))
        expected = json.dumps('{"client_secret": "***"}')

        assert scrub_log_text(text, OAUTH) == expected
        assert scrub_log_text(text) == expected

    @given(
        secret=st.text(
            alphabet=["\\", '"', "x", "}", "]", ")"],
            min_size=1,
            max_size=8,
        )
    )
    @settings(max_examples=100, deadline=None)
    def test_json_secret_escape_shapes_mask_whole(self, secret: str) -> None:
        # Every generated character belongs to the pinned OAuth value class
        # after JSON escaping; bare quote/delimiter boundaries are unchanged.
        normal_text = json.dumps({"client_secret": secret})
        normal_expected = json.dumps({"client_secret": "***"})
        escaped_text = json.dumps(normal_text)
        escaped_expected = json.dumps('{"client_secret": "***"}')

        assert scrub_log_text(normal_text, OAUTH) == normal_expected
        assert scrub_log_text(escaped_text, OAUTH) == escaped_expected

    @given(
        secret=st.text(
            alphabet=["\\", "a", "\n", "é"],
            min_size=1,
            max_size=24,
        )
    )
    @settings(max_examples=300, deadline=None, derandomize=True)
    def test_escaped_repr_value_escape_parity_matches_python(self, secret: str) -> None:
        # A double quote in a separate non-secret field makes the outer repr
        # choose single-quote framing without putting a bare quote delimiter
        # in the credential. Quote-bearing content is pinned separately above.
        payload = repr({"client_secret": secret, "quote": '"'})
        text = repr(payload)[1:-1]
        masked_payload = repr({"client_secret": "***", "quote": '"'})
        expected = repr(masked_payload)[1:-1]

        assert r"\'client_secret\'" in text
        assert scrub_log_text(text, OAUTH) == expected
        assert scrub_log_text(text) == expected

    def test_empty_value_is_identity(self) -> None:
        text = "?access_token=&x=1"
        assert scrub_log_text(text, OAUTH) is text

    def test_the_masked_param_is_a_fixed_point(self) -> None:
        once = scrub_log_text("?access_token=abc&x=1", OAUTH)
        assert scrub_log_text(once, OAUTH) == once

    def test_an_already_composed_correlation_token_is_preserved(self) -> None:
        for text in (
            f"access_token={AWS_TOKEN}",
            f"access_token={AWS_TOKEN}&next=1",
            f"\"client_secret\": \"{AWS_TOKEN}\"",
            f"refresh_token='{SLACK_TOKEN}'",
        ):
            assert scrub_log_text(text, OAUTH) is text, text
        # A glued suffix is credential material, so the value still masks.
        assert scrub_log_text(f"access_token={AWS_TOKEN}x", OAUTH) == "access_token=***"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                r'access_token=\"a\" status=200}',
                r'access_token=\"***\" status=200}',
            ),
            (
                r'access_token=\"a\",k=v}',
                r'access_token=\"***\",k=v}',
            ),
            (
                r'refresh_token=\"a\",k=v}',
                r'refresh_token=\"***\",k=v}',
            ),
            (
                r'access_token=\"a\" status=200} secret',
                r'access_token=\"***',
            ),
        ],
    )
    def test_escaped_oauth_deferred_logfmt_with_structural_closer_terminates(
        self, text: str, expected: str
    ) -> None:
        probe = (
            "import json, sys, time\n"
            "text = sys.argv[1]\n"
            "started = time.process_time()\n"
            "out = tors.scrub_log_text(text, ['oauth_tokens'])\n"
            "cpu = time.process_time() - started\n"
            "print(json.dumps({'out': out, 'cpu': cpu}))\n"
        )
        # The wall timeout is only a hang guard: a healthy cold child can be
        # descheduled under ambient runner load, while process CPU inside the
        # child excludes descheduling and still counts worker-thread work. The
        # 2 CPU-second bound keeps the old deadline's cost ceiling without
        # gating on scheduler load.
        report = json.loads(run_in_fresh_interpreter(probe, text, timeout=30.0))
        got = report["out"]
        assert report["cpu"] < 2.0, (
            f"scrub_log_text burned {report['cpu']:.3f}s of process CPU on "
            f"escaped OAuth input {text!r}, over the 2 CPU-second termination "
            "bound"
        )
        assert got == expected
        assert scrub_log_text(got, OAUTH) == got

    def test_redacted_escaped_quoted_value_remasks_trailing_escaped_tail(self) -> None:
        text = r'{"hdr": "access_token=\"secret\\\\\"&"}'
        expected = r'{"hdr": "access_token=\"***"}'
        assert scrub_log_text(text, OAUTH) == expected
        assert scrub_log_text(expected, OAUTH) == expected


class TestJwtTokens:
    def test_a_jws_token_masks_whole(self) -> None:
        assert scrub_log_text(f"token {JWT_TOKEN} end", JWT) == "token *** end"

    def test_a_three_label_hostname_never_matches(self) -> None:
        for text in [
            "a.eyJhbGciOiJIUzI1NiJ9.c.example",
            "eyJhbGciOiJIUzI1NiJ9.example.com",
            "service.eyJzdWIiOiIxMjM0NTY3ODkwIn0.cdn.example",
        ]:
            assert scrub_log_text(text, JWT) is text, text

    def test_short_or_two_segment_shapes_are_identity(self) -> None:
        for text in [
            "eyJa.b.c",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.",
        ]:
            assert scrub_log_text(text, JWT) is text, text

    def test_each_jws_segment_has_an_inclusive_ten_byte_floor(self) -> None:
        valid = f"eyJ{'a' * 10}.eyJ{'b' * 10}.{'c' * 10}"
        assert scrub_log_text(valid, JWT) == "***"
        for text in (
            f"eyJ{'a' * 9}.eyJ{'b' * 10}.{'c' * 10}",
            f"eyJ{'a' * 10}.eyJ{'b' * 9}.{'c' * 10}",
            f"eyJ{'a' * 10}.eyJ{'b' * 10}.{'c' * 9}",
        ):
            assert scrub_log_text(text, JWT) is text, text

    @pytest.mark.parametrize(
        ("third", "suffix", "expected"),
        [
            ("abcdefghij-x", "", "***"),
            ("abcdefghij-", "", "***-"),
            ("abcdefghij--", "", "***--"),
            ("-abcdefghij", "", "***"),
            ("abcdefghij", "-tail", "***"),
            ("abcdefghij", "_tail", "***"),
            ("abcdefghij", "é", None),
            ("abcdefghij", "-é", "***é"),
            ("abcdefghij-", "!", "***-!"),
        ],
        ids=[
            "interior-hyphen",
            "trailing-hyphen",
            "repeated-trailing-hyphen",
            "leading-hyphen",
            "hyphenated-suffix",
            "word-suffix",
            "unicode-word-suffix",
            "hyphen-before-unicode-word",
            "hyphen-before-punctuation",
        ],
    )
    def test_the_jws_signature_backtracks_to_its_trailing_word_boundary(
        self, third: str, suffix: str, expected: str | None
    ) -> None:
        text = f"eyJ{'a' * 10}.eyJ{'b' * 10}.{third}{suffix}"
        if expected is None:
            assert scrub_log_text(text, JWT) is text
        else:
            assert scrub_log_text(text, JWT) == expected

    def test_a_word_char_glued_to_the_head_kills_the_boundary(self) -> None:
        text = f"x{JWT_TOKEN}"
        assert scrub_log_text(text, JWT) is text

    def test_identity_when_nothing_fires(self) -> None:
        text = "plain prose with no tokens"
        assert scrub_log_text(text, JWT) is text


class TestPresignedUrlSigs:
    @pytest.mark.parametrize(
        "name",
        [
            "X-Amz-Signature",
            "X-Amz-Security-Token",
            "X-Goog-Signature",
            "signature",
            "sig",
        ],
    )
    def test_every_signature_name_masks_under_every_anchor(self, name: str) -> None:
        for text, expected in [
            (f"?{name}=abc123&x=1", f"?{name}=***&x=1"),
            (f"&{name}=abc123", f"&{name}=***"),
            (f"{name}=abc123", f"{name}=***"),
        ]:
            assert scrub_log_text(text, PRESIGNED) == expected, text

    def test_the_url_safe_value_class_is_masked_whole(self) -> None:
        assert scrub_log_text("?sig=a%2Bb_c-d", PRESIGNED) == "?sig=***"

    def test_case_insensitive_names(self) -> None:
        assert scrub_log_text("?x-amz-signature=abc", PRESIGNED) == (
            "?x-amz-signature=***"
        )

    def test_the_value_class_stops_at_a_unicode_case_fold(self) -> None:
        # The name match folds the CPython `IGNORECASE` variants of ASCII
        # letters, but the VALUE class is a byte test: the long s (`ſ`, a
        # `s` to `re` under IGNORECASE) ends the run rather than extending it.
        text = "Signature=abc\u017f"
        assert scrub_log_text(text, PRESIGNED) == "Signature=***\u017f"

    def test_a_suffix_name_is_not_an_anchor_target(self) -> None:
        for text in ["?signaturex=abc", "?xsig=abc"]:
            assert scrub_log_text(text, PRESIGNED) is text, text

    def test_a_plain_key_value_is_not_a_signature(self) -> None:
        text = "ok=1&user=abc"
        assert scrub_log_text(text, PRESIGNED) is text

    def test_an_already_composed_correlation_token_is_preserved_whole(self) -> None:
        # The signature class stops at the token's `~`, so probing the token at
        # the value start is what keeps it from being corrupted to
        # `***~<digest>`.
        for text in (
            f"?sig={AWS_TOKEN}&next=1",
            f"?X-Amz-Signature={AWS_TOKEN}",
            f"?sig={AWS_TOKEN}#fragment",
            f"signature={SLACK_TOKEN}, next=1",
        ):
            assert scrub_log_text(text, PRESIGNED) is text, text
            assert "***~" not in scrub_log_text(text, PRESIGNED), text
        # A glued suffix is not a token, so the candidate does not match and the
        # value falls through to the signature class, which stops at the `~`
        # (the class's own documented boundary; `~` is not a URL signature
        # byte). The `AKIA` head is masked and the digest tail stays.
        for suffix in ("secret", "~secret", "+secret", "/secret", "=secret", ".secret"):
            text = f"?sig={AWS_TOKEN}{suffix}"
            expected = f"?sig=***~d46f248e6407{suffix}"
            assert scrub_log_text(text, PRESIGNED) == expected, text

    def test_raw_base64_credentials_mask_whole_without_crossing_delimiters(self) -> None:
        # Unencoded base64 tokens (such as AWS STS X-Amz-Security-Token or raw
        # X-Goog-Signature values) carry `+`, `/`, and interior/trailing `=`
        # padding. Both the isolated rule and the default chain mask the entire
        # credential while stopping at query, fragment, JSON, repr, and non-ASCII
        # boundaries.
        for text, expected in [
            (
                "?X-Amz-Security-Token=QUJD+REVG/R0hJ==&next=1",
                "?X-Amz-Security-Token=***&next=1",
            ),
            (
                "?X-Amz-Security-Token=/path/to/cred==&next=1",
                "?X-Amz-Security-Token=***&next=1",
            ),
            (
                "?X-Goog-Signature=+leading/plus=",
                "?X-Goog-Signature=***",
            ),
            (
                "?X-Goog-Signature=QUJD+REVG/R0hJ",
                "?X-Goog-Signature=***",
            ),
            (
                "?X-Goog-Signature=QUJD+REVG/R0hJ==",
                "?X-Goog-Signature=***",
            ),
            (
                "?X-Amz-Signature=abc%2Bdef&x=1",
                "?X-Amz-Signature=***&x=1",
            ),
            (
                "?X-Amz-Signature=abc+def/ghi=&x=1",
                "?X-Amz-Signature=***&x=1",
            ),
            (
                "?sig=abc+def/ghi==&x=1",
                "?sig=***&x=1",
            ),
            (
                '{"url": "https://s3/k?X-Amz-Security-Token=QUJD+REVG/R0hJ=="}',
                '{"url": "https://s3/k?X-Amz-Security-Token=***"}',
            ),
            (
                "{'url': 'https://s3/k?X-Goog-Signature=QUJD+REVG/R0hJ=='}",
                "{'url': 'https://s3/k?X-Goog-Signature=***'}",
            ),
            (
                "https://s3/k?X-Amz-Security-Token=QUJD+REVG/R0hJ==#fragment",
                "https://s3/k?X-Amz-Security-Token=***#fragment",
            ),
            (
                "X-Amz-Security-Token=QUJD+REVG/R0hJ==, next=1; end>done",
                "X-Amz-Security-Token=***, next=1; end>done",
            ),
        ]:
            assert scrub_log_text(text, PRESIGNED) == expected, text
            assert scrub_log_text(text) == expected, text

    def test_leading_equals_comparisons_and_masks_stay_untouched(self) -> None:
        # Byte 0 rejects `=` and `*` so equality comparisons and already-masked
        # values are returned verbatim (zero-copy borrowed under the isolated
        # rule; under the default chain `uri_query_creds_extended` also owns
        # `sig` and re-splices `***` idempotently).
        for text in (
            "if sig==1:",
            "signature==None",
            "if X-Amz-Security-Token==None:",
            "?X-Amz-Security-Token=***&next=1",
        ):
            assert scrub_log_text(text, PRESIGNED) is text, text
            assert scrub_log_text(text) is text, text
        masked_sig = "?sig=***"
        assert scrub_log_text(masked_sig, PRESIGNED) is masked_sig
        assert scrub_log_text(masked_sig) == masked_sig


class TestPemKeyTruncated:
    BLOCK = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz\n-----END RSA PRIVATE KEY-----"

    def test_a_complete_block_keeps_its_normal_span(self) -> None:
        text = f"{self.BLOCK} tail"
        assert scrub_log_text(text, ["pem_key_truncated"]) == "*** tail"

    def test_an_unterminated_block_redacts_through_end_of_text(self) -> None:
        text = "key -----BEGIN RSA PRIVATE KEY-----\nMIIB\nxyz"
        assert scrub_log_text(text, ["pem_key_truncated"]) == "key ***"

    def test_the_lane_is_opt_in(self) -> None:
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIB"
        assert scrub_log_text(text) is text
        assert scrub_log_text(text, ["secret_tokens"]) is text

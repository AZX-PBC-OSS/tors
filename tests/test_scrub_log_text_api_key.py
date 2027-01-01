"""The opt-in ``api_key_headers`` lane in log text.

Pinned by observable output: every spelling and value frame masks its value
whole with the header name preserved, a name inside a longer name is not a
frame, the already-masked forms are fixed points, list elements mask until a
terminator across quoted and escaped framings, an opt-in query-parameter
boundary family composes with conninfo and OAuth lanes, and serialized
JSON/repr conninfo tails preserve valid siblings while credential tails fail
closed.

Documented literal by literal:

- api_key_headers (opt-in): the six ``*api-key``/``api_key`` header names,
  longest first and bounded away from identifier words and ``-``, behind
  ``:`` or ``=`` in all four value frames. Every value masks whole (these
  headers carry a bare credential with no scheme), an exact ``***`` and a
  ``scrub_secrets`` correlation token stay, and the pass runs after
  ``cookie_headers`` and before ``oauth_tokens`` in its own pass.
"""

from __future__ import annotations

import ast
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from scrub_support import API_KEY, AUTH_STRICT, COOKIE
from tors import (
    LOG_RULES_ALL,
    LOG_RULES_DEFAULT,
    CompiledRedactor,
    Rule,
    scrub_log_text,
)


class TestApiKeyHeaders:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ("x-api-key: sk-example-token-value", "x-api-key: ***"),
            ("x-goog-api-key: AIzaSyExampleTokenValue", "x-goog-api-key: ***"),
            ("api-key: short_tok", "api-key: ***"),
            ("X-API-KEY: short_tok", "X-API-KEY: ***"),
            ("x_api_key=val&next=1", "x_api_key=***&next=1"),
            ("api_key=val&next=1", "api_key=***&next=1"),
            ("x_goog_api_key=val", "x_goog_api_key=***"),
            (
                '{"x-goog-api-key": "example-token-value"}',
                '{"x-goog-api-key": "***"}',
            ),
            (
                "curl -H 'x-api-key: abc123' https://x",
                "curl -H 'x-api-key: ***' https://x",
            ),
            (
                r'{"x-api-key": "abc123"}',
                r'{"x-api-key": "***"}',
            ),
            # An empty or `=`-padding-shaped name never terminates the value: it
            # is credential material.
            ("x-api-key: prefix abc==", "x-api-key: ***"),
            ("x-api-key: prefix dXNlcjpwYXNz=", "x-api-key: ***"),
            (
                "x-api-key: prefix abc== status=200",
                "x-api-key: *** status=200",
            ),
            (
                "x-api-key: prefix abc== status = 200",
                "x-api-key: *** status = 200",
            ),
            ("x-api-key: *** abc==", "x-api-key: *** ***"),
            ('x-api-key: *** abc== msg="ok"', 'x-api-key: *** *** msg="ok"'),
        ],
    )
    def test_every_spelling_and_frame_masks_its_value(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, API_KEY) == expected, text

    @pytest.mark.parametrize(
        "text",
        [
            # The header-name left boundary: a name that is the tail of a
            # longer one is not a frame.
            "my_api_key: val",
            "some-api-key: val",
            "not_an_api_key=val",
            "x-api-keys: val",
        ],
    )
    def test_a_name_inside_a_longer_one_is_not_a_frame(self, text: str) -> None:
        assert scrub_log_text(text, API_KEY) is text, text

    def test_the_already_masked_forms_are_fixed_points(self) -> None:
        for text in ("x-api-key: ***", "x-api-key: github~abc1234def56"):
            assert scrub_log_text(text, API_KEY) is text, text
            once = scrub_log_text(text, API_KEY)
            assert scrub_log_text(once, API_KEY) == once

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # Compact commas and the comma-OWS control spellings.
            ("x-api-key: k1,k2", "x-api-key: ***"),
            ("x-api-key: k1, k2", "x-api-key: ***"),
            ("x-api-key: k1, \\tk2", "x-api-key: ***"),
            ("x-api-key: k1,\tk2", "x-api-key: ***"),
            ("x-api-key: k1, k2, k3", "x-api-key: ***"),
            ("x-api-key: k1, k2 request_id=abc", "x-api-key: *** request_id=abc"),
            ("x-api-key=k1, k2 request_id=abc", "x-api-key=*** request_id=abc"),
            ("x-api-key=k1, k2&next=1", "x-api-key=***&next=1"),
            ("x-api-key missing, retrying", "x-api-key missing, retrying"),
            # Compact commas, empty elements, and pre-comma OWS.
            ("x-api-key: k1,,request_id=abc", "x-api-key: ***"),
            ("x-api-key: k1,,k2=1", "x-api-key: ***"),
            ("x-api-key: id=1,sig=secret", "x-api-key: ***"),
            ("x-api-key: k1, ,request_id=abc", "x-api-key: ***"),
            ("x-api-key: k1,, request_id=abc", "x-api-key: ***, request_id=abc"),
            ("x-api-key: k1, , request_id=abc", "x-api-key: ***, request_id=abc"),
            ("x-api-key: k1, , k2", "x-api-key: ***"),
            ("x-api-key: k1,, k2", "x-api-key: ***"),
            ("x-api-key: k1 , k2", "x-api-key: ***"),
            ("x-api-key: k1 , request_id=abc", "x-api-key: ***, request_id=abc"),
            ("x-api-key: k1 , ", "x-api-key: ***, "),
            ("x-api-key: k1,, ", "x-api-key: ***, "),
            ("x-api-key: k1, , ", "x-api-key: ***, "),
            # No credential at all, so no fabricated `***`.
            ("x-api-key: ,", "x-api-key: ,"),
            ("x-api-key: ,,", "x-api-key: ,,"),
            ("x-api-key: , , ", "x-api-key: , , "),
            ("x-api-key: ,, ", "x-api-key: ,, "),
            ("x-api-key: , request_id=abc", "x-api-key: , request_id=abc"),
            ("x-api-key: , , request_id=abc", "x-api-key: , , request_id=abc"),
            # OWS-local semicolons, closers, quotes, and escapes.
            ("x-api-key: k1,;b", "x-api-key: ***"),
            ("x-api-key: k1,;", "x-api-key: ***;"),
            ('x-goog-api-key: k1,k1; "k2","k2"', 'x-goog-api-key: ***'),
            ("x-api-key: k1, ;next=1", "x-api-key: ***, ;next=1"),
            ("x-api-key: k1,)", "x-api-key: ***)"),
            ("x-api-key: k1, )", "x-api-key: ***, )"),
            ("(x-api-key: k1, k2)", "(x-api-key: ***)"),
            ('x-api-key: "k1", k2', 'x-api-key: ***'),
            ('x-api-key: k1, "k2"', 'x-api-key: ***'),
            ('x-api-key: k1, "k2", k3', 'x-api-key: ***'),
            ('x-api-key: "KEY_ONE", "KEY_TWO"', 'x-api-key: ***'),
            ('x-api-key: "KEY_ONE", KEY_TWO', 'x-api-key: ***'),
            ('x-api-key: "KEY_ONE"extra, "KEY_TWO"', 'x-api-key: ***'),
            (r'x-api-key: k1, \t"a status=SECRET"', 'x-api-key: ***'),
            ('x-api-key: "KEY_ONE", access_token=tok', 'x-api-key: ***'),
            ('x-api-key: "KEY_ONE", access_token=tok secret2', 'x-api-key: ***'),
            (
                "curl -H 'x-api-key: \"KEY_ONE\"' https://x",
                "curl -H 'x-api-key: \"***\"' https://x",
            ),
            (
                "curl -H 'x-api-key: \"k1\", status=500' https://x",
                "curl -H 'x-api-key: \"***\", status=500' https://x",
            ),
            (
                '{"hdr": "x-api-key: \'a\'", "user": "ada"}',
                '{"hdr": "x-api-key: \'***\'", "user": "ada"}',
            ),
            (
                'x-api-key: "KEY_ONE", status=500',
                'x-api-key: "***", status=500',
            ),
            (
                'x-api-key: "KEY_ONE", "KEY_TWO" status=500',
                'x-api-key: *** status=500',
            ),
            (
                'x-api-key: "KEY_ONE", "KEY_TWO", status=500',
                'x-api-key: ***, status=500',
            ),
            ("x-api-key: 'KEY_ONE', 'KEY_TWO'", "x-api-key: ***"),
            (
                'x-api-key: "KEY_\\"ONE\\"", "KEY_TWO"',
                "x-api-key: ***",
            ),
            ('x-api-key: k1, " secret"', "x-api-key: ***"),
            ('x-api-key: k1, " status=SECRET', "x-api-key: ***"),
            ('x-api-key: k1, ",", "SECRET"', "x-api-key: ***"),
            ('x-api-key: k1, ";", "SECRET"', "x-api-key: ***"),
            ('x-api-key=k1, "&SECRET"', "x-api-key=***"),
            ('x-api-key=k1, "&status=500"', "x-api-key=***"),
            ('x-api-key: k1, "&status=500"', "x-api-key: ***"),
            ('x-api-key: k1, ", status=500"', "x-api-key: ***"),
            ('x-api-key: k1, "; status=500"', "x-api-key: ***"),
            ('x-api-key=k1, "&SECRET', "x-api-key=***"),
            ('x-api-key: k1, "}", "SECRET"', "x-api-key: ***"),
            ('x-api-key: k1, "]", "SECRET"', "x-api-key: ***"),
            ('x-api-key: k1, ")", "SECRET"', "x-api-key: ***"),
            ('x-api-key: k1, ">", "SECRET"', "x-api-key: ***"),
            (r'x-api-key: k1, "\nSECRET"', "x-api-key: ***"),
            ('x-api-key="KEY_ONE", "&SECRET"', "x-api-key=***"),
            (
                'msg="x-api-key=k1, "&next="foo"',
                'msg="x-api-key=***"&next="foo"',
            ),
            ('x-api-key: Cookie: bad, "k2"', "x-api-key: ***"),
            ('x-api-key: "***", "KEY_TWO"', 'x-api-key: "***", ***'),
            ('x-api-key: ***, "KEY_TWO"', "x-api-key: ***, ***"),
            (
                'x-api-key: ***, "***", "k2"',
                'x-api-key: ***, "***", ***',
            ),
            ('x-api-key: , , "k2"', 'x-api-key: ***'),
            ('x-api-key: ***, , "k2"', 'x-api-key: ***, , ***'),
            ('x-api-key: "***", , "k2"', 'x-api-key: "***", , ***'),
            ('x-api-key: "***", , "***"', 'x-api-key: "***", , "***"'),
            ('x-api-key: "***", "***"', 'x-api-key: "***", "***"'),
            ('x-api-key: ***, "***"', 'x-api-key: ***, "***"'),
            (
                'x-api-key: "github~abc1234def56", "k2"',
                'x-api-key: "github~abc1234def56", ***',
            ),
            (
                '{"hdr": "x-api-key: \'a\', \'sibling\': \'safe\', '
                '\'c\': \'raw-secret\'", "user": "ada"}',
                '{"hdr": "x-api-key: ***", "user": "ada"}',
            ),
            (
                '{"detail": "failed x-api-key: \\"KEY_ONE\\", \\"KEY_TWO\\"", "user": "ada"}',
                '{"detail": "failed x-api-key: ***", "user": "ada"}',
            ),
            (
                "curl -H 'x-api-key: \"KEY_ONE\", \"KEY_TWO\"' https://x",
                "curl -H 'x-api-key: ***' https://x",
            ),
            (
                "curl -H 'x-api-key: \"KEY_ONE\"extra' https://x",
                "curl -H 'x-api-key: ***' https://x",
            ),
            (
                "curl -H 'x-api-key: \"k1\"x" + "\\" * 2 + "'SECRET",
                "curl -H 'x-api-key: ***",
            ),
            ("x-api-key: k1, (k2), k3", "x-api-key: ***), k3"),
            # Mid-value quotes open and close within a bare element (resetting
            # across list separators) while stopping at trailing fields and
            # owner-valid anchors.
            ('x-api-key: msg="ok"', "x-api-key: ***"),
            ('x-api-key: k1 "a, b"', 'x-api-key: ***'),
            ('x-api-key: msg="ok" request_id=abc', "x-api-key: *** request_id=abc"),
            ('x-api-key: k1 "a, b" request_id=abc', 'x-api-key: *** request_id=abc'),
            ('x-api-key: k1 "a"Cookie: sid=1', "x-api-key: ***"),
            ('x-api-key: k1 "a" Cookie: sid=1', "x-api-key: ***"),
            (r'x-api-key: k1,\"k2\"', "x-api-key: ***"),
            (r'x-api-key: k1, \"k2\"', 'x-api-key: ***'),
            (r'x-api-key: k1, \"', r'x-api-key: ***, \"'),
            ("r'x-api-key: k1, \\\"k2\\\"'", "r'x-api-key: ***'"),
            ("r'x-api-key: k1, \\\"secret'", "r'x-api-key: ***'"),
            ("r'x-api-key: k1, \\\"'", "r'x-api-key: ***, \\\"'"),
            ("r\"x-api-key: k1, \\'k2\\'\"", 'r"x-api-key: ***"'),
            ("r\"x-api-key: k1, \\'secret\"", 'r"x-api-key: ***"'),
            ("r\"x-api-key: k1, \\'\"", "r\"x-api-key: ***, \\'\""),
            (r"x-api-key: k1, \'k2\'", 'x-api-key: ***'),
            ("x-api-key: k1, \\", "x-api-key: ***, \\"),
            (r"x-api-key: k1, \nk2", r"x-api-key: ***, \nk2"),
            (r"x-api-key: k1,\nk2", r"x-api-key: ***\nk2"),
            (
                r"x-api-key: k1, \tCookie: sid=1",
                "x-api-key: ***",
            ),
            (
                "x-api-key: k1, Authorization: Bearer tok",
                "x-api-key: ***",
            ),
            ("x-api-key: k1, Cookie: sid=1", "x-api-key: ***"),
            ("x-api-key: k1, |Cookie: sid=1", "x-api-key: ***"),
            ("x-api-key: k1, x-api-key: k2", "x-api-key: ***, x-api-key: ***"),
            (
                "x-api-key: k1, -----BEGIN PRIVATE KEY-----",
                "x-api-key: ***, -----BEGIN PRIVATE KEY-----",
            ),
            ("x-api-key: k1,\u00a0k2", "x-api-key: ***,\u00a0k2"),
            # Padding-aware fields and preserved chains.
            (
                "x-api-key: YWJjZGVm==, Z2hpamts== request_id=abc",
                "x-api-key: *** request_id=abc",
            ),
            ("x-api-key: k1, YWJjZGVm=", "x-api-key: ***"),
            ("x-api-key: k1, YWJjZGVm==", "x-api-key: ***"),
            ("x-api-key: k1, YWJjZGVm= request_id=abc", "x-api-key: *** request_id=abc"),
            ("x-api-key: k1, YWJjZGVm= retrying", "x-api-key: ***"),
            (r"x-api-key: k1, YWJjZGVm=\nk2", r"x-api-key: ***\nk2"),
            ("x-api-key: k1, foo=", "x-api-key: ***"),
            ("x-api-key: k1, k2==", "x-api-key: ***"),
            ("x-api-key: k1, foo= bar", "x-api-key: ***"),
            ("x-api-key: k1, empty= next=1", "x-api-key: *** next=1"),
            ("x-api-key: k1, request_id=abc", "x-api-key: ***, request_id=abc"),
            ("x-api-key: k1, status = 200", "x-api-key: ***, status = 200"),
            ('x-api-key: k1, msg="ok"', 'x-api-key: ***, msg="ok"'),
            (r'x-api-key: k1, msg=\"ok\"', r'x-api-key: ***, msg=\"ok\"'),
            ("x-api-key: k1, status = ", "x-api-key: ***"),
            ("x-api-key: k1, k2=pad", "x-api-key: ***, k2=pad"),
            ("x-api-key: ***, k2", "x-api-key: ***, ***"),
            ("x-api-key: ***, ***, k2", "x-api-key: ***, ***, ***"),
            ("x-api-key: ***, k2, k3", "x-api-key: ***, ***"),
            ("x-api-key: ***, , request_id=abc", "x-api-key: ***, , request_id=abc"),
            (
                "x-api-key: ***, , github~0123456789ab",
                "x-api-key: ***, , github~0123456789ab",
            ),
            (
                "x-api-key: ***, , , github~0123456789ab",
                "x-api-key: ***, , , github~0123456789ab",
            ),
            ("x-api-key: ***, , k2", "x-api-key: ***, , ***"),
            ("x-api-key: ***, , ***", "x-api-key: ***, , ***"),
            ("x-api-key: ***, ,request_id=abc", "x-api-key: ***, ,***"),
            ("x-api-key: *** , request_id=abc", "x-api-key: *** , request_id=abc"),
            ("x-api-key: *** , ", "x-api-key: *** , "),
            (
                "x-api-key: github~abc1234def56, ***, k2",
                "x-api-key: github~abc1234def56, ***, ***",
            ),
            (
                "x-api-key: github~abc1234def56, github~fedcba987654",
                "x-api-key: github~abc1234def56, github~fedcba987654",
            ),
            ("x-api-key: k1, github~fedcba987654", "x-api-key: ***"),
            ("x-api-key: openai~0123456789ab, k2", "x-api-key: ***"),
        ],
    )
    def test_comma_ows_lists_mask_bare_elements_until_a_terminator(
        self, text: str, expected: str
    ) -> None:
        masked = scrub_log_text(text, API_KEY)
        assert masked == expected, text
        # One call is a fixed point, and a value the lane leaves alone comes
        # back as the same object.
        assert scrub_log_text(expected, API_KEY) == expected, expected
        if expected == text:
            assert masked is text, text

    def test_quoted_lists_mask_every_api_key_spelling_and_delimiter(self) -> None:
        for name in (
            "x-goog-api-key",
            "x_goog_api_key",
            "x-api-key",
            "x_api_key",
            "api-key",
            "api_key",
        ):
            for delimiter, expected in (
                (": ", f"{name}: ***"),
                ("=", f"{name}=***"),
            ):
                text = f'{name}{delimiter}"KEY_ONE", "KEY_TWO"'
                assert scrub_log_text(text, API_KEY) == expected, text
                assert scrub_log_text(expected, API_KEY) == expected, expected

    @given(
        first=st.text(
            alphabet=list("aZ09'\\\"]/}{[(),;:=😀é"), min_size=1, max_size=8
        ),
        second=st.text(
            alphabet=list("aZ09'\\\"]/}{[(),;:=😀é"), min_size=1, max_size=8
        ),
        serializer=st.sampled_from(["bare", "json", "depth1", "repr_dumps"]),
    )
    @settings(max_examples=120, deadline=None)
    def test_quoted_list_elements_mask_across_escape_boundaries(
        self, first: str, second: str, serializer: str
    ) -> None:
        first_secret = f"{first}SECRETONE42"
        second_secret = f"{second}SECRETTWO42"
        value = f"{json.dumps(first_secret)}, {json.dumps(second_secret)}"
        if serializer == "bare":
            text = f"x-api-key: {value}"
            expected = "x-api-key: ***"
        else:
            obj = {"detail": f"failed x-api-key: {value}", "user": "ada"}
            expected_obj = {"detail": "failed x-api-key: ***", "user": "ada"}
            if serializer == "json":
                text = json.dumps(obj)
                expected = json.dumps(expected_obj)
            elif serializer == "depth1":
                text = json.dumps(json.dumps(obj))
                expected = json.dumps(json.dumps(expected_obj))
            else:
                text = repr(json.dumps(obj))
                expected = repr(json.dumps(expected_obj))

        out = scrub_log_text(text, API_KEY)

        assert out == expected, (serializer, text)
        assert "SECRETONE42" not in out
        assert "SECRETTWO42" not in out
        assert scrub_log_text(out, API_KEY) == out
        if serializer == "json":
            assert json.loads(out) == expected_obj
        elif serializer == "depth1":
            assert json.loads(json.loads(out)) == expected_obj
        elif serializer == "repr_dumps":
            assert json.loads(ast.literal_eval(out)) == expected_obj

    def test_quoted_list_boundaries_compose_with_oauth_fields(self) -> None:
        text = 'x-api-key: "KEY_ONE", access_token=tok'
        expected = 'x-api-key: "***", access_token=***'

        assert scrub_log_text(text, LOG_RULES_ALL) == expected
        assert scrub_log_text(expected, LOG_RULES_ALL) == expected

    def test_comma_ows_masking_stays_opt_in_and_leaves_the_strict_lane_alone(self) -> None:
        for text in (
            "x-api-key: k1, k2",
            "x-api-key: k1, k2 request_id=abc",
            "x-api-key: ***, k2 request_id=abc",
        ):
            assert scrub_log_text(text, LOG_RULES_DEFAULT) is text, text
        list_text = "x-api-key: k1, k2 request_id=abc"
        assert scrub_log_text(list_text, LOG_RULES_ALL) == "x-api-key: *** request_id=abc"
        # `auth_headers_strict` keeps the known-scheme single-credential
        # boundary byte for byte, masks an unknown scheme's whole credential
        # list, and leaves a comma-only value alone because there is no
        # credential to redact.
        for text, expected in (
            ("Authorization: Bearer k1, k2", "Authorization: Bearer ***, k2"),
            ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
            ("Authorization: ,,", "Authorization: ,,"),
        ):
            assert scrub_log_text(text, AUTH_STRICT) == expected, text

    def test_a_leading_correlation_token_survives_masking_the_rest_of_the_value(self) -> None:
        text = "x-api-key: github~abc1234def56 trailing"

        masked = scrub_log_text(text, API_KEY)

        assert masked == "x-api-key: github~abc1234def56 ***"
        assert scrub_log_text(masked, API_KEY) == masked

    def test_the_cookie_lane_masks_whole_before_the_api_key_lane_runs(self) -> None:
        # The pass placement is load-bearing: the cookie value masks whole
        # first, so the api-key text inside it is never rescanned.
        text = "Cookie: sid=1; x-api-key=secret"
        assert scrub_log_text(text, COOKIE + API_KEY) == "Cookie: ***"
        assert scrub_log_text(text, API_KEY) == "Cookie: sid=1; x-api-key=***"

    def test_the_lane_stays_opt_in(self) -> None:
        text = "x-api-key: sk-example-token-value"
        assert scrub_log_text(text, LOG_RULES_DEFAULT) is text
        assert scrub_log_text(text, LOG_RULES_ALL) == "x-api-key: ***"
        assert scrub_log_text(text) is text

    def test_closer_led_values_mask_and_empty_closer_frames_stay(self) -> None:
        for text in ("x-api-key: )sk-live-1", "x-api-key: ) SECRETMARK42"):
            assert scrub_log_text(text, API_KEY) == "x-api-key: ***", text
            assert scrub_log_text(text, LOG_RULES_ALL) == "x-api-key: ***", text
        masked = "x-api-key: ***"
        assert scrub_log_text(masked, API_KEY) is masked
        assert scrub_log_text(masked, LOG_RULES_ALL) == masked
        for empty in ("(x-api-key: )", "(x-api-key: ) status=200", "x_api_key=&next=1"):
            assert scrub_log_text(empty, API_KEY) is empty, empty

    def test_query_parameter_header_names_stop_at_uri_query_boundaries(self) -> None:
        api_rule_sets = (
            API_KEY,
            API_KEY + ["uri_query_creds_extended"],
            LOG_RULES_ALL,
        )
        for name in (
            "x-goog-api-key",
            "x_goog_api_key",
            "x-api-key",
            "x_api_key",
            "api-key",
            "api_key",
        ):
            for display in (name, name.upper(), name.title()):
                for prefix in ("?", "&"):
                    text = f"GET https://x/v1{prefix}{display}=tok_secret rejected"
                    expected = f"GET https://x/v1{prefix}{display}=*** rejected"
                    for rules in api_rule_sets:
                        out = scrub_log_text(text, rules)
                        assert out == expected, (text, rules)
                        assert scrub_log_text(out, rules) == out
        auth_rule_sets = (
            AUTH_STRICT,
            ["auth_headers_strict", "api_key_headers"],
            LOG_RULES_ALL,
        )
        for name in ("proxy-authorization", "proxy_authorization", "authorization"):
            for display in (name, name.upper(), name.title()):
                for prefix in ("?", "&"):
                    text = f"GET https://x/v1{prefix}{display}=tok_secret rejected"
                    expected = f"GET https://x/v1{prefix}{display}=***"
                    for rules in auth_rule_sets:
                        out = scrub_log_text(text, rules)
                        assert out == expected, (text, rules)
                        assert scrub_log_text(out, rules) == out
                    known = f"GET https://x/v1{prefix}{display}=Bearer tok123 rejected"
                    known_expected = f"GET https://x/v1{prefix}{display}=Bearer *** rejected"
                    for rules in auth_rule_sets:
                        out = scrub_log_text(known, rules)
                        assert out == known_expected, (known, rules)
                        assert scrub_log_text(out, rules) == out

    def test_query_parameter_boundary_table(self) -> None:
        owner_rows = [
            (
                "GET https://x/v1?api_key=tok_secret (401 Unauthorized)",
                "GET https://x/v1?api_key=*** (401 Unauthorized)",
            ),
            (
                "GET https://x/v1?api_key=S \"401 Unauthorized\"",
                "GET https://x/v1?api_key=*** \"401 Unauthorized\"",
            ),
            (
                "GET https://x/v1?authorization=Bearer%20tok_secret rejected",
                "GET https://x/v1?authorization=***",
            ),
            (
                "GET https://x/v1?authorization=Bearer tok123 rejected",
                "GET https://x/v1?authorization=Bearer *** rejected",
            ),
            (
                "GET https://x/v1?authorization=Bearer tok123\\trejected",
                "GET https://x/v1?authorization=Bearer ***\\trejected",
            ),
            (
                "GET https://x/v1?authorization=Bearer tok123\trejected",
                "GET https://x/v1?authorization=Bearer ***\trejected",
            ),
            (
                'GET https://x?api_key="tok_secret" rejected',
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
                'GET https://x?api_key="tok_secret"SECRETMARK rejected',
                "GET https://x?api_key=*** rejected",
            ),
            (
                'GET https://x?api_key=abc"def123 rejected',
                "GET https://x?api_key=*** rejected",
            ),
            (
                "GET https://x?api_key=abc)def123 rejected",
                "GET https://x?api_key=*** rejected",
            ),
            (
                "GET https://x?api_key=tok, retrying",
                "GET https://x?api_key=***, retrying",
            ),
            (
                "GET https://x?api_key=tok; retrying",
                "GET https://x?api_key=***; retrying",
            ),
            (
                "GET https://x?api_key=tok1,tok2 rejected",
                "GET https://x?api_key=*** rejected",
            ),
            (
                "GET https://x?api_key=tok1;tok2 rejected",
                "GET https://x?api_key=*** rejected",
            ),
            (
                "(...?api_key=tok) rejected",
                "(...?api_key=***) rejected",
            ),
            (
                "GET https://x?api_key=S\\trejected",
                "GET https://x?api_key=***\\trejected",
            ),
            (
                "GET https://x?api_key=S\trejected",
                "GET https://x?api_key=***\trejected",
            ),
            (
                "GET https://x?api_key=S\u00a0rejected",
                "GET https://x?api_key=***\u00a0rejected",
            ),
            (
                "GET https://x?api_key=S\\\\trejected",
                "GET https://x?api_key=***",
            ),
            (
                "GET https://x?api_key= rejected",
                "GET https://x?api_key= ***",
            ),
            (
                "?api_key= secret trailing",
                "?api_key= *** trailing",
            ),
            (
                "?api_key=\u00a0secret trailing",
                "?api_key=\u00a0*** trailing",
            ),
            (
                "?authorization=\u00a0secret trailing",
                "?authorization=\u00a0***",
            ),
            (
                "?authorization=\u00a0Bearer tok123 rejected",
                "?authorization=\u00a0Bearer *** rejected",
            ),
            (
                "GET https://x?api_key=\u00a0\"secret\" rejected",
                "GET https://x?api_key=\u00a0\"***\" rejected",
            ),
            (
                "curl -H 'GET https://x?api_key=\u00a0secret' https://y",
                "curl -H 'GET https://x?api_key=\u00a0***' https://y",
            ),
            ("?api_key=&next=1", "?api_key=&next=1"),
            ("?api_key= &next=1", "?api_key= &next=1"),
            ("?api_key=) rejected", "?api_key=) rejected"),
            ("?api_key=; rejected", "?api_key=; rejected"),
            ("?api_key=, rejected", "?api_key=, rejected"),
            ("?api_key=)secret rejected", "?api_key=*** rejected"),
            ("?api_key=;secret rejected", "?api_key=*** rejected"),
            ("?api_key=*** rejected", "?api_key=*** rejected"),
            ('?api_key=*** "401"', '?api_key=*** "401"'),
            ("?api_key=*** )secret", "?api_key=*** )secret"),
            ("?api_key=*** :: 401", "?api_key=*** :: 401"),
            ("?api_key=*** &&Zq9SecretMarker", "?api_key=*** &&Zq9SecretMarker"),
            ("?api_key=***&next=1", "?api_key=***&next=1"),
            ("?api_key=***\\trejected", "?api_key=***\\trejected"),
            ("?api_key=***,secret rejected", "?api_key=***,*** rejected"),
            ("?api_key=***;secret rejected", "?api_key=***;*** rejected"),
            ("?api_key=***)secret rejected", "?api_key=***)*** rejected"),
            ('?api_key=***"secret" rejected', "?api_key=*** rejected"),
        ]
        auth_rule_sets = (
            AUTH_STRICT,
            ["auth_headers_strict", "api_key_headers"],
            LOG_RULES_ALL,
        )
        for text, expected in owner_rows:
            rule_sets = (
                auth_rule_sets if "authorization=" in text else (
                    API_KEY,
                    API_KEY + ["uri_query_creds_extended"],
                    LOG_RULES_ALL,
                )
            )
            for rules in rule_sets:
                out = scrub_log_text(text, rules)
                assert out == expected, (text, rules)
                assert scrub_log_text(out, rules) == out
        all_rows = [
            (
                '{"url": "https://x/v1?api_key=tok_secret", "status": 401}',
                '{"url": "https://x/v1?api_key=***", "status": 401}',
            ),
            (
                '{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}',
                '{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}',
            ),
            (
                '{"url":"https://x?api_key=abc;password=secret", "status": 401}',
                '{"url":"https://x?api_key=***", "status": 401}',
            ),
            (
                "curl -H 'GET https://x/v1?api_key=tok_secret' https://y",
                "curl -H 'GET https://x/v1?api_key=***' https://y",
            ),
            (
                'GET https://x?api_key="a&token=secret" rejected',
                'GET https://x?api_key="***" rejected',
            ),
            (
                'GET https://x?api_key="a"SECRETMARK;password=secret", "status": 401',
                'GET https://x?api_key=***", "status": 401',
            ),
            (
                r'{"msg":"{\"url\":\"https://x?api_key=tok\",\"next\":\"https://y?token=secret&ok=1\"}"}',
                r'{"msg":"{\"url\":\"https://x?api_key=***\",\"next\":\"https://y?token=***&ok=1\"}"}',
            ),
        ]
        for text, expected in all_rows:
            out = scrub_log_text(text, LOG_RULES_ALL)
            assert out == expected, text
            assert scrub_log_text(out, LOG_RULES_ALL) == out
            if text.startswith("{"):
                assert json.loads(out) == json.loads(expected)
                if '"msg"' in text:
                    assert json.loads(json.loads(out)["msg"]) == json.loads(
                        json.loads(expected)["msg"]
                    )
        compact = '{"url":"https://x?api_key=tok","next":"https://y?token=secret"}'
        compact_out = scrub_log_text(compact, LOG_RULES_ALL)
        assert "secret" not in compact_out
        assert "api_key=***" in compact_out

    def test_query_parameter_non_scheme_correlation_tail_masks(self) -> None:
        for text, expected in (
            (
                "?api_key=github~0123456789ab trailing",
                "?api_key=github~0123456789ab ***",
            ),
            (
                "?api_key=github~0123456789ab, hunter2secret",
                "?api_key=github~0123456789ab, ***",
            ),
            (
                "?api_key=github~0123456789ab; hunter2secret",
                "?api_key=github~0123456789ab;***",
            ),
        ):
            for rules in (API_KEY, LOG_RULES_ALL):
                out = scrub_log_text(text, rules)

                assert out == expected
                assert scrub_log_text(out, rules) == out
        assert scrub_log_text("?api_key=*** rejected", API_KEY) == "?api_key=*** rejected"

    @pytest.mark.parametrize("rules", [API_KEY, LOG_RULES_ALL], ids=["owner", "all"])
    def test_quoted_query_value_status_preserves_literal_tab_boundary(
        self, rules: list[str]
    ) -> None:
        text = '?api_key="tok123" :: 401\\trejected'
        expected = '?api_key="***" :: 401\\trejected'

        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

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
    def test_json_shaped_conninfo_tails_stay_fail_closed(
        self, text: str, expected: str
    ) -> None:
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert "secret2" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                '{"url":"https://x?password=secret","token":[[]],"level":"ok","msg":[]}',
                '{"url":"https://x?password=***","msg":[]}',
            ),
            (
                '{"url":"https://x?password=secret","token":[[]],"level":"ok","msg":[],"next":"https://y?token=SECRETMARK42"}',
                '{"url":"https://x?password=***","msg":[],"next":"https://y?token=***"}',
            ),
        ],
        ids=["deep-sibling-ancestor", "deep-sibling-following-string-member"],
    )
    def test_conninfo_deep_closed_siblings_preserve_open_ancestor(
        self, text: str, expected: str
    ) -> None:
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert "secret" not in out
        assert "SECRETMARK42" not in out
        assert json.loads(out) == json.loads(expected)
        assert scrub_log_text(out, LOG_RULES_ALL) == out

        redactor = CompiledRedactor([Rule.builtin("all", "log:all")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize(
        "rules",
        [["uri_query_creds_extended"], LOG_RULES_ALL],
        ids=["extended", "all"],
    )
    def test_conninfo_escaped_json_credential_key_sibling_fails_closed(
        self, rules: list[str]
    ) -> None:
        literal = (
            '{"url":"https://x?password=SECRETMARK41","token":"SECRETMARK42"}'
        )
        escaped = (
            '{"url":"https://x?password=SECRETMARK41","to\\u006ben":"SECRETMARK42"}'
        )
        expected = '{"url":"https://x?password=***"}'

        out = scrub_log_text(escaped, rules)

        assert out == expected
        assert json.loads(out) == {"url": "https://x?password=***"}
        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert scrub_log_text(literal, rules) == out
        assert scrub_log_text(out, rules) == out

        spec = (
            "log:uri_query_creds_extended"
            if rules == ["uri_query_creds_extended"]
            else "log:all"
        )
        redactor = CompiledRedactor([Rule.builtin("cred", spec)])
        assert redactor.scrub(escaped) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                "?api_key=***&Cookie: sid=SECRETMARK42",
                API_KEY,
                "?api_key=***&***",
            ),
            (
                "?api_key=***&Cookie: sid=SECRETMARK42",
                LOG_RULES_ALL,
                "?api_key=***&Cookie: ***",
            ),
            (
                "?api_key=***,Cookie: sid=SECRETMARK42",
                API_KEY,
                "?api_key=***,***",
            ),
            (
                "?api_key=***,Cookie: sid=SECRETMARK42",
                LOG_RULES_ALL,
                "?api_key=***,Cookie: ***",
            ),
            (
                "?api_key=***;Cookie: sid=SECRETMARK42",
                API_KEY,
                "?api_key=***;***",
            ),
            (
                "?api_key=***;Cookie: sid=SECRETMARK42",
                LOG_RULES_ALL,
                "?api_key=***;Cookie: ***",
            ),
            (
                "?api_key=***&***secret",
                API_KEY,
                "?api_key=***&***",
            ),
            (
                "?api_key=***,github~0123456789ab&SECRETMARK42",
                API_KEY,
                "?api_key=***,***",
            ),
            (
                "?api_key=***,github~0123456789ab&SECRETMARK42",
                LOG_RULES_ALL,
                "?api_key=***,***",
            ),
            (
                "?api_key=***,***,Cookie: sid=SECRETMARK42",
                API_KEY,
                "?api_key=***,***,***",
            ),
            (
                "?api_key=***,***,Cookie: sid=SECRETMARK42",
                LOG_RULES_ALL,
                "?api_key=***,***,Cookie: ***",
            ),
            (
                "?api_key=***,***&Cookie: sid=SECRETMARK42",
                API_KEY,
                "?api_key=***,***",
            ),
            (
                "?api_key=***,*** Bearer SECRETMARK42",
                API_KEY,
                "?api_key=***,***",
            ),
            (
                "?api_key=***,***& Bearer SECRETMARK42",
                API_KEY,
                "?api_key=***,***",
            ),
            (
                "x-api-key: ***, ***& Cookie: sid=SECRETMARK42",
                API_KEY,
                "x-api-key: ***, ***",
            ),
            (
                "x-api-key: ***, ***& Cookie: sid=SECRETMARK42",
                LOG_RULES_ALL,
                "x-api-key: ***, ***& Cookie: ***",
            ),
        ],
        ids=[
            "stars-amp-inactive-anchor",
            "stars-amp-active-anchor",
            "stars-comma-inactive-anchor",
            "stars-comma-active-anchor",
            "stars-semicolon-inactive-anchor",
            "stars-semicolon-active-anchor",
            "stars-amp-trailing-stars",
            "stars-comma-correlation-token",
            "stars-comma-correlation-token-all",
            "stars-chain-inactive-anchor",
            "stars-chain-inactive-anchor-all",
            "stars-chain-amp-inactive-anchor",
            "stars-chain-nested-scheme",
            "stars-chain-amp-nested-scheme",
            "stars-chain-header-amp-inactive-anchor",
            "stars-chain-header-amp-inactive-anchor-all",
        ],
    )
    def test_preserved_stars_prefix_guarded_tails_leave_no_live_suffix(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert "secret" not in out
        assert scrub_log_text(out, rules) == out

        spec = "log:api_key_headers" if rules == API_KEY else "log:all"
        redactor = CompiledRedactor([Rule.builtin("api", spec)])
        assert redactor.scrub(text) == expected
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
    def test_compact_json_conninfo_siblings_preserve_valid_json_and_fixed_point(
        self, text: str, expected: str
    ) -> None:
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert json.loads(out) == json.loads(expected)
        assert 'api_key=tok"' not in out
        assert "=secret\"" not in out
        assert "=secret2\"" not in out
        assert out == expected
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize(
        "rules",
        [["uri_query_creds_extended"], LOG_RULES_ALL],
        ids=["extended", "all"],
    )
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                '{"url":"https://x?password=secret","level":"auth:fail"}',
                '{"url":"https://x?password=***","level":"auth:fail"}',
            ),
            (
                '{"url":"https://x?password=secret","msg":"key:missing"}',
                '{"url":"https://x?password=***","msg":"key:missing"}',
            ),
        ],
        ids=["auth-colon-value", "key-colon-value"],
    )
    def test_conninfo_safe_sibling_string_value_colons_are_preserved(
        self, text: str, expected: str, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        assert json.loads(out) == json.loads(expected)
        assert out == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        "rules",
        [["uri_query_creds_extended"], LOG_RULES_ALL],
        ids=["extended", "all"],
    )
    @pytest.mark.parametrize(
        "text",
        [
            '{"url":"https://x?password=secret","next":{"token":"v"}}',
            '["https://x?password=secret",{"token":"v"}]',
        ],
        ids=["nested-object-token-sibling", "array-object-token-sibling"],
    )
    def test_conninfo_nested_credential_siblings_keep_valid_json(
        self, text: str, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        json.loads(out)
        assert "password=secret" not in out
        assert "password=***" in out
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        "rules",
        [["uri_query_creds_extended"], LOG_RULES_ALL],
        ids=["extended", "all"],
    )
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                '{"url":"https://x?password=secret","token":"secret2"}',
                '{"url":"https://x?password=***"}',
            ),
            (
                '{"url":"https://x?password=secret","token":{"a":"v"},"next":"ok"}',
                '{"url":"https://x?password=***"}',
            ),
            (
                '{"url":"https://x?password=secret","token":{"a":"v"}}',
                '{"url":"https://x?password=***',
            ),
            (
                '{"outer":{"url":"https://x?password=secret"},"token":"v"}',
                '{"outer":{"url":"https://x?password=***',
            ),
            (
                '{"a":"?password=secret", ("https://x?password=secret2")',
                '{"a":"?password=*** ("https://x?password=***',
            ),
        ],
        ids=[
            "flat-credential-sibling",
            "container-credential-sibling-trailing-member",
            "container-credential-sibling-object-end",
            "nested-object-inner-close",
            "mixed-unclosed-outer-closed-inner",
        ],
    )
    def test_conninfo_credential_tail_containment(
        self, text: str, expected: str, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "secret" not in out
        assert scrub_log_text(out, rules) == out
        if expected.endswith("}"):
            json.loads(out)

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                '{"url": "https://x?password=secret", "token": "SECRETMARK42"}',
                '{"url": "https://x?password=***"}',
            ),
            (
                '{"url":"https://x?password=secret" , "token":"SECRETMARK42"}',
                '{"url":"https://x?password=***"}',
            ),
        ],
        ids=["space-after-comma", "space-before-comma"],
    )
    def test_conninfo_credential_sibling_fails_closed_with_json_whitespace(
        self, text: str, expected: str
    ) -> None:
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert json.loads(out) == {"url": "https://x?password=***"}
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_malformed_spaced_json_tail_fails_closed(self) -> None:
        text = '{"url":"https://x?password=secret", "next":"SECRETMARK42'

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRETMARK42" not in out
        assert out == '{"url":"https://x?password=***'
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize(
        "sibling",
        ['"method":"POST"', '"method":""'],
    )
    def test_conninfo_nested_string_sibling_survives_outer_sibling(
        self, sibling: str
    ) -> None:
        text = f'{{"request":{{"url":"https://x?password=secret",{sibling}}},"status":200}}'
        expected = (
            f'{{"request":{{"url":"https://x?password=***",{sibling}}},"status":200}}'
        )

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert json.loads(out) == json.loads(expected)
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_escape_arity_above_cap_fails_closed(self) -> None:
        supported_bs = "\\" * 7
        supported = (
            f'{{"outer":"{{{supported_bs}"u{supported_bs}":'
            f'{supported_bs}"?password=secret{supported_bs}"}}"}}'
        )
        supported_expected = supported.replace("password=secret", "password=***")
        rules = ["uri_query_creds_extended"]
        assert scrub_log_text(supported, rules) == supported_expected

        over_cap_bs = "\\" * 9
        over_cap_bare = (
            f'"{{{over_cap_bs}"u{over_cap_bs}":'
            f'{over_cap_bs}"?password=secret{over_cap_bs}"}}"'
        )
        over_cap_bare_expected = (
            f'"{{{over_cap_bs}"u{over_cap_bs}":{over_cap_bs}"?password=***'
        )
        assert scrub_log_text(over_cap_bare, rules) == over_cap_bare_expected

        over_cap_wrapped = (
            f'{{"outer":"{{{over_cap_bs}"u{over_cap_bs}":'
            f'{over_cap_bs}"?password=secret{over_cap_bs}"}}"}}'
        )
        over_cap_wrapped_expected = (
            f'{{"outer":"{{{over_cap_bs}"u{over_cap_bs}":'
            f'{over_cap_bs}"?password=***"}}'
        )
        wrapped_out = scrub_log_text(over_cap_wrapped, rules)
        assert wrapped_out == over_cap_wrapped_expected
        assert json.loads(wrapped_out) == json.loads(over_cap_wrapped_expected)

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                r"GET https://x?api_key=\tSECRETMARK42",
                LOG_RULES_ALL,
                r"GET https://x?api_key=\t***",
            ),
            (
                r"GET https://x?api_key=\nSECRETMARK42",
                ["api_key_headers", "uri_query_creds_extended"],
                r"GET https://x?api_key=\n***",
            ),
            (
                r"GET https://x?api_key=\t,",
                ["api_key_headers", "uri_query_creds_extended"],
                "GET https://x?api_key=***",
            ),
            (
                r"GET https://x?authorization=\tBearer SECRETMARK42",
                AUTH_STRICT,
                r"GET https://x?authorization=\tBearer ***",
            ),
            (
                r"GET https://x?authorization=\tBearer SECRETMARK42",
                ["auth_headers"],
                r"GET https://x?authorization=\tBearer ***",
            ),
            (
                r"GET https://x?authorization=\tBearer SECRETMARK42",
                LOG_RULES_ALL,
                r"GET https://x?authorization=\tBearer ***",
            ),
        ],
        ids=[
            "api-key-tab-all",
            "api-key-newline-owner-query",
            "api-key-tab-comma-fallback",
            "auth-tab-strict",
            "auth-tab-legacy",
            "auth-tab-all",
        ],
    )
    def test_leading_escaped_whitespace_uri_query_credentials_are_masked(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                r"GET https://x?authorization=\tBearer SECRETMARK42",
                r"GET https://x?authorization=\tBearer ***",
            ),
            (
                r"GET https://x?authorization=\\tSECRETMARK42",
                r"GET https://x?authorization=***",
            ),
            (
                r"GET https://x?authorization=\\\tBearer SECRETMARK42",
                r"GET https://x?authorization=\\\tBearer ***",
            ),
        ],
        ids=["single", "double", "triple"],
    )
    def test_leading_uri_query_escape_parity(self, text: str, expected: str) -> None:
        out = scrub_log_text(text, AUTH_STRICT)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, AUTH_STRICT) == out

    def test_escaped_quote_api_key_query_value_keeps_valid_json_across_lanes(
        self,
    ) -> None:
        text = r'{"u":"x?api_key=\"SECRET123\"\"}"}'
        for rules in (API_KEY, LOG_RULES_ALL):
            out = scrub_log_text(text, rules)
            parsed = json.loads(out)
            assert "SECRET123" not in out
            assert "***" in parsed["u"]
            assert scrub_log_text(out, rules) == out

        for redactor in (
            CompiledRedactor([Rule.builtin("api", "log:api_key_headers")]),
            CompiledRedactor([Rule.builtin("all", "log:all")]),
        ):
            out = redactor.scrub(text)
            parsed = json.loads(out)
            assert "SECRET123" not in out
            assert "***" in parsed["u"]
            assert redactor.scrub(out) == out

    @pytest.mark.parametrize("quote", ["", "'"], ids=["unquoted", "quoted-leg"])
    def test_conninfo_siblings_survive_deep_serialization(self, quote: str) -> None:
        inner = (
            f'{{"url":"https://x?password={quote}secret{quote}",'
            '"next":"https://y?token=secret2"}'
        )
        # Conninfo replaces the quoted leg including its delimiters; the
        # enclosing serialized JSON frame and its sibling must remain intact.
        expected_inner = '{"url":"https://x?password=***","next":"https://y?token=***"}'
        text = inner
        expected = expected_inner
        for _ in range(2):
            text = json.dumps(text, separators=(",", ":"))
            expected = json.dumps(expected, separators=(",", ":"))

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert "secret" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out
        for _ in range(2):
            out = json.loads(out)
        assert json.loads(out) == json.loads(expected_inner)

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                'Error(\'password="secret"\')',
                "Error('password=***')",
            ),
            (
                'curl -H \'GET https://x?password="secret"\' https://y',
                "curl -H 'GET https://x?password=***' https://y",
            ),
        ],
        ids=["repr-wrapper", "shell-wrapper"],
    )
    def test_quoted_conninfo_value_preserves_serialized_and_shell_wrappers(
        self, text: str, expected: str
    ) -> None:
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert "secret" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize("separator", ["\n", "\r\n"], ids=["lf", "crlf"])
    def test_conninfo_pretty_json_records_preserve_siblings_and_fixed_point(
        self, separator: str
    ) -> None:
        text = (
            "{"
            + separator
            + '  "msg": "password=SECRETMARK42",'
            + separator
            + '  "user": "ada"'
            + separator
            + "}"
        )
        expected = (
            "{"
            + separator
            + '  "msg": "password=***",'
            + separator
            + '  "user": "ada"'
            + separator
            + "}"
        )
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert json.loads(out) == {"msg": "password=***", "user": "ada"}
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize(
        ("text", "expected", "decoded"),
        [
            (
                '{\n  "msg": "password=SECRETMARK42", "user": "ada"\n}',
                '{\n  "msg": "password=***", "user": "ada"\n}',
                {"msg": "password=***", "user": "ada"},
            ),
            (
                '{\n  "msg": "password=SECRETMARK42", "user": {"token": "ok"}\n}',
                '{\n  "msg": "password=***", "user": {"token": "ok"}\n}',
                {"msg": "password=***", "user": {"token": "ok"}},
            ),
            (
                '{\n  "items": [\n    "safe", "password=SECRETMARK42", "safe2"\n  ]\n}',
                '{\n  "items": [\n    "safe", "password=***", "safe2"\n  ]\n}',
                {"items": ["safe", "password=***", "safe2"]},
            ),
            (
                '{\n  "outer": {\n    "msg": "password=SECRETMARK42"}, "user": "ada"\n}',
                '{\n  "outer": {\n    "msg": "password=***"}, "user": "ada"\n}',
                {"outer": {"msg": "password=***"}, "user": "ada"},
            ),
            (
                '{\n  "items": [\n    "password=SECRETMARK42"], "user": "ada"\n}',
                '{\n  "items": [\n    "password=***"], "user": "ada"\n}',
                {"items": ["password=***"], "user": "ada"},
            ),
            (
                '{\n  "outer": {\n    "msg": "password=SECRETMARK42"}, "token": "SECRETMARK42"\n}',
                '{\n  "outer": {\n    "msg": "password=***\n}',
                None,
            ),
            (
                '{\n  "outer": {\n    "msg": "password=SECRETMARK42"} "token": "SECRETMARK42"\n}',
                '{\n  "outer": {\n    "msg": "password=***\n}',
                None,
            ),
            (
                '{\n  "msg": "password=SECRETMARK42", "token": "SECRETMARK42"\n}',
                '{\n  "msg": "password=***\n}',
                None,
            ),
        ],
        ids=[
            "same-line-sibling",
            "nested-safe-sibling",
            "later-array-element",
            "nested-object-close-sibling",
            "nested-array-close-sibling",
            "nested-close-credential-sibling",
            "nested-close-missing-comma-credential",
            "credential-sibling",
        ],
    )
    def test_conninfo_multiline_json_record_same_line_sibling(
        self, text: str, expected: str, decoded: dict[str, object] | None
    ) -> None:
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out
        if decoded is not None:
            assert json.loads(out) == decoded

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                '{"outer":{"msg":"password=SECRETMARK41"},"token":"SECRETMARK42"}',
                '{"outer":{"msg":"password=***',
            ),
            (
                '{"outer":{"msg":"password=SECRETMARK41"},"password":"SECRETMARK42"}',
                '{"outer":{"msg":"password=***',
            ),
        ],
        ids=["token-sibling", "password-sibling"],
    )
    def test_conninfo_compact_nested_close_credential_sibling_fails_closed(
        self, text: str, expected: str
    ) -> None:
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

        redactor = CompiledRedactor([Rule.builtin("all", "log:all")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize(
        ("separator", "sibling"),
        [
            (" ", '"password":"SECRETMARK42"'),
            ("\t", '"password":"SECRETMARK42"'),
            (" ", '"token":"SECRETMARK42"'),
            ("\t", '"token":"SECRETMARK42"'),
        ],
        ids=[
            "space-password-sibling",
            "tab-password-sibling",
            "space-token-sibling",
            "tab-token-sibling",
        ],
    )
    def test_conninfo_whitespace_separated_credential_sibling_fails_closed(
        self, separator: str, sibling: str
    ) -> None:
        text = f'{{"msg":"password=SECRETMARK41"{separator}{sibling}}}'
        expected = '{"msg":"password=***"}'

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

        redactor = CompiledRedactor([Rule.builtin("all", "log:all")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize(
        ("text", "expected", "decoded"),
        [
            (
                '{"msg": "password=SECRETMARK42", "user": "ada"} tail',
                '{"msg": "password=***", "user": "ada"} tail',
                {"msg": "password=***", "user": "ada"},
            ),
            (
                '{\n  "msg": "password=SECRETMARK42"} tail',
                '{\n  "msg": "password=***"} tail',
                {"msg": "password=***"},
            ),
        ],
        ids=["compact", "multiline-close"],
    )
    def test_conninfo_json_record_preserves_trailing_text(
        self, text: str, expected: str, decoded: dict[str, object]
    ) -> None:
        out = scrub_log_text(text, LOG_RULES_ALL)
        parsed, end = json.JSONDecoder().raw_decode(out)

        assert out == expected
        assert parsed == decoded
        assert out[end:] == " tail"
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_repr_json_records_preserve_siblings_and_fixed_point(self) -> None:
        cases = [
            (
                {"msg": "password=SECRETMARK42", "user": "ada"},
                {"msg": "password=***", "user": "ada"},
            ),
            (["password=SECRETMARK42", "ada"], ["password=***", "ada"]),
            ("password=SECRETMARK42", "password=***"),
        ]
        for value, expected_value in cases:
            text = repr(json.dumps(value))
            expected = repr(json.dumps(expected_value))
            out = scrub_log_text(text, LOG_RULES_ALL)

            assert out == expected
            assert json.loads(ast.literal_eval(out)) == expected_value
            assert "SECRETMARK42" not in out
            assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize(
        ("text", "rules"),
        [
            (
                repr(json.dumps({"msg": "password=SECRETMARK41", "password": "SECRETMARK42"})),
                LOG_RULES_ALL,
            ),
            (
                repr(json.dumps({"msg": "password=SECRETMARK41", "token": "SECRETMARK42"})),
                LOG_RULES_ALL,
            ),
            (
                repr(
                    json.dumps(
                        {"url": "https://x?password=SECRETMARK41", "token": "SECRETMARK42"}
                    )
                ),
                ["uri_query_creds_extended"],
            ),
            (
                repr(
                    json.dumps(
                        {"msg": "password=SECRETMARK41", "password": "SECRETMARK42"},
                        indent=2,
                    )
                ),
                LOG_RULES_ALL,
            ),
            (
                repr("{'msg': 'password=SECRETMARK41', 'password': 'SECRETMARK42'}"),
                LOG_RULES_ALL,
            ),
            (
                json.dumps(
                    json.dumps(
                        {"msg": "password=SECRETMARK41", "password": "SECRETMARK42"}
                    )
                ),
                LOG_RULES_ALL,
            ),
            (
                json.dumps(
                    {
                        "raw": json.dumps(
                            {"msg": "password=SECRETMARK41", "password": "SECRETMARK42"}
                        )
                    }
                ),
                LOG_RULES_ALL,
            ),
            (
                '\'{"msg": "password=SECRETMARK41" "password": "SECRETMARK42"}\'',
                LOG_RULES_ALL,
            ),
        ],
        ids=[
            "repr-password-sibling",
            "repr-token-sibling",
            "repr-uri-query-token-sibling",
            "repr-pretty-password-sibling",
            "double-quoted-repr-password-sibling",
            "double-encoded-password-sibling",
            "escaped-raw-password-sibling",
            "repr-missing-comma-password-sibling",
        ],
    )
    def test_conninfo_repr_json_credential_siblings_fail_closed(
        self, text: str, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert "password=***" in out
        assert scrub_log_text(out, rules) == out

    def test_conninfo_repr_pretty_json_records_preserve_separators_and_fixed_point(
        self,
    ) -> None:
        cases = [
            (
                {"msg": "password=SECRETMARK42", "user": "ada"},
                {"msg": "password=***", "user": "ada"},
            ),
            (["password=SECRETMARK42", "ada"], ["password=***", "ada"]),
            (
                {"msg": "password=SECRETMARK42", "nested": {"user": "ada"}},
                {"msg": "password=***", "nested": {"user": "ada"}},
            ),
        ]
        for value, expected_value in cases:
            text = repr(json.dumps(value, indent=2))
            expected = repr(json.dumps(expected_value, indent=2))
            out = scrub_log_text(text, LOG_RULES_ALL)

            assert out == expected
            assert json.loads(ast.literal_eval(out)) == expected_value
            assert "SECRETMARK42" not in out
            assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_repr_pretty_json_variants_and_malformed_tail(self) -> None:
        value = {"msg": "password=SECRETMARK42", "user": "ada"}
        expected_value = {"msg": "password=***", "user": "ada"}
        variants = [
            repr(json.dumps(value, indent="\t")),
            repr(json.dumps(value, indent=2)).replace("\\n", "\\r\\n"),
        ]
        for text in variants:
            out = scrub_log_text(text, LOG_RULES_ALL)

            assert "SECRETMARK42" not in out
            assert json.loads(ast.literal_eval(out)) == expected_value
            assert scrub_log_text(out, LOG_RULES_ALL) == out
        malformed = repr('{\n  "msg": "password=SECRETMARK42"\n  }, broken}')
        out = scrub_log_text(malformed, LOG_RULES_ALL)

        assert "SECRETMARK42" not in out
        assert out == '\'{\\n  "msg": "password=***'
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize("nested", ["object", "array"])
    def test_conninfo_repr_nested_credential_siblings_match_plain_json(
        self, nested: str
    ) -> None:
        value = (
            {"msg": "password=SECRETMARK41", "nested": {"password": "nested-value"}}
            if nested == "object"
            else ["password=SECRETMARK41", {"password": "nested-value"}]
        )
        plain = json.dumps(value)
        text = repr(plain)

        assert scrub_log_text(text, LOG_RULES_ALL) == repr(
            scrub_log_text(plain, LOG_RULES_ALL)
        )
        assert "nested-value" in scrub_log_text(text, LOG_RULES_ALL)
        assert scrub_log_text(scrub_log_text(text, LOG_RULES_ALL), LOG_RULES_ALL) == (
            scrub_log_text(text, LOG_RULES_ALL)
        )

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                '{\n\\n  "msg": "password=SECRETMARK41", "user": "ada"}',
                '{\n\\n  "msg": "password=***", "user": "ada"}',
            ),
            (
                '[\n\\n  "password=SECRETMARK41", "ok"]',
                '[\n\\n  "password=***", "ok"]',
            ),
            (
                '{\n\\r\\n  "msg": "password=SECRETMARK41", "user": "ada"}',
                '{\n\\r\\n  "msg": "password=***", "user": "ada"}',
            ),
            (
                '[\n\\r\\n  "password=SECRETMARK41", "ok"]',
                '[\n\\r\\n  "password=***", "ok"]',
            ),
        ],
        ids=[
            "object-escaped-lf",
            "array-escaped-lf",
            "object-escaped-crlf",
            "array-escaped-crlf",
        ],
    )
    def test_conninfo_escaped_newline_record_value_prefixes(
        self, text: str, expected: str
    ) -> None:
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert "," in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ('"password="password=S', '"password="password=***'),
            ('"pwd="password=S', '"pwd="password=***'),
            (
                '{"url":"https://x?password="password=S"","ok":1}',
                '{"url":"https://x?password="password=***',
            ),
        ],
        ids=["password-nested", "pwd-nested", "json-nested"],
    )
    def test_conninfo_absent_value_resume_masks_nested_credentials(
        self, text: str, expected: str
    ) -> None:
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert "=S" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize(
        "safe",
        [
            "plain",
            "apostrophe ' and \"quote\"",
            "braces { [ ( ) ] } and comma, colon:",
            "backslashes \\\\ and escaped newline \\n text",
        ],
        ids=["plain", "quotes", "structural-characters", "escapes"],
    )
    def test_conninfo_repr_serialized_pretty_record_preserves_safe_siblings(
        self, safe: str
    ) -> None:
        inner = json.dumps(
            {"msg": "password=SECRETMARK41", "user": safe}, indent=2
        )
        expected_inner = inner.replace("password=SECRETMARK41", "password=***")
        text = repr(json.dumps(inner))
        expected = repr(json.dumps(expected_inner))

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert scrub_log_text(out, LOG_RULES_ALL) == out

        trailing = text + " tail"
        trailing_out = scrub_log_text(trailing, LOG_RULES_ALL)

        assert trailing_out == expected + " tail"
        assert scrub_log_text(trailing_out, LOG_RULES_ALL) == trailing_out

    def test_conninfo_nested_mixed_serializer_record_preserves_safe_siblings(self) -> None:
        text = json.dumps(
            {"msg": "password=SECRETMARK41", "user": "café 漢字 🚀"},
            indent=2,
            ensure_ascii=False,
        )
        wanted = text.replace("password=SECRETMARK41", "password=***")
        text = repr(json.dumps(repr(text)))
        wanted = repr(json.dumps(repr(wanted)))

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == wanted
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_nested_mixed_serializer_credential_siblings_fail_closed(self) -> None:
        text = json.dumps(
            {"msg": "password=SECRETMARK41", "token": "SECRETMARK42"}, indent=2
        )
        text = repr(json.dumps(repr(text)))

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out, (text, out)
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_nested_mixed_serializer_malformed_credential_tail_fails_closed(
        self,
    ) -> None:
        inner = (
            '{\n  "msg": "password=SECRETMARK41"\n'
            '  "token": "SECRETMARK42"\n}'
        )
        text = repr(json.dumps(repr(inner)))

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_serialized_missing_comma_credential_sibling_fails_closed(self) -> None:
        text = json.dumps(
            '{"msg": "password=SECRETMARK41" "token": "SECRETMARK42"}'
        )

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_conninfo_repr_serialized_pretty_credential_siblings_fail_closed(self) -> None:
        inner = json.dumps(
            {"msg": "password=SECRETMARK41", "token": "SECRETMARK42"}, indent=2
        )
        text = repr(json.dumps(inner))

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize("depth", [1, 2, 3], ids=["double", "triple", "quadruple"])
    def test_conninfo_serialized_pretty_records_preserve_safe_string_contents(
        self, depth: int
    ) -> None:
        safe_values = [
            "plain",
            "apostrophe ' and \"quote\"",
            "braces { [ ( ) ] } and comma, colon:",
            "backslashes \\\\ and escaped newline \\n text",
        ]
        for safe in safe_values:
            text = json.dumps(
                {"msg": "password=SECRETMARK41", "user": safe},
                indent=2,
                ensure_ascii=False,
            )
            wanted = json.dumps(
                {"msg": "password=***", "user": safe},
                indent=2,
                ensure_ascii=False,
            )
            for _ in range(depth):
                text = json.dumps(text)
                wanted = json.dumps(wanted)

            out = scrub_log_text(text, LOG_RULES_ALL)

            assert out == wanted, (safe, text)
            assert "SECRETMARK41" not in out
            assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize("depth", [1, 2, 3], ids=["double", "triple", "quadruple"])
    def test_conninfo_serialized_unicode_strings_preserve_safe_siblings(
        self, depth: int
    ) -> None:
        text = json.dumps(
            {"msg": "password=SECRETMARK41", "user": "unicode café 漢字 🚀"},
            ensure_ascii=False,
        )
        wanted = json.dumps(
            {"msg": "password=***", "user": "unicode café 漢字 🚀"},
            ensure_ascii=False,
        )
        for _ in range(depth):
            text = json.dumps(text)
            wanted = json.dumps(wanted)

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == wanted
        assert "SECRETMARK41" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize("depth", [1, 2, 3], ids=["double", "triple", "quadruple"])
    def test_conninfo_serialized_pretty_credential_siblings_fail_closed(
        self, depth: int
    ) -> None:
        text = json.dumps(
            {"msg": "password=SECRETMARK41", "token": "SECRETMARK42"}, indent=2
        )
        for _ in range(depth):
            text = json.dumps(text)

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert "password=***" in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize("escape", ["u0022", "u005c", "u000a", "ud800"])
    def test_conninfo_outer_unicode_escapes_cannot_change_inner_json_grammar(
        self, escape: str
    ) -> None:
        text = (
            r'"{\"msg\": \"password=SECRETMARK41\", \"user\": \"'
            + "\\"
            + escape
            + r'\", \"token\": \"SECRETMARK42\"}"'
        )

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert "SECRETMARK41" not in out
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_quoted_conninfo_leg_clamps_wrapper_consistently(self) -> None:
        text = r'\"password="foo\"bar"'
        expected = r'\"password=***'
        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        "text",
        [
            r'GET https://x?authorization=Bearer ""\trejected',
            r'GET https://x?authorization=Bearer "" :: 401\trejected',
        ],
        ids=["immediate-literal-tab", "status-literal-tab"],
    )
    def test_empty_quoted_uri_query_value_preserves_literal_tab_boundary(
        self, text: str, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == text
        assert scrub_log_text(out, rules) == out

    def test_query_parameter_serialized_unicode_whitespace_is_not_escape_decoded(self) -> None:
        for name, owner in (("api_key", API_KEY), ("authorization", AUTH_STRICT)):
            scalar = f"https://x/v1?{name}=tok_secret\u00a0rejected"
            scalar_expected = (
                f"https://x/v1?{name}=***\u00a0rejected"
                if name == "api_key"
                else f"https://x/v1?{name}=***"
            )
            escaped = f"https://x/v1?{name}=tok_secret\\u00a0rejected"
            escaped_expected = f"https://x/v1?{name}=***"
            for rules in (owner, LOG_RULES_ALL):
                for payload, expected, ensure_ascii in (
                    (scalar, scalar_expected, False),
                    (escaped, escaped_expected, True),
                ):
                    text = json.dumps(
                        {"hdr": payload, "next": "safe"}, ensure_ascii=ensure_ascii
                    )
                    wanted = json.dumps(
                        {"hdr": expected, "next": "safe"}, ensure_ascii=ensure_ascii
                    )

                    out = scrub_log_text(text, rules)

                    assert out == wanted, (text, rules)
                    assert scrub_log_text(out, rules) == out

    def test_query_parameter_serialized_quoted_values_preserve_tab_diagnostics(self) -> None:
        cases = (
            ("api_key", API_KEY, '"tok_secret"', '"***"\trejected'),
            ("authorization", AUTH_STRICT, '"tok_secret"', "***"),
            ("authorization", AUTH_STRICT, 'Bearer "tok_secret"', "Bearer ***\trejected"),
        )
        for name, owner, value, masked in cases:
            payload = f"https://x/v1?{name}={value}\trejected"
            expected_payload = f"https://x/v1?{name}={masked}"
            text = json.dumps({"hdr": payload, "next": "safe"})
            expected = json.dumps({"hdr": expected_payload, "next": "safe"})
            for rules in (owner, LOG_RULES_ALL):
                out = scrub_log_text(text, rules)

                assert out == expected, (text, rules)
                assert json.loads(out) == json.loads(expected)
                assert scrub_log_text(out, rules) == out

    def test_query_parameter_ownership_preserves_deeply_serialized_json(self) -> None:
        text = '{"url":"https://x?api_key=tok","next":"https://y?token=secret&ok=1"}'
        expected = (
            '{"url":"https://x?api_key=***","next":"https://y?token=***&ok=1"}'
        )
        for _ in range(2):
            text = json.dumps(text)
            expected = json.dumps(expected)

        out = scrub_log_text(text, LOG_RULES_ALL)

        assert out == expected
        assert scrub_log_text(out, LOG_RULES_ALL) == out
        for _ in range(2):
            out = json.loads(out)
            expected = json.loads(expected)
        assert json.loads(out) == json.loads(expected)

    def test_query_parameter_ownership_preserves_serialized_object_close(self) -> None:
        for depth in (1, 2):
            text = '{"url":"https://x?api_key=tok"}'
            expected = '{"url":"https://x?api_key=***"}'
            for _ in range(depth):
                text = json.dumps(text)
                expected = json.dumps(expected)

            out = scrub_log_text(text, LOG_RULES_ALL)

            assert out == expected, depth
            assert scrub_log_text(out, LOG_RULES_ALL) == out
            for _ in range(depth):
                out = json.loads(out)
                expected = json.loads(expected)
            assert json.loads(out) == json.loads(expected)

    def test_query_parameter_ownership_preserves_nested_container_closes(self) -> None:
        cases = (
            ("api_key", "tok", "***", API_KEY),
            ("api_key", '"tok"', '"***"', API_KEY),
            ("authorization", "tok", "***", AUTH_STRICT),
            ("authorization", '"tok"', '"***"', AUTH_STRICT),
            ("authorization", "Bearer tok", "Bearer ***", AUTH_STRICT),
            ("authorization", 'Bearer "tok"', "Bearer ***", AUTH_STRICT),
        )
        for name, raw, masked, owner in cases:
            value = {
                "outer": [
                    {"url": f"https://x?{name}={raw}"},
                    {"url": f"https://z?{name}={raw}"},
                ],
                "next": "https://y?token=secret&ok=1",
            }
            # Direct escaped values keep their quoted credential spelling;
            # bare values exercise the nested-close boundary at every depth.
            depths = range(1) if raw in ('"tok"', 'Bearer "tok"') else range(3)
            for depth in depths:
                text = json.dumps(value, separators=(",", ":"))
                for _ in range(depth):
                    text = json.dumps(
                        {"payload": text, "outer_next": "safe"},
                        separators=(",", ":"),
                    )
                for rules in (owner, LOG_RULES_ALL):
                    expected_value = {
                        "outer": [
                            {"url": f"https://x?{name}={masked}"},
                            {"url": f"https://z?{name}={masked}"},
                        ],
                        "next": (
                            "https://y?token=***&ok=1"
                            if rules == LOG_RULES_ALL
                            else "https://y?token=secret&ok=1"
                        ),
                    }
                    expected = json.dumps(expected_value, separators=(",", ":"))
                    for _ in range(depth):
                        expected = json.dumps(
                            {"payload": expected, "outer_next": "safe"},
                            separators=(",", ":"),
                        )

                    out = scrub_log_text(text, rules)

                    assert out == expected, (name, raw, depth, rules)
                    assert scrub_log_text(out, rules) == out
                    for _ in range(depth):
                        out = json.loads(out)["payload"]
                        expected = json.loads(expected)["payload"]
                    assert json.loads(out) == expected_value

    @pytest.mark.parametrize(
        "text",
        [
            '{"outer":[{"url":"https://x?api_key=tok"}],"next":https://y?token=SECRETMARK42}',
            '{"outer":[{"url":"https://x?api_key=tok"},{"url":https://y?token=SECRETMARK42}],"next":"safe"}',
            '{"outer":[{"url":"https://x?api_key=tok"}],"next":"safe"}SECRETMARK42',
            '{"outer":[{"url":"https://x?api_key=tok"}],"next":"safe",SECRETMARK42}',
        ],
        ids=[
            "unquoted-sibling",
            "malformed-array-element",
            "trailing-content",
            "malformed-member",
        ],
    )
    def test_query_parameter_malformed_nested_siblings_fail_closed(
        self, text: str
    ) -> None:
        for depth in range(3):
            wrapped = text
            for _ in range(depth):
                wrapped = json.dumps(
                    {"payload": wrapped, "outer_next": "safe"},
                    separators=(",", ":"),
                )

            out = scrub_log_text(wrapped, LOG_RULES_ALL)

            assert "SECRETMARK42" not in out, (depth, out)
            assert "api_key=***" in out, (depth, out)
            assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_empty_uri_query_value_inside_enclosing_wrapper_preserves_wrapper_and_sibling(
        self,
    ) -> None:
        json_text = '{"url": "https://x?api_key=", "next": "ok"}'
        for rules in (API_KEY, LOG_RULES_ALL, ["uri_query_creds_extended"], None):
            out = scrub_log_text(json_text, rules)
            assert out == json_text, (rules, out)
            assert json.loads(out) == {"url": "https://x?api_key=", "next": "ok"}
            assert scrub_log_text(out, rules) == out

        shell_text = "curl 'https://x?api_key=' -H foo"
        for rules in (API_KEY, LOG_RULES_ALL):
            out = scrub_log_text(shell_text, rules)
            assert out == shell_text, (rules, out)
            assert scrub_log_text(out, rules) == out

"""The opt-in ``auth_headers_strict`` lane in log text.

Pinned by observable output: strict single-credential masking that keeps
trailing log prose, fail-closed masking whole for every value no scheme
vouches for, and bare scheme-less values that stop at the earliest strict
terminator.

Documented literal by literal:

- auth_headers_strict (opt-in): the same names and frames, with the
  scheme table as the only exemption. A known scheme keeps
  ``auth_headers_extended``'s precise span and resolves a bare non-parameter
  credential at the RFC 9110 single-credential boundary, so trailing log
  prose survives (``Authorization: Bearer super-secret-jwt db connection
  dropped`` -> ``Authorization: Bearer *** db connection dropped``) while a
  nested known scheme, an unclosed or quote-desynchronized value, and a
  closer-led value fail closed. Every value no scheme vouches for
  fails closed to ``***``, so ``Authorization: opaque_tok``,
  ``Authorization=opaque_tok``, ``{"authorization": "short_tok"}``, and
  ``Authorization: CustomScheme secret-value`` all mask whole. An unknown
  ``<word> ***`` gets no exemption either
  (``Authorization: my_secret_token ***`` -> ``Authorization: ***``). A
  scheme-less bare value stops at the earliest strict terminator: a real or
  literal ``\r``/``\n``, ``&``, an unquoted structural closer, a following
  ``name=`` field, or a trailing ``,``/``;`` at a record boundary. Disclosed
  tradeoff: ``authorization: granted`` masks.
"""

from __future__ import annotations

import json

import pytest

from scrub_support import (
    API_KEY,
    AUTH,
    AUTH_EXTENDED,
    AUTH_STRICT,
    BARE_BEARER,
    BARE_BEARER_STRICT,
    assert_one_round_stable,
)
from tors import (
    LOG_RULES_ALL,
    LOG_RULES_DEFAULT,
    CompiledRedactor,
    Rule,
    scrub_log_text,
)

_STRICT_ONE_SHOT = CompiledRedactor([Rule.builtin("strict", "log:auth_headers_strict")])


class TestAuthHeadersStrict:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # A value no scheme vouches for fails closed to `***`.
            ("Authorization: opaque_tok", "Authorization: ***"),
            ("Authorization=opaque_tok", "Authorization=***"),
            ("Authorization=opaque_tok&next=1", "Authorization=***&next=1"),
            ('{"authorization": "short_tok"}', '{"authorization": "***"}'),
            (r'"authorization": "short_tok"', r'"authorization": "***"'),
            (
                "Authorization: CustomScheme secret-value",
                "Authorization: ***",
            ),
            ("Proxy-Authorization: opaque_tok", "Proxy-Authorization: ***"),
            ("proxy_authorization=opaque_tok", "proxy_authorization=***"),
            # The disclosed tradeoff: an unrecognized scheme word is credential
            # material, so prose behind the header name masks too.
            ("authorization: granted", "authorization: ***"),
            # A known scheme keeps its scheme prefix and `#auth-param` / quoted
            # spans, while a bare non-parameter credential resolves one RFC 9110
            # credential so a nested scheme fails closed and trailing prose
            # survives.
            (
                "Authorization: Bearer abcdef123456",
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Digest username="Mufasa", realm="x"',
                "Authorization: Digest ***",
            ),
            (
                "Authorization: Bearer Bearer 1234567890",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Bearer 1234567890 status=500",
                "Authorization: Bearer *** status=500",
            ),
            (
                "Authorization: Bearer abc status=500",
                "Authorization: Bearer *** status=500",
            ),
            # Unknown-scheme RFC 9110 `#auth-param` lists (quoted, comma-chained,
            # or malformed/quote-desynced) fail closed whole to `***`, while
            # bare-`=` fields still respect `&` outside quotes.
            (
                'Authorization: Signature keyId="k",signature="SECRETMARKER123"',
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme id="abc",mac="SECRETMARKER123"',
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme token="SECRETMARKER123"',
                "Authorization: ***",
            ),
            (
                "Authorization: Signature keyId=k, signature=SECRETMARKER123",
                "Authorization: ***",
            ),
            (
                'Authorization: Signature id="abc",mac="SECRET" status=500',
                "Authorization: *** status=500",
            ),
            (
                'Authorization: CustomScheme id="unclosed,mac="SECRET',
                "Authorization: ***",
            ),
            (
                'Authorization=Signature id="a&b",mac="SECRET"&next=1',
                "Authorization=***&next=1",
            ),
            (
                "Authorization: Signature id=, mac=SECRETMARKER123",
                "Authorization: ***",
            ),
            # A bare value stops at the next field, closer, or record end. An
            # unknown scheme's first `name=value` slot is credential material,
            # so a bare `opaque_tok status=200` masks whole.
            (
                "Authorization: opaque_tok status=200",
                "Authorization: ***",
            ),
            (
                "Authorization: opaque_tok status=500",
                "Authorization: ***",
            ),
            (
                '{"msg": "failed Authorization: opaque_tok", "level": "INFO"}',
                '{"msg": "failed Authorization: ***", "level": "INFO"}',
            ),
            ("Authorization: opaque_tok, next=1", "Authorization: ***, next=1"),
            ("Authorization: opaque_tok)", "Authorization: ***)"),
        ],
    )
    def test_unknown_scheme_values_fail_closed(self, text: str, expected: str) -> None:
        assert scrub_log_text(text, AUTH_STRICT) == expected, text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # An unknown scheme introduces one credential, so a comma-chained
            # list belongs to it and masks whole while a later logfmt field
            # survives.
            ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
            (
                "Authorization: CustomScheme k1, token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, status=200",
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme k1, msg="ok"',
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme k1,msg="ok"',
                "Authorization: ***",
            ),
            ("Authorization: CustomScheme token=secret", "Authorization: ***"),
            (
                "Authorization: CustomScheme token=secret abc==",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, token=secret abc==",
                "Authorization: ***",
            ),
            (
                "Authorization=CustomScheme k1, token=secret abc==&next=1",
                "Authorization=***&next=1",
            ),
            (
                'Authorization: CustomScheme token="secret" abc==',
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme token=secret status=200",
                "Authorization: *** status=200",
            ),
            (
                "Authorization: CustomScheme k1, status=200 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k1, k2 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            ("Authorization: opaque_tok, k2", "Authorization: ***"),
            (
                "Authorization: ***, , k2 request_id=abc",
                "Authorization: ***, , *** request_id=abc",
            ),
            # Unusual but valid `tchar` scheme words are schemes too.
            ("Authorization: Custom! abcdef", "Authorization: ***"),
            ("Authorization: 123 abcdef", "Authorization: ***"),
            ("Authorization: + abcdef", "Authorization: ***"),
            ("Authorization: ~ abcdef", "Authorization: ***"),
            # A padded `token68` is credential material on either lane.
            ("Authorization: CustomScheme dXNlcjpwYXNz==", "Authorization: ***"),
            ("Authorization: CustomScheme dXNlcjpwYXNz=", "Authorization: ***"),
            ("Authorization: CustomScheme abc== (invalid)", "Authorization: ***)"),
            ("Authorization: ) abc==", "Authorization: ***"),
            (
                "Authorization: ) abc== status=200",
                "Authorization: *** status=200",
            ),
            ("Authorization: &abc==", "Authorization: ***"),
            (
                'Authorization: Bearer "unclosed abc==',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "unclosed abc== status=200',
                "Authorization: Bearer *** status=200",
            ),
            (
                "Authorization: Bearer abcdef123456)abc==",
                "Authorization: Bearer ***",
            ),
            ("Authorization: *** abc==", "Authorization: *** ***"),
            (
                'Authorization: *** abc== msg="ok"',
                'Authorization: *** *** msg="ok"',
            ),
        ],
    )
    def test_unknown_scheme_lists_and_padded_tokens_mask_whole(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH_STRICT) == expected, text
        assert scrub_log_text(expected, AUTH_STRICT) == expected, expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: CustomScheme k1, k2=v2 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k2=v2, k3=v3 request_id=abc",
                "Authorization: *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k1, k2=v2, secret request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, secret request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k1, k2=v2, abc== request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, abc== request_id=abc",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, abc= request_id=abc",
                "Authorization: ***",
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
    def test_unknown_scheme_param_lists_preserve_trailing_logfmt(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH_STRICT) == expected
        assert scrub_log_text(expected, AUTH_STRICT) == expected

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
                'Authorization: CustomScheme token=x, k2, "ZK9SECRETZK9"',
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                'Authorization: CustomScheme k1, id=1, k2, "ZK9SECRETZK9"',
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                r"Authorization: CustomScheme id=1, \nZK9SECRETZK9",
                r"Authorization: ***\nZK9SECRETZK9",
                r"Authorization: ***\nZK9SECRETZK9",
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
                "Authorization: ***\nMIIB",
            ),
            (
                r"Authorization: CustomScheme id=1, \nNext: val",
                r"Authorization: ***\nNext: val",
                r"Authorization: ***\nNext: val",
            ),
            (
                "Authorization: CustomScheme k2=v2, secret request_id=abc",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, abc== request_id=abc",
                "Authorization: ***",
                "Authorization: ***",
            ),
        ],
    )
    def test_unknown_scheme_param_lists_fail_closed_on_malformed_comma_tails(
        self, text: str, expected_strict: str, expected_all: str
    ) -> None:
        for rules, expected in (
            (AUTH_STRICT, expected_strict),
            (LOG_RULES_ALL, expected_all),
        ):
            assert scrub_log_text(text, rules) == expected, (rules, text)
            assert scrub_log_text(expected, rules) == expected, (rules, expected)

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # The unknown-scheme scan excludes the quote and `&` bytes that
            # frame an enclosing Python/repr string or a flattened query field.
            (
                "Error('failed Authorization: opaque_tok' status=200)",
                "Error('failed Authorization: ***' status=200)",
            ),
            ("Authorization: & status=200", "Authorization: & status=200"),
            (
                "Authorization=foo&bar token=secret",
                "Authorization=***&bar token=secret",
            ),
            # An inline header or PEM anchor is never consumed by the scheme
            # scan, and a recognized anchor is left for its own lane.
            (
                "Authorization: opaque_tok|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
            ),
            (
                "Authorization: opaque_tok Authorization=Bearer secret",
                "Authorization: *** Authorization=Bearer ***",
            ),
            (
                "Authorization: opaque_tok x-api-key=k1 k2",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme access_token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomScheme k2=v2, access_token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: opaque_tok Cookie: sid=1",
                "Authorization: ***",
            ),
            # Preserved prefixes are the already-redacted form, not schemes.
            ("Authorization: *** status=200", "Authorization: *** status=200"),
            (
                "Authorization: github~abc1234def56 status=200",
                "Authorization: github~abc1234def56 status=200",
            ),
            # A rejected reserved anchor after a preserved prefix fails
            # closed as credential content.
            ("Authorization: *** x-api-key=", "Authorization: *** ***"),
            ("Authorization: opaque_tok x-api-key=", "Authorization: ***"),
            ("Authorization: *** abc=", "Authorization: *** ***"),
            # A desynchronized quote owns its glued tail, while an outer JSON or
            # repr quote still frames the record.
            ('Authorization: CustomScheme "secret"', "Authorization: ***"),
            ("Authorization: CustomScheme )secret", "Authorization: ***"),
            ('Authorization: CustomScheme "a"secret', "Authorization: ***"),
            ('Authorization: CustomScheme ""secret', "Authorization: ***"),
            ('Authorization: CustomScheme ") "secret', "Authorization: ***"),
            ('Authorization: CustomScheme """secret', "Authorization: ***"),
            ('Authorization: CustomScheme "token=secret', "Authorization: ***"),
            ('Authorization: CustomScheme "abc==', "Authorization: ***"),
            ('Authorization: CustomScheme "a""secret', "Authorization: ***"),
            ("Authorization: CustomScheme token=a)secret", "Authorization: ***"),
            ("Authorization: CustomScheme abc&", "Authorization: ***&"),
            ('Authorization: CustomScheme token="a"&secret', "Authorization: ***"),
            (
                'Authorization: CustomScheme "a"|-----BEGIN RSA PRIVATE KEY-----\nMIIB',
                "Authorization: ***|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
            ),
            (
                '{"msg": "failed Authorization: CustomScheme \'a\'secret", '
                '"level": "INFO"}',
                '{"msg": "failed Authorization: ***", "level": "INFO"}',
            ),
        ],
    )
    def test_unknown_scheme_guards_keep_frames_anchors_and_prefixes(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH_STRICT) == expected, text
        assert scrub_log_text(expected, AUTH_STRICT) == expected, expected

    @pytest.mark.parametrize(
        "text",
        [
            "Authorization: ***",
            "Authorization: *** ***",
            "Authorization: Bearer ***",
            "Authorization: Bearer *** ***",
            "Authorization:   ",
            "Authorization:",
            # A `scrub_secrets` correlation token is already redacted.
            "Authorization: github~abc1234def56",
            "Authorization: Bearer github~abc1234def56",
            "Authorization: Bearer github~abc1234def56 ***",
            "Authorization: github~abc1234def56  ",
            "Authorization: \u00a0",
            '{"authorization": "***"}',
            '{"authorization": "github~abc1234def56"}',
            '{"authorization": "   "}',
            '{"authorization": "\u001c"}',
        ],
    )
    def test_the_already_redacted_forms_are_fixed_points(self, text: str) -> None:
        assert scrub_log_text(text, AUTH_STRICT) is text, text

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: opaque_tok\r\nNext: ok",
                "Authorization: ***\r\nNext: ok",
            ),
            (
                r"Authorization: opaque_tok\nNext: ok",
                r"Authorization: ***\nNext: ok",
            ),
            ("Authorization: opaque_tok&next=1", "Authorization: ***&next=1"),
            ("Authorization: opaque_tok] next", "Authorization: ***] next"),
            (
                "Authorization: opaque_tok status = 200",
                "Authorization: ***",
            ),
            ("Authorization: opaque_tok; next=1", "Authorization: ***; next=1"),
        ],
        ids=["newline", "escaped-newline", "query", "closer", "field", "record-tail"],
    )
    def test_every_bare_value_terminator_preserves_the_following_record(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH_STRICT) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                r'{"authorization": "short_tok"}',
                r'{"authorization": "***"}',
            ),
            (
                "curl -H 'Authorization: opaque_tok' https://x",
                "curl -H 'Authorization: ***' https://x",
            ),
            (
                '"Authorization": "unterminated\nNext: ok',
                '"Authorization": "***\nNext: ok',
            ),
        ],
        ids=["escaped-json", "wrapper", "unclosed"],
    )
    def test_opaque_values_fail_closed_in_every_quoted_frame(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH_STRICT) == expected

    def test_a_leading_correlation_token_survives_masking_the_rest_of_the_value(self) -> None:
        text = "Authorization: github~abc1234def56 trailing"

        masked = scrub_log_text(text, AUTH_STRICT)

        assert masked == "Authorization: github~abc1234def56 ***"
        assert scrub_log_text(masked, AUTH_STRICT) == masked

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        "tail",
        [
            " :: 401",
            " :: 401 Unauthorized",
            " :: 401, retrying",
            " :: 401; retrying",
            " :: 401 (Unauthorized)",
            ' :: 401 "Unauthorized"',
            " :: 401 :: 502",
            " rejected",
            " status=401",
            " (401)",
            ", retrying",
            "; retrying",
            " :: status=401",
            "\trejected",
            "&next=1",
        ],
        ids=[
            "status",
            "status-prose",
            "status-comma",
            "status-semicolon",
            "status-paren",
            "status-quote",
            "status-chain",
            "prose",
            "field",
            "paren",
            "comma-prose",
            "semicolon-prose",
            "double-colon-field",
            "real-tab",
            "query-next",
        ],
    )
    def test_scheme_collapsed_correlation_clean_tails_are_borrowed(
        self, tail: str, rules: list[str]
    ) -> None:
        token = "Bearer~2cfeea2142b1"
        text = f"Authorization: {token}{tail}"

        out = scrub_log_text(text, rules)

        assert out is text

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_scheme_collapsed_correlation_aliases_and_frames_keep_borrowed_forms(
        self, rules: list[str]
    ) -> None:
        token = "Bearer~2cfeea2142b1"
        for text in (
            "Authorization: bearer~2cfeea2142b1 :: 401",
            "Authorization: BEARER~2cfeea2142b1 :: 401",
            f"Proxy-Authorization: {token} :: 401",
            f"proxy_authorization={token} :: 401",
            f"?authorization={token}&hunter2secret",
            f'{{"msg": "failed Authorization: {token} :: 401", "ok": 1}}',
            f"Error('failed Authorization: {token} :: 401')",
        ):
            assert scrub_log_text(text, rules) is text, (text, rules)

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: Bearer~2cfeea2142b1&hunter2secret",
                "Authorization: Bearer~2cfeea2142b1&***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1,hunter2secret",
                "Authorization: Bearer~2cfeea2142b1,***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1;hunter2secret",
                "Authorization: Bearer~2cfeea2142b1;***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1)hunter2secret",
                "Authorization: Bearer~2cfeea2142b1)***",
            ),
            ("Authorization: Bearer~2cfeea2142b1::401", "Authorization: ***"),
            ("Authorization: Bearer~2cfeea2142b1secret", "Authorization: ***"),
            (
                "Authorization: Bearer~2cfeea2142b1github~0123456789ab&hunter2secret",
                "Authorization: ***",
            ),
            ("Authorization: Bearer~2cfeea2142b1\\trejected", "Authorization: ***"),
            ("Authorization: Bearer~2cfeea2142b1 ::401", "Authorization: Bearer~2cfeea2142b1 ***"),
            ("Authorization: Bearer~2cfeea2142b1 : 401", "Authorization: Bearer~2cfeea2142b1 ***"),
            (
                "Authorization: Bearer~2cfeea2142b1 ::: 401",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            ("Authorization: Bearer~2cfeea2142b1 :: 099", "Authorization: Bearer~2cfeea2142b1 ***"),
            ("Authorization: Bearer~2cfeea2142b1 :: 999", "Authorization: Bearer~2cfeea2142b1 ***"),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401SECRET",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 4010",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                'Authorization: Bearer~2cfeea2142b1 :: "SECRETMARK42"',
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 : ) )SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :&&SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 : 502",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 ::: 502",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 ::401",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 :: 099",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 :: 4010",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 : ) )SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401)SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                'Authorization: Bearer~2cfeea2142b1 :: 401"SECRETMARK42',
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 Bearer secret_token_123456",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 github~0123456789ab&hunter2secret",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization=Bearer~2cfeea2142b1 github~0123456789ab&hunter2secret",
                "Authorization=Bearer~2cfeea2142b1 ***",
            ),
            (
                "?authorization=Bearer~2cfeea2142b1 github~0123456789ab&hunter2secret",
                "?authorization=Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 ***secret",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: AKIA~0123456789ab aws_secret",
                "Authorization: AKIA~0123456789ab ***",
            ),
            (
                "Authorization: github~0123456789ab trailing",
                "Authorization: github~0123456789ab ***",
            ),
            ("Authorization: Basic~0123456789ab :: 401", "Authorization: ***"),
            ("Authorization: Token~0123456789ab :: 401", "Authorization: ***"),
            (
                '{"Authorization": "Bearer~2cfeea2142b1 :: 401"}',
                '{"Authorization": "***"}',
            ),
            (
                "curl -H 'Authorization: Bearer~2cfeea2142b1 :: 401' https://x",
                "curl -H 'Authorization: ***' https://x",
            ),
        ],
        ids=[
            "glued-ampersand",
            "glued-comma",
            "glued-semicolon",
            "glued-closer",
            "glued-colon-status",
            "glued-word",
            "glued-correlation-token",
            "literal-tab",
            "no-space-status",
            "single-colon-status",
            "triple-colon-status",
            "status-below-range",
            "status-above-range",
            "status-word-suffix",
            "status-extra-digit",
            "status-prose",
            "status-quoted-prose",
            "closer-run",
            "ampersand-run",
            "status-then-single-colon-status",
            "status-then-triple-colon-status",
            "status-then-glued-status",
            "status-then-status-below-range",
            "status-then-status-extra-digit",
            "status-trailing-run",
            "status-trailing-closer",
            "status-trailing-quote",
            "nested-scheme",
            "nested-correlation-token",
            "flattened-nested-correlation-token",
            "query-nested-correlation-token",
            "trailing-asterisks",
            "non-scheme-aws-head",
            "non-scheme-github-head",
            "unemitted-basic-head",
            "unemitted-token-head",
            "quoted-key-frame",
            "wrapper-frame",
        ],
    )
    def test_scheme_collapsed_correlation_guards_and_malformed_tails_fail_closed(
        self, text: str, expected: str, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 Bearer secret_token_123456",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 Bearer secret_token_123456",
                LOG_RULES_ALL,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 github~0123456789ab&hunter2secret",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 github~0123456789ab&hunter2secret",
                LOG_RULES_ALL,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 ***secret",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 ***secret",
                LOG_RULES_ALL,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 Cookie: sid=secret123",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 Cookie: sid=secret123",
                LOG_RULES_ALL,
                "Authorization: Bearer~2cfeea2142b1 :: 401 Cookie: ***",
            ),
            (
                "Authorization: Bearer super_secret_token_987654321 :: 401 Cookie: sid=secret123",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer super_secret_token_987654321 :: 401 Cookie: sid=secret123",
                LOG_RULES_ALL,
                "Authorization: Bearer *** :: 401 Cookie: ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401, Bearer secret_token_123456",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401; github~0123456789ab&hunter2secret",
                LOG_RULES_ALL,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401, Cookie: sid=secret123",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401, ***secret",
                LOG_RULES_ALL,
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 Unauthorized",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 :: 401 Unauthorized",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401, retrying",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 :: 401, retrying",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1, Bearer *** prose, retrying",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1, Bearer *** prose, retrying",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 :: 401 :: 502",
                AUTH_STRICT,
                "Authorization: Bearer~2cfeea2142b1 :: 401 :: 502",
            ),
        ],
    )
    def test_status_diagnostic_continuations_reapply_guarded_tail_policy(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        ("text", "rules", "secret", "preserved_prefix"),
        [
            (
                "Authorization: Bearer~2cfeea2142b1, Bearer SECRETMARK42",
                AUTH_STRICT,
                "SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1; Bearer SECRETMARK42",
                AUTH_STRICT,
                "SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1& Bearer SECRETMARK42",
                AUTH_STRICT,
                "SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1, github~0123456789ab&hunter2secret",
                AUTH_STRICT,
                "hunter2secret",
                "Authorization: Bearer~2cfeea2142b1",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1, github~0123456789ab&hunter2secret",
                LOG_RULES_ALL,
                "hunter2secret",
                "Authorization: Bearer~2cfeea2142b1",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1; Cookie: sid=SECRETMARK42",
                AUTH_STRICT,
                "SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1& Cookie: sid=SECRETMARK42",
                AUTH_STRICT,
                "SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1",
            ),
            (
                "Authorization: Bearer tok1, Cookie: sid=SECRETMARK42",
                AUTH_STRICT,
                "SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer tok1; Cookie: sid=SECRETMARK42",
                AUTH_STRICT,
                "SECRETMARK42",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer tok1& Cookie: sid=SECRETMARK42",
                AUTH_STRICT,
                "SECRETMARK42",
                "Authorization: Bearer ***",
            ),
        ],
        ids=[
            "correlation-comma-nested-scheme",
            "correlation-semicolon-nested-scheme",
            "correlation-amp-nested-scheme",
            "correlation-comma-token-suffix-strict",
            "correlation-comma-token-suffix-all",
            "correlation-semicolon-inactive-cookie",
            "correlation-amp-inactive-cookie",
            "known-scheme-comma-inactive-cookie",
            "known-scheme-semicolon-inactive-cookie",
            "known-scheme-amp-inactive-cookie",
        ],
    )
    def test_record_and_amp_continuations_reapply_tail_guard_policy(
        self, text: str, rules: list[str], secret: str, preserved_prefix: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out.startswith(preserved_prefix)
        assert "***" in out
        assert secret not in out
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        "text",
        [
            "Authorization: Bearer abcdef123456 , Bearer SECRETMARK42",
            "Authorization: Bearer *** , Bearer SECRETMARK42",
            "Authorization: Bearer~2cfeea2142b1, Bearer *** , Bearer SECRETMARK42",
            "Authorization: Bearer~2cfeea2142b1, Bearer *** :: 401, Bearer SECRETMARK42",
            "?authorization=Bearer abcdef123456& Bearer SECRETMARK42",
            "Authorization: Bearer abcdef123456 prose, Bearer SECRETMARK42",
            "Authorization: Bearer abcdef123456:: 401, Bearer SECRETMARK42",
            "Authorization: Bearer *** prose, Bearer SECRETMARK42",
            "Authorization: Bearer~2cfeea2142b1, Bearer *** prose, Bearer SECRETMARK42",
            "Authorization: Bearer~2cfeea2142b1, Bearer ***, retrying, Bearer SECRETMARK42",
            "Authorization: Bearer~2cfeea2142b1, Bearer *** :: 401 prose, Bearer SECRETMARK42",
            "?authorization=Bearer~2cfeea2142b1, Bearer *** prose, Bearer SECRETMARK42",
            "?authorization=Bearer~2cfeea2142b1& Bearer *** prose& Bearer SECRETMARK42",
            "Authorization: Bearer~2cfeea2142b1 prose user's, Bearer SECRETMARK42",
            "Authorization: Bearer abcdef123456, retrying, Bearer SECRETMARK42",
            "Authorization: Bearer abcdef123456; retrying; Bearer SECRETMARK42",
            "?authorization=Bearer abcdef123456, retrying, Bearer SECRETMARK42",
            "Authorization: Bearer~2cfeea2142b1, retrying, Bearer SECRETMARK42",
            "?authorization=Basic~0123456789ab :: 401, Bearer SECRETMARK42",
            "Authorization: Bearer \"tok123\" Bearer SECRETMARK42",
            "Authorization: Bearer \"tok123\" :: 401, Bearer SECRETMARK42",
            "?authorization=\"tok123\" :: 401, Bearer SECRETMARK42",
            "?authorization=Bearer \"tok123\"& Bearer SECRETMARK42",
            "?authorization=Bearer \"tok123\" :: 401& Bearer SECRETMARK42",
            "?authorization=\"tok123\"& Bearer SECRETMARK42",
        ],
        ids=[
            "live-credential",
            "redacted-credential",
            "redacted-list-element",
            "redacted-element-with-status",
            "uri-query-ampersand",
            "prose-record-separator",
            "malformed-status-record-separator",
            "redacted-prose-record-separator",
            "correlation-redacted-prose-record-separator",
            "correlation-redacted-compact-prose-record-separator",
            "correlation-redacted-status-prose-record-separator",
            "uri-query-correlation-redacted-prose-comma",
            "uri-query-correlation-redacted-prose-amp",
            "unclosed-apostrophe-before-record-separator",
            "clean-record-prose-before-nested-scheme",
            "clean-semicolon-prose-before-nested-scheme",
            "uri-query-clean-record-prose-before-nested-scheme",
            "correlation-clean-record-prose-before-nested-scheme",
            "uri-query-unemitted-head-status-before-nested-scheme",
            "quoted-known-scheme-immediate-nested-scheme",
            "quoted-known-scheme-status-before-nested-scheme",
            "uri-query-quoted-opaque-status-before-nested-scheme",
            "uri-query-quoted-known-scheme-amp-nested-scheme",
            "uri-query-quoted-known-scheme-status-amp-nested-scheme",
            "uri-query-quoted-opaque-amp-nested-scheme",
        ],
    )
    def test_nested_scheme_after_record_separator_fails_closed(self, text: str) -> None:
        out = scrub_log_text(text, AUTH_STRICT)

        assert "SECRETMARK42" not in out, out
        if "Bearer~2cfeea2142b1" in text:
            assert "Bearer~2cfeea2142b1" in out
        assert scrub_log_text(out, AUTH_STRICT) == out
        redactor = CompiledRedactor([Rule.builtin("auth", "log:auth_headers_strict")])
        assert redactor.scrub(text) == out
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize(
        "whitespace",
        [" ", "\t", "\u00a0", "\x0b"],
        ids=["space", "tab", "nbsp", "vtab"],
    )
    def test_uri_query_nested_scheme_after_whitespace_fails_closed(
        self, whitespace: str
    ) -> None:
        text = (
            "GET https://x/v1?Authorization=Basic~0123456789ab"
            f"{whitespace}Bearer secret_token_123456"
        )

        out = scrub_log_text(text, AUTH_STRICT)
        redactor = CompiledRedactor([Rule.builtin("auth", "log:auth_headers_strict")])
        compiled = redactor.scrub(text)

        assert "secret_token_123456" not in out, out
        assert "secret_token_123456" not in compiled, compiled
        assert compiled == out
        assert scrub_log_text(out, AUTH_STRICT) == out
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: Bearer~2cfeea2142b1, Bearer SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1, ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1; Bearer SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1;***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1& Bearer SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1&***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1, github~0123456789ab&hunter2secret",
                "Authorization: Bearer~2cfeea2142b1, ***",
            ),
        ],
        ids=[
            "comma-nested-scheme",
            "semicolon-nested-scheme",
            "amp-nested-scheme",
            "comma-token-suffix",
        ],
    )
    def test_correlation_record_continuations_mask_exact_boundaries(
        self, text: str, expected: str, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert "hunter2secret" not in out
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        ("text", "expected_sibling"),
        [
            (
                r'{"m":"\"Authorization: Bearer TOKENSECRET","s":["\"q\""]}',
                ['"q"'],
            ),
            (
                r'{"m":"\"Authorization: Bearer TOKENSECRET","s":"\"q\""}',
                '"q"',
            ),
            (
                r'{"m":"\"Authorization: Bearer TOKENSECRET\"","s":["\"q\""]}',
                ['"q"'],
            ),
        ],
        ids=[
            "unterminated-escaped-wrapper-array-sibling",
            "unterminated-escaped-wrapper-string-sibling",
            "balanced-escaped-wrapper-array-sibling",
        ],
    )
    def test_escaped_wrapper_clamping_stays_inside_originating_json_field(
        self, text: str, expected_sibling: object, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        parsed = json.loads(out)
        assert "TOKENSECRET" not in out
        assert "***" in parsed["m"]
        assert parsed["s"] == expected_sibling
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize("prefix", ["?", "&"])
    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        "tail",
        [
            " rejected",
            " rejected&next=safe",
            " :: 401",
            " :: 401&next=safe",
            " :: 401 Unauthorized",
            " :: 401, retrying",
            ", Bearer *** prose",
            ", Bearer *** :: 401",
        ],
        ids=[
            "prose",
            "prose-query-sibling",
            "status",
            "status-query-sibling",
            "status-prose",
            "status-record",
            "redacted-scheme-prose",
            "redacted-scheme-status",
        ],
    )
    def test_uri_query_scheme_correlation_clean_tails_are_borrowed(
        self, prefix: str, tail: str, rules: list[str]
    ) -> None:
        text = f"GET https://x/v1{prefix}authorization=Bearer~2cfeea2142b1{tail}"

        out = scrub_log_text(text, rules)

        assert out is text

    @pytest.mark.parametrize(
        "name", ("proxy-authorization", "proxy_authorization", "authorization")
    )
    @pytest.mark.parametrize("prefix", ["?", "&"])
    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        "tail",
        [
            " :: 401SECRET",
            " :: 999",
            " :: SECRETMARK42",
            " Bearer secret_token_123456",
            " ***secret",
            " :: 401 : ) )SECRETMARK42",
        ],
        ids=[
            "status-word-suffix",
            "status-above-range",
            "status-prose",
            "nested-scheme",
            "trailing-asterisks",
            "status-structural-suffix",
        ],
    )
    def test_uri_query_correlation_guards_fail_closed(
        self, name: str, prefix: str, tail: str, rules: list[str]
    ) -> None:
        token = "Bearer~2cfeea2142b1"
        text = f"GET https://x/v1{prefix}{name}={token}{tail}"
        expected = f"GET https://x/v1{prefix}{name}={token} ***"

        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        ("prefix", "tail", "expected_suffix"),
        [
            ("Authorization=", " :&&SECRETMARK42", " ***"),
            ("?authorization=", " :&&SECRETMARK42", " ***"),
            ("Authorization=", "&hunter2secret", "&hunter2secret"),
            ("?authorization=", "&hunter2secret", "&hunter2secret"),
        ],
        ids=[
            "equals-malformed-colon-amp",
            "query-malformed-colon-amp",
            "equals-clean-amp-sibling",
            "query-clean-amp-sibling",
        ],
    )
    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_uri_query_structural_amp_tail_cannot_split_a_fail_closed_span(
        self, prefix: str, tail: str, expected_suffix: str, rules: list[str]
    ) -> None:
        token = "Bearer~2cfeea2142b1"
        text = f"{prefix}{token}{tail}"
        expected = f"{prefix}{token}{expected_suffix}"

        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        ("text", "strict_expected", "all_expected"),
        [
            (
                "?authorization=Bearer~2cfeea2142b1,Bearer SECRETMARK42",
                "?authorization=Bearer~2cfeea2142b1,***",
                "?authorization=Bearer~2cfeea2142b1,***",
            ),
            (
                "?authorization=Bearer~2cfeea2142b1;Bearer SECRETMARK42",
                "?authorization=Bearer~2cfeea2142b1;***",
                "?authorization=Bearer~2cfeea2142b1;***",
            ),
            (
                "?authorization=Bearer~2cfeea2142b1& Bearer SECRETMARK42",
                "?authorization=Bearer~2cfeea2142b1&***",
                "?authorization=Bearer~2cfeea2142b1&***",
            ),
            (
                "?authorization=Bearer~2cfeea2142b1&***secret",
                "?authorization=Bearer~2cfeea2142b1&***",
                "?authorization=Bearer~2cfeea2142b1&***",
            ),
            (
                "?authorization=Bearer~2cfeea2142b1,github~0123456789ab&SECRETMARK42",
                "?authorization=Bearer~2cfeea2142b1,***",
                "?authorization=Bearer~2cfeea2142b1,***",
            ),
            (
                "?authorization=Bearer~2cfeea2142b1;github~0123456789ab&SECRETMARK42",
                "?authorization=Bearer~2cfeea2142b1;***",
                "?authorization=Bearer~2cfeea2142b1;***",
            ),
            (
                "?authorization=Bearer~2cfeea2142b1& Cookie: sid=SECRETMARK42",
                "?authorization=Bearer~2cfeea2142b1&***",
                "?authorization=Bearer~2cfeea2142b1& Cookie: ***",
            ),
            (
                "Authorization=Bearer~2cfeea2142b1,github~0123456789ab&SECRETMARK42",
                "Authorization=Bearer~2cfeea2142b1,***",
                "Authorization=Bearer~2cfeea2142b1,***",
            ),
            (
                "?authorization=***&Cookie: sid=SECRETMARK42",
                "?authorization=***&***",
                "?authorization=***&Cookie: ***",
            ),
            (
                "?authorization=Bearer~2cfeea2142b1,***,Cookie: sid=SECRETMARK42",
                "?authorization=Bearer~2cfeea2142b1,***,***",
                "?authorization=Bearer~2cfeea2142b1,***,Cookie: ***",
            ),
            (
                "?authorization=Bearer~2cfeea2142b1,***& Bearer SECRETMARK42",
                "?authorization=Bearer~2cfeea2142b1,***",
                "?authorization=Bearer~2cfeea2142b1,***",
            ),
            (
                "?authorization=***,***& Cookie: sid=SECRETMARK42",
                "?authorization=***,***",
                "?authorization=***,***& Cookie: ***",
            ),
            (
                '?authorization=Bearer~2cfeea2142b1,"***"& Bearer SECRETMARK42',
                "?authorization=Bearer~2cfeea2142b1,***",
                "?authorization=Bearer~2cfeea2142b1,***",
            ),
        ],
        ids=[
            "comma-nested-scheme",
            "semicolon-nested-scheme",
            "amp-nested-scheme",
            "amp-trailing-stars",
            "comma-correlation-token",
            "semicolon-correlation-token",
            "amp-inactive-reserved-anchor",
            "flattened-comma-correlation-token",
            "stars-amp-inactive-reserved-anchor",
            "chained-stars-reserved-anchor",
            "chained-bare-amp-nested-scheme",
            "chained-stars-amp-inactive-anchor",
            "chained-quoted-amp-nested-scheme",
        ],
    )
    def test_preserved_prefix_guarded_tails_leave_no_live_suffix(
        self, text: str, strict_expected: str, all_expected: str, rules: list[str]
    ) -> None:
        expected = strict_expected if rules == AUTH_STRICT else all_expected
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert "secret" not in out
        assert scrub_log_text(out, rules) == out

        spec = "log:auth_headers_strict" if rules == AUTH_STRICT else "log:all"
        redactor = CompiledRedactor([Rule.builtin("auth", spec)])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        ("tail", "expected_suffix"),
        [
            ("& Bearer SECRETMARK42", "&***"),
            (" :: 401& Bearer SECRETMARK42", " ***"),
        ],
        ids=["direct", "after-status"],
    )
    def test_uri_query_correlation_rejected_ampersand_scheme_masks(
        self, tail: str, expected_suffix: str, rules: list[str]
    ) -> None:
        token = "Bearer~2cfeea2142b1"
        text = f"?authorization={token}{tail}"
        expected = f"?authorization={token}{expected_suffix}"

        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out
        spec = "log:auth_headers_strict" if rules == AUTH_STRICT else "log:all"
        redactor = CompiledRedactor([Rule.builtin("auth", spec)])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize(
        ("rules", "expected"),
        [
            (AUTH_STRICT, "?authorization=Bearer ***"),
            (LOG_RULES_ALL, "?authorization=Bearer *** :: 401& Cookie: ***"),
        ],
        ids=["strict", "all"],
    )
    def test_uri_query_known_scheme_status_ampersand_anchor_policy(
        self, rules: list[str], expected: str
    ) -> None:
        text = "?authorization=Bearer tok1 :: 401& Cookie: sid=SECRETMARK42"

        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, rules) == out
        spec = "log:auth_headers_strict" if rules == AUTH_STRICT else "log:all"
        redactor = CompiledRedactor([Rule.builtin("auth", spec)])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                '?authorization="***"Bearer SECRETMARK42',
                "?authorization=***",
            ),
            (
                '?authorization=Bearer~2cfeea2142b1,"***"Bearer SECRETMARK42',
                "?authorization=Bearer~2cfeea2142b1,***",
            ),
            (
                '?authorization=Bearer~2cfeea2142b1,"***"Basic SECRETMARK42',
                "?authorization=Bearer~2cfeea2142b1,***",
            ),
        ],
        ids=["quoted-preserved", "quoted-chain", "quoted-chain-basic"],
    )
    def test_glued_known_scheme_after_quoted_preserved_value_masks_tail(
        self, text: str, expected: str, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, rules) == out

        spec = "log:auth_headers_strict" if rules == AUTH_STRICT else "log:all"
        redactor = CompiledRedactor([Rule.builtin("auth", spec)])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_uri_query_known_scheme_status_preserves_next_field(
        self, rules: list[str]
    ) -> None:
        text = "?authorization=Bearer tok1 :: 401&next=safe"
        expected = "?authorization=Bearer *** :: 401&next=safe"

        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out
        spec = "log:auth_headers_strict" if rules == AUTH_STRICT else "log:all"
        redactor = CompiledRedactor([Rule.builtin("auth", spec)])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize(
        ("token", "tail"),
        [
            ("Bearer~2cfeea2142b1", " :: 401SECRET"),
            ("Bearer~2cfeea2142b1", " Bearer secret_token_123456"),
            ("AKIA~0123456789ab", " aws_secret"),
        ],
        ids=["malformed-status", "nested-scheme", "non-scheme-prose"],
    )
    def test_uri_query_correlation_rejected_tail_preserves_next_field(
        self, token: str, tail: str
    ) -> None:
        text = f"?authorization={token}{tail}&next=safe"
        expected = f"?authorization={token} ***&next=safe"

        out = scrub_log_text(text, AUTH_STRICT)

        assert out == expected
        assert scrub_log_text(out, AUTH_STRICT) == out

    @pytest.mark.parametrize("head", ["AKIA", "github"])
    @pytest.mark.parametrize("tail", ["aws_secret", "trailing"])
    @pytest.mark.parametrize("prefix", ["?", "&"])
    def test_uri_query_non_scheme_correlation_tails_mask(
        self, head: str, tail: str, prefix: str
    ) -> None:
        token = f"{head}~0123456789ab"
        text = f"{prefix}authorization={token} {tail}"
        expected = f"{prefix}authorization={token} ***"

        out = scrub_log_text(text, AUTH_STRICT)

        assert out == expected
        assert scrub_log_text(out, AUTH_STRICT) == out

    @pytest.mark.parametrize("separator", [",", ";"])
    @pytest.mark.parametrize("prefix", ["?", "&"])
    def test_uri_query_non_scheme_correlation_record_tail_masks(
        self, separator: str, prefix: str
    ) -> None:
        token = "AKIA~0123456789ab"
        text = f"{prefix}authorization={token}{separator} hunter2secret"
        expected_suffix = ", ***" if separator == "," else ";***"
        expected = f"{prefix}authorization={token}{expected_suffix}"

        out = scrub_log_text(text, AUTH_STRICT)

        assert out == expected
        assert scrub_log_text(out, AUTH_STRICT) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_uri_query_correlation_inactive_cookie_anchor_fails_closed(
        self, rules: list[str]
    ) -> None:
        token = "Bearer~2cfeea2142b1"
        text = f"?authorization={token} Cookie: sid=secret123"
        expected = (
            f"?authorization={token} ***"
            if rules == AUTH_STRICT
            else f"?authorization={token} Cookie: ***"
        )

        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

    def test_nested_flattened_correlation_guard_fails_closed(self) -> None:
        text = (
            "x-api-key: k1&authorization=Bearer~2cfeea2142b1 "
            "github~0123456789ab&hunter2secret"
        )

        strict_out = scrub_log_text(text, AUTH_STRICT)
        assert strict_out == "x-api-key: k1&authorization=Bearer~2cfeea2142b1 ***"

        all_out = scrub_log_text(text, LOG_RULES_ALL)
        assert all_out == "x-api-key: ***"
        assert scrub_log_text(all_out, LOG_RULES_ALL) == all_out

        payload = "?authorization=Bearer~2cfeea2142b1 github~0123456789ab&hunter2secret"
        expected_payload = "?authorization=Bearer~2cfeea2142b1 ***"
        wrapped = json.dumps({"hdr": payload, "next": "safe"})
        expected = json.dumps({"hdr": expected_payload, "next": "safe"})
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(wrapped, rules)
            assert out == expected
            assert json.loads(out) == json.loads(expected)
            assert scrub_log_text(out, rules) == out

    def test_active_cookie_anchor_keeps_correlation_tail_under_all(self) -> None:
        token = "Bearer~2cfeea2142b1"
        text = f"Authorization: {token} Cookie: sid=secret123"

        strict_out = scrub_log_text(text, AUTH_STRICT)
        assert strict_out == f"Authorization: {token} ***"

        all_out = scrub_log_text(text, LOG_RULES_ALL)
        assert all_out == f"Authorization: {token} Cookie: ***"
        assert scrub_log_text(all_out, LOG_RULES_ALL) == all_out

    @pytest.mark.parametrize(
        "rules",
        [AUTH, AUTH_EXTENDED, AUTH_STRICT, LOG_RULES_ALL],
        ids=["legacy", "extended", "strict", "all"],
    )
    def test_literal_bearer_status_diagnostic_survives_all_auth_lanes(
        self, rules: list[str]
    ) -> None:
        text = "Authorization: Bearer super_secret_token_987654321 :: 401"

        out = scrub_log_text(text, rules)

        assert out == "Authorization: Bearer *** :: 401"
        assert scrub_log_text(out, rules) == out
        already = "Authorization: Bearer *** :: 401"
        assert scrub_log_text(already, rules) == already
        if rules != AUTH:
            assert scrub_log_text(already, rules) is already

    @pytest.mark.parametrize(
        "rules",
        [AUTH, AUTH_EXTENDED, AUTH_STRICT, LOG_RULES_ALL],
        ids=["legacy", "extended", "strict", "all"],
    )
    @pytest.mark.parametrize(
        "tail",
        [
            " :: 100",
            " :: 599",
            " :: 100 Unauthorized",
            " :: 599, retrying",
            " :: 100 :: 599",
        ],
        ids=["lower-bound", "upper-bound", "prose", "record", "chain"],
    )
    def test_http_status_diagnostic_boundaries_survive_every_auth_lane(
        self, tail: str, rules: list[str]
    ) -> None:
        text = f"Authorization: Bearer super_secret_token_987654321{tail}"
        expected = f"Authorization: Bearer ***{tail}"

        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out
        already = f"Authorization: Bearer ***{tail}"
        assert scrub_log_text(already, rules) == already

    @pytest.mark.parametrize(
        "rules",
        [AUTH, AUTH_STRICT, LOG_RULES_ALL],
        ids=["legacy", "strict", "all"],
    )
    @pytest.mark.parametrize(
        "tail",
        [" :: 600", " :: 1000", " :: 401 : ) )SECRETMARK42"],
        ids=["above-range", "extra-digit", "structural-suffix"],
    )
    def test_malformed_http_status_diagnostics_fail_closed_in_legacy_strict_and_all(
        self, tail: str, rules: list[str]
    ) -> None:
        text = f"Authorization: Bearer super_secret_token_987654321{tail}"

        out = scrub_log_text(text, rules)

        assert out == "Authorization: Bearer ***"
        assert scrub_log_text(out, rules) == out
        assert "SECRETMARK42" not in out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_scheme_collapsed_correlation_survives_serialized_bare_frames(
        self, rules: list[str]
    ) -> None:
        token = "Bearer~2cfeea2142b1"
        depth_one = json.dumps(
            {"error": f"failed Authorization: {token} :: 401"}, separators=(",", ":")
        )
        depth_two = json.dumps(
            {"msg": json.dumps({"error": f"failed Authorization: {token} :: 599"})},
            separators=(",", ":"),
        )
        for text in (
            json.dumps({"msg": depth_one}, separators=(",", ":")),
            json.dumps({"msg": depth_two}, separators=(",", ":")),
            f"Error(\"failed Authorization: {token} :: 100\")",
        ):
            out = scrub_log_text(text, rules)

            assert out == text
            assert scrub_log_text(out, rules) is out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_correlation_status_survives_nested_container_closes(
        self, rules: list[str]
    ) -> None:
        token = "Bearer~2cfeea2142b1"
        value = {
            "outer": [
                {"msg": f"failed Authorization: {token} :: 401"},
                {"msg": f"failed Authorization: {token} :: 402"},
            ],
            "next": "https://y?token=secret&ok=1",
        }
        for depth in range(3):
            text = json.dumps(value, separators=(",", ":"))
            for _ in range(depth):
                text = json.dumps(
                    {"payload": text, "outer_next": "safe"}, separators=(",", ":")
                )
            expected_value = {
                "outer": [
                    {"msg": f"failed Authorization: {token} :: 401"},
                    {"msg": f"failed Authorization: {token} :: 402"},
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

            assert out == expected, depth
            if rules == AUTH_STRICT:
                assert out is text
            assert scrub_log_text(out, rules) == out
            for _ in range(depth):
                out = json.loads(out)["payload"]
                expected = json.loads(expected)["payload"]
            assert json.loads(out) == expected_value

    def test_an_unknown_opaque_scheme_word_gets_no_asterisk_exemption(self) -> None:
        # The security case: `my_secret_token ***` is credential material, so
        # the whole value masks rather than keeping the opaque word visible.
        text = "Authorization: my_secret_token ***"
        assert scrub_log_text(text, AUTH_STRICT) == "Authorization: ***"
        assert scrub_log_text(text, AUTH_EXTENDED) == text

    def test_the_lane_is_a_one_round_value_fixed_point(self) -> None:
        for text in (
            "Authorization: opaque_tok",
            "Authorization: my_secret_token ***",
            "Authorization: Bearer abcdef123456",
            '{"authorization": "short_tok"}',
        ):
            once = scrub_log_text(text, AUTH_STRICT)
            assert scrub_log_text(once, AUTH_STRICT) == once, text
        # An already-redacted known-scheme credential and the prose after it are
        # both outside the credential, so the lane borrows the input.
        for text in (
            "Authorization: Bearer *** db prose",
            "Authorization: Bearer github~abc1234def56 db prose",
        ):
            assert scrub_log_text(text, AUTH_STRICT) is text, text

    def test_the_lane_widens_the_extended_lane_on_a_union(self) -> None:
        # Selected together, both grammars scan and the widest span wins, so a
        # value the extended lane spares still masks.
        both = AUTH_STRICT + AUTH_EXTENDED
        text = "Authorization: opaque_tok"
        assert scrub_log_text(text, AUTH_EXTENDED) == text
        assert scrub_log_text(text, both) == "Authorization: ***"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: Bearer super-secret-jwt db connection dropped",
                "Authorization: Bearer *** db connection dropped",
            ),
            (
                "authorization=Bearer super-secret-jwt db prose&next=1",
                "authorization=Bearer *** db prose&next=1",
            ),
            (
                "Proxy-Authorization: Digest dXNlcjpwYXNz api_\u212aey=hunter2",
                "Proxy-Authorization: Digest *** api_\u212aey=hunter2",
            ),
            (
                'Authorization: Hawk id="abc", mac="secret" db connection dropped',
                "Authorization: Hawk *** db connection dropped",
            ),
            (
                "Authorization: Digest response=deadbeef db connection dropped",
                "Authorization: Digest *** db connection dropped",
            ),
            (
                'Authorization: Bearer "secret" db prose',
                "Authorization: Bearer *** db prose",
            ),
            (
                'Authorization: Bearer ":secret" db prose',
                "Authorization: Bearer *** db prose",
            ),
            (
                'Authorization: Bearer Token ":secret" db prose',
                "Authorization: Bearer *** db prose",
            ),
            (
                'Authorization: Bearer "; " db prose',
                "Authorization: Bearer *** db prose",
            ),
            (
                r'Authorization: Bearer \"secret\" db prose',
                "Authorization: Bearer *** db prose",
            ),
            (
                'Authorization: Bearer " " db prose',
                "Authorization: Bearer *** db prose",
            ),
            (
                r'Authorization: Bearer \" \" db prose',
                "Authorization: Bearer *** db prose",
            ),
            (
                "Authorization: Bearer Token Authorization: Bearer abcdef",
                "Authorization: Bearer *** Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token Bearer: abcdef",
                "Authorization: Bearer *** abcdef",
            ),
            (
                'Authorization: Bearer Token ""',
                'Authorization: Bearer *** ""',
            ),
            (
                r'Authorization: Bearer Token \"\" db prose',
                r'Authorization: Bearer *** \"\" db prose',
            ),
            (
                "Authorization: Bearer Token )",
                "Authorization: Bearer *** )",
            ),
            (
                "Authorization: Bearer Token\nNext: ok",
                "Authorization: Bearer ***\nNext: ok",
            ),
            (
                r"Authorization: Bearer Token \nNext: ok",
                r"Authorization: Bearer *** \nNext: ok",
            ),
            (
                r"Authorization: Bearer Token \rNext: ok",
                r"Authorization: Bearer *** \rNext: ok",
            ),
            (
                "Authorization: Bearer Token \\",
                "Authorization: Bearer *** \\",
            ),
            (
                "Authorization: Bearer Token",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456, mac=secret",
                "Authorization: Bearer ***, mac=secret",
            ),
            (
                "Authorization: Bearer abcdef123456, retrying",
                "Authorization: Bearer ***, retrying",
            ),
            (
                "Authorization: Bearer abcdef123456; retrying",
                "Authorization: Bearer ***; retrying",
            ),
            (
                "Authorization=Bearer abcdef123456&next=1",
                "Authorization=Bearer ***&next=1",
            ),
            (
                '{"msg": "failed Authorization: Bearer abcdef123456"}',
                '{"msg": "failed Authorization: Bearer ***"}',
            ),
            (
                '{"msg":"failed Authorization: Bearer abcdef123456","level":"INFO","code":500}',
                '{"msg":"failed Authorization: Bearer ***","level":"INFO","code":500}',
            ),
            (
                r'{\"msg\": \"failed Authorization: Bearer abcdef123456\", \"next\": 1}',
                r'{\"msg\": \"failed Authorization: Bearer ***\", \"next\": 1}',
            ),
        ],
    )
    def test_known_scheme_credentials_preserve_trailing_log_prose(
        self, text: str, expected: str
    ) -> None:
        # A known scheme introduces one RFC 9110 credential, so the diagnostic
        # prose after it survives. The same value comes back from the strict
        # lane alone, from every combination that includes it, and from the
        # whole preset, and it is its own second-round fixed point.
        for rules in (
            AUTH_STRICT,
            AUTH_EXTENDED + AUTH_STRICT,
            AUTH + AUTH_STRICT,
            AUTH + AUTH_EXTENDED + AUTH_STRICT,
            LOG_RULES_ALL,
        ):
            assert scrub_log_text(text, rules) == expected, (text, rules)
        assert scrub_log_text(expected, AUTH_STRICT) == expected, expected
        # The boundary resolves in one grammar round, so the first round is
        # already the final value.

    def test_quoted_credential_preserves_an_outer_closer_before_record_boundaries(
        self,
    ) -> None:
        for text, expected in (
            (
                r'Authorization: Bearer "secret")\nNext: ok',
                r'Authorization: Bearer ***)\nNext: ok',
            ),
            (
                r'Authorization: Bearer "secret")\tAuthorization: Bearer abcdef',
                r'Authorization: Bearer ***)\tAuthorization: Bearer ***',
            ),
            (
                r'Authorization: Bearer "secret")|Authorization: Bearer abcdef',
                r'Authorization: Bearer ***)|Authorization: Bearer ***',
            ),
        ):
            assert scrub_log_text(text, AUTH_STRICT) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                'Authorization: Bearer "unclosed secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer " status=secret',
                "Authorization: Bearer *** status=secret",
            ),
            (
                'Authorization: Bearer "})secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "&secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer Token "})secret',
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer \""secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "secret"glued status=500',
                "Authorization: Bearer *** status=500",
            ),
            (
                'Authorization: Bearer "secret"next": 1',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer ", "next": "secretmaterial',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer ", "next": "safe"secretmaterial',
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer \", \"next\": \"secretmaterial',
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer \"secret"glued',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "secret\'glued',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer ""secret',
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer \"\"secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer """secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "public""secret',
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer \"public\"\"secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "secret")secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer ") "secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer Token ") "secret',
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer \") \"secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "secret",secret',
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer \"secret\")secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer Token ""secret',
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer Token \"\"secret',
                "Authorization: Bearer ***",
            ),
            ("Authorization: Bearer )secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer ]secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer }secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer >secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer &secret", "Authorization: Bearer ***"),
            (
                "Authorization: Bearer Bearer 1234567890",
                "Authorization: Bearer ***",
            ),
            ("Authorization: Bearer Token expired", "Authorization: Bearer ***"),
            (
                "Authorization: Bearer Token status=500",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token mac=secret",
                "Authorization: Bearer ***",
            ),
            ("Authorization: Bearer ***secret", "Authorization: Bearer ***"),
            (
                "Authorization: Bearer github~abc1234def56secret",
                "Authorization: Bearer ***",
            ),
            # A `,`/`;`-led value cannot open an RFC 9110 token, so it is
            # malformed credential material and fails closed too.
            (
                "Authorization: Bearer ,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ;hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token ,hunter2secret",
                "Authorization: Bearer ***",
            ),
            # Glued compact `,`/`;`, closer, quote, and backslash tails on an
            # ordinary bare token or closed quote fail closed while respecting
            # query `&` and clean outer JSON/repr closers.
            (
                "Authorization: Bearer abcdef123456,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer Token abcdef123456,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456,mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456;mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Hawk abcdef123456,hunter2secret",
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: Bearer abcdef123456)hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456]hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456}hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer abcdef123456>hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer abcdef123456"secret',
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\secret",
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer abcdef123456\"secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "secret",mac=secret',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "secret";mac=secret',
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***,mac=secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer ***)hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer ***"secret',
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer github~abc1234def56,hunter2secret",
                "Authorization: Bearer ***",
            ),
            (
                "Authorization=Bearer abcdef123456,hunter2secret&next=1",
                "Authorization=Bearer ***&next=1",
            ),
            (
                "Authorization=Bearer abcdef123456)hunter2secret&next=1",
                "Authorization=Bearer ***&next=1",
            ),
            (
                '{"msg": "failed Authorization: Bearer abcdef123456,hunter2secret"}',
                '{"msg": "failed Authorization: Bearer ***"}',
            ),
            (
                'Authorization: Bearer "secret"&tenant=acme',
                "Authorization: Bearer ***&tenant=acme",
            ),
            (
                'Authorization: Bearer "secret"&foo',
                "Authorization: Bearer ***",
            ),
            (
                "Authorization: Bearer tok&tenant=acme",
                "Authorization: Bearer ***&tenant=acme",
            ),
            (
                "Authorization: Bearer ***&db=1",
                "Authorization: Bearer ***&db=1",
            ),
            (
                "Authorization: Bearer github~0123456789ab&db=1",
                "Authorization: Bearer github~0123456789ab&db=1",
            ),
            (
                "Authorization: Bearer )secret&tenant=acme",
                "Authorization: Bearer ***&tenant=acme",
            ),
            (
                'Authorization: Bearer "unclosed&tenant=acme',
                "Authorization: Bearer ***",
            ),
            (
                'Authorization=Bearer "unclosed&tenant=acme',
                "Authorization=Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\tsecretmaterial",
                "Authorization: Bearer ***",
            ),
            (
                r'Authorization: Bearer "abc"\tsecretmaterial',
                "Authorization: Bearer ***",
            ),
        ],
    )
    def test_known_scheme_credentials_fail_closed_on_malformed_values(
        self, text: str, expected: str
    ) -> None:
        # An unclosed or quote-desynchronized value, a closer-led value, a
        # nested known scheme, and a token glued to more material all mask the
        # whole credential in one round, under the strict lane and under every
        # rule.
        assert _STRICT_ONE_SHOT.scrub(text) == expected, text
        for rules in (AUTH_STRICT, AUTH_EXTENDED + AUTH_STRICT, LOG_RULES_ALL):
            assert scrub_log_text(text, rules) == expected, (text, rules)
        assert scrub_log_text(expected, AUTH_STRICT) is expected, expected

    @pytest.mark.parametrize(
        ("text", "expected_strict", "expected_all"),
        [
            (
                "Authorization: Bearer abcdef123456,Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***,Cookie: ***",
            ),
            (
                'Authorization=Bearer "secret"&tenant=acme',
                "Authorization=Bearer ***&tenant=acme",
                "Authorization=Bearer ***&tenant=acme",
            ),
            (
                "Authorization: Bearer Token |Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer *** |Cookie: ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\tCookie: sid=secret",
                "Authorization: Bearer ***",
                r"Authorization: Bearer ***\tCookie: ***",
            ),
            (
                r'Authorization: Bearer "abc"\tCookie: sid=secret',
                "Authorization: Bearer ***",
                r"Authorization: Bearer ***\tCookie: ***",
            ),
            (
                "(Authorization: Bearer abcdef123456)",
                "(Authorization: Bearer ***)",
                "(Authorization: Bearer ***)",
            ),
            (
                "(Authorization: Bearer abcdef123456) db prose",
                "(Authorization: Bearer ***) db prose",
                "(Authorization: Bearer ***) db prose",
            ),
            (
                "Authorization: Bearer ***, next=1",
                "Authorization: Bearer ***, next=1",
                "Authorization: Bearer ***, next=1",
            ),
            (
                "Authorization=Bearer ***&next=1",
                "Authorization=Bearer ***&next=1",
                "Authorization=Bearer ***&next=1",
            ),
            (
                "Authorization=Bearer ***&tenant=acme",
                "Authorization=Bearer ***&tenant=acme",
                "Authorization=Bearer ***&tenant=acme",
            ),
            (
                "Authorization=Bearer github~0123456789ab&db=1",
                "Authorization=Bearer github~0123456789ab&db=1",
                "Authorization=Bearer github~0123456789ab&db=1",
            ),
            (
                "Authorization: Bearer secret1 secret2",
                "Authorization: Bearer *** secret2",
                "Authorization: Bearer *** secret2",
            ),
            (
                "Authorization: Bearer CustomScheme secret-value",
                "Authorization: Bearer *** secret-value",
                "Authorization: Bearer *** secret-value",
            ),
            (
                "Authorization: Bearer *** secretmaterial",
                "Authorization: Bearer *** secretmaterial",
                "Authorization: Bearer *** secretmaterial",
            ),
            (
                'Authorization: Bearer *** "secret"',
                'Authorization: Bearer *** "secret"',
                'Authorization: Bearer *** "secret"',
            ),
            (
                "Authorization: Bearer *** Bearer 1234567890",
                "Authorization: Bearer *** Bearer 1234567890",
                "Authorization: Bearer *** Bearer ***",
            ),
            (
                "Authorization: Bearer Token Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer *** Cookie: ***",
            ),
            (
                "Authorization: Bearer Token ,Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer *** ,Cookie: ***",
            ),
        ],
    )
    def test_the_single_credential_boundary_residuals_are_pinned(
        self, text: str, expected_strict: str, expected_all: str
    ) -> None:
        # Material after a resolved credential is prose to this lane, so the
        # strict rule keeps its own verdict in one round while a later rule
        # still owns the header or key it recognizes.
        assert _STRICT_ONE_SHOT.scrub(text) == expected_strict, text
        assert scrub_log_text(text, AUTH_STRICT) == expected_strict, text
        assert scrub_log_text(expected_strict, AUTH_STRICT) is expected_strict, (
            expected_strict
        )
        assert scrub_log_text(text, LOG_RULES_ALL) == expected_all, text

    @pytest.mark.parametrize(
        ("text", "expected_strict", "expected_with_cookie"),
        [
            (
                'Authorization: Bearer "secret"|Cookie: sid=secret',
                "Authorization: Bearer ***",
                "Authorization: Bearer ***|Cookie: ***",
            ),
            (
                'Authorization: Bearer "secret"&Cookie: sid=secret',
                "Authorization: Bearer ***",
                "Authorization: Bearer ***&Cookie: ***",
            ),
            (
                "Authorization: Bearer ***|Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***|Cookie: ***",
            ),
            (
                "Authorization: Bearer ***&Cookie: sid=secret",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***&Cookie: ***",
            ),
        ],
    )
    def test_anchor_separators_after_known_scheme_credentials_stay_one_round_fixed_points(
        self, text: str, expected_strict: str, expected_with_cookie: str
    ) -> None:
        assert _STRICT_ONE_SHOT.scrub(text) == expected_strict, text
        assert scrub_log_text(text, AUTH_STRICT) == expected_strict, text
        assert scrub_log_text(expected_strict, AUTH_STRICT) is expected_strict, (
            expected_strict
        )
        strict_and_cookie = ["auth_headers_strict", "cookie_headers"]
        assert scrub_log_text(text, strict_and_cookie) == expected_with_cookie, text

    def test_the_known_scheme_boundary_is_asymmetrical_with_the_opaque_arm(self) -> None:
        # The scheme-less and api-key arms keep the strict bare scanner, which
        # preserves a leading correlation token and masks the rest, while a
        # known-scheme credential ends at its own single-token boundary.
        for text, expected in (
            ("Authorization: CustomScheme secret-value", "Authorization: ***"),
            ("Authorization: opaque_tok&next=1", "Authorization: ***&next=1"),
            (
                "Authorization: github~abc1234def56 trailing",
                "Authorization: github~abc1234def56 ***",
            ),
        ):
            assert scrub_log_text(text, AUTH_STRICT) == expected, text
        api_key = "x-api-key: github~abc1234def56 trailing"
        assert scrub_log_text(api_key, API_KEY) == (
            "x-api-key: github~abc1234def56 ***"
        )
        api_key_masked = "x-api-key: ***&db=1"
        assert scrub_log_text(api_key_masked, API_KEY) is api_key_masked
        followed = "Authorization: Bearer github~abc1234def56 db prose"
        assert scrub_log_text(followed, AUTH_STRICT) is followed

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            ('Authorization: Bearer "eyJabc.eyJdef.sig"', "Authorization: Bearer ***"),
            ('Authorization: Digest "abcdef123456"', "Authorization: Digest ***"),
            ("Authorization: Bearer 'ab12'", "Authorization: Bearer ***"),
            ('Authorization: Bearer "unclosed_secret', "Authorization: Bearer ***"),
            (
                'Authorization: Bearer "secret" status=500',
                "Authorization: Bearer *** status=500",
            ),
            ('Authorization: Bearer " SECRETMARK42"', "Authorization: Bearer ***"),
            ("Authorization: Bearer ' SECRETMARK42'", "Authorization: Bearer ***"),
            (
                'Authorization: Bearer " SECRETMARK42" status=500',
                "Authorization: Bearer *** status=500",
            ),
            ("Authorization: Bearer ) SECRETMARK42", "Authorization: Bearer ***"),
            ("Authorization: Bearer )abcdef123456", "Authorization: Bearer ***"),
            ("Authorization: Bearer ]secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer }secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer >secret", "Authorization: Bearer ***"),
            ("Authorization: Bearer &secret", "Authorization: Bearer ***"),
            ("Authorization: )sk-live-1", "Authorization: ***"),
            ("Authorization: *** )secret", "Authorization: *** ***"),
        ],
    )
    def test_leading_quoted_and_closer_led_values_mask_and_stay_fixed_points(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH_STRICT) == expected, text
        assert scrub_log_text(text, LOG_RULES_ALL) == expected, text
        assert scrub_log_text(expected, AUTH_STRICT) is expected, expected
        assert scrub_log_text(expected, LOG_RULES_ALL) == expected, expected

    @pytest.mark.parametrize(
        "text",
        [
            "Authorization: ",
            "(Authorization: )",
            "(Authorization: ) status=200",
            "[Authorization: ]",
            "{Authorization: }",
            "<Authorization: >",
            '{"msg": "Authorization: "}',
            '{"msg": "Authorization: " }',
            '{"msg": "Authorization: Bearer "}',
            '{"msg": "failed Authorization: Bearer "}',
            '{"msg": "Authorization: ", "next": 1}',
            '{"msg": "failed Authorization: Bearer ", "next": 1}',
            r'{\"msg\": \"failed Authorization: Bearer \", \"next\": 1}',
            "Authorization=&next=1",
            "Authorization=Bearer &next=1",
            'Authorization: Bearer ", "next": 1',
            'Authorization: Bearer ", "next": "safe"',
            r'Authorization: Bearer \", \"next\": \"safe\"',
            'Authorization: Bearer ""',
            'Authorization: Bearer "" db prose',
            r'Authorization: Bearer \"\" db prose',
            "Authorization: ***",
            "Authorization: Bearer ***",
            "Authorization: github~abc1234def56",
        ],
    )
    def test_empty_value_frames_and_outer_closers_stay_unchanged(self, text: str) -> None:
        assert scrub_log_text(text, AUTH_STRICT) is text, text

    def test_empty_closer_frame_before_cookie_preserves_cookie_for_all(self) -> None:
        text = "(Authorization: ) Cookie: sid=1"
        assert scrub_log_text(text, AUTH_STRICT) == "(Authorization: ***"
        expected = "(Authorization: ) Cookie: ***"
        assert scrub_log_text(text, LOG_RULES_ALL) == expected

    def test_quoted_header_frames_keep_the_whole_value_fail_closed(self) -> None:
        text = '{"Authorization": "Bearer *** secret"}'
        expected = '{"Authorization": "Bearer ***"}'

        assert scrub_log_text(text, AUTH_STRICT) == expected

    @pytest.mark.parametrize(
        ("text", "expected_strict", "expected_all"),
        [
            (
                "Authorization: opaque_tok;Set-Cookie: session=gHp4xQ2mN8;Path=/",
                "Authorization: ***",
                "Authorization: ***;Set-Cookie: ***",
            ),
            (
                "Authorization: opaque_tok;Cookie: session=gHp4xQ2mN8",
                "Authorization: ***",
                "Authorization: ***;Cookie: ***",
            ),
            (
                "Authorization: opaque_tok,Cookie: session=gHp4xQ2mN8",
                "Authorization: ***",
                "Authorization: ***,Cookie: ***",
            ),
            (
                "Authorization: opaque_tok|Cookie: session=gHp4xQ2mN8",
                "Authorization: ***",
                "Authorization: ***|Cookie: ***",
            ),
            (
                "Authorization: opaque_tok=Cookie: session=gHp4xQ2mN8",
                "Authorization: ***",
                "Authorization: ***=Cookie: ***",
            ),
            (
                "Authorization: opaque_tok\u00a0Cookie: session=gHp4xQ2mN8",
                "Authorization: ***",
                "Authorization: ***\u00a0Cookie: ***",
            ),
            (
                "Authorization=opaque_tok;Set-Cookie: session=gHp4xQ2mN8;Path=/",
                "Authorization=***",
                "Authorization=***;Set-Cookie: ***",
            ),
            (
                '{"msg":"hdr Authorization: opaque_tok;Set-Cookie: session=gHp4xQ2mN8;Path=/"}',
                '{"msg":"hdr Authorization: ***"}',
                '{"msg":"hdr Authorization: ***;Set-Cookie: ***"}',
            ),
            (
                "Authorization: opaque_tok Cookie: sid=abc123",
                "Authorization: ***",
                "Authorization: *** Cookie: ***",
            ),
            (
                "Authorization: opaque_tok -----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: *** -----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: *** ***",
            ),
            (
                "Authorization: opaque_tok -----BEGIN PRIVATE KEY-----\n"
                "MIIEvQIBADAN\n-----END PRIVATE KEY-----",
                "Authorization: *** -----BEGIN PRIVATE KEY-----\n"
                "MIIEvQIBADAN\n-----END PRIVATE KEY-----",
                "Authorization: *** ***",
            ),
            (
                "Authorization: opaque_tok;-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***;-----BEGIN RSA PRIVATE KEY-----\nMIIB",
                "Authorization: ***;***",
            ),
            (
                "Authorization: opaque_tok;x-api-key: sk-live-1",
                "Authorization: ***",
                "Authorization: ***;x-api-key: ***",
            ),
        ],
        ids=[
            "semicolon-set-cookie",
            "semicolon-cookie",
            "comma-cookie",
            "pipe-cookie",
            "equals-cookie",
            "nbsp-cookie",
            "query-frame-semicolon-set-cookie",
            "json-msg-semicolon-set-cookie",
            "space-cookie",
            "space-pem-truncated",
            "space-pem-full-body",
            "semicolon-pem-truncated",
            "semicolon-api-key",
        ],
    )
    def test_following_header_and_pem_anchors_survive_across_separators(
        self, text: str, expected_strict: str, expected_all: str
    ) -> None:
        assert scrub_log_text(text, AUTH_STRICT) == expected_strict, text
        assert scrub_log_text(text, LOG_RULES_ALL) == expected_all, text

    def test_non_anchor_commas_and_semicolons_still_mask_whole(self) -> None:
        for text, expected in (
            ("authorization=a,b;c", "authorization=***"),
            ("Authorization: opaque_tok;v=2", "Authorization: ***"),
        ):
            assert scrub_log_text(text, AUTH_STRICT) == expected, text

    @pytest.mark.parametrize(
        ("text", "lane", "expected_lane", "expected_all", "expected_default"),
        [
            (
                "Authorization: Cookie: sid=secret123",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: Cookie: ***",
                "Authorization: Cookie: ***",
            ),
            (
                "x-api-key: Cookie: sid=secret123",
                API_KEY,
                "x-api-key: ***",
                "x-api-key: Cookie: ***",
                "x-api-key: Cookie: ***",
            ),
            (
                "Authorization: Cookie : sid=secret123",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: Cookie : ***",
                "Authorization: Cookie : ***",
            ),
            (
                "Authorization: x-api-key : secret123",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: x-api-key : ***",
                "Authorization: x-api-key : secret123",
            ),
            (
                "Authorization: access_token = secret123",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: access_token = ***",
                "Authorization: access_token = ***",
            ),
            (
                "Authorization: Authorization : Bearer secret123",
                AUTH_STRICT,
                "Authorization: Authorization : Bearer ***",
                "Authorization: Authorization : Bearer ***",
                "Authorization: Authorization : Bearer ***",
            ),
            (
                "Authorization: -----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----",
                AUTH_STRICT,
                "Authorization: -----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: Bearer -----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----",
                AUTH_STRICT,
                "Authorization: Bearer -----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
            (
                "Bearer -----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----",
                BARE_BEARER_STRICT,
                "Bearer -----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----",
                "Bearer ***",
                "Bearer ***",
            ),
            (
                "x-api-key: -----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----",
                API_KEY,
                "x-api-key: -----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----",
                "x-api-key: ***",
                "x-api-key: ***",
            ),
            (
                'Authorization: "-----BEGIN RSA PRIVATE KEY-----\n'
                'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----"',
                AUTH_STRICT,
                'Authorization: "-----BEGIN RSA PRIVATE KEY-----\n'
                'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----"',
                'Authorization: "***"',
                'Authorization: "***"',
            ),
            (
                'x-api-key: "-----BEGIN RSA PRIVATE KEY-----\n'
                'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----"',
                API_KEY,
                'x-api-key: "-----BEGIN RSA PRIVATE KEY-----\n'
                'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END RSA PRIVATE KEY-----"',
                'x-api-key: "***"',
                'x-api-key: "***"',
            ),
            (
                'Authorization: Bearer tok"Cookie: sid=secret123',
                AUTH_STRICT,
                "Authorization: Bearer ***",
                'Authorization: Bearer ***"Cookie: ***',
                'Authorization: Bearer ***"Cookie: ***',
            ),
            (
                'Authorization: CustomScheme "a"Cookie: sid=secret123',
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***Cookie: ***",
                "Authorization: CustomScheme ***Cookie: ***",
            ),
            (
                'Authorization: CustomScheme tok"Cookie: sid=secret123',
                AUTH_STRICT,
                "Authorization: ***",
                'Authorization: ***"Cookie: ***',
                'Authorization: CustomScheme tok"Cookie: ***',
            ),
        ],
        ids=[
            "auth-cookie-at-start",
            "api-key-cookie-at-start",
            "auth-spaced-cookie",
            "auth-spaced-api-key",
            "auth-spaced-oauth",
            "auth-spaced-nested-auth",
            "auth-pem-at-start",
            "auth-bearer-pem-at-start",
            "bare-bearer-pem-at-start",
            "api-key-pem-at-start",
            "auth-quoted-pem-at-start",
            "api-key-quoted-pem-at-start",
            "bearer-post-quote-cookie",
            "custom-scheme-closed-quote-cookie",
            "custom-scheme-post-quote-cookie",
        ],
    )
    def test_anchors_at_value_start_and_post_quote_are_preserved(
        self,
        text: str,
        lane: list[str],
        expected_lane: str,
        expected_all: str,
        expected_default: str,
    ) -> None:
        for rules, expected in (
            (lane, expected_lane),
            (LOG_RULES_ALL, expected_all),
            (LOG_RULES_DEFAULT, expected_default),
        ):
            out = scrub_log_text(text, rules)
            assert out == expected, (rules, text)

    @pytest.mark.parametrize(
        ("text", "lane", "expected_lane", "expected_all", "expected_default"),
        [
            (
                'Authorization: Cookie: "sid=secret123"',
                AUTH_STRICT,
                "Authorization: ***",
                'Authorization: Cookie: "***"',
                'Authorization: Cookie: "***"',
            ),
            (
                r'Authorization: Cookie: \"sid=secret123\"',
                AUTH_STRICT,
                "Authorization: ***",
                r'Authorization: Cookie: \"***\"',
                r'Authorization: Cookie: \"***\"',
            ),
            (
                '{"msg": "req Authorization: Cookie: sid=secret123"}',
                AUTH_STRICT,
                '{"msg": "req Authorization: ***"}',
                '{"msg": "req Authorization: Cookie: ***"}',
                '{"msg": "req Authorization: Cookie: ***"}',
            ),
            (
                "Authorization: Bearer tok'Cookie: sid=secret123'",
                AUTH_STRICT,
                "Authorization: Bearer ***'",
                "Authorization: Bearer ***'Cookie: ***'",
                "Authorization: Bearer ***'Cookie: ***'",
            ),
            (
                'Authorization: access_token="secret123"',
                AUTH_STRICT,
                "Authorization: ***",
                'Authorization: access_token="***"',
                'Authorization: access_token="***"',
            ),
            (
                r'Authorization: access_token=\"secret123\"',
                AUTH_STRICT,
                "Authorization: ***",
                r'Authorization: access_token=\"***\"',
                r'Authorization: access_token=\"***\"',
            ),
            (
                "Authorization: -----BEGIN PRIVATE KEY-----\n"
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n"
                "-----END PRIVATE KEY-----",
                AUTH_STRICT,
                "Authorization: -----BEGIN PRIVATE KEY-----\n"
                "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n"
                "-----END PRIVATE KEY-----",
                "Authorization: ***",
                "Authorization: ***",
            ),
            (
                "Authorization: -----BEGIN PGP PRIVATE KEY BLOCK-----\n"
                "lQOYBF6xK7sBCADZ2r4\n"
                "-----END PGP PRIVATE KEY BLOCK-----",
                AUTH_STRICT,
                "Authorization: -----BEGIN PGP PRIVATE KEY BLOCK-----\n"
                "lQOYBF6xK7sBCADZ2r4\n"
                "-----END PGP PRIVATE KEY BLOCK-----",
                "Authorization: ***",
                "Authorization: ***",
            ),
        ],
        ids=[
            "auth-quoted-cookie-at-start",
            "auth-escaped-quoted-cookie-at-start",
            "auth-json-embedded-cookie-at-start",
            "bearer-post-single-quote-cookie",
            "auth-quoted-oauth-at-start",
            "auth-escaped-quoted-oauth-at-start",
            "auth-pkcs8-pem-at-start",
            "auth-pgp-pem-at-start",
        ],
    )
    def test_owner_valid_cookie_and_pem_anchors_preserve_and_stay_fixed_point(
        self,
        text: str,
        lane: list[str],
        expected_lane: str,
        expected_all: str,
        expected_default: str,
    ) -> None:
        for rules, expected in (
            (lane, expected_lane),
            (LOG_RULES_ALL, expected_all),
            (LOG_RULES_DEFAULT, expected_default),
        ):
            out = scrub_log_text(text, rules)
            assert out == expected, (rules, text)
            assert scrub_log_text(out, rules) == out, (rules, out)

    def test_wrapper_quoted_auth_masks_nested_cookie_and_stays_fixed_point(self) -> None:
        text = "Error('Authorization: Cookie: sid=secret123')"
        for rules, expected in (
            (AUTH_STRICT, "Error('Authorization: ***')"),
            (LOG_RULES_ALL, "Error('Authorization: Cookie: ***')"),
            (LOG_RULES_DEFAULT, "Error('Authorization: Cookie: ***')"),
        ):
            out = scrub_log_text(text, rules)
            assert out == expected, (rules, text)
            assert scrub_log_text(out, rules) == out, (rules, out)

    @pytest.mark.parametrize(
        ("text", "lane", "expected_lane", "expected_all", "expected_default"),
        [
            (
                "Authorization: Cookie: plainsecretvalue",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: plainsecretvalue",
            ),
            (
                "Authorization: Set-Cookie: plainsecretvalue",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Set-Cookie: plainsecretvalue",
            ),
            (
                'Authorization: Cookie: "plainsecretvalue"',
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                'Authorization: Cookie: "plainsecretvalue"',
            ),
            (
                "Authorization: Cookie: =secret123",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: =secret123",
            ),
            (
                "Authorization: Cookie: *** secret123",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: Cookie: *** secret123",
            ),
            (
                "x-api-key: Cookie: plainsecretvalue",
                API_KEY,
                "x-api-key: ***",
                "x-api-key: ***",
                "x-api-key: Cookie: plainsecretvalue",
            ),
            (
                "Authorization: tok Cookie: plainsecretvalue",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: tok Cookie: plainsecretvalue",
            ),
            (
                "Authorization: -----BEGIN secret123",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: -----BEGIN secret123",
            ),
            (
                "Authorization: -----BEGIN CERTIFICATE-----\nsecret",
                AUTH_STRICT,
                "Authorization: ***\nsecret",
                "Authorization: ***\nsecret",
                "Authorization: -----BEGIN CERTIFICATE-----\nsecret",
            ),
            (
                'x-api-key: "-----BEGIN secret123"',
                API_KEY,
                'x-api-key: "***"',
                'x-api-key: "***"',
                'x-api-key: "-----BEGIN secret123"',
            ),
            (
                'x-api-key: "-----BEGIN secret123',
                API_KEY,
                'x-api-key: "***',
                'x-api-key: "***',
                'x-api-key: "-----BEGIN secret123',
            ),
            (
                "Authorization: Bearer -----BEGIN secret123",
                AUTH_STRICT,
                "Authorization: Bearer *** secret123",
                "Authorization: Bearer *** secret123",
                "Authorization: Bearer *** secret123",
            ),
            (
                "Bearer -----BEGIN secret123",
                BARE_BEARER_STRICT,
                "Bearer *** secret123",
                "Bearer *** secret123",
                "Bearer -----BEGIN secret123",
            ),
            (
                "Authorization: access_token=, secret123",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: access_token=, secret123",
            ),
            (
                'Authorization: access_token="" secret123',
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                'Authorization: access_token="" secret123',
            ),
            (
                r'Authorization: access_token=\"\" secret123',
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                r'Authorization: access_token=\"\" secret123',
            ),
            (
                "Authorization: opaque_tok access_token=",
                AUTH_STRICT,
                "Authorization: ***",
                "Authorization: ***",
                "Authorization: opaque_tok ***",
            ),
            (
                "x-api-key: opaque_tok access_token=",
                API_KEY,
                "x-api-key: ***",
                "x-api-key: ***",
                "x-api-key: opaque_tok access_token=",
            ),
            (
                'Authorization: Bearer tok"Cookie: plainsecretvalue',
                AUTH_STRICT,
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
                "Authorization: Bearer ***",
            ),
        ],
        ids=[
            "auth-cookie-without-eq",
            "auth-set-cookie-without-eq",
            "auth-quoted-cookie-without-eq",
            "auth-cookie-empty-name",
            "auth-cookie-mask-with-trailing-secret",
            "api-key-cookie-without-eq",
            "auth-mid-value-cookie-without-eq",
            "auth-fake-pem-begin",
            "auth-pem-certificate-not-private-key",
            "api-key-quoted-fake-pem-begin",
            "api-key-unclosed-quoted-fake-pem-begin",
            "auth-bearer-fake-pem-begin",
            "bare-bearer-fake-pem-begin",
            "auth-oauth-comma-value",
            "auth-oauth-empty-quoted-value",
            "auth-oauth-empty-escaped-quoted-value",
            "auth-empty-oauth-anchor-after-token",
            "api-key-empty-oauth-anchor-after-token",
            "bearer-post-quote-cookie-without-eq",
        ],
    )
    def test_owner_declined_anchors_fail_closed(
        self,
        text: str,
        lane: list[str],
        expected_lane: str,
        expected_all: str,
        expected_default: str,
    ) -> None:
        for rules, expected in (
            (lane, expected_lane),
            (LOG_RULES_ALL, expected_all),
            (LOG_RULES_DEFAULT, expected_default),
        ):
            out = scrub_log_text(text, rules)
            assert out == expected, (rules, text)
            if rules == LOG_RULES_DEFAULT and text == "Authorization: opaque_tok access_token=":
                assert scrub_log_text(out, rules) == out, (rules, text)

    def test_uri_query_known_scheme_preserves_serialized_json_siblings(self) -> None:
        original = '{"url":"https://x?authorization=Bearer tok","next":"https://y?token=secret&ok=1"}'
        strict_redacted = original.replace("Bearer tok", "Bearer ***")
        all_redacted = strict_redacted.replace("token=secret", "token=***")
        for depth in (1, 2):
            text = original
            strict_expected = strict_redacted
            all_expected = all_redacted
            for _ in range(depth):
                text = json.dumps(text)
                strict_expected = json.dumps(strict_expected)
                all_expected = json.dumps(all_expected)
            for rules, expected in ((AUTH_STRICT, strict_expected), (LOG_RULES_ALL, all_expected)):
                out = scrub_log_text(text, rules)
                assert out == expected, (depth, rules)
                assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    @pytest.mark.parametrize(
        "text",
        [
            "GET https://x/v1?authorization=Bearer tok123 :: 401\\\\trejected",
            '?authorization="Bearer tok123" :: 401\\\\trejected',
            "curl -H 'GET https://x/v1?authorization=Bearer tok123 :: 401'\\\\trejected",
        ],
        ids=["bare", "quoted", "shell-wrapper"],
    )
    def test_uri_query_status_rejects_even_backslash_tab_tail(
        self, text: str, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        assert "rejected" not in out
        assert "***" in out
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_uri_query_status_preserves_shell_wrapper_and_literal_tab(
        self, rules: list[str]
    ) -> None:
        text = "curl -H 'GET https://x/v1?authorization=Bearer tok123 :: 401'\\trejected"
        expected = "curl -H 'GET https://x/v1?authorization=Bearer *** :: 401'\\trejected"

        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_uri_query_quoted_value_status_preserves_literal_tab_boundary(
        self, rules: list[str]
    ) -> None:
        text = '?authorization="Bearer tok123" :: 401\\trejected'
        expected = '?authorization="Bearer ***" :: 401\\trejected'

        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        "name", ("proxy-authorization", "proxy_authorization", "authorization")
    )
    @pytest.mark.parametrize("prefix", ["?", "&"])
    @pytest.mark.parametrize("credential", ["tok123", '"tok123"'], ids=["bare", "quoted"])
    @pytest.mark.parametrize("rules", [AUTH_STRICT, LOG_RULES_ALL], ids=["strict", "all"])
    def test_uri_query_status_diagnostic_preserves_literal_tab_boundary(
        self, name: str, prefix: str, credential: str, rules: list[str]
    ) -> None:
        text = f"GET https://x/v1{prefix}{name}=Bearer {credential} :: 401\\trejected"
        expected = f"GET https://x/v1{prefix}{name}=Bearer *** :: 401\\trejected"

        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

    def test_literal_escaped_whitespace_masks_scheme_and_nested_credentials(
        self,
    ) -> None:
        scheme_text = r"?authorization=Bearer\tSECRETMARK42"
        scheme_expected = r"?authorization=Bearer\t***"
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(scheme_text, rules)
            assert out == scheme_expected, (rules, out)
            assert scrub_log_text(out, rules) == out

        nested_newline = r"Authorization: Bearer abcdef123456\nBearer SECRETMARK42"
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(nested_newline, rules)
            assert out == "Authorization: Bearer ***", (rules, out)
            assert "SECRETMARK42" not in out
            assert scrub_log_text(out, rules) == out

        api_key_nested = r"?api_key=abc\tBearer SECRETMARK42"
        out = scrub_log_text(api_key_nested, LOG_RULES_ALL)
        assert "SECRETMARK42" not in out, out
        assert scrub_log_text(out, LOG_RULES_ALL) == out

    def test_literal_newline_escape_guards_inactive_anchor(self) -> None:
        text = r"Authorization: Bearer abcdef123456\nCookie: sid=SECRETMARK42"
        expected = "Authorization: Bearer ***"

        out = scrub_log_text(text, AUTH_STRICT)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, AUTH_STRICT) == out
        redactor = CompiledRedactor([Rule.builtin("auth", "log:auth_headers_strict")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                r'?authorization=Bearer "tok123"\tBearer SECRETMARK42',
                r"?authorization=Bearer ***",
            ),
            (
                r'?authorization="Bearer tok123"\tBearer SECRETMARK42',
                r"?authorization=***",
            ),
        ],
        ids=["scheme-outside-quote", "scheme-inside-quote"],
    )
    def test_quoted_uri_query_literal_tab_guards_nested_scheme(
        self, text: str, expected: str
    ) -> None:
        out = scrub_log_text(text, AUTH_STRICT)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, AUTH_STRICT) == out
        redactor = CompiledRedactor([Rule.builtin("auth", "log:auth_headers_strict")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                r"Authorization: Bearer \tSECRETMARK42",
                r"Authorization: Bearer \t***",
            ),
            (
                r"?authorization=Bearer\t \nSECRETMARK42",
                r"?authorization=Bearer\t \n***",
            ),
        ],
        ids=["raw-space-before-literal-tab", "literal-tab-before-raw-space"],
    )
    def test_mixed_raw_and_literal_scheme_separators_mask_credentials(
        self, text: str, expected: str
    ) -> None:
        for rules in (AUTH_STRICT, LOG_RULES_ALL):
            out = scrub_log_text(text, rules)

            assert out == expected, (rules, out)
            assert "SECRETMARK42" not in out
            assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        ("text", "rules"),
        [
            (
                r"Authorization: Bearer abcdef123456\n \tBearer SECRETMARK42",
                AUTH_STRICT,
            ),
            (r"?api_key=abc\n \tBearer SECRETMARK42", LOG_RULES_ALL),
        ],
        ids=["strict-nested-scheme", "api-key-nested-scheme"],
    )
    def test_escaped_whitespace_tail_guards_after_additional_separators(
        self, text: str, rules: list[str]
    ) -> None:
        out = scrub_log_text(text, rules)

        assert "SECRETMARK42" not in out, out
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                "Authorization: Bearer abcdef123456) Bearer SECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer "abcdef123456") Bearer SECRETMARK42',
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                "X-Api-Key: abcdef123456) Bearer SECRETMARK42",
                API_KEY,
                "X-Api-Key: ***",
            ),
            (
                "?authorization=Bearer~2cfeea2142b1: Bearer SECRETMARK42",
                AUTH_STRICT,
                "?authorization=***",
            ),
        ],
        ids=[
            "strict-bare-closer",
            "strict-quoted-closer",
            "api-key-closer",
            "strict-correlation-colon",
        ],
    )
    def test_structural_closer_and_colon_guard_nested_scheme_continuations(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        "text",
        [
            'Authorization=Bearer " }& SECRETMARK42',
            'Authorization=Bearer " }& x',
        ],
        ids=["unclosed-secret-tail", "unclosed-plain-tail"],
    )
    def test_unclosed_quoted_equals_header_fails_closed_across_closer_and_amp(
        self, text: str
    ) -> None:
        expected = "Authorization=Bearer ***"
        out = scrub_log_text(text, AUTH_STRICT)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, AUTH_STRICT) == out

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                'Authorization: Bearer abcdef123456) "SECRETMARK42',
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer abcdef123456) "Bearer SECRETMARK42',
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                'X-Api-Key: abcdef123456) "SECRETMARK42',
                API_KEY,
                "X-Api-Key: ***",
            ),
            (
                '?authorization=Bearer abcdef123456) "SECRETMARK42',
                AUTH_STRICT,
                "?authorization=Bearer ***",
            ),
            (
                'Authorization: Bearer abcdef123456: "SECRETMARK42',
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer abcdef123456) "SECRETMARK42',
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer abcdef123456: "Bearer SECRETMARK42',
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer abcdef123456) "Bearer SECRETMARK42',
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
        ],
        ids=[
            "strict-unclosed-quote",
            "strict-nested-bearer-unclosed",
            "api-key-unclosed",
            "query-unclosed",
            "extended-colon-unclosed",
            "extended-closer-unclosed",
            "extended-colon-nested-bearer-unclosed",
            "extended-closer-nested-bearer-unclosed",
        ],
    )
    def test_unclosed_quoted_landing_tails_fail_closed_across_lanes(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, rules) == out
        redactor = CompiledRedactor([Rule.builtin("auth", f"log:{rules[0]}")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out
        assert redactor.find_spans(out) == []

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                'Authorization: Bearer abcdef123456) "ok" "Bearer SECRETMARK42',
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                'X-Api-Key: abcdef123456) "ok" "Bearer SECRETMARK42',
                API_KEY,
                "X-Api-Key: ***",
            ),
            (
                '?authorization=Bearer abcdef123456) "ok" "Bearer SECRETMARK42',
                AUTH_STRICT,
                "?authorization=Bearer ***",
            ),
            (
                'Authorization: Bearer abcdef123456) "ok" "Bearer SECRETMARK42',
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
            (
                'Authorization: Bearer abcdef123456: "ok" "Bearer SECRETMARK42',
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
        ],
        ids=[
            "strict-second-unclosed-quote",
            "api-key-second-unclosed-quote",
            "query-second-unclosed-quote",
            "extended-closer-second-unclosed-quote",
            "extended-colon-second-unclosed-quote",
        ],
    )
    def test_post_closed_quote_continuations_fail_closed_across_lanes(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, rules) == out
        redactor = CompiledRedactor([Rule.builtin("auth", f"log:{rules[0]}")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out
        assert redactor.find_spans(out) == []

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                'Authorization: Bearer abcdef123456) "ok"',
                AUTH_STRICT,
                'Authorization: Bearer ***) "ok"',
            ),
            (
                'Authorization: Bearer abcdef123456) "ok" more prose',
                AUTH_STRICT,
                'Authorization: Bearer ***) "ok" more prose',
            ),
            (
                'Authorization: Bearer abcdef123456) "ok" :: 401',
                AUTH_STRICT,
                'Authorization: Bearer ***) "ok" :: 401',
            ),
            (
                'Authorization: Bearer abcdef123456: "ok"',
                AUTH_STRICT,
                'Authorization: Bearer *** "ok"',
            ),
            (
                'Authorization: Bearer abcdef123456) "ok"',
                AUTH_EXTENDED,
                'Authorization: Bearer ***) "ok"',
            ),
            (
                'Authorization: Bearer abcdef123456) "ok" more prose',
                AUTH_EXTENDED,
                'Authorization: Bearer ***) "ok" more prose',
            ),
            (
                'Authorization: Bearer abcdef123456) "ok" :: 401',
                AUTH_EXTENDED,
                'Authorization: Bearer ***) "ok" :: 401',
            ),
            (
                'Authorization: Bearer abcdef123456: "ok"',
                AUTH_EXTENDED,
                'Authorization: Bearer *** "ok"',
            ),
        ],
        ids=[
            "strict-closed-quote",
            "strict-closed-quote-prose",
            "strict-closed-quote-status",
            "strict-colon-closed-quote",
            "extended-closed-quote",
            "extended-closed-quote-prose",
            "extended-closed-quote-status",
            "extended-colon-closed-quote",
        ],
    )
    def test_closed_quote_landing_controls_preserve_prose(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out
        redactor = CompiledRedactor([Rule.builtin("auth", f"log:{rules[0]}")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out
        assert redactor.find_spans(out) == []

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                r"Authorization: Bearer abcdef123456 Bearer \nSECRETMARK42",
                AUTH_EXTENDED,
                r"Authorization: Bearer *** Bearer \nSECRETMARK42",
            ),
            (
                "Authorization: Bearer abcdef123456, status=200",
                AUTH_EXTENDED,
                "Authorization: Bearer ***, status=200",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \n*** :: 401",
                AUTH_EXTENDED,
                r"Authorization: Bearer *** Bearer \n*** :: 401",
            ),
        ],
        ids=["plain-space-exclusion", "comma-logfmt-prose", "redacted-separator"],
    )
    def test_extended_single_token_trailing_prose_behavior_stays_locked(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                r"Authorization: Bearer abcdef123456 Bearer \nSECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \rSECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                r"X-Api-Key: abcdef123456 Bearer \nSECRETMARK42",
                API_KEY,
                "X-Api-Key: ***",
            ),
            (
                r"X-Api-Key: abcdef123456 Bearer \rSECRETMARK42",
                API_KEY,
                "X-Api-Key: ***",
            ),
            (
                r"?authorization=Bearer abcdef123456 Bearer \nSECRETMARK42",
                AUTH_STRICT,
                "?authorization=Bearer ***",
            ),
            (
                r"?authorization=Bearer abcdef123456 Bearer \rSECRETMARK42",
                AUTH_STRICT,
                "?authorization=Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456) Bearer \nSECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456) Bearer \rSECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456: Bearer \nSECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456: Bearer \rSECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                r"?authorization=Bearer abcdef123456) Bearer \nSECRETMARK42",
                AUTH_STRICT,
                "?authorization=Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456) Bearer \nSECRETMARK42",
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456) Bearer \rSECRETMARK42",
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456: Bearer \nSECRETMARK42",
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456: Bearer \rSECRETMARK42",
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
        ],
        ids=[
            "strict-n",
            "strict-r",
            "api-key-n",
            "api-key-r",
            "query-n",
            "query-r",
            "strict-closer-n",
            "strict-closer-r",
            "strict-colon-n",
            "strict-colon-r",
            "query-closer-n",
            "extended-closer-n",
            "extended-closer-r",
            "extended-colon-n",
            "extended-colon-r",
        ],
    )
    def test_nested_scheme_literal_newline_separator_fails_closed_across_lanes(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, rules) == out
        redactor = CompiledRedactor([Rule.builtin("auth", f"log:{rules[0]}")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out
        assert redactor.find_spans(out) == []

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                r"Authorization: Bearer abcdef123456 Bearer \nSECRETMARK42",
                AUTH,
                r"Authorization: Bearer *** Bearer \nSECRETMARK42",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \nSECRETMARK42",
                BARE_BEARER,
                r"Authorization: Bearer *** Bearer \nSECRETMARK42",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \nSECRETMARK42",
                BARE_BEARER_STRICT,
                r"Authorization: Bearer *** Bearer \nSECRETMARK42",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \nSECRETMARK42",
                LOG_RULES_DEFAULT,
                r"Authorization: Bearer *** Bearer \nSECRETMARK42",
            ),
        ],
        ids=["auth-headers", "bare-bearer", "bare-bearer-strict", "default"],
    )
    def test_literal_newline_nested_scheme_legacy_controls_stay_byte_identical(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                r"Authorization: Bearer abcdef123456\nBearer SECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\rBearer SECRETMARK42",
                AUTH_STRICT,
                "Authorization: Bearer ***",
            ),
            (
                r"X-Api-Key: abcdef123456\nBearer SECRETMARK42",
                API_KEY,
                "X-Api-Key: ***",
            ),
            (
                r"?authorization=Bearer abcdef123456\nBearer SECRETMARK42",
                AUTH_STRICT,
                "?authorization=Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456\nBearer SECRETMARK42",
                AUTH_EXTENDED,
                "Authorization: Bearer ***",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \n*** :: 401",
                AUTH_STRICT,
                r"Authorization: Bearer *** Bearer \n*** :: 401",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \n*** :: 401",
                AUTH_EXTENDED,
                r"Authorization: Bearer *** Bearer \n*** :: 401",
            ),
        ],
        ids=[
            "strict-reverse-n",
            "strict-reverse-r",
            "api-key-reverse-n",
            "query-reverse-n",
            "extended-reverse-n",
            "strict-already-redacted-n",
            "extended-already-redacted-n",
        ],
    )
    def test_reverse_order_and_redacted_literal_newline_controls(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, rules) == out

    @pytest.mark.parametrize(
        ("text", "rules", "expected"),
        [
            (
                r"Authorization: Bearer abcdef123456 Bearer \t*** :: 401",
                AUTH_STRICT,
                r"Authorization: Bearer *** Bearer \t*** :: 401",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \t*** :: 401",
                AUTH,
                r"Authorization: Bearer *** Bearer \t*** :: 401",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \t*** :: 401",
                BARE_BEARER,
                r"Authorization: Bearer *** Bearer \t*** :: 401",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \t*** :: 401",
                BARE_BEARER_STRICT,
                r"Authorization: Bearer *** Bearer \t*** :: 401",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer \t*** :: 401",
                AUTH_EXTENDED,
                r"Authorization: Bearer *** Bearer \t*** :: 401",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer  *** :: 401",
                AUTH_STRICT,
                r"Authorization: Bearer *** Bearer  *** :: 401",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer\t*** :: 401",
                AUTH_STRICT,
                r"Authorization: Bearer *** Bearer\t*** :: 401",
            ),
            (
                r"Authorization: Bearer abcdef123456 Bearer\t \n*** :: 401",
                AUTH_STRICT,
                r"Authorization: Bearer *** Bearer\t \n*** :: 401",
            ),
            (
                r"Authorization: Bearer\t \n*** :: 401",
                AUTH_STRICT,
                r"Authorization: Bearer\t \n*** :: 401",
            ),
            (
                r"?authorization=Bearer\t \n*** :: 401",
                AUTH_STRICT,
                r"?authorization=Bearer\t \n*** :: 401",
            ),
        ],
        ids=[
            "strict-mixed-literal-tab",
            "auth-headers-mixed-literal-tab",
            "bare-bearer-mixed-literal-tab",
            "bare-bearer-strict-mixed-literal-tab",
            "extended-mixed-literal-tab",
            "strict-pure-raw",
            "strict-pure-literal",
            "strict-mixed-literal-tab-newline",
            "header-literal-tab-newline-control",
            "query-literal-tab-newline-control",
        ],
    )
    def test_mixed_raw_and_literal_already_redacted_diagnostics_preserve(
        self, text: str, rules: list[str], expected: str
    ) -> None:
        out = scrub_log_text(text, rules)

        assert out == expected
        if "abcdef123456" in text:
            assert "abcdef123456" not in out
        assert scrub_log_text(out, rules) == out
        redactor = CompiledRedactor([Rule.builtin("auth", f"log:{rules[0]}")])
        assert redactor.scrub(text) == expected
        assert redactor.scrub(out) == out
        if rules != AUTH:
            assert redactor.find_spans(out) == []

    def test_strict_quoted_value_after_rejected_wrapper_quote_keeps_frame(
        self,
    ) -> None:
        # A word-adjacent quote (``t"``) is not a valid serializer wrapper
        # opener, so it must not leave the next quote free to pair with an
        # auth value's opening quote and turn that quote into an empty
        # wrapper closer; the value frame (including its opening quote) stays.
        for text, expected in (
            ('t"" Authorization:"s', 't"" Authorization:"***'),
            ('t"" Authorization: "secret"', 't"" Authorization: "***"'),
            ('x"" Authorization:"s" tail', 'x"" Authorization:"***" tail'),
        ):
            out = scrub_log_text(text, AUTH_STRICT)
            assert out == expected
            assert scrub_log_text(out, AUTH_STRICT) == out
            assert _STRICT_ONE_SHOT.scrub(text) == expected
            assert _STRICT_ONE_SHOT.scrub(out) == out
            assert _STRICT_ONE_SHOT.find_spans(out) == []

    @pytest.mark.parametrize(
        "unit",
        [
            '"Authorization: SECRETMARK "" y" ' + '"authorization=SECRETMARK "" y" ',
            '"Authorization: SECRETMARK "" !" ' + '"authorization=SECRETMARK "" !" ',
            '"Authorization: SECRETMARK "":: 401 " '
            + '"authorization=SECRETMARK "":: 401 " ',
            '"Authorization: Bearer ""SECRETMARK " '
            + '"authorization=Bearer ""SECRETMARK " ',
            '"authorization=Bearer ""SECRETMARK " ',
            '"authorization=x "":: 401 SECRETMARK " ',
            '"authorization=Bearer "":: 401 SECRETMARK " ',
        ],
        ids=[
            "mixed-spaced-word",
            "mixed-spaced-punct",
            "mixed-status",
            "mixed-bearer-empty",
            "equals-bearer-empty",
            "equals-status",
            "equals-bearer-status",
        ],
    )
    @pytest.mark.parametrize("count", [1, 2, 3], ids=["once", "twice", "thrice"])
    def test_mixed_delimiter_and_equals_credentials_mask_repeated_shapes(
        self, unit: str, count: int
    ) -> None:
        text = unit * count
        for rules in (LOG_RULES_ALL, AUTH_STRICT, ["auth_headers_strict", "cookie_headers"]):
            got = scrub_log_text(text, rules)
            assert "SECRETMARK" not in got, (text, rules)
            assert "uthorization" in got, (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)
        assert_one_round_stable(text, "log:auth_headers_strict")

    def test_strict_tail_banks_saturated_across_delimiters_and_quotes(
        self,
    ) -> None:
        # Six distinct StrictValueTailKey shapes share one probe-stop bank:
        # colon/equals delimiters across plain double, plain single, and empty
        # wrapper-frame spellings. Cycling more than four keys through the
        # shared lane memo bank exercises the bounded bank's eviction path while
        # exact output and fixed points hold.
        lines = [
            '"Authorization: x "":: 401 " ',
            '"authorization=x "":: 401 " ',
            '"Authorization: "":: 401 " ',
            '"authorization="":: 401 " ',
            "'Authorization: x '':: 401 ' ",
            "'authorization=x '':: 401 ' ",
        ]
        text = "\n".join(line * 2 for line in lines)
        expected = (
            '"Authorization: ***"Authorization: ***" \n'
            '"authorization=***"authorization=***" \n'
            '"Authorization: ***"Authorization: ***" \n'
            '"authorization=***"authorization=***" \n'
            "'Authorization: ***'Authorization: ***' \n"
            "'authorization=***'authorization=***' "
        )
        for rules in (LOG_RULES_ALL, AUTH_STRICT, ["auth_headers_strict", "cookie_headers"]):
            got = scrub_log_text(text, rules)
            assert got == expected, (text, rules)
            assert scrub_log_text(got, rules) == got, (text, rules)

    def test_query_amp_prefix_delimiter_state_survives_suffix_splice(self) -> None:
        # The first query-field header's scan crosses a space/quote delimiter
        # before a certified splice point; the later equals-delimited header
        # starts after that delimiter and must not reuse the earlier scan's
        # `&`-boundary verdict past `&tail`.
        text = (
            '"authorization=Bearer "":: 401 " '
            'authorization=Bearer ""=b&tail &Bearer SECRETMARK42'
        )
        for rules, expected in (
            (
                LOG_RULES_ALL,
                '"authorization=Bearer ***" authorization=Bearer ***&tail &Bearer ***',
            ),
            (
                AUTH_STRICT,
                '"authorization=Bearer ***" authorization=Bearer ***&tail &Bearer SECRETMARK42',
            ),
            (
                ["auth_headers_strict", "cookie_headers"],
                '"authorization=Bearer ***" authorization=Bearer ***&tail &Bearer SECRETMARK42',
            ),
        ):
            got = scrub_log_text(text, rules)
            assert got == expected, (rules, got)
            assert scrub_log_text(got, rules) == got, (rules, got)
        assert "SECRETMARK42" not in scrub_log_text(text, LOG_RULES_ALL)

    @pytest.mark.parametrize(
        ("text", "want_strict", "want_all"),
        [
            (
                "X-Api-Key=k1&Authorization=CustomScheme SECRETVALUE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "GET /v1/x?api_key=k1&Authorization=CustomScheme SECRETVALUE HTTP/1.1",
                "GET /v1/x?api_key=k1&Authorization=***",
                "GET /v1/x?api_key=***&Authorization=***",
            ),
            (
                "upstream 401: X-Api-Key=k1&Authorization=;Custom SECRETVALUE",
                "upstream 401: X-Api-Key=k1&Authorization=***",
                "upstream 401: X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Proxy-Authorization=CustomScheme SECRETVALUE",
                "X-Api-Key=k1&Proxy-Authorization=***",
                "X-Api-Key=***&Proxy-Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=CustomScheme SECRETVALUE&next=safe",
                "X-Api-Key=k1&Authorization=***&next=safe",
                "X-Api-Key=***&Authorization=***&next=safe",
            ),
            (
                "X-Api-Key=k1&proxy_authorization=CustomScheme SECRETVALUE",
                "X-Api-Key=k1&proxy_authorization=***",
                "X-Api-Key=***&proxy_authorization=***",
            ),
            (
                'X-Api-Key=k1&Authorization=CustomScheme key=SECRETVALUE, realm="x"',
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=(Custom SECRETVALUE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=[Custom SECRETVALUE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=)Custom SECRETVALUE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                "X-Api-Key=k1&Authorization=,Custom SECRETVALUE",
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                'X-Api-Key=k1&Authorization="tok1", tok2',
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
            (
                'X-Api-Key=k1&Authorization="tok1"SECRETVALUE MORE',
                "X-Api-Key=k1&Authorization=***",
                "X-Api-Key=***&Authorization=***",
            ),
        ],
        ids=[
            "query-unknown-scheme",
            "http-request-line-query-unknown-scheme",
            "query-semicolon-led-value",
            "query-proxy-authorization-unknown-scheme",
            "query-unknown-scheme-keeps-next-sibling",
            "query-proxy-authorization-underscore-unknown-scheme",
            "query-unknown-scheme-auth-param-list",
            "query-paren-led-value",
            "query-bracket-led-value",
            "query-closer-led-value",
            "query-comma-led-value",
            "query-quoted-mixed-list",
            "query-glued-quoted-tail",
        ],
    )
    def test_strict_auth_query_spelled_unknown_scheme_and_punctuation_fail_closed(
        self, text: str, want_strict: str, want_all: str
    ) -> None:
        strict_redactor = CompiledRedactor([Rule.builtin("strict", "log:auth_headers_strict")])
        all_redactor = CompiledRedactor([Rule.builtin("all", "log:all")])

        strict_out = scrub_log_text(text, AUTH_STRICT)
        assert strict_out == want_strict
        assert "SECRETVALUE" not in strict_out
        assert scrub_log_text(strict_out, AUTH_STRICT) == strict_out
        assert strict_redactor.scrub(text) == want_strict

        all_out = scrub_log_text(text, LOG_RULES_ALL)
        assert all_out == want_all
        assert "SECRETVALUE" not in all_out
        assert scrub_log_text(all_out, LOG_RULES_ALL) == all_out
        assert all_redactor.scrub(text) == want_all

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "?authorization=CustomScheme SECRETVALUE rejected&flag",
                "?authorization=***&flag",
            ),
            (
                "?authorization=CustomScheme SECRETVALUE rejected&tag[]=public",
                "?authorization=***&tag[]=public",
            ),
            (
                "?authorization=CustomScheme SECRETVALUE VALUE&(x)",
                "?authorization=***&(x)",
            ),
            (
                "?authorization=CustomScheme SECRETVALUE rejected&Bearer SECRET2",
                "?authorization=***",
            ),
            (
                "authorization=CustomScheme SECRETVALUE rejected&flag",
                "authorization=***&flag",
            ),
            (
                "?authorization=;Custom SECRET&flag",
                "?authorization=***&flag",
            ),
            (
                "?authorization=,Custom SECRET&flag",
                "?authorization=***&flag",
            ),
            (
                '?authorization=CustomScheme tok"a&b" tail&flag',
                "?authorization=***&flag",
            ),
            (
                '?authorization=CustomScheme tok"unclosed&flag',
                "?authorization=***",
            ),
            (
                '?authorization=CustomScheme tok"a&next=1" tail&flag',
                "?authorization=***&flag",
            ),
            (
                '?authorization=;Custom tok"a&next=1" tail&flag',
                "?authorization=***&flag",
            ),
            (
                "?authorization=CustomScheme SECRETVALUE rejected&Bearer SECRET2&flag",
                "?authorization=***",
            ),
            (
                "?authorization=CustomScheme SECRETVALUE rejected&Bearer SECRET2&next=1",
                "?authorization=***&next=1",
            ),
            (
                "?authorization=;Custom SECRET&Bearer SECRET2",
                "?authorization=***",
            ),
            (
                "?authorization=;Custom SECRET&Bearer SECRET2&flag",
                "?authorization=***",
            ),
            (
                "?authorization=;Custom SECRET&Bearer SECRET2&next=1",
                "?authorization=***&next=1",
            ),
            (
                "?authorization=opaque_tok&Bearer SECRET2",
                "?authorization=***",
            ),
            (
                "Authorization=opaque_tok&Bearer SECRET2",
                "Authorization=***",
            ),
            (
                "Authorization=opaque_tok&next=1",
                "Authorization=***&next=1",
            ),
        ],
        ids=[
            "valueless-flag-sibling",
            "bracketed-key-sibling",
            "parenthesized-sibling",
            "guarded-scheme-sibling-fails-closed",
            "flattened-unknown-scheme-sibling",
            "punctuation-prefix-sibling",
            "comma-prefix-sibling",
            "inline-quoted-amp-sibling",
            "inline-unclosed-quote-fails-closed",
            "inline-quoted-field-is-not-a-query-boundary",
            "opaque-inline-quoted-field-is-not-a-query-boundary",
            "guarded-scheme-sibling-trailing-flag-fails-closed",
            "guarded-scheme-sibling-explicit-field-survives",
            "opaque-guarded-sibling-fails-closed",
            "opaque-guarded-sibling-trailing-flag-fails-closed",
            "opaque-guarded-sibling-explicit-field-survives",
            "opaque-query-guarded-sibling-fails-closed",
            "opaque-header-guarded-sibling-fails-closed",
            "opaque-header-clean-sibling-survives",
        ],
    )
    def test_strict_auth_query_unknown_scheme_preserves_clean_non_field_amp_siblings(
        self, text: str, expected: str
    ) -> None:
        """Normalized unknown-scheme URI-query values fail closed across spaces
        and guarded `&` siblings while preserving clean non-field `&` siblings
        (valueless flags, bracketed keys, and parenthesized siblings)."""
        for rules, builtin in (
            (AUTH_STRICT, "log:auth_headers_strict"),
            (LOG_RULES_ALL, "log:all"),
        ):
            redactor = CompiledRedactor([Rule.builtin("lane", builtin)])
            got = scrub_log_text(text, rules)
            assert got == expected, (rules, got)
            assert "SECRETVALUE" not in got
            assert "SECRET2" not in got
            assert scrub_log_text(got, rules) == got
            assert redactor.scrub(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            '?authorization=Bearer SECRETVALUE"a&next=1" SECRET2&flag',
            '?authorization=Bearer "tok"a&next=1" SECRET2&flag',
            '?authorization=Bearer SECRETVALUE"a&next=1',
            r'?authorization=Bearer SECRETVALUE\"a&next=1\" SECRET2&flag',
            r'?authorization=Bearer SECRETVALUE\"a&next=1',
        ],
        ids=[
            "bare-credential",
            "quoted-credential",
            "bare-unclosed-quote",
            "escaped-closed-quote",
            "escaped-unclosed-quote",
        ],
    )
    def test_strict_auth_known_scheme_query_tail_fails_closed_across_quote_desync(
        self, text: str
    ) -> None:
        expected = "?authorization=Bearer ***"

        for rules, builtin in (
            (AUTH_STRICT, "log:auth_headers_strict"),
            (LOG_RULES_ALL, "log:all"),
        ):
            redactor = CompiledRedactor([Rule.builtin("lane", builtin)])
            got = scrub_log_text(text, rules)
            assert got == expected, (rules, got)
            assert "SECRETVALUE" not in got
            assert "SECRET2" not in got
            assert scrub_log_text(got, rules) == got
            assert redactor.scrub(text) == expected

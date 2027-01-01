"""Contract gate for ``tors.scrub_log_text``: named-rule, GIL-free log and
exception-text scrubbing, pinned to the published contract in ``docs/api.md``
by independent literal, identity, span, and model-free property checks.

What this gate pins, documented literal by literal:

- auth_headers / cookie_headers / oauth_tokens / jwt_tokens /
  presigned_url_sigs: the five protocol credential shapes. Each preserves the
  non-secret frame (header name, scheme, key, delimiter) and masks only the
  value; ``auth_headers`` runs before ``cookie_headers`` and ``jwt_tokens`` so
  ``Authorization: Bearer eyJ...`` keeps its frame, and ``cookie_headers``
  masks cookie values whole before ``api_key_headers``, ``oauth_tokens``,
  ``jwt_tokens``, conninfo, and ``secret_tokens``.
- auth_headers_extended (opt-in): ``Authorization`` and
  ``Proxy-Authorization`` only, under the known scheme table (the 14 IANA
  HTTP Authentication Schemes plus ``Token``, ``ApiKey``, ``NTLM``,
  ``AWS4-HMAC-SHA256``, and ``Hawk``; published as
  ``AUTH_HEADER_SCHEMES``) and the
  structural RFC 9110 §11.4 value grammar: a
  known scheme plus horizontal whitespace, then either a comma-separated
  ``#auth-param`` list or a single token (``Basic abc==`` is never misread as
  a parameter list, ``ApiKey acct:secret123`` masks whole), a scheme-less
  opaque ``token68`` run of at least 16 bytes at a clean boundary (the whole
  value inside a quoted frame) that carries a credential tell, or an eligible
  unknown scheme plus horizontal whitespace whose credential clears the shared
  structural or single-leading-token proof. An eligible non-opaque unknown
  scheme, including RFC 9110 ``tchar`` punctuation, keeps its scheme word
  (``Authorization: SSWS tok123`` -> ``Authorization: SSWS ***``); an unknown
  scheme word outside
  ``AUTH_HEADER_SCHEMES`` that the scheme-less opaque arm also claims fails
  closed across the whole value while preserving clean trailing diagnostics and
  exact redaction markers or correlation tokens. All four value frames are
  honoured, the hyphen-prefixed header names are rejected, and an
  already-masked ``***`` value is left alone.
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
- bare_bearer (opt-in): a token-shaped bare ``Bearer <token>`` span masks to
  ``Bearer ***``, covering the short and digit-free credentials
  ``auth_headers``' conservative bare-scheme guard spares. The wider shape is
  a separate named rule (standalone ``auth_headers`` keeps its existing
  non-PEM behavior): when both ``auth_headers`` and ``bare_bearer`` are
  selected, both grammars scan the input and overlapping value spans are
  unioned before splicing.
  The grammar: the protocol rules' ``[A-Za-z0-9_]`` left anchor, an
  ASCII case-insensitive ``Bearer`` scheme only, a horizontal-whitespace
  separator, and an RFC 6750 §2.1 ``b64token`` value run ending at end of
  text, whitespace, a structural closer, a punctuation delimiter
  (``! ? # & |``), a literal escaped whitespace spelling (``\n``, ``\r``,
  ``\t``), a singly escaped ``\"``/``\'``, or a direct ``:`` that closes the
  phrase (end of text, whitespace, or an escaped whitespace spelling follows
  it) outside a reserved ``key:`` anchor. A colon inside token material
  (``Bearer host:8080``, ``Bearer https://example.com``) and the header/key
  names whose secret downstream rules scrub (``Bearer access_token: secret``,
  ``Bearer Set-Cookie: sid=secret``, ``Bearer x-api-key: secret``) keep their
  colon, so no header or key frame is overwritten. The run is a value, never an
  assignment anchor: a spaced or quoted ``=``/``:`` after it, a reserved
  credential name followed by an ``=``-anchored value, a quoted value whose
  leading space is content, and a spaced quote after the ``=`` all keep the
  key, so enabling the lane never re-exposes what ``LOG_RULES_DEFAULT``
  scrubs. A closing quote ends the value only at a clean boundary, and a
  punctuation delimiter or escaped whitespace spelling ends it inside a
  matching quote frame; an unframed challenge parameter
  (``Bearer realm="#1"``) stays whole. The run must
  carry an ASCII letter and clear the strong shape (``len >= 6``, any scheme
  case: a digit, one of ``_ . + / = ~``, or internal mixed case) or the
  hyphenated shape (``len >= 8``, uppercase-``B`` scheme, a ``-`` flanked by
  ASCII alphanumerics). A rejected candidate is non-consuming. Disclosed
  tradeoffs: a sentence-initial ``Bearer non-transferable`` masks, while
  lowercase prose (``bearer status-secret``) and a plain single word
  (``Bearer secretword``) do not.
- bare_bearer_strict (opt-in): the same boundaries, guards, and frames, with
  the shape predicate widened to ``len >= 6`` plus one ASCII alphanumeric, so
  ``Bearer 1234567890`` and ``Bearer SECRETTOKENVALUE`` mask while
  ``Bearer ------`` stays. A nested ``Bearer Bearer <token|***>`` masks the
  inner token and keeps both scheme words. ``log:bare_bearer`` alone is
  unchanged.
- api_key_headers (opt-in): the six ``*api-key``/``api_key`` header names,
  longest first and bounded away from identifier words and ``-``, behind
  ``:`` or ``=`` in all four value frames. Every value masks whole (these
  headers carry a bare credential with no scheme), an exact ``***`` and a
  ``scrub_secrets`` correlation token stay, and the pass runs after
  ``cookie_headers`` and before ``oauth_tokens`` in its own pass.
- secret_tokens / pem_key_truncated: the high-precision secret grammars
  (``SECRET_RULES_DEFAULT``, no bare 40-hex git SHAs) plus the opt-in
  truncated-PEM lane, spliced to ``***`` in ONE unified scan.
- canonical order: the rules apply the userinfo pass (widest mode when
  ``uri_userinfo_full`` is selected, or fused ``uri_userinfo`` +
  ``uri_userinfo_passwordless`` when both are selected) -> pg_detail_lines ->
  the auth pass (``auth_headers_strict`` subsumes ``auth_headers_extended``
  and pairs with ``auth_headers`` as a legacy complement outside strict-owned
  header frames, while ``bare_bearer`` and ``bare_bearer_strict`` stay
  independent overlap-union lanes; non-strict scanners preserve the anchors
  owned by the selected companion lanes and every valid PEM private-key
  header) -> cookie_headers ->
  api_key_headers -> oauth_tokens ->
  jwt_tokens -> presigned_url_sigs -> the
  conninfo pass (one pass under ``uri_query_creds``,
  ``uri_query_creds_extended``, ``uri_query_creds_bare``, and
  ``libpq_conninfo_creds``) -> the unified secret pass, each rule a whole pass
  before the next; the order is a
  contract (``uri_userinfo`` runs before ``pg_detail_lines`` with a
  fail-closed escaped-DETAIL boundary so neither a password nor a DETAIL
  payload leaks), duplicates dedupe, caller order is irrelevant.
  ``rules=None`` is ``LOG_RULES_DEFAULT`` (eleven rules); ``LOG_RULES_ALL``
  adds the nine opt-in lanes: ``pem_key_truncated``, ``uri_userinfo_full``,
  ``bare_bearer``, ``uri_query_creds_bare``, ``auth_headers_extended``,
  ``uri_userinfo_passwordless``, ``auth_headers_strict``,
  ``bare_bearer_strict``, and ``api_key_headers``.
- identity return: ``scrub_log_text(s, rules) is s`` exactly when no rule
  fires in any round — including the ``***`` fixed points, where a rule
  fires but the spliced output equals the input: those return a fresh,
  equal object.
- one-call fixed point: the call runs bounded whole-chain rounds
  internally, so a param replacement that deletes a ``/`` capping the
  userinfo password run (``x://u:p&pwd=a/b&x@h``, pinned literally) is fully
  absorbed before the value is returned; a second call is value-equal. The
  chain is capped at the implementation's round budget and fails closed to
  ``***`` if a value is still changing when the cap is reached, so no
  caller ever reapplies the scrub or sees an intermediate redaction. The
  fixed-point wrapper is distinct from the per-round grammar and canonical
  pass order pinned above.
"""

from __future__ import annotations

import ast
import collections.abc
import itertools
import json
import re
import subprocess
import sys

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from scrub_support import (
    API_KEY,
    AUTH,
    AUTH_EXTENDED,
    AUTH_STRICT,
    AWS_TOKEN,
    COOKIE,
    EXTENDED_RULE_NAMES,
    JWT,
    JWT_TOKEN,
    LIBPQ,
    OAUTH,
    PG,
    PRESIGNED,
    SLACK_TOKEN,
    URI_QUERY,
    URI_USER,
    URI_USER_FULL,
    assert_one_round_stable,
    one_round_redactor,
)
from tors import (
    LOG_RULES_ALL,
    LOG_RULES_DEFAULT,
    CompiledRedactor,
    Rule,
    scrub_log_text,
)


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
            "import json, tors; "
            f"out = tors.scrub_log_text({text!r}, ['oauth_tokens']); "
            "print(json.dumps(out))"
        )
        try:
            proc = subprocess.run(
                [sys.executable, "-c", probe],
                capture_output=True,
                text=True,
                timeout=2,
            )
        except subprocess.TimeoutExpired:
            pytest.fail(
                f"scrub_log_text hung past 2s on escaped OAuth input {text!r}"
            )
        assert proc.returncode == 0, proc.stderr
        got = json.loads(proc.stdout)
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


class TestDefaultRuleSet:
    def test_rules_none_is_the_default_tuple(self) -> None:
        text = "Authorization: Bearer abc ?access_token=t1&sig=s1"
        assert scrub_log_text(text) == scrub_log_text(text, LOG_RULES_DEFAULT)

    def test_the_default_tuple_is_the_eleven_high_precision_rules(self) -> None:
        assert LOG_RULES_DEFAULT == (
            "uri_userinfo",
            "pg_detail_lines",
            "auth_headers",
            "cookie_headers",
            "oauth_tokens",
            "jwt_tokens",
            "presigned_url_sigs",
            "uri_query_creds",
            "uri_query_creds_extended",
            "libpq_conninfo_creds",
            "secret_tokens",
        )
        assert LOG_RULES_ALL == LOG_RULES_DEFAULT + (
            "pem_key_truncated",
            "uri_userinfo_full",
            "bare_bearer",
            "uri_query_creds_bare",
            "auth_headers_extended",
            "uri_userinfo_passwordless",
            "auth_headers_strict",
            "bare_bearer_strict",
            "api_key_headers",
        )

    def test_the_default_chain_runs_every_default_rule(self) -> None:
        text = (
            "Authorization: Bearer abc\n"
            "Cookie: sid=abc; theme=dark\n"
            "?access_token=t1 "
            f"{JWT_TOKEN} "
            "?X-Amz-Signature=s1 "
            "postgres://u:pw@h/db?password=p "
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY "
            "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        )
        assert scrub_log_text(text) == (
            "Authorization: Bearer ***\n"
            "Cookie: ***\n"
            "?access_token=*** "
            "*** "
            "?X-Amz-Signature=*** "
            "postgres://u:***@h/db?password=*** "
            "AWS_SECRET_ACCESS_KEY=*** "
            "***"
        )

    def test_pem_key_truncated_is_not_in_the_default_chain(self) -> None:
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIB"
        assert scrub_log_text(text) is text
        assert scrub_log_text(text, LOG_RULES_ALL) == "***"

    def test_the_all_preset_composes_optin_lanes_with_the_default_chain(self) -> None:
        # One assembled payload through the real entry point: a passwordless
        # authority, an escaped DETAIL run, a framed Authorization header, a
        # bare short Bearer token, a JWT, query credentials, and a vendor
        # secret. The default chain spares the opt-in shapes.
        text = (
            "provision failed: postgres://worker@db.internal:5432/prod\n"
            "JobError('duplicate key\\nDETAIL:  Key (email)=(a@b) exists.')\n"
            "Authorization: Bearer framed-token-1234567890\n"
            f"Bearer status-secret and token {JWT_TOKEN}\n"
            "GET https://api.internal/v1?access_token=t1&password=hunter2\n"
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        )
        assert scrub_log_text(text, LOG_RULES_ALL) == (
            "provision failed: postgres://***@db.internal:5432/prod\n"
            "JobError('duplicate key')\n"
            "Authorization: Bearer ***\n"
            "Bearer *** and token ***\n"
            "GET https://api.internal/v1?access_token=***&password=***\n"
            "AWS_SECRET_ACCESS_KEY=***"
        )
        assert scrub_log_text(text) == (
            "provision failed: postgres://worker@db.internal:5432/prod\n"
            "JobError('duplicate key')\n"
            "Authorization: Bearer ***\n"
            "Bearer status-secret and token ***\n"
            "GET https://api.internal/v1?access_token=***&password=***\n"
            "AWS_SECRET_ACCESS_KEY=***"
        )


class TestProtocolComposition:
    def test_authorization_bearer_jwt_keeps_its_frame(self) -> None:
        # `auth_headers` runs before `jwt_tokens`, so the header and scheme
        # survive and the value masks whole (rather than the JWT alone).
        text = f"Authorization: Bearer {JWT_TOKEN}"
        assert scrub_log_text(text) == "Authorization: Bearer ***"
        assert scrub_log_text(text, ["jwt_tokens", "auth_headers"]) == (
            "Authorization: Bearer ***"
        )

    def test_a_combined_url_masks_every_credential_shape(self) -> None:
        text = (
            "https://u:pw@h/p?access_token=a1&X-Amz-Signature=s1&password=p1"
            "&sas_token=t1"
        )
        assert scrub_log_text(text) == (
            "https://u:***@h/p?access_token=***&X-Amz-Signature=***&password=***"
            "&sas_token=***"
        )

    def test_secret_tokens_and_pem_key_truncated_are_one_scan(self) -> None:
        text = (
            "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "
            "-----BEGIN RSA PRIVATE KEY-----\nMIIB"
        )
        assert scrub_log_text(
            text, ["pem_key_truncated", "secret_tokens"]
        ) == scrub_log_text(text, ["secret_tokens", "pem_key_truncated"])
        assert scrub_log_text(text, ["secret_tokens", "pem_key_truncated"]) == (
            "*** ***"
        )

    def test_caller_order_is_irrelevant_for_the_protocol_rules(self) -> None:
        text = "Authorization: Bearer abc ?access_token=t1 ?sig=s1"
        canonical = scrub_log_text(
            text, ["auth_headers", "oauth_tokens", "presigned_url_sigs"]
        )
        for rules in itertools.permutations(
            ["auth_headers", "oauth_tokens", "presigned_url_sigs"]
        ):
            assert scrub_log_text(text, list(rules)) == canonical

    def test_caller_order_is_irrelevant_for_the_strict_lanes(self) -> None:
        # The three new opt-in names are spelled in the published tuple's order
        # but applied in the chain's own slots, so every permutation must
        # answer the same value.
        names = ["auth_headers_strict", "bare_bearer_strict", "api_key_headers"]
        text = (
            "Authorization: opaque_tok\n"
            "x-api-key: sk-live-123456\n"
            "Bearer 1234567890"
        )
        canonical = scrub_log_text(text, names)
        assert canonical == (
            "Authorization: ***\nx-api-key: ***\nBearer ***"
        )
        for rules in itertools.permutations(names):
            assert scrub_log_text(text, list(rules)) == canonical
        # The cookie slot is order-independent too: the api-key pass always
        # runs after the cookie pass, whatever order the caller names them.
        for rules in itertools.permutations(["cookie_headers", "api_key_headers"]):
            assert (
                scrub_log_text("Cookie: sid=1; x-api-key=secret", list(rules))
                == "Cookie: ***"
            )

    def test_the_unified_secret_pass_is_a_fixed_point(self) -> None:
        once = scrub_log_text(
            "ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            " -----BEGIN RSA PRIVATE KEY-----\nMIIB",
            LOG_RULES_ALL,
        )
        assert scrub_log_text(once, LOG_RULES_ALL) == once

    def test_secret_tokens_hyphen_left_boundary_positives_and_negatives(self) -> None:
        aws = "AKIA" "B2C4E6G8H1J3K5M9"
        hf = "hf_" + "a" * 20
        gsk = "gsk_" + "a" * 20
        assert scrub_log_text(f"-{aws}", ["secret_tokens"]) == "-***"
        assert scrub_log_text(f"build-{hf}", ["secret_tokens"]) == "build-***"
        assert scrub_log_text(f"build-{gsk}", ["secret_tokens"]) == "build-***"
        assert scrub_log_text(f"{aws}-{aws}", ["secret_tokens"]) == "***-***"
        for untouched in [
            f"my_{aws}",
            f"env_{hf}",
            "deploy-cn-north-1-production-service-v2",
            "project-xai-explainability-pipeline",
            "region-ak-anchorage-production-cluster",
            "report-wk-2026-12-weekly-summary-final",
            "edge-fw-production-ingress-policy-v3",
            "locale-sk-slovakia-translations-bundle",
            "-Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc",
            "-0123456789abcdef0123456789abcdef01234567",
        ]:
            assert scrub_log_text(untouched, ["secret_tokens"]) is untouched

    def test_minted_gateway_tokens_mask_and_their_composed_forms_survive(self) -> None:
        # The composition contract: the secret lane masks a raw guarded token,
        # and the already-redacted `<head>~<12 lowercase hex>` form (whatever
        # lane emitted it) passes every value lane verbatim.
        for head in ("w-", "wa-"):
            raw = head + "aA1z" * 8
            assert scrub_log_text(raw, ["secret_tokens"]) == "***"
            token = f"{head}~0123456789ab"
            assert scrub_log_text(token, ["secret_tokens"]) is token
            assert scrub_log_text(token) is token
            composed = f"password={token}"
            assert scrub_log_text(composed) == composed
        for slug in (
            "wa-north-west-energy-rfp-2026-annual",
            "wa-State-Department-Of-Ecology-2026",
            "wa-WashingtonStateDeptOfEcologyWaAb",
            "w-0123456789abcdef0123456789abcdef",
        ):
            assert scrub_log_text(slug, ["secret_tokens"]) is slug


def _expected_auth_header_boundary_output(
    key: str,
    after_colon: str,
    value_quote: str,
    scheme: str,
    separator: str,
    value: str,
    tail: str,
) -> str:
    text = f"{key}:{after_colon}{value_quote}{scheme}{separator}{value}{tail}"
    if separator == "\n":
        return text
    base = f"{key}:{after_colon}{value_quote}{scheme}{separator}"
    if value == "":
        if tail in ("", '\\"'):
            return text
        if tail == ",next":
            return base + "***"
        return base + " ***"
    if value == "SECRETMARK" and tail in ('\\"', " tail"):
        return base + "***" + tail
    return base + "***"


def _expected_oauth_boundary_output(
    key: str,
    key_quote: str,
    before: str,
    delim: str,
    after: str,
    value_quote: str,
    value: str,
    tail: str,
) -> str:
    framed_key = key_quote.format(key)
    prefix = f"{framed_key}{before}{delim}{after}"
    if value_quote == "":
        if value:
            rel = "***" + ("&b" if "&" in value else "") + tail
        else:
            rel = " ***" if tail == " tail" else tail
    elif value:
        if value_quote == '\\"':
            rel = value_quote + "***" + ("&b" if "&" in value else "") + tail
        elif "&" in value:
            rel = value_quote + "***&b" + tail
        elif tail == '\\"':
            rel = value_quote + "***"
        else:
            rel = value_quote + "***" + tail
    elif tail == '\\"' and value_quote in ('"', "'", "\\'"):
        rel = value_quote + "***"
    else:
        rel = value_quote + tail
    return prefix + rel


def _expected_presigned_boundary_output(
    name: str, prefix: str, value: str, tail: str
) -> str:
    text = f"{prefix}{name}={value}{tail}"
    rejected_prefix = prefix in ("x", "_") and name in (
        "signature",
        "sig",
        "X-Amz-Security-Token",
    )
    if rejected_prefix or value == "é":
        return text
    base = f"{prefix}{name}="
    if value == "":
        return base + "***" if tail == "+tail" else text
    if tail in ("&x=1", ";x=1"):
        return base + "***" + tail
    return base + "***"


def _assert_protocol_boundary_output(
    text: str, selection: str, expected: str, got: str
) -> None:
    assert got == expected, (text, expected, got)
    assert_one_round_stable(text, selection, expected=expected)


class TestProtocolBoundaryClaims:
    """Model-free claim properties for protocol scanner boundary neighborhoods.

    These generated neighborhoods put quote frames, whitespace, nested token
    heads, and trailing boundaries next to one another and assert observable
    contracts: planted canaries never survive a claiming frame, anchors and
    frames are preserved, and scrubbed output is a fixed point.
    """

    def test_auth_header_quote_frames_mask_planted_canary_and_preserve_frame(self) -> None:
        key_frames = [
            "Authorization",
            "Authorization ",
            "Authorization\t",
            '"Authorization"',
            "'Authorization'",
            '\\"Authorization\\"',
            "\\'Authorization\\'",
            '"Authorization" ',
            'Authorization"',
        ]
        for key, after_colon, value_quote, scheme, separator, value, tail in itertools.product(
            key_frames,
            ["", " ", "\t"],
            ["", '"', "'", '\\"', "\\'"],
            ["Bearer", "Token", "Basic", "bEaReR"],
            [" ", "\t", "\n"],
            ["SECRETMARK", "SECRETMARK,b", "SECRETMARK\\b", ""],
            ["", '\\"', ",next", " tail"],
        ):
            text = f"{key}:{after_colon}{value_quote}{scheme}{separator}{value}{tail}"
            expected = _expected_auth_header_boundary_output(
                key, after_colon, value_quote, scheme, separator, value, tail
            )
            got = scrub_log_text(text, AUTH)
            _assert_protocol_boundary_output(text, "auth_headers", expected, got)

    @given(
        frame=st.sampled_from(("raw", "json", "repr", "escaped", "wrapper", "embedded")),
        header=st.sampled_from(("Cookie", "Set-Cookie", "cookie", "set-cookie")),
        name=st.sampled_from(("sid", "session", "theme", "auth")),
        canary=st.text(
            alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=12, max_size=24
        ),
        tail=st.sampled_from(("", "; Path=/", "; theme=dark", "\nNext: ok", "\r\nNext: ok")),
    )
    @settings(max_examples=100, deadline=None, derandomize=True)
    def test_cookie_frames_mask_planted_canary_and_stay_fixed(
        self, frame: str, header: str, name: str, canary: str, tail: str
    ) -> None:
        value = f"{name}={canary}; theme=dark"
        if frame == "raw":
            text = f"{header}: {value}{tail}"
        elif frame == "json":
            text = json.dumps({header.lower(): value})
        elif frame == "repr":
            text = repr({header.lower(): value})
        elif frame == "escaped":
            text = f'\\"{header}\\": \\"{value}\\"'
        elif frame == "wrapper":
            text = f"curl -H '{header}: {value}' https://example.com{tail}"
        else:
            text = f'{{"msg": "request had {header}: {value}", "level": "INFO"}}'
        out = scrub_log_text(text, COOKIE)
        assert canary not in out, (text, out)
        assert "***" in out, (text, out)
        assert header.lower() in out.lower(), (text, out)
        assert scrub_log_text(out, COOKIE) == out, (text, out)
        assert one_round_redactor("log:cookie_headers").scrub(out) == out, (text, out)

    def test_oauth_quote_frames_mask_planted_canary_and_preserve_key(self) -> None:
        for key, key_quote, before, delim, after, value_quote, value, tail in itertools.product(
            ["access_token", "REFRESHTOKEN"],
            ["{}", '"{}"', "'{}'", '\\"{}\\"'],
            ["", " ", "\t"],
            ["=", ":"],
            ["", " ", "\t"],
            ["", '"', "'", '\\"', "\\'"],
            ["SECRETMARK", "SECRETMARK&b", "SECRETMARK\\b", ""],
            ["", '\\"', "&next=2", " tail"],
        ):
            framed_key = key_quote.format(key)
            text = f"{framed_key}{before}{delim}{after}{value_quote}{value}{tail}"
            expected = _expected_oauth_boundary_output(
                key, key_quote, before, delim, after, value_quote, value, tail
            )
            got = scrub_log_text(text, OAUTH)
            _assert_protocol_boundary_output(text, "oauth_tokens", expected, got)

    @given(
        first=st.text(
            alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            min_size=12,
            max_size=16,
        ),
        second=st.text(
            alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            min_size=12,
            max_size=16,
        ),
        third=st.text(
            alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            min_size=12,
            max_size=16,
        ),
        prefix=st.sampled_from(["", "token ", "(", '{"msg": "']),
        suffix=st.sampled_from(["", " end", ")", "}", "&x=1", " "]),
    )
    @settings(max_examples=100, deadline=None, derandomize=True)
    def test_generated_jws_tokens_mask_whole_at_word_boundaries(
        self, first: str, second: str, third: str, prefix: str, suffix: str
    ) -> None:
        token = f"eyJ{first}.eyJ{second}.{third}"
        text = f"{prefix}{token}{suffix}"
        out = scrub_log_text(text, JWT)
        assert out == f"{prefix}***{suffix}", (text, out)
        assert scrub_log_text(out, JWT) == out, text
        assert_one_round_stable(text, "jwt_tokens", expected=out)

    def test_presigned_signature_anchors_mask_planted_canary_and_preserve_key(self) -> None:
        for name, prefix, value, tail in itertools.product(
            ["X-Amz-Signature", "X-Amz-Security-Token", "X-Goog-Signature", "signature", "sig"],
            ["", "x", "-", "_", "é", "?", "&", ";"],
            [
                "SECRETMARK",
                "",
                "SECRETMARK+ALPHA",
                "SECRETMARK/ALPHA",
                "SECRETMARK=ALPHA",
                "SECRETMARK%2BALPHA",
                "é",
            ],
            ["", "&x=1", ";x=1", "+tail"],
        ):
            text = f"{prefix}{name}={value}{tail}"
            expected = _expected_presigned_boundary_output(name, prefix, value, tail)
            got = scrub_log_text(text, PRESIGNED)
            _assert_protocol_boundary_output(text, "presigned_url_sigs", expected, got)

    def test_protocol_boundary_outputs_reject_dropped_tails_and_siblings(self) -> None:
        auth_text = "Authorization: Bearer SECRETMARK tail"
        auth_expected = _expected_auth_header_boundary_output(
            "Authorization", " ", "", "Bearer", " ", "SECRETMARK", " tail"
        )
        assert auth_expected == "Authorization: Bearer *** tail"
        assert_expected_got = scrub_log_text(auth_text, AUTH)
        _assert_protocol_boundary_output(
            auth_text, "auth_headers", auth_expected, assert_expected_got
        )
        with pytest.raises(AssertionError):
            _assert_protocol_boundary_output(
                auth_text, "auth_headers", auth_expected, "Authorization: Bearer ***"
            )

        oauth_text = "access_token=SECRETMARK&next=2"
        oauth_expected = _expected_oauth_boundary_output(
            "access_token", "{}", "", "=", "", "", "SECRETMARK", "&next=2"
        )
        assert oauth_expected == "access_token=***&next=2"
        assert scrub_log_text(oauth_text, OAUTH) == oauth_expected
        with pytest.raises(AssertionError):
            _assert_protocol_boundary_output(
                oauth_text, "oauth_tokens", oauth_expected, "access_token=***"
            )

        presigned_text = "X-Amz-Signature=SECRETMARK&x=1"
        presigned_expected = _expected_presigned_boundary_output(
            "X-Amz-Signature", "", "SECRETMARK", "&x=1"
        )
        assert presigned_expected == "X-Amz-Signature=***&x=1"
        assert scrub_log_text(presigned_text, PRESIGNED) == presigned_expected
        with pytest.raises(AssertionError):
            _assert_protocol_boundary_output(
                presigned_text,
                "presigned_url_sigs",
                presigned_expected,
                "X-Amz-Signature=***",
            )

    @pytest.mark.parametrize(
        ("text", "rules"),
        [
            ("Author\u0131zation: Token abc", AUTH),
            ("Author\u0130zation: Token abc", AUTH),
            ("Authorization: Bas\u0131c abc", AUTH),
            ("Authorization: Bas\u0130c abc", AUTH),
            ("Authorization: Ba\u017fic abc", AUTH),
            ("acce\u017fs_token=abc", OAUTH),
            ("acce\u017f\u017f_token=abc", OAUTH),
            ("\u0131d_token=abc", OAUTH),
            ("\u0130d_token=abc", OAUTH),
            ("\u017fignature=abc", PRESIGNED),
            ("s\u0131g=abc", PRESIGNED),
            ("s\u0130g=abc", PRESIGNED),
        ],
    )
    def test_unicode_case_fold_protocol_names_never_partially_leak(
        self, text: str, rules: list[str]
    ) -> None:
        canary = "SECRETMARK42"
        candidate = text.replace("abc", canary)
        out = scrub_log_text(candidate, rules)
        assert out == text.replace("abc", "***"), (candidate, out)
        assert scrub_log_text(out, rules) == out, (candidate, out)
        assert_one_round_stable(candidate, rules[0], expected=out)

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # The bare arm's length guard counts UTF-8 BYTES: 9 codepoints
            # spelling 17 bytes clear it, the same shape at 15 bytes does not.
            ("Bearer " + "é" * 8 + "0", "Bearer ***"),
            ("Bearer " + "é" * 7 + "0", "Bearer " + "é" * 7 + "0"),
            # The digit guard is ASCII only: Unicode digits never clear it.
            ("Bearer " + "\u0660" * 16, "Bearer " + "\u0660" * 16),
            ("Bearer " + "\uff15" * 16, "Bearer " + "\uff15" * 16),
            # The bare scheme heads keep CPython IGNORECASE's Unicode folds.
            ("Ba\u017fic dXNlcjpwYXNzMTIzNDU2", "Ba\u017fic ***"),
            ("To\u212aen ghp_0123456789abcdef", "To\u212aen ***"),
            ("Bas\u0130c dXNlcjpwYXNzMTIzNDU2", "Bas\u0130c ***"),
        ],
    )
    def test_bare_auth_scheme_guards_pin_their_exact_spans(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH) == expected, text

    def test_double_quoted_conninfo_runs_mask_planted_canary(self) -> None:
        for anchor, open_run, body, close_run in itertools.product(
            ["password = ", "?password=", "host=db pwd\t=\t"],
            ['"' * n for n in range(5)],
            ["SECRETMARK", "SECRETMARK second", r'SECRETMARK\"x', 'SECRETMARK""x'],
            ['"' * n for n in range(5)],
        ):
            text = f"{anchor}{open_run}{body}{close_run}"
            out = scrub_log_text(text)
            assert "SECRETMARK" not in out, text
            assert out.startswith(anchor), text
            assert scrub_log_text(out) == out, text
            assert one_round_redactor("log:default").scrub(out) == out, text


class TestCanonicalOrder:
    def test_a_dsn_with_both_credential_shapes_masks_both(self) -> None:
        assert scrub_log_text("postgresql://worker:S3cr3t@db/prod?password=fallback") == (
            "postgresql://worker:***@db/prod?password=***"
        )

    def test_authority_query_delimiter_hands_query_param_to_param_rule(self) -> None:
        # `?` terminates the authority component before the `@`, so the
        # userinfo pass leaves `scheme://user:pa` alone and the param rule
        # masks `?password=zz@host` whole.
        assert (
            scrub_log_text("scheme://user:pa?password=zz@host")
            == "scheme://user:pa?password=***"
        )

    def test_param_only_leaves_the_embedded_param_visible_masked(self) -> None:
        # The value runs through `@` (a password may legally carry one), so
        # the mask claims `zz@host` whole.
        assert (
            scrub_log_text("scheme://user:pa?password=zz@host", URI_QUERY)
            == "scheme://user:pa?password=***"
        )

    @pytest.mark.parametrize(
        ("text", "want_full", "want_userinfo_only"),
        [
            (
                "pg://u:p\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:x@h')",
            ),
            (
                "pg://u:p\\r\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\r\\nDETAIL:x@h')",
            ),
            (
                "pg://u:p\\n||+DETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\n||+DETAIL:x@h')",
            ),
            (
                "pg://u:hunter2\\n    +   | DETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\n    +   | DETAIL:x@h')",
            ),
            (
                "pg://u:hunter2\\n\t| DETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\n\t| DETAIL:x@h')",
            ),
            (
                "pg://u:hunter2\\nDETAIL:no-at')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:no-at')",
            ),
            (
                "pg://u:foo\\r\\r\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\r\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@h\\nDETAIL:email=a@b,ssn=123')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:email=a@b,ssn=123')",
            ),
            (
                "pg://u:p@ss\\nDETAIL:x@h')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')",
                "pg://u:***')",
                "pg://u:***\\nDETAIL:  Key (email)=(a@b)')",
            ),
            (
                "pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
                "pg://u:***@db:5432/app')",
                "pg://u:***@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
            ),
            # Deliberately fail-closed on pathless `host:port` glued directly to
            # an escaped `DETAIL:` marker; path `/` ends authority before the
            # marker and preserves host and port.
            (
                "https://example.com:8080\\nDETAIL:connection refused')",
                "https://example.com:***')",
                "https://example.com:***\\nDETAIL:connection refused')",
            ),
            (
                "https://example.com:8080/api\\nDETAIL:connection refused')",
                "https://example.com:8080/api')",
                "https://example.com:8080/api\\nDETAIL:connection refused')",
            ),
            # Authority terminators (`/`, `?`, `#`, whitespace) end the
            # authority scan before any escaped `DETAIL:` marker: genuine `@`
            # before the terminator masks userinfo and preserves host/port;
            # without `@`, the authority ends cleanly at the terminator.
            (
                "pg://u:pw@db?x=1\\nDETAIL:x@h')",
                "pg://u:***@db?x=1')",
                "pg://u:***@db?x=1\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@db#f\\nDETAIL:x@h')",
                "pg://u:***@db#f')",
                "pg://u:***@db#f\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw@h \\nDETAIL:x@h')",
                "pg://u:***@h ')",
                "pg://u:***@h \\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw/app\\nDETAIL:x@h')",
                "pg://u:pw/app')",
                "pg://u:pw/app\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw?x=1\\nDETAIL:x@h')",
                "pg://u:pw?x=1')",
                "pg://u:pw?x=1\\nDETAIL:x@h')",
            ),
            (
                "pg://u:pw#f\\nDETAIL:x@h')",
                "pg://u:pw#f')",
                "pg://u:pw#f\\nDETAIL:x@h')",
            ),
            (
                "pg://u:s3cret \\nDETAIL:x@h')",
                "pg://u:s3cret ')",
                "pg://u:s3cret \\nDETAIL:x@h')",
            ),
            (
                "https://example.com:8080 \\nDETAIL:connection refused')",
                "https://example.com:8080 ')",
                "https://example.com:8080 \\nDETAIL:connection refused')",
            ),
            (
                "a://u:p\\nDETAIL:x@h",
                "a://u:***",
                "a://u:***\\nDETAIL:x@h",
            ),
        ],
    )
    def test_userinfo_runs_before_detail_with_fail_closed_escaped_detail_boundary(
        self, text: str, want_full: str, want_userinfo_only: str
    ) -> None:
        # `uri_userinfo` runs before `pg_detail_lines` and treats any
        # authority-inline escaped `DETAIL:` marker (sharing `pg_detail_lines`'
        # full gutter grammar) as an unconditional fail-closed boundary, masking
        # the password span while leaving the marker intact for `pg_detail_lines`
        # to drop.
        full = scrub_log_text(text)
        assert full == want_full
        assert scrub_log_text(full) == full

        pair = scrub_log_text(text, ["uri_userinfo", "pg_detail_lines"])
        assert pair == want_full
        assert scrub_log_text(pair, ["uri_userinfo", "pg_detail_lines"]) == pair

        uinfo = scrub_log_text(text, URI_USER)
        assert uinfo == want_userinfo_only
        assert scrub_log_text(uinfo, URI_USER) == uinfo

    def test_pg_detail_lines_alone_leaves_userinfo_untouched(self) -> None:
        assert scrub_log_text("pg://u:p\\nDETAIL:x@h')", PG) == "pg://u:p')"
        assert scrub_log_text("a://u:p\\nDETAIL:x@h", PG) == "a://u:p"


class TestRulesParameter:
    def test_none_is_the_full_chain_the_default(self) -> None:
        text = "boom\nDETAIL: row value\nsee postgres://u:pw@h/db?password=x"
        assert scrub_log_text(text) == scrub_log_text(text, None)
        assert scrub_log_text(text, None) == "boom\n\nsee postgres://u:***@h/db?password=***"

    def test_empty_rules_is_the_identity_object(self) -> None:
        text = "DETAIL: row value\npostgres://u:pw@h?password=x"
        assert scrub_log_text(text, []) is text

    def test_a_tuple_is_as_good_as_a_list(self) -> None:
        assert scrub_log_text("postgres://u:pw@h", ("uri_userinfo",)) == (
            scrub_log_text("postgres://u:pw@h", ["uri_userinfo"])
        )

    def test_duplicates_dedupe(self) -> None:
        text = "postgres://u:pw@h"
        once = scrub_log_text(text, ["uri_userinfo"])
        assert scrub_log_text(text, ["uri_userinfo", "uri_userinfo"]) == once

    def test_caller_order_is_irrelevant_canonical_order_applies(self) -> None:
        text = "pg://u:p\\nDETAIL:x@h')"
        canonical = scrub_log_text(text, ["pg_detail_lines", "uri_userinfo"])
        assert scrub_log_text(text, ["uri_userinfo", "pg_detail_lines"]) == canonical

    def test_unknown_name_names_the_accepted_set(self) -> None:
        with pytest.raises(ValueError) as excinfo:
            scrub_log_text("x", ["pg_detail_lines", "uri_creds"])
        assert str(excinfo.value) == (
            "rules must be one of ('uri_userinfo', 'pg_detail_lines', "
            "'auth_headers', 'cookie_headers', 'oauth_tokens', 'jwt_tokens', "
            "'presigned_url_sigs', 'uri_query_creds', "
            "'uri_query_creds_extended', 'libpq_conninfo_creds', "
            "'secret_tokens', 'pem_key_truncated', "
            "'uri_userinfo_full', 'bare_bearer', 'uri_query_creds_bare', "
            "'auth_headers_extended', 'uri_userinfo_passwordless', "
            "'auth_headers_strict', 'bare_bearer_strict', 'api_key_headers'), "
            'not "uri_creds"'
        )

    def test_default_and_all_presets_match_the_exported_tuples(self) -> None:
        text = (
            "job failed\nDETAIL:  Key (k)=('v')\n"
            "dsn=postgres://u:pw@h/db?password=x with Bearer status-secret"
        )
        default = scrub_log_text(text, LOG_RULES_DEFAULT)
        assert scrub_log_text(text, "default") == default
        assert scrub_log_text(text, None) == default
        assert scrub_log_text(text, "all") == scrub_log_text(text, LOG_RULES_ALL)
        # The presets select exactly their membership: the opt-in lanes fire
        # under "all" and stay off under "default".
        assert scrub_log_text("Bearer status-secret", "all") == "Bearer ***"
        assert scrub_log_text("Bearer status-secret", "default") == (
            "Bearer status-secret"
        )

    def test_an_unknown_string_preset_is_a_value_error(self) -> None:
        with pytest.raises(ValueError) as excinfo:
            scrub_log_text("x", rules="nope")
        assert str(excinfo.value) == (
            'unknown log rule preset "nope"; expected \'default\', \'all\', '
            "or a sequence of rule names"
        )

    def test_a_lone_surrogate_in_a_string_preset_keeps_the_unicode_error(self) -> None:
        with pytest.raises(UnicodeEncodeError):
            scrub_log_text("x", rules="\ud800")

    @pytest.mark.parametrize(
        "rules",
        [
            123,
            {"uri_userinfo"},  # sets are not Sequences
            {"uri_userinfo": 1},  # neither are dicts
            ["uri_userinfo", 5],  # members must be str
            (x for x in ("uri_userinfo",)),  # generators are not Sequences
        ],
        ids=["int", "set", "dict", "non-str-member", "generator"],
    )
    def test_non_sequence_rules_raise_type_error(self, rules: object) -> None:
        with pytest.raises(TypeError):
            scrub_log_text("postgres://u:pw@h", rules)  # type: ignore[arg-type]

    def test_rules_accepts_keyword_form(self) -> None:
        assert scrub_log_text("postgres://u:pw@h", rules=["uri_userinfo"]) == (
            "postgres://u:***@h"
        )


class LyingHugeLen(collections.abc.Sequence):
    """A Sequence whose ``__len__`` reports 2**62. pyo3's
    ``Option<Vec<String>>`` extraction sized the Vec from ``__len__`` and
    died in ``Vec::with_capacity`` with an uncatchable
    ``pyo3_runtime.PanicException: capacity overflow`` (PanicException
    derives from BaseException, so ``except Exception`` never sees it).
    The bounded walk (``src/py/_borrow.rs``'s ``bounded_str_list``) never
    reads ``__len__``."""

    def __len__(self) -> int:
        return 2**62

    def __getitem__(self, i: int) -> str:
        if i >= 2:
            raise IndexError
        return ("uri_userinfo", "pg_detail_lines")[i]


class EndlessSequence(collections.abc.Sequence):
    """A Sequence that never runs out: the walk must abort at the cap, not
    loop forever (and never trust the lying-huge ``__len__``)."""

    def __len__(self) -> int:
        return 2**62

    def __getitem__(self, i: int) -> str:
        return "uri_userinfo"


class LyingLowLen(collections.abc.Sequence):
    """A Sequence whose ``__len__`` lies LOW (1) but yields two items: the
    walk iterates, it never reserves, so every item is taken."""

    def __len__(self) -> int:
        return 1

    def __getitem__(self, i: int) -> str:
        if i >= 2:
            raise IndexError
        return ("uri_userinfo", "pg_detail_lines")[i]


class MidIterationBoom(collections.abc.Sequence):
    def __len__(self) -> int:
        return 3

    def __getitem__(self, i: int) -> str:
        if i == 1:
            raise RuntimeError("boom mid-iteration")
        return "uri_userinfo"


class TestRulesExtractionBoundedWalk:
    """The ``rules=`` extraction's DoS cap and byte-preservation pins.
    The parameter extracts through a bounded manual walk
    (``src/py/_borrow.rs``'s ``bounded_str_list``, the twin of
    ``scrub_pii``'s in ``src/py/pii.rs``) instead of pyo3's
    ``Option<Vec<String>>``: same accepted surface, same refusal bytes,
    and a lying-``__len__`` sequence fails with a catchable ``ValueError``
    at the cap instead of an uncatchable PanicException."""

    def test_the_len_bomb_walks_and_never_panics(self) -> None:
        # Unbounded pyo3 Vec extraction panicked (uncatchable PanicException)
        # on this object; the bounded walk ignores __len__, takes the two
        # honest items, and the scrub succeeds. A PanicException derives
        # from BaseException, so returning normally pins the never-panics
        # contract; the catchable ValueError refusal path is pinned by the
        # endless and 100_001 rows below.
        assert (
            scrub_log_text("postgres://u:pw@h", rules=LyingHugeLen())
            == scrub_log_text("postgres://u:pw@h", ["uri_userinfo", "pg_detail_lines"])
        )

    def test_an_endless_sequence_refuses_at_the_cap(self) -> None:
        with pytest.raises(ValueError) as excinfo:
            scrub_log_text("postgres://u:pw@h", rules=EndlessSequence())
        assert "yielded too many items" in str(excinfo.value)

    def test_an_honest_100k_list_succeeds(self) -> None:
        text = "postgres://u:pw@h"
        expected = scrub_log_text(text, ["uri_userinfo"])
        assert scrub_log_text(text, ["uri_userinfo"] * 100_000) == expected

    def test_a_100001_item_list_refuses(self) -> None:
        with pytest.raises(ValueError) as excinfo:
            scrub_log_text("postgres://u:pw@h", rules=["uri_userinfo"] * 100_001)
        assert str(excinfo.value) == (
            "scrub_log_text() rules sequence yielded too many items: "
            "refusing an unbounded batch"
        )

    def test_a_len_that_lies_low_takes_every_item(self) -> None:
        # Both names apply (the scrubbed value proves pg_detail_lines ran
        # even though __len__ said 1): the walk never consulted it.
        assert (
            scrub_log_text("pg://u:p\\nDETAIL:x@h", rules=LyingLowLen())
            == scrub_log_text("pg://u:p\\nDETAIL:x@h", ["uri_userinfo", "pg_detail_lines"])
        )

    def test_a_string_preset_never_reaches_the_sequence_walk(self) -> None:
        # A bare str is the preset spelling now, so the sequence walk's own
        # "Can't extract `str` to `Vec`" refusal (the pre-preset contract) is
        # unreachable here: the presets resolve before the walk, and only an
        # unknown preset reaches the string branch's ValueError.
        assert scrub_log_text("postgres://u:pw@h", rules="default") == (
            scrub_log_text("postgres://u:pw@h")
        )
        with pytest.raises(ValueError, match="unknown log rule preset"):
            scrub_log_text("postgres://u:pw@h", rules="uri_userinfo")

    def test_a_non_sequence_keeps_pyo3s_refusal_bytes(self) -> None:
        with pytest.raises(TypeError) as excinfo:
            scrub_log_text("postgres://u:pw@h", rules={"uri_userinfo"})  # type: ignore[arg-type]
        assert str(excinfo.value) == "'set' object is not an instance of 'Sequence'"

    def test_bytes_are_refused_on_the_first_int_item(self) -> None:
        with pytest.raises(TypeError) as excinfo:
            scrub_log_text("postgres://u:pw@h", rules=b"uri_userinfo")  # type: ignore[arg-type]
        assert str(excinfo.value) == "'int' object is not an instance of 'str'"

    def test_a_mid_iteration_error_propagates_unchanged(self) -> None:
        with pytest.raises(RuntimeError, match="boom mid-iteration"):
            scrub_log_text("postgres://u:pw@h", rules=MidIterationBoom())  # type: ignore[arg-type]


class TestIdentityReturn:
    def test_clean_text_comes_back_as_the_same_object(self) -> None:
        text = "ordinary error text, no credentials, no DETAIL"
        assert scrub_log_text(text) is text

    def test_each_rule_alone_returns_identity_when_it_does_not_fire(self) -> None:
        for rules in (
            PG,
            URI_USER,
            URI_QUERY,
            ["uri_query_creds_extended"],
            LIBPQ,
            AUTH,
            COOKIE,
            OAUTH,
            JWT,
            PRESIGNED,
            ["secret_tokens"],
            ["pem_key_truncated"],
        ):
            text = "plain text\nmore of it"
            assert scrub_log_text(text, rules) is text, rules

    def test_a_rule_that_fires_on_an_already_masked_value_returns_a_new_object(self) -> None:
        # The `***` fixed points: the rule FIRES (the password/value class
        # accepts `***`) and the spliced output equals the input, but the
        # contract is identity exactly when NO rule fires — these return a
        # fresh, equal object.
        for text in ("a://u:***@h", "?password=***"):
            out = scrub_log_text(text)
            assert out == text
            assert out is not text, text

    def test_api_key_query_ownership_identity_rows(self) -> None:
        for text in (
            "?api_key=***",
            "?api_key=*** rejected",
            "?api_key=\u00a0*** trailing",
            '{"url":"https://x?api_key=***"}',
            r'{"msg":"{\"url\":\"https://x?api_key=***\",\"ok\":1}"}',
        ):
            for rules in (
                API_KEY,
                API_KEY + ["uri_query_creds_extended"],
                LOG_RULES_ALL,
            ):
                out = scrub_log_text(text, rules)
                assert out == text
                assert out is text, (text, rules)
        for text, rules in (
            ("?api_key=***", LOG_RULES_DEFAULT),
            ("?api_key=***", ["uri_query_creds_extended"]),
            ("?api_key=***", ["uri_query_creds_bare"]),
            ("?password=***", LOG_RULES_ALL),
            ("a://u:***@h", LOG_RULES_ALL),
        ):
            out = scrub_log_text(text, rules)
            assert out is not text, (text, rules)


class TestIdempotence:
    @pytest.mark.parametrize(
        "text",
        [
            "duplicate key\nDETAIL:  Key (id)=(9) exists.",
            "PostgresError('msg\\nDETAIL:  Key (id)=(9) exists.')",
            "postgresql://worker:S3cr3t@db/prod?password=fallback",
            "pg://u:p\\nDETAIL:x@h')",
            "a://u:***@h",
            "?password=***",
            "dict(password='secret')",
            "access_token=***, next=1",
            "?pwd=***;&x=1",
            "Authorization: Bearer~72035ff4e252",
            "?sig=AKIA~d46f248e6407&next=1",
            "password='AKIA~d46f248e6407'",
            "authorization=Bearer abc&next=1",
            "plain text",
        ],
        ids=[
            "detail-real",
            "detail-escaped",
            "dsn-both",
            "order-interaction",
            "fixed-point-userinfo",
            "fixed-point-param",
            "repr-closer",
            "mask-comma",
            "mask-semicolon",
            "preserved-bearer-token",
            "preserved-signature-token",
            "preserved-quoted-conninfo-token",
            "named-eq-frame",
            "clean",
        ],
    )
    def test_scrubbing_the_scrubbed_output_is_a_value_no_op(self, text: str) -> None:
        once = scrub_log_text(text)
        assert scrub_log_text(once) == once


class TestArgumentBoundary:
    def test_lone_surrogates_are_neutralized_not_refused(self) -> None:
        # A Python str may hold lone surrogates: the scrub is total over them
        # and returns valid UTF-8 with one U+FFFD per surrogate, at the same
        # character index (an adjacent high+low pair stays two characters).
        assert scrub_log_text("\ud800abc") == "\ufffdabc"
        assert scrub_log_text("a\ud800\udc00b") == "a\ufffd\ufffdb"
        assert scrub_log_text("\ud800abc", []) == "\ufffdabc"
        text = "\ud800abc"
        assert scrub_log_text(text) is not text

    def test_a_credential_around_a_surrogate_is_still_scrubbed(self) -> None:
        # The replacement is a printable character to the raw scan: it cannot
        # join a narrow class (here a host name), so the credential beside it
        # keeps its own clean span, and the userinfo run simply widens when a
        # class does accept it.
        assert scrub_log_text("u\ud800rl: https://w:S3cr3t@h/db") == (
            "u\ufffdrl: https://w:***@h/db"
        )
        assert scrub_log_text("https://u:p\ud800w@h/db") == "https://u:***@h/db"

    @pytest.mark.parametrize("not_str", [b"bytes", 5, None], ids=["bytes", "int", "none"])
    def test_non_str_text_raises_type_error(self, not_str: object) -> None:
        with pytest.raises(TypeError):
            scrub_log_text(not_str)  # type: ignore[arg-type]


_ANY_TEXT = st.text(
    alphabet=st.characters(max_codepoint=0x10FFFF, exclude_categories=("Cs",)),
    max_size=64,
)


def _is_canonical_port_field_boundary(payload: str) -> bool:
    """Whether `payload` opens with the documented post-colon port boundary.

    The template `a://u:{payload}@h` already satisfies the documented host
    prefix rules. After the first `:`, a canonical port `1..65535` with no
    leading zero followed immediately by `&`, `;`, or `,` and a
    `[A-Za-z_][A-Za-z0-9_.-]*=` key ends a bare origin there.
    """
    match = re.match(
        r"([1-9][0-9]*)[&;,][A-Za-z_][A-Za-z0-9_.-]*=", payload
    )
    return match is not None and 1 <= int(match.group(1)) <= 65535


def _legal_credential_payload(s: str) -> str:
    """A char run the USERINFO password class accepts: no Python whitespace
    (``str.isspace`` is exactly ``re.``'s ``\\s`` set — pinned by
    ``TestCredentialPayloadEquivalence`` below and exhaustively by
    ``test_space_table_exhaustive`` in test_scrub_log_text_parity.py),
    no authority hard terminators (``/``, ``?``, ``#`` and the unencoded
    framing characters ``"``, ``<``, ``>``, ``{``, ``}``, ``[``, ``]``;
    ``@`` and every RFC 3986 sub-delimiter ARE legal inside a password since
    userinfo splits at the last ``@`` in the authority and the log delimiters
    end an authority only before its first ``:``), and no backslash (a
    payload carrying ``\\n``-shaped text belongs to the escaped-DETAIL
    interaction: the fail-closed deletion eats it, pinned by the escaped-DETAIL
    properties, excluded here so the template properties below pin the VALUE
    classes in isolation)."""
    return "".join(
        ch for ch in s if not ch.isspace() and ch not in '/?#"<>{}[]\\'
    )


def _legal_conninfo_value(s: str) -> str:
    """A char run the conninfo value's UNQUOTED token class accepts: no
    Python whitespace, no ``&`` (the class stops there — ``@`` rides along),
    and no backslash (the escaped-DETAIL interaction, as above). Quotes ride
    the token leg except at position zero; the property below strips a
    leading quote run so it exercises that leg in isolation, while retaining
    mid-token and trailing quotes of both kinds."""
    return "".join(ch for ch in s if not ch.isspace() and ch not in "&\\")


class TestCredentialPayloadEquivalence:
    def test_isspace_is_exactly_re_s_over_the_edge_alphabet(self) -> None:
        """Pin the helper's core claim without re-paying the 1.1M-char
        exhaustive loop (that lives in the parity file): over ASCII
        whitespace, the U+001C..U+001F seam, NBSP/U+2028/ZWSP, and the
        credential delimiters, ``ch.isspace()`` agrees with ``re \\s`` and
        the helpers keep a char exactly when the class they model would
        accept it (userinfo password: ``[^\\s/?#\"<>{}\\[\\]]``; conninfo
        token: ``[^\\s&]``)."""
        pat = re.compile(r"\s")
        edge = [
            chr(cp)
            for cp in list(range(0x00, 0x30))
            + [0x7F, 0xA0, 0x1C, 0x1D, 0x1E, 0x1F, 0x2028, 0x2029, 0x200B, 0x3000, 0x093E, 0x24B6]
        ]
        edge += [
            "&",
            "@",
            "a",
            ":",
            "/",
            "?",
            "#",
            "=",
            "*",
            "p",
            "\\",
            "'",
            '"',
            ";",
            ",",
            "(",
            ")",
            "<",
            ">",
            "{",
            "}",
            "[",
            "]",
        ]
        for ch in edge:
            assert ch.isspace() == (pat.match(ch) is not None), repr(ch)
            assert (ch in _legal_credential_payload(ch)) == (
                not ch.isspace() and ch not in '/?#"<>{}[]\\'
            ), repr(ch)
            assert (ch in _legal_conninfo_value(ch)) == (
                not ch.isspace() and ch not in "&\\"
            ), repr(ch)

    @given(_ANY_TEXT)
    @settings(max_examples=200)
    def test_helpers_match_re_classes_char_by_char(self, text: str) -> None:
        pat = re.compile(r"\s")
        for ch in text:
            assert (ch in _legal_credential_payload(ch)) == (
                pat.match(ch) is None and ch not in '/?#"<>{}[]\\'
            ), repr(ch)
            assert (ch in _legal_conninfo_value(ch)) == (
                pat.match(ch) is None and ch not in "&\\"
            ), repr(ch)


@st.composite
def _opt_in_fixed_point_texts(draw: st.DrawFn) -> str:
    """Mix planted credential templates for every opt-in lane with arbitrary
    surrounding text so fixed-point checks reliably exercise acting inputs
    rather than no-op Unicode strings."""
    kind = draw(
        st.sampled_from(
            [
                "bare_query",
                "auth_extended",
                "userinfo",
                "bare_bearer",
                "truncated_pem",
                "combined",
                "arbitrary",
            ]
        )
    )
    if kind == "arbitrary":
        return draw(_ANY_TEXT)

    prefix = draw(st.sampled_from(["", "msg=", "req ", '{"m": "', "\n"]))
    suffix = draw(st.sampled_from(["", " status=200", '"}', "\nNext: ok", " &x=1"]))

    def draw_bare_query() -> str:
        key = draw(st.sampled_from(["key", "token", "secret", "password", "api_key", "pwd"]))
        val = draw(
            st.sampled_from(
                [
                    "s3cret",
                    "'a b'c",
                    '"quoted"',
                    "a/b&:pw@h",
                    "***",
                ]
            )
        )
        extra = draw(st.sampled_from(["", "&token=t2", "&password='x y'z", " host=db password=p2"]))
        return f"{key}={val}{extra}"

    def draw_auth_extended() -> str:
        return draw(
            st.sampled_from(
                [
                    "Authorization: Bearer abcdef123456",
                    "Proxy-Authorization: Basic dXNlcjpwYXNz",
                    'Authorization: Digest username="Mufasa", realm="x", response="abc"',
                    'Authorization: Digest realm="x", username=, response="deadbeef"',
                    "Authorization: Digest realm=\u00a0secret123456",
                    "Authorization: abcdefghijklmnop1234",
                    "Authorization: Bearer Bearer ab1234",
                    r'{"msg": "curl -H \"Authorization: Bearer abcdef\" https://api.example.com/v1"}',
                ]
            )
        )

    def draw_userinfo() -> str:
        return draw(
            st.sampled_from(
                [
                    "https://token@host/api",
                    "postgres://worker@db.internal:5432/prod",
                    "postgres://u:pw@db.internal/prod",
                    "https://token@h postgres://u:pw@db",
                    "x://u:p&pwd='a'/b&x@h",
                    "pg://token@h\\nDETAIL:x@h')",
                ]
            )
        )

    def draw_bare_bearer() -> str:
        return draw(
            st.sampled_from(
                [
                    "Bearer status-secret",
                    "Bearer ab1234",
                    '\\"Bearer dG9rZW4=\\"',
                    "Authorization: Bearer short Bearer ab1234",
                ]
            )
        )

    def draw_truncated_pem() -> str:
        return draw(
            st.sampled_from(
                [
                    "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA",
                    "-----BEGIN PRIVATE KEY-----\nMIIB",
                ]
            )
        )

    if kind == "bare_query":
        lead = draw(st.sampled_from(["", "?", "&", prefix]))
        return f"{lead}{draw_bare_query()}{suffix}"
    if kind == "auth_extended":
        return f"{prefix}{draw_auth_extended()}{suffix}"
    if kind == "userinfo":
        return f"{prefix}{draw_userinfo()}{suffix}"
    if kind == "bare_bearer":
        return f"{prefix}{draw_bare_bearer()}{suffix}"
    if kind == "truncated_pem":
        return f"{prefix}{draw_truncated_pem()}{suffix}"

    # Combined: assemble multiple opt-in credential shapes in one payload.
    parts = [
        draw_bare_query(),
        draw_auth_extended(),
        draw_userinfo(),
        draw_bare_bearer(),
    ]
    if draw(st.booleans()):
        parts.append(draw_truncated_pem())
    return "\n".join(parts) + suffix


class TestHypothesisInvariants:
    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_one_call_is_a_value_fixed_point(self, text: str) -> None:
        # The call absorbs its own rounds: a second public call never finds
        # one more redaction (the old contract was "convergent, reapply").
        once = scrub_log_text(text)
        assert scrub_log_text(once) == once

    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_the_userinfo_fast_path_lane_is_a_one_call_fixed_point(
        self, text: str
    ) -> None:
        # The userinfo fast path (password mode, full mode, or both together)
        # skips the confirming round on the premise that its mask re-matches
        # only itself. This asserts the premise through the public entry point,
        # so a mask change that makes any fast-path selection need another
        # round fails rather than returning an intermediate redaction.
        for rules in (URI_USER, URI_USER_FULL, ["uri_userinfo", "uri_userinfo_full"]):
            once = scrub_log_text(text, rules)
            assert scrub_log_text(once, rules) == once, rules

    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_the_extended_rule_reaches_its_fixed_point_in_one_call(self, text: str) -> None:
        # The extended lane's own spelling: the identity return is the
        # ORIGINAL object and never lies (a borrowed object is
        # byte-identical), the converse does NOT hold — a fired `***`
        # replacement can be value-equal and still return a fresh object
        # (pinned literally below) — and one call is already the fixed point
        # (the lane's `***` splice re-matches its own value class).
        once = scrub_log_text(text, ["uri_query_creds_extended"])
        assert scrub_log_text(once, ["uri_query_creds_extended"]) == once
        if once == text and "***" not in text:
            # With no mask already present, a value-equal result cannot be a
            # fired replacement, so the no-fire path must preserve identity.
            assert once is text

    @example(text="key='a b'c&token=tok123")
    @example(text='Authorization: Digest realm="x", username=, response="deadbeef"')
    @example(text="Authorization: Bearer Bearer ab1234")
    @example(text="https://token@h postgres://u:pw@db")
    @example(text="Bearer status-secret")
    @example(text="-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA")
    @example(
        text=(
            "key=s3cret&token=t1\n"
            "Authorization: abcdefghijklmnop1234\n"
            "https://token@host\n"
            "Bearer status-secret"
        )
    )
    @given(_opt_in_fixed_point_texts())
    @settings(max_examples=300)
    def test_the_opt_in_rules_are_one_call_fixed_points(self, text: str) -> None:
        # Every opt-in rule and fused opt-in combination reaches its value
        # fixed point in one public call, so a caller never reapplies the
        # scrub and never sees an intermediate redaction.
        for rules in (
            ["uri_query_creds_bare"],
            ["auth_headers_extended"],
            ["auth_headers", "bare_bearer", "auth_headers_extended"],
            ["uri_userinfo_passwordless"],
            ["uri_userinfo", "uri_userinfo_passwordless"],
            ["uri_userinfo_full"],
            ["bare_bearer"],
            ["pem_key_truncated"],
            ["uri_query_creds_bare", "libpq_conninfo_creds"],
            LOG_RULES_ALL,
        ):
            once = scrub_log_text(text, rules)
            assert scrub_log_text(once, rules) == once, rules

    @given(
        name=st.sampled_from(EXTENDED_RULE_NAMES),
        anchor=st.sampled_from(("?", "&")),
        canary=st.text(
            alphabet="abcdefghijklmnopqrstuvwxyz0123456789", min_size=8, max_size=16
        ),
        tail=st.sampled_from(("", "&x=1", "&next=1", " end")),
    )
    @settings(max_examples=150, deadline=None, derandomize=True)
    def test_the_extended_rule_masks_planted_query_canaries_and_stays_fixed(
        self, name: str, anchor: str, canary: str, tail: str
    ) -> None:
        text = f"page=0{anchor}{name}={canary}{tail}"
        out = scrub_log_text(text, ["uri_query_creds_extended"])
        assert out == f"page=0{anchor}{name}=***{tail}", (text, out)
        assert scrub_log_text(out, ["uri_query_creds_extended"]) == out, (text, out)
        assert_one_round_stable(text, "uri_query_creds_extended", expected=out)

    @given(_ANY_TEXT)
    @settings(max_examples=200)
    def test_an_extended_key_value_never_survives_the_default_chain(self, text: str) -> None:
        # Redaction completeness: an alnum payload planted behind each
        # extended key shape never survives the full chain. The mask may keep
        # only the canonical trailing punctuation it is a fixed point on (a
        # repr closer, a comma or a semicolon), so the residue between the
        # mask and the next field is examined for payload bytes rather than
        # compared whole.
        payload = _legal_conninfo_value(text).lstrip("'\"")
        if not payload:
            return
        for name in EXTENDED_RULE_NAMES:
            out = scrub_log_text(f"?{name}={payload}&x=1")
            prefix = f"?{name}=***"
            assert out.startswith(prefix), (name, payload, out)
            residue = out.removeprefix(prefix)
            assert residue.endswith("&x=1"), (name, payload, out)
            assert all(ch in ",;)]}" for ch in residue.removesuffix("&x=1")), (
                name,
                payload,
                out,
            )
            assert scrub_log_text(out) == out, (name, payload)

    def test_the_param_mask_unblocks_a_userinfo_match_in_the_same_call(self) -> None:
        """Cross-rule multi-pass interaction absorbed by one call: the
        first-pass param value eats the ``/`` that was capping the userinfo
        password run (``p&pwd=a`` stops at the ``/``), so a later internal
        pass's password run reaches the ``@`` and the userinfo rule fires. The
        public value is the fixed point."""
        text = "x://u:p&pwd=a/b&x@h"
        once = scrub_log_text(text)
        assert once == "x://u:***@h"
        assert scrub_log_text(once) == once

    def test_a_two_value_changing_round_corner_converges_in_one_call(self) -> None:
        # The quoted conninfo value masks its glued tail, deleting the `/`
        # that capped the userinfo password run; the userinfo rule then fires
        # on the next round. Two value-changing rounds before the fixed point,
        # pinned so a future one-round "optimization" cannot ship a partial
        # redaction.
        text = "x://u:p&pwd='a'/b&x@h"
        once = scrub_log_text(text)
        assert once == "x://u:***@h"
        assert scrub_log_text(once) == once

    def test_a_single_rule_other_than_userinfo_still_converges_in_one_call(self) -> None:
        # No blanket single-rule fast path: conninfo masks its glued quote
        # suffix in one round, but the lane stays on the bounded loop.
        text = "?pwd='a b'c&x=1"
        assert scrub_log_text(text, URI_QUERY) == "?pwd=***&x=1"
        assert_one_round_stable(text, "uri_query_creds", expected="?pwd=***&x=1")

    def test_the_fired_equal_fixed_point_is_not_the_identity_object(self) -> None:
        # Clean input is the identity object; a fired splice that happens to
        # be value-equal (``***`` re-matching itself) returns a fresh, equal
        # string. The two cases are distinct, and both are stable in one
        # call.
        clean = "job 42 finished in 1.2s"
        assert scrub_log_text(clean) is clean
        fired = "?pwd=***"
        masked = scrub_log_text(fired, URI_QUERY)
        assert masked == fired
        assert masked is not fired
        assert scrub_log_text(masked, URI_QUERY) == masked

    @pytest.mark.parametrize("rules", [None, LOG_RULES_ALL, *[[n] for n in LOG_RULES_ALL]])
    def test_the_stable_masked_value_is_a_fixed_point_under_every_lane(
        self, rules: list[str] | None
    ) -> None:
        # The cap's fail-closed value is itself stable, so a caller that
        # re-scrubs it never sees it change (and every lane agrees).
        assert scrub_log_text("***", rules) == "***"

    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_the_userinfo_mask_always_claims_the_whole_password(self, text: str) -> None:
        # The exact masked shape, not a substring check: `_legal_credential_payload`
        # excludes backslashes so the template exercises the userinfo value class
        # in isolation (fixed scheme/username/separator, `@` right after the
        # payload), so the output is exactly the masked template whatever the
        # payload (a short payload like `a` or `*` would trivially "survive" a
        # substring check inside the scaffold or the `***` itself).
        #
        # One payload class is deliberately NOT masked: a canonical port followed
        # immediately by `&`/`;`/`,` and a `key=` is lexically a bare origin with
        # a glued log field, so the userinfo rule leaves the whole template
        # untouched. That class asserts the exact boundary outcome instead of
        # being silently filtered; percent-encoding the delimiter restores the
        # password reading and is covered by the named unit cases above.
        payload = _legal_credential_payload(text)
        template = f"a://u:{payload}@h"
        if not payload or _is_canonical_port_field_boundary(payload):
            assert scrub_log_text(template, URI_USER) == template
        else:
            assert scrub_log_text(template, URI_USER) == "a://u:***@h"

    @given(
        text=_ANY_TEXT,
        sep=st.sampled_from(["\\n", "\\r\\n", "\\r\\r\\n"]),
        gutter=st.sampled_from(["", "  ", "\t", "| ", "+ ", "    +   | ", "\t| ", "||+"]),
        detail_tail=st.sampled_from(["x@h", "no-at", "  Key (email)=(a@b)", "secret-row"]),
    )
    @settings(max_examples=300)
    def test_the_userinfo_escaped_detail_boundary_always_masks_and_drops_detail(
        self, text: str, sep: str, gutter: str, detail_tail: str
    ) -> None:
        # Combined userinfo + escaped-DETAIL: with any legal password payload
        # before any accepted escaped-DETAIL spelling (plain, CRLF, double-\r,
        # guttered) and any DETAIL tail (with or without `@`), `uri_userinfo`
        # masks the password unconditionally before `pg_detail_lines` drops the
        # DETAIL tail, leaving `"a://u:***')"`.
        payload = _legal_credential_payload(text)
        if payload:
            assert (
                scrub_log_text(f"a://u:{payload}{sep}{gutter}DETAIL:{detail_tail}')")
                == "a://u:***')"
            )
        else:
            # Empty password before `\n`/`\r\n`: nothing to mask; DETAIL still
            # drops. Under `\r\r\n`, the leading `\r` precedes `\r\nDETAIL:` and
            # masks to `***`.
            want = "a://u:***')" if sep == "\\r\\r\\n" else "a://u:')"
            assert scrub_log_text(f"a://u:{sep}{gutter}DETAIL:{detail_tail}')") == want

    @example(text='a"b')
    @example(text="a'b")
    @example(text='0""')
    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_the_param_mask_always_claims_the_whole_value(self, text: str) -> None:
        # Same reasoning: the template carries no `@` at all, so the
        # userinfo pass can never fire inside it, and the conninfo value's
        # token leg — whatever an escaped-DETAIL deletion leaves of it,
        # though the payload class excludes backslashes so none fires
        # here — is always masked whole (the quoted leg's shapes are
        # pinned literally in TestLibpqConninfoCreds and by the property
        # checks).
        payload = _legal_conninfo_value(text).lstrip("'\"")
        if payload:
            assert scrub_log_text(f"?password={payload}&x=1") == "?password=***&x=1"
        else:
            assert scrub_log_text("?password=&x=1") == "?password=&x=1"  # empty: no mask

    @given(_ANY_TEXT)
    @settings(max_examples=300)
    def test_a_detail_line_never_survives(self, text: str) -> None:
        payload = text.replace("\n", "")
        if not payload:
            return
        # The whole DETAIL line (prefix spaces through end of line) goes,
        # leaving exactly the surrounding lines and the blank line behind.
        assert scrub_log_text(f"x\nDETAIL:{payload}\ny") == "x\n\ny"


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

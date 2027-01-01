"""The opt-in ``auth_headers_extended`` lane in log text.

Pinned by observable output: ``Authorization`` and ``Proxy-Authorization``
values masked under the published scheme table and the structural RFC 9110
§11.4 value grammar across parameter lists, single tokens, quoted frames,
opaque ``token68`` runs, and unknown-scheme proofs, with hyphen-prefixed
header names rejected and already-masked values left alone.

Documented literal by literal:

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
"""

from __future__ import annotations

import pytest

from scrub_support import (
    AUTH,
    AUTH_EXTENDED,
    AUTH_STRICT,
    AWS_TOKEN,
)
from tors import (
    AUTH_HEADER_SCHEMES,
    LOG_RULES_ALL,
    LOG_RULES_DEFAULT,
    scrub_log_text,
)


class TestAuthHeadersExtended:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: Bearer abcdef123456",
                "Authorization: Bearer ***",
            ),
            (
                "Proxy-Authorization: Basic dXNlcjpwYXNz",
                "Proxy-Authorization: Basic ***",
            ),
            (
                "Authorization: SCRAM-SHA-256 abcdef123456",
                "Authorization: SCRAM-SHA-256 ***",
            ),
            (
                "pRoXy-aUtHoRiZaTiOn: sCrAm-ShA-256 abcdef123456",
                "pRoXy-aUtHoRiZaTiOn: sCrAm-ShA-256 ***",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 "
                "Credential=AKIA/20130524/us-east-1/s3/aws4_request, "
                "SignedHeaders=host;range, Signature=abc",
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                'Authorization: Digest username="Mufasa", realm="x", response="abc"',
                "Authorization: Digest ***",
            ),
            # The `#auth-param` guard: `abc==` is one token68 value, not a
            # parameter list; `:` is a bare-token byte; and a value that ends
            # on a byte the param value class stops at (`dXNlcjpwYXNz=` before
            # a repr closer) still masks through the single-token branch.
            ("Authorization: Basic abc==", "Authorization: Basic ***"),
            (
                "Authorization: Basic dXNlcjpwYXNz=)",
                "Authorization: Basic ***)",
            ),
            ("Authorization: ApiKey acct:secret123", "Authorization: ApiKey ***"),
            # The scheme-less opaque branch, and a bare value stopped before a
            # trailing log field.
            ("Authorization: abcdefghijklmnop1234", "Authorization: ***"),
            (
                "Authorization: Bearer abcdef123456 status=200",
                "Authorization: Bearer *** status=200",
            ),
            # All four value frames.
            (
                '"Authorization": "Bearer abcdef123456"',
                '"Authorization": "Bearer ***"',
            ),
            (
                "'Authorization': 'Bearer abcdef123456'",
                "'Authorization': 'Bearer ***'",
            ),
            (
                r'\"Authorization\": \"Bearer abcdef123456\"',
                r'\"Authorization\": \"Bearer ***\"',
            ),
            (
                "curl -H 'Authorization: Bearer abcdef'",
                "curl -H 'Authorization: Bearer ***'",
            ),
            (
                r'{"msg": "curl -H \"Authorization: Bearer abcdef\" '
                r'https://api.example.com/v1", "status": 401}',
                r'{"msg": "curl -H \"Authorization: Bearer ***\" '
                r'https://api.example.com/v1", "status": 401}',
            ),
            (
                r'{"msg": "curl -H \'Authorization: Bearer abcdef\' https://api.example.com/v1"}',
                r'{"msg": "curl -H \'Authorization: Bearer ***\' https://api.example.com/v1"}',
            ),
            (
                r'\\"Authorization: Bearer abcdef" trailing',
                r'\\"Authorization: Bearer ***" trailing',
            ),
            ("Authorization=Bearer abcdef", "Authorization=Bearer ***"),
        ],
    )
    def test_the_structural_value_grammar_masks(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH_EXTENDED) == expected

    @pytest.mark.parametrize("landing", [")", ":"], ids=["closer", "colon"])
    @pytest.mark.parametrize("separator", [" ", r"\t"], ids=["raw", "literal"])
    def test_structural_landing_guards_nested_scheme_in_single_token_lane(
        self, landing: str, separator: str
    ) -> None:
        text = f"Authorization: Bearer abcdef123456{landing}{separator}Bearer SECRETMARK42"

        out = scrub_log_text(text, AUTH_EXTENDED)

        assert out == "Authorization: Bearer ***"
        assert "SECRETMARK42" not in out
        assert scrub_log_text(out, AUTH_EXTENDED) == out

    @pytest.mark.parametrize(
        "tail",
        [" :: 600", " :: 1000", " :: 401 : ) )SECRETMARK42"],
        ids=["above-range", "extra-digit", "structural-suffix"],
    )
    def test_single_token_lane_keeps_malformed_status_text_as_trailing_prose(
        self, tail: str
    ) -> None:
        text = f"Authorization: Bearer super_secret_token_987654321{tail}"
        expected = f"Authorization: Bearer ***{tail}"

        out = scrub_log_text(text, AUTH_EXTENDED)

        assert out == expected
        assert scrub_log_text(out, AUTH_EXTENDED) == out

    def test_single_token_lane_preserves_correlation_tail_in_quoted_frames(self) -> None:
        for text in (
            '{"Authorization": "Bearer~2cfeea2142b1 :: 401"}',
            "curl -H 'Authorization: Bearer~2cfeea2142b1 :: 401' https://x",
        ):
            assert scrub_log_text(text, AUTH_EXTENDED) is text

    def test_escaped_wrapper_quote_preserves_trailing_record_across_presets(
        self,
    ) -> None:
        text = (
            r'{"msg": "curl -H \"Authorization: Bearer abcdef\" '
            r'https://api.example.com/v1", "status": 401}'
        )
        expected = (
            r'{"msg": "curl -H \"Authorization: Bearer ***\" '
            r'https://api.example.com/v1", "status": 401}'
        )
        assert scrub_log_text(text) == expected
        assert scrub_log_text(text, LOG_RULES_ALL) == expected

    @pytest.mark.parametrize(
        "token",
        [
            "a123456789012345",
            "abcdefgh_ijklmnop",
            "aBcDeFgHiJkLmNoP",
            "abcd-efghijklmno",
        ],
        ids=["minimum-length", "punctuation", "mixed-case", "hyphen"],
    )
    def test_opaque_credential_tells_mask(self, token: str) -> None:
        text = f"Authorization: {token}"
        assert scrub_log_text(text, AUTH_EXTENDED) == "Authorization: ***"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: abcdefghijklmnop1234, status=200",
                "Authorization: ***, status=200",
            ),
            (
                r"Authorization: abcdefghijklmnop1234\nHost: example",
                r"Authorization: ***\nHost: example",
            ),
        ],
    )
    def test_an_opaque_bare_token_stops_at_a_clean_boundary(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH_EXTENDED) == expected

    def test_an_ambiguous_opaque_shaped_scheme_fails_closed_whole(self) -> None:
        for text in (
            "Authorization: AbcdefGhijKlmnop status=200",
            "Authorization: AbCdEfGhIjKlMnOp status=200",
            "Authorization: F47AC10B-58CC-4372-A567-0E02B2C3D479 status=200",
            "Authorization: CustomSchemeSignature token=secret",
            "Authorization: SharedAccessSignature sr=ns&sig=SECRET",
            "Authorization: X-Custom-Auth-v2 tok123",
            "Authorization: CustomAuthSchemeV2 token=secret",
            "Authorization: AKIAIOSFODNN7EXAMPLE status=200",
            "Authorization: abcdefghijklmnop1234 status=200",
            "Authorization: TOKEN_ABC_12345678 status=200",
            "Authorization: opaque_tok_with_digit_123456 tok123",
            "Authorization: TOKEN_ABC_12345678 tok123",
            '"Authorization": "abcdefghijklmnop1234 status=200"',
            r'body="{\"Authorization\": \"tok1234567890123 "',
        ):
            expected = (
                'body="{\\"Authorization\\": \\"***'
                if text.startswith("body=")
                else (
                    '"Authorization": "***"'
                    if text.startswith('"')
                    else "Authorization: ***"
                )
            )
            for rules in (AUTH, AUTH_EXTENDED, LOG_RULES_DEFAULT):
                out = scrub_log_text(text, rules)
                assert out == expected, (text, rules)
                assert "AbcdefGhijKlmnop" not in out, (text, rules)
                assert "AbCdEfGhIjKlMnOp" not in out, (text, rules)
                assert "F47AC10B" not in out, (text, rules)
                assert "CustomSchemeSignature" not in out, (text, rules)
                assert "SharedAccessSignature" not in out, (text, rules)
                assert "X-Custom-Auth-v2" not in out, (text, rules)
                assert "CustomAuthSchemeV2" not in out, (text, rules)
                assert "AKIAIOSFODNN7EXAMPLE" not in out, (text, rules)
                assert "abcdefghijklmnop1234" not in out, (text, rules)
                assert "TOKEN_ABC_12345678" not in out, (text, rules)
                assert "opaque_tok_with_digit_123456" not in out, (text, rules)
                assert "SECRET" not in out, (text, rules)
                assert scrub_log_text(out, rules) == out, (text, rules)
        for text, expected in (
            (
                "Authorization: CustomSchemeSignature token=secret status=200",
                "Authorization: *** status=200",
            ),
            (
                "Authorization: CustomSchemeSignature tok123 :: 401",
                "Authorization: *** :: 401",
            ),
            (
                "Authorization: AbcdefGhijKlmnop ***",
                "Authorization: *** ***",
            ),
            (
                "Authorization: AbcdefGhijKlmnop Bearer~2cfeea2142b1",
                "Authorization: *** Bearer~2cfeea2142b1",
            ),
            (
                "?authorization=AbcdefGhijKlmnop status=200&next=1",
                "?authorization=***&next=1",
            ),
            (
                "Authorization=AbcdefGhijKlmnop status=200&next=1",
                "Authorization=***&next=1",
            ),
            (
                '{"Authorization": "AbcdefGhijKlmnop status=200"}',
                '{"Authorization": "***"}',
            ),
            (
                '{"authorization": ["AbcdefGhijKlmnop status=200"]}',
                '{"authorization": ["***"]}',
            ),
        ):
            for rules in (AUTH, AUTH_EXTENDED, LOG_RULES_DEFAULT):
                out = scrub_log_text(text, rules)
                assert out == expected, (text, rules)
                assert scrub_log_text(out, rules) == out, (text, rules)
        assert (
            scrub_log_text("Authorization: AbcdefGhijKlmnop :: 401", AUTH_EXTENDED)
            == "Authorization: *** :: 401"
        )
        assert (
            scrub_log_text("Authorization: AbcdefGhijKlmnop :: 401", AUTH)
            == "Authorization: AbcdefGhijKlmnop :: 401"
        )
        for (text, expected) in (
            ("Authorization: AWS4-HMAC-SHA256 tok123", "Authorization: AWS4-HMAC-SHA256 ***"),
            (
                "Authorization: aws4-hmac-sha256 Credential=a, Signature=b",
                "Authorization: aws4-hmac-sha256 ***",
            ),
            ("Authorization: OAuth2 tok123", "Authorization: OAuth2 ***"),
            ("Authorization: oauth2 tok123", "Authorization: oauth2 ***"),
            ("Authorization: X-Auth2 tok123", "Authorization: X-Auth2 ***"),
            ("Authorization: x-auth2 tok123", "Authorization: x-auth2 ***"),
        ):
            for rules in (AUTH, AUTH_EXTENDED, LOG_RULES_DEFAULT):
                assert scrub_log_text(text, rules) == expected, (text, rules)

    @pytest.mark.parametrize(
        "scheme", ["custom_scheme", "custom.scheme", "custom+scheme", "custom~scheme"]
    )
    def test_unambiguous_punctuation_scheme_keeps_scheme(self, scheme: str) -> None:
        text = f"Authorization: {scheme} tok123"
        expected = f"Authorization: {scheme} ***"
        for rules in (AUTH, AUTH_EXTENDED, LOG_RULES_DEFAULT):
            out = scrub_log_text(text, rules)
            assert out == expected, (scheme, rules)
            assert scrub_log_text(out, rules) == out, (scheme, rules)

    def test_opaque_punctuation_candidate_fails_closed_whole(self) -> None:
        for text in (
            "Authorization: opaque_tok_with_digit_123456 tok123",
            "Authorization: TOKEN_ABC_12345678 tok123",
        ):
            for rules in (AUTH, AUTH_EXTENDED, LOG_RULES_DEFAULT):
                out = scrub_log_text(text, rules)
                assert out == "Authorization: ***", (text, rules)
                assert scrub_log_text(out, rules) == out, (text, rules)
        for text, expected in (
            (
                '{"authorization": ["custom_scheme tok123", "custom.scheme tok456"]}',
                '{"authorization": ["custom_scheme ***", "custom.scheme ***"]}',
            ),
            (
                "?authorization=custom+scheme tok123&next=1",
                "?authorization=custom+scheme ***&next=1",
            ),
            (
                '{"authorization": ["opaque_tok_with_digit_123456 tok123"]}',
                '{"authorization": ["***"]}',
            ),
        ):
            for rules in (AUTH, AUTH_EXTENDED, LOG_RULES_DEFAULT):
                out = scrub_log_text(text, rules)
                assert out == expected, (text, rules)
                assert scrub_log_text(out, rules) == out, (text, rules)

    @pytest.mark.parametrize("scheme", AUTH_HEADER_SCHEMES)
    def test_every_known_table_scheme_masks(self, scheme: str) -> None:
        text = f"Authorization: {scheme} credential123"
        expected = f"Authorization: {scheme} ***"
        assert scrub_log_text(text, AUTH_EXTENDED) == expected

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                "Authorization: Hawk mac=SECRETMARKER123",
                "Authorization: Hawk ***",
            ),
            (
                'Authorization: Hawk mac="SECRETMARKER123"',
                "Authorization: Hawk ***",
            ),
            (
                'Authorization: Hawk id="abc",mac="SECRETMARKER123"',
                "Authorization: Hawk ***",
            ),
            (
                "Authorization: Hawk id=abc, mac=SECRETMARKER123",
                "Authorization: Hawk ***",
            ),
            (
                'Authorization: Hawk id="abc",mac="SECRET" status=500',
                "Authorization: Hawk *** status=500",
            ),
            (
                'Authorization: Hawk id="unclosed,mac="SECRET',
                "Authorization: Hawk ***",
            ),
            (
                'Authorization=Hawk id="a&b",mac="SECRET"&next=1',
                "Authorization=Hawk ***&next=1",
            ),
            ("Authorization: Hawk id=, mac=SECRETMARKER123", "Authorization: Hawk ***"),
            ("Authorization: Hawk status=500", "Authorization: Hawk ***"),
        ],
        ids=[
            "single-param",
            "quoted-single",
            "quoted-chain",
            "unquoted-chain",
            "trailing-field",
            "quote-desynced",
            "bare-eq-query",
            "malformed-param",
            "status-field",
        ],
    )
    def test_the_hawk_scheme_masks_the_structural_grammar_in_every_auth_lane(
        self, text: str, expected: str
    ) -> None:
        for rules in (
            AUTH_EXTENDED,
            AUTH_STRICT,
            AUTH_STRICT + AUTH_EXTENDED,
            LOG_RULES_ALL,
        ):
            assert scrub_log_text(text, rules) == expected, (text, rules)

    @pytest.mark.parametrize("scheme", ["Hawk", "hawk", "HAWK", "hAwK"])
    def test_the_hawk_scheme_masks_case_insensitively_in_every_auth_lane(
        self, scheme: str
    ) -> None:
        text = f"Authorization: {scheme} mac=SECRETMARKER123"
        expected = f"Authorization: {scheme} ***"
        for rules in (
            AUTH,
            AUTH_EXTENDED,
            AUTH_STRICT,
            AUTH_STRICT + AUTH_EXTENDED,
            LOG_RULES_DEFAULT,
            LOG_RULES_ALL,
        ):
            assert scrub_log_text(text, rules) == expected, rules

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            (
                'Authorization: Digest username="unterminated, status=200\nNext: ok',
                "Authorization: Digest ***\nNext: ok",
            ),
            (
                "\"Authorization\": \"Bearer abcdef\\\nNext: ok",
                '"Authorization": "Bearer ***\nNext: ok',
            ),
            (
                'Authorization: Digest username="abcdef\\\nNext: ok',
                "Authorization: Digest ***\nNext: ok",
            ),
            (
                'Authorization: Digest username=\\"abcdef\\\nNext: ok',
                "Authorization: Digest ***\nNext: ok",
            ),
            (
                'Authorization: Digest username=\\"abcdef", realm=\\"x\\"\nNext: ok',
                "Authorization: Digest ***\nNext: ok",
            ),
        ],
        ids=[
            "unclosed-param",
            "quoted-frame-backslash",
            "param-backslash",
            "escaped-param-backslash",
            "escaped-param-literal-quote",
        ],
    )
    def test_an_unclosed_auth_value_fails_closed_at_the_real_newline(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH_EXTENDED) == expected

    def test_an_inner_escaped_quote_stays_inside_an_escaped_frame(self) -> None:
        text = r'\"Authorization\": \"Bearer abc\\\"def\"'
        expected = r'\"Authorization\": \"Bearer ***\"'
        assert scrub_log_text(text, AUTH_EXTENDED) == expected

    def test_bare_auth_params_with_escaped_quotes_mask_the_whole_list(self) -> None:
        text = r'Authorization: Digest username=\"Mufasa\", realm=\"x\"'

        assert scrub_log_text(text, AUTH_EXTENDED) == "Authorization: Digest ***"

    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            # Mid-list malformed or empty parameters fail closed rather than
            # exposing trailing Digest responses or SigV4 signatures.
            (
                'Authorization: Digest realm="x", username=, response="deadbeef"',
                "Authorization: Digest ***",
            ),
            (
                "Authorization: AWS4-HMAC-SHA256 "
                "Credential=AKIA1234567890/aws4_request, SignedHeaders=, "
                "Signature=fe5f1024",
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                'Authorization: Digest realm="x", username=, response="deadbeef"\nNext: ok',
                "Authorization: Digest ***\nNext: ok",
            ),
            (
                r'Authorization: Digest realm="x", username=, response="deadbeef"\nNext: ok',
                r"Authorization: Digest ***\nNext: ok",
            ),
            (
                'Authorization: Digest realm="x", , response="deadbeef"',
                "Authorization: Digest ***",
            ),
            (
                'Authorization: Digest realm="x", broken, response="deadbeef"',
                "Authorization: Digest ***",
            ),
            # First-list malformed parameters and unquoted values colliding with `=`.
            (
                'Authorization: Digest username=, response="deadbeef"',
                "Authorization: Digest ***",
            ),
            (
                'Authorization: Digest nonce=YWJj=, response="deadbeef"',
                "Authorization: Digest ***",
            ),
            # Unicode whitespace (U+00A0 NBSP) right after `=` fails closed
            # cleanly with detector and parser agreeing on the stop class.
            (
                "Authorization: Digest realm=\u00a0secret123456",
                "Authorization: Digest ***",
            ),
            (
                "Authorization: Digest realm=\u00a0secret123456\nNext: ok",
                "Authorization: Digest ***\nNext: ok",
            ),
            (
                'Authorization: Digest realm="x", username=\u00a0secret123456',
                "Authorization: Digest ***",
            ),
            # Valid comma-less trailing log fields stay preserved.
            (
                'Authorization: Digest realm="x", response="abc" status=401',
                "Authorization: Digest *** status=401",
            ),
            (
                'Authorization: Digest realm="x", response="abc"; next=ok',
                "Authorization: Digest ***; next=ok",
            ),
        ],
        ids=[
            "mid-list-empty-digest",
            "mid-list-empty-sigv4",
            "mid-list-empty-real-newline",
            "mid-list-empty-escaped-newline",
            "mid-list-empty-element",
            "mid-list-missing-equals",
            "first-list-empty",
            "unquoted-equals-collision",
            "first-param-nbsp",
            "first-param-nbsp-newline",
            "mid-list-nbsp",
            "valid-trailing-space-field",
            "valid-trailing-semicolon-field",
        ],
    )
    def test_malformed_auth_param_lists_fail_closed_without_over_consuming_valid_tails(
        self, text: str, expected: str
    ) -> None:
        assert scrub_log_text(text, AUTH_EXTENDED) == expected
        assert scrub_log_text(text, "all") == expected

    @pytest.mark.parametrize(
        "text",
        [
            # Prose and 2-word PascalCase enum names are spared.
            "Authorization: unable to authenticate",
            "Authorization: abcdefghijklmnop1234:suffix",
            "Authorization: a12345678901234",
            "Authorization: 1234567890123456",
            "Authorization: InvalidSignature",
            "Authorization: PermissionDenied",
            # `header_left_boundary_ok` blocks `[A-Za-z0-9_-]`, so a
            # hyphen-prefixed header name is not this lane's header.
            "X-Authorization: Bearer abcdef123456",
            # Challenge and metadata headers are never credentials.
            'WWW-Authenticate: Bearer realm="admin"',
            'Proxy-Authenticate: Basic realm="x"',
            'Authentication-Info: nextnonce="abc123"',
            # A scheme with no value is not a mask.
            "Authorization: Bearer",
        ],
    )
    def test_spared_shapes(self, text: str) -> None:
        assert scrub_log_text(text, AUTH_EXTENDED) is text

    def test_the_rule_is_opt_in_and_is_a_one_round_fixed_point(self) -> None:
        already = "Authorization: Bearer ***"
        assert scrub_log_text(already, AUTH_EXTENDED) == already
        # The narrow lane has no scheme-less arm, so it leaves an opaque
        # value the extended lane masks.
        opaque = "Authorization: abcdefghijklmnop1234"
        assert scrub_log_text(opaque, AUTH) == opaque
        assert scrub_log_text(opaque) == opaque
        assert scrub_log_text(opaque, LOG_RULES_ALL) == "Authorization: ***"
        assert "auth_headers_extended" not in LOG_RULES_DEFAULT
        assert "auth_headers_extended" in LOG_RULES_ALL

    def test_the_three_auth_lanes_merge_by_overlap_union(self) -> None:
        text = 'Authorization: Bearer Bearer ab1234'
        assert scrub_log_text(text, ["auth_headers", "bare_bearer"]) == (
            "Authorization: Bearer *** ***"
        )
        assert scrub_log_text(
            text, ["auth_headers", "bare_bearer", "auth_headers_extended"]
        ) == ("Authorization: Bearer *** ***")
        quoted = '"Authorization": "Bearer Bearer ab1234"'
        assert scrub_log_text(quoted, LOG_RULES_ALL) == '"Authorization": "Bearer ***"'

    def test_an_already_composed_correlation_token_is_preserved(self) -> None:
        for text in (
            f"Authorization: {AWS_TOKEN}",
            f"Authorization: Bearer {AWS_TOKEN}",
            f"authorization={AWS_TOKEN}",
            f"authorization={AWS_TOKEN}&next=1",
        ):
            assert scrub_log_text(text, AUTH_EXTENDED) is text, text
        # A glued suffix is ordinary value material, so it still masks.
        assert scrub_log_text(f"Authorization: {AWS_TOKEN}secret", AUTH_EXTENDED) == (
            "Authorization: ***"
        )

    def test_proxy_authorization_underscore_spelling_is_a_frame(self) -> None:
        for text, expected in [
            ("proxy_authorization: Bearer abc", "proxy_authorization: Bearer ***"),
            ("proxy_authorization=Token abc", "proxy_authorization=Token ***"),
            ("proxy_authorization: ApiKey abc", "proxy_authorization: ApiKey ***"),
            (
                '{"proxy_authorization": "Bearer abc"}',
                '{"proxy_authorization": "Bearer ***"}',
            ),
            ("proxy_authorization: abcdefghijklmnop1234", "proxy_authorization: ***"),
        ]:
            assert scrub_log_text(text, AUTH_EXTENDED) == expected, text
        for text in [
            "my_proxy_authorization: Bearer abc",
            "x-proxy_authorization=Bearer abc",
        ]:
            assert scrub_log_text(text, AUTH_EXTENDED) is text, text

    def test_a_named_eq_frame_stops_the_value_at_the_query_separator(self) -> None:
        # A `=`-delimited bare credential is one field of a flattened
        # `key=value` dump, so the next field is not value content; the `:`
        # frame runs to the end of the line.
        for text, expected in [
            ("authorization=Bearer abc&next=1", "authorization=Bearer ***&next=1"),
            ("authorization=Bearer ***&next=1", "authorization=Bearer ***&next=1"),
            (
                "authorization=Digest username=x&next=1",
                "authorization=Digest ***&next=1",
            ),
            (
                "proxy_authorization=ApiKey abc&next=1",
                "proxy_authorization=ApiKey ***&next=1",
            ),
            (
                'authorization=Digest username="x&y"&next=1',
                "authorization=Digest ***&next=1",
            ),
            (
                "proxy_authorization=Digest username='x&y'&next=1",
                "proxy_authorization=Digest ***&next=1",
            ),
            (
                r'authorization=Digest username=\"x&y\"&next=1',
                r"authorization=Digest ***&next=1",
            ),
            ("Authorization: Bearer abc&def", "Authorization: Bearer ***"),
        ]:
            assert scrub_log_text(text, AUTH_EXTENDED) == expected, text
        once = scrub_log_text("authorization=Digest username=x&next=1", AUTH_EXTENDED)
        assert scrub_log_text(once, AUTH_EXTENDED) == once
